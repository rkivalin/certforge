use std::time::Duration;

use tokio::time;
use zbus::connection::Builder;

use crate::config::HookConfig;
use crate::error::{Error, Result};

/// How long a hook waits for its connection to the system bus, and for each
/// answer over it. systemd answers a reload or a restart once the job is
/// queued, so a unit that takes longer to start doesn't reach the limit.
const BUS_TIMEOUT: Duration = Duration::from_secs(30);

/// Execute post-renewal hooks.
///
/// Hooks run sequentially. A hook failure is logged but does not prevent
/// subsequent hooks from running.
pub async fn run_hooks(hooks: &[HookConfig], dry_run: bool) -> Vec<Result<()>> {
    let mut results = Vec::new();

    for hook in hooks {
        let result = run_hook(hook, dry_run).await;
        if let Err(ref e) = result {
            tracing::error!(%e, "hook failed");
        }
        results.push(result);
    }

    results
}

async fn run_hook(hook: &HookConfig, dry_run: bool) -> Result<()> {
    match hook {
        HookConfig::SystemdReload { unit } => {
            if dry_run {
                tracing::info!(%unit, "dry-run: would reload unit");
                return Ok(());
            }
            tracing::info!(%unit, "reloading systemd unit");
            systemd_unit_action(unit, "reload").await
        }
        HookConfig::SystemdRestart { unit } => {
            if dry_run {
                tracing::info!(%unit, "dry-run: would restart unit");
                return Ok(());
            }
            tracing::info!(%unit, "restarting systemd unit");
            systemd_unit_action(unit, "restart").await
        }
        HookConfig::Command { command } => {
            let cmd_str = command.join(" ");
            if dry_run {
                tracing::info!(command = %cmd_str, "dry-run: would run command");
                return Ok(());
            }
            tracing::info!(command = %cmd_str, "running command hook");
            run_command(command).await
        }
    }
}

/// Reload or restart a systemd unit via D-Bus.
async fn systemd_unit_action(unit: &str, action: &str) -> Result<()> {
    let hook = format!("systemd-{action}({unit})");
    let connection = connect(&hook, Builder::system(), BUS_TIMEOUT).await?;
    act_on_unit(&hook, &connection, unit, action, BUS_TIMEOUT).await
}

/// Waits `limit` at most for the result of `step`, an exchange over the bus.
async fn within<T>(
    hook: &str,
    limit: Duration,
    step: &str,
    exchange: impl Future<Output = zbus::Result<T>>,
) -> Result<zbus::Result<T>> {
    time::timeout(limit, exchange)
        .await
        .map_err(|_| Error::Hook {
            hook: hook.into(),
            message: format!("{step} got no answer within {limit:?}"),
        })
}

/// Connects to the bus of `builder`.
async fn connect(hook: &str, builder: Builder<'_>, limit: Duration) -> Result<zbus::Connection> {
    within(hook, limit, "connecting to the system bus", builder.build())
        .await?
        .map_err(|e| match e {
            zbus::Error::Connection(e, _) => zbus::Error::InputOutput(e),
            e => e,
        })
        .map_err(|e| Error::Hook {
            hook: hook.into(),
            message: format!("failed to connect to system bus: {e}"),
        })
}

/// Reloads or restarts a unit through the systemd that `connection` reaches,
/// if the unit is active. `limit` is that of each answer.
async fn act_on_unit(
    hook: &str,
    connection: &zbus::Connection,
    unit: &str,
    action: &str,
    limit: Duration,
) -> Result<()> {
    let proxy: zbus::Proxy<'_> = zbus::proxy::Builder::new(connection)
        .interface("org.freedesktop.systemd1.Manager")
        .path("/org/freedesktop/systemd1")
        .destination("org.freedesktop.systemd1")
        .build()
        .await
        .map_err(|e| Error::Hook {
            hook: hook.into(),
            message: format!("failed to create proxy: {e}"),
        })?;

    // Check if the unit is active before acting — don't start a stopped service
    let unit_path: zbus::OwnedObjectPath =
        within(hook, limit, "GetUnit", proxy.call("GetUnit", &(unit,)))
            .await?
            .map_err(|e| Error::Hook {
                hook: hook.into(),
                message: format!("GetUnit failed: {e}"),
            })?;

    let unit_proxy: zbus::Proxy<'_> = zbus::proxy::Builder::new(connection)
        .interface("org.freedesktop.systemd1.Unit")
        .path(unit_path)
        .destination("org.freedesktop.systemd1")
        .build()
        .await
        .map_err(|e| Error::Hook {
            hook: hook.into(),
            message: format!("failed to create unit proxy: {e}"),
        })?;

    let active_state = unit_proxy.get_property("ActiveState");
    let active_state: String = within(hook, limit, "reading ActiveState", active_state)
        .await?
        .map_err(|e| Error::Hook {
            hook: hook.into(),
            message: format!("failed to get ActiveState: {e}"),
        })?;

    if active_state != "active" {
        tracing::info!(%unit, %active_state, "skipping {action}: unit is not active");
        return Ok(());
    }

    let method = match action {
        "reload" => "ReloadUnit",
        "restart" => "RestartUnit",
        _ => unreachable!(),
    };

    let _: zbus::OwnedObjectPath =
        within(hook, limit, method, proxy.call(method, &(unit, "replace")))
            .await?
            .map_err(|e| Error::Hook {
                hook: hook.into(),
                message: format!("{method} failed: {e}"),
            })?;

    tracing::info!(%unit, %action, "systemd unit action completed");
    Ok(())
}

async fn run_command(command: &[String]) -> Result<()> {
    let (program, args) = command.split_first().ok_or_else(|| Error::Hook {
        hook: "command".into(),
        message: "empty command".into(),
    })?;

    let output = tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
        .map_err(|e| Error::Hook {
            hook: format!("command({})", command.join(" ")),
            message: format!("failed to execute: {e}"),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::Hook {
            hook: format!("command({})", command.join(" ")),
            message: format!("exited with {}: {stderr}", output.status),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::os::unix::net::UnixStream;

    use tokio::net::UnixListener;
    use zbus::OwnedObjectPath;

    use super::*;

    const LIMIT: Duration = Duration::from_secs(2);

    /// How long a test waits for a hook that has to give up after [`LIMIT`].
    const PATIENCE: Duration = Duration::from_secs(30);

    #[tokio::test]
    async fn gives_up_on_a_bus_that_accepts_and_never_answers() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("bus");
        let _listener = UnixListener::bind(&socket).unwrap();
        let address = format!("unix:path={}", socket.display());

        let hook = "systemd-reload(mail.service)";
        let connection = connect(hook, Builder::address(address.as_str()), LIMIT);
        let error = time::timeout(PATIENCE, connection)
            .await
            .expect("the hook still waits for the bus")
            .expect_err("a bus that says nothing counts as connected");
        assert_eq!(
            error.to_string(),
            "hook systemd-reload(mail.service) failed: \
             connecting to the system bus got no answer within 2s"
        );
    }

    /// A systemd that never answers `silent`, a method or a property, and
    /// answers the rest.
    struct Systemd {
        silent: &'static str,
    }

    impl Systemd {
        async fn answer(&self, asked: &str) -> OwnedObjectPath {
            if asked == self.silent {
                pending::<()>().await;
            }
            OwnedObjectPath::try_from("/unit").unwrap()
        }
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl Systemd {
        async fn get_unit(&self, _unit: &str) -> OwnedObjectPath {
            self.answer("GetUnit").await
        }

        async fn reload_unit(&self, _unit: &str, _mode: &str) -> OwnedObjectPath {
            self.answer("ReloadUnit").await
        }

        async fn restart_unit(&self, _unit: &str, _mode: &str) -> OwnedObjectPath {
            self.answer("RestartUnit").await
        }
    }

    struct Unit(Systemd);

    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl Unit {
        #[zbus(property)]
        async fn active_state(&self) -> String {
            self.0.answer("ActiveState").await;
            "active".to_owned()
        }
    }

    /// Runs `action` on `mail.service` at a [`Systemd`] that never answers
    /// `silent`, and returns the error.
    async fn act_with(silent: &'static str, action: &str) -> Option<String> {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let server = Builder::unix_stream(theirs)
            .server(zbus::Guid::generate())
            .p2p()
            .serve_at("/org/freedesktop/systemd1", Systemd { silent })
            .serve_at("/unit", Unit(Systemd { silent }))
            .build();
        let client = Builder::unix_stream(ours).p2p().build();
        let (_server, client) = tokio::try_join!(server, client).unwrap();

        let hook = format!("systemd-{action}(mail.service)");
        let action = act_on_unit(&hook, &client, "mail.service", action, LIMIT);
        let result = time::timeout(PATIENCE, action).await;
        let result = result.unwrap_or_else(|_| panic!("the hook still waits for {silent}"));
        result.err().map(|error| error.to_string())
    }

    #[tokio::test]
    async fn gives_up_on_a_systemd_that_never_answers() {
        assert_eq!(act_with("", "reload").await, None);
        assert_eq!(act_with("", "restart").await, None);

        let errors = tokio::join!(
            act_with("GetUnit", "reload"),
            act_with("ActiveState", "reload"),
            act_with("ReloadUnit", "reload"),
            act_with("RestartUnit", "restart"),
        );
        let expected = |action: &str, step: &str| {
            Some(format!(
                "hook systemd-{action}(mail.service) failed: {step} got no answer within 2s"
            ))
        };
        assert_eq!(errors.0, expected("reload", "GetUnit"));
        assert_eq!(errors.1, expected("reload", "reading ActiveState"));
        assert_eq!(errors.2, expected("reload", "ReloadUnit"));
        assert_eq!(errors.3, expected("restart", "RestartUnit"));
    }
}
