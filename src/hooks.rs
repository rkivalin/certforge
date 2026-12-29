use std::time::Duration;

use tokio::time;
use zbus::connection::Builder;
use zbus::proxy::CacheProperties;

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
/// if the unit is active. A unit that systemd doesn't have is an error.
/// `limit` is that of each answer.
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

    // Check if the unit is active before acting — don't start a stopped service.
    // LoadUnit also finds one that systemd doesn't have in memory.
    let unit_path: zbus::OwnedObjectPath =
        within(hook, limit, "LoadUnit", proxy.call("LoadUnit", &(unit,)))
            .await?
            .map_err(|e| Error::Hook {
                hook: hook.into(),
                message: format!("LoadUnit failed: {e}"),
            })?;

    let unit_proxy: zbus::Proxy<'_> = zbus::proxy::Builder::new(connection)
        .interface("org.freedesktop.systemd1.Unit")
        .path(unit_path)
        .destination("org.freedesktop.systemd1")
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .map_err(|e| Error::Hook {
            hook: hook.into(),
            message: format!("failed to create unit proxy: {e}"),
        })?;

    let load_state = read_state(hook, &unit_proxy, "LoadState", limit).await?;
    if load_state == "not-found" {
        return Err(Error::Hook {
            hook: hook.into(),
            message: format!(
                "systemd has no unit {unit}: check its name, and that it is installed"
            ),
        });
    }

    let active_state = read_state(hook, &unit_proxy, "ActiveState", limit).await?;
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

/// Reads a property of a unit that is a word, such as `ActiveState`.
async fn read_state(
    hook: &str,
    unit: &zbus::Proxy<'_>,
    property: &str,
    limit: Duration,
) -> Result<String> {
    let value = unit.get_property(property);
    within(hook, limit, &format!("reading {property}"), value)
        .await?
        .map_err(|e| Error::Hook {
            hook: hook.into(),
            message: format!("failed to get {property}: {e}"),
        })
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
    use std::sync::{Arc, Mutex};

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

    /// A systemd that has one unit, never answers `silent`, a method or a
    /// property, and answers the rest.
    #[derive(Clone)]
    struct Systemd {
        silent: &'static str,
        load_state: &'static str,
        active_state: &'static str,
        /// The jobs that it was asked for.
        jobs: Arc<Mutex<Vec<String>>>,
    }

    impl Systemd {
        fn new(load_state: &'static str, active_state: &'static str) -> Self {
            Self {
                silent: "",
                load_state,
                active_state,
                jobs: Arc::default(),
            }
        }

        async fn answer(&self, asked: &str) -> OwnedObjectPath {
            if asked == self.silent {
                pending::<()>().await;
            }
            OwnedObjectPath::try_from("/unit").unwrap()
        }

        async fn queue(&self, method: &str, unit: &str) -> OwnedObjectPath {
            self.jobs.lock().unwrap().push(format!("{method} {unit}"));
            self.answer(method).await
        }
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl Systemd {
        async fn load_unit(&self, _unit: &str) -> OwnedObjectPath {
            self.answer("LoadUnit").await
        }

        async fn reload_unit(&self, unit: &str, _mode: &str) -> OwnedObjectPath {
            self.queue("ReloadUnit", unit).await
        }

        async fn restart_unit(&self, unit: &str, _mode: &str) -> OwnedObjectPath {
            self.queue("RestartUnit", unit).await
        }
    }

    struct Unit(Systemd);

    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl Unit {
        #[zbus(property)]
        async fn load_state(&self) -> String {
            self.0.answer("LoadState").await;
            self.0.load_state.to_owned()
        }

        #[zbus(property)]
        async fn active_state(&self) -> String {
            self.0.answer("ActiveState").await;
            self.0.active_state.to_owned()
        }
    }

    /// Runs `action` on `mail.service` at `systemd`, and returns the error.
    async fn act_at(systemd: &Systemd, action: &str) -> Option<String> {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let server = Builder::unix_stream(theirs)
            .server(zbus::Guid::generate())
            .p2p()
            .serve_at("/org/freedesktop/systemd1", systemd.clone())
            .serve_at("/unit", Unit(systemd.clone()))
            .build();
        let client = Builder::unix_stream(ours).p2p().build();
        let (_server, client) = tokio::try_join!(server, client).unwrap();

        let hook = format!("systemd-{action}(mail.service)");
        let action = act_on_unit(&hook, &client, "mail.service", action, LIMIT);
        let result = time::timeout(PATIENCE, action).await;
        let silent = systemd.silent;
        let result = result.unwrap_or_else(|_| panic!("the hook still waits for {silent}"));
        result.err().map(|error| error.to_string())
    }

    #[tokio::test]
    async fn acts_on_an_active_unit_alone() {
        for (action, method) in [("reload", "ReloadUnit"), ("restart", "RestartUnit")] {
            let missing = format!(
                "hook systemd-{action}(mail.service) failed: systemd has no unit \
                 mail.service: check its name, and that it is installed"
            );
            let job = format!("{method} mail.service");
            let cases = [
                ("loaded", "active", None, Some(job)),
                ("loaded", "inactive", None, None),
                ("loaded", "failed", None, None),
                ("masked", "inactive", None, None),
                ("not-found", "inactive", Some(missing), None),
            ];
            for (load_state, active_state, error, job) in cases {
                let what = format!("{action} of a unit that is {load_state} and {active_state}");
                let systemd = Systemd::new(load_state, active_state);
                assert_eq!(act_at(&systemd, action).await, error, "{what}");
                let jobs = systemd.jobs.lock().unwrap().clone();
                assert_eq!(jobs, Vec::from_iter(job), "{what}: the jobs");
            }
        }
    }

    #[tokio::test]
    async fn gives_up_on_a_systemd_that_never_answers() {
        let act = async |silent, action| {
            let systemd = Systemd {
                silent,
                ..Systemd::new("loaded", "active")
            };
            act_at(&systemd, action).await
        };
        let errors = tokio::join!(
            act("LoadUnit", "reload"),
            act("LoadState", "reload"),
            act("ActiveState", "reload"),
            act("ReloadUnit", "reload"),
            act("RestartUnit", "restart"),
        );
        let expected = |action: &str, step: &str| {
            Some(format!(
                "hook systemd-{action}(mail.service) failed: {step} got no answer within 2s"
            ))
        };
        assert_eq!(errors.0, expected("reload", "LoadUnit"));
        assert_eq!(errors.1, expected("reload", "reading LoadState"));
        assert_eq!(errors.2, expected("reload", "reading ActiveState"));
        assert_eq!(errors.3, expected("reload", "ReloadUnit"));
        assert_eq!(errors.4, expected("restart", "RestartUnit"));
    }
}
