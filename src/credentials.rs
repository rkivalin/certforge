use std::path::Path;
use tokio::process::Command;

use crate::error::{Error, Result};
use crate::files::{Attributes, Staged};
use crate::permissions::KEY_MODE;

/// The program that encrypts and decrypts credentials. In the tests, it is one
/// that fails, whatever its arguments are.
const SYSTEMD_CREDS: &str = if cfg!(test) { "false" } else { "systemd-creds" };

/// Load a secret from either a systemd encrypted credential file or a plain
/// file. `what` names it in errors, as in "private key".
///
/// If `credential` is set, decrypts it at runtime via `systemd-creds decrypt`.
/// If only `path` is set, reads the file directly.
///
/// Fails with [`Error::CredentialNotFound`] only when there is no such file,
/// and with [`Error::Load`] when there is one that can't be read or decrypted.
pub async fn load_secret(
    what: &'static str,
    credential: Option<&Path>,
    path: Option<&Path>,
) -> Result<Vec<u8>> {
    let Some(file_path) = credential.or(path) else {
        return Err(Error::Config(
            "neither credential nor path configured".into(),
        ));
    };
    let contents = std::fs::read(file_path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::CredentialNotFound {
            name: file_path.display().to_string(),
            path: file_path.to_path_buf(),
        },
        _ => load_error(what, file_path, e),
    })?;
    if credential.is_none() {
        return Ok(contents);
    }
    decrypt_credential(file_path)
        .await
        .map_err(|cause| load_error(what, file_path, cause))
}

/// The error for a file that is there but holds nothing that certforge can
/// use, for the reason `cause`.
pub fn load_error(what: &'static str, path: &Path, cause: impl std::fmt::Display) -> Error {
    Error::Load {
        what,
        path: path.to_path_buf(),
        cause: cause.to_string().trim_end().to_owned(),
    }
}

/// Decrypts an encrypted credential file with `systemd-creds decrypt`, and
/// returns why it can't.
async fn decrypt_credential(path: &Path) -> std::result::Result<Vec<u8>, String> {
    let output = Command::new(SYSTEMD_CREDS)
        .arg("decrypt")
        .arg(path)
        .arg("-")
        .output()
        .await
        .map_err(|e| format!("failed to run systemd-creds: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("systemd-creds decrypt failed: {stderr}"));
    }

    Ok(output.stdout)
}

/// Writes a secret beside the file that [`load_secret`] reads it from, which
/// [`Staged::commit`] then puts in its place.
///
/// If `credential` is set, the secret is encrypted via `systemd-creds encrypt`
/// and only the owner of the file may read it. If only `path` is set, it is
/// written as it is, with `attributes`.
pub async fn stage_secret(
    secret: &[u8],
    credential: Option<&Path>,
    path: Option<&Path>,
    attributes: &Attributes,
) -> Result<Staged> {
    if let Some(cred_path) = credential {
        let encrypted = encrypt_credential(secret, cred_path).await?;
        Ok(Staged::new(
            cred_path,
            &encrypted,
            &Attributes::mode(KEY_MODE),
        )?)
    } else if let Some(file_path) = path {
        Ok(Staged::new(file_path, secret, attributes)?)
    } else {
        Err(Error::Config(
            "neither credential nor path configured".into(),
        ))
    }
}

/// Encrypt data as the credential that the file at `path` is to hold, whose
/// name is the name of the file.
async fn encrypt_credential(data: &[u8], path: &Path) -> Result<Vec<u8>> {
    let mut name = std::ffi::OsString::from("--name=");
    name.push(path.file_name().unwrap_or_default());

    let mut child = Command::new(SYSTEMD_CREDS)
        .arg("encrypt")
        .arg(name)
        .arg("-")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| Error::SystemdCreds(format!("failed to run systemd-creds: {e}")))?;

    use tokio::io::AsyncWriteExt;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(data).await?;
        // Drop stdin to close it so systemd-creds can proceed
    }

    let output = child.wait_with_output().await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::SystemdCreds(format!(
            "systemd-creds encrypt to {} failed: {stderr}",
            path.display()
        )));
    }

    Ok(output.stdout)
}
