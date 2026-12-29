//! What a dry run of the binary says and does, without a CA to ask.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

const CONFIG: &str = r#"
[acme]
directory_url = "https://127.0.0.1:1/dir"
account_key_path = "DIR/account.key"
contact = ["mailto:admin@example.com"]

[solver.web]
type = "http-01"
webroot = "DIR/webroot"
"#;

const CERTIFICATE: &str = r#"
[[certificate]]
name = "mail"
domains = ["mail.example.com"]
solver = "web"
key_path = "DIR/mail.key"
cert_path = "DIR/mail.pem"

  [[certificate.hook]]
  type = "command"
  command = ["touch", "DIR/hooked"]
"#;

const DNS: &str = r#"
[dns.main]
server = "127.0.0.1"
port = 1
zone = "example.com"
tsig_key_path = "DIR/tsig.key"
tsig_key_name = "certforge."
"#;

const DANE: &str = r#"
  [[certificate.dane]]
  dns = "main"
  names = ["_25._tcp.mail.example.com"]
"#;

/// Runs certforge with the configuration `text`, whose `DIR` is `directory`,
/// where it goes to `config.toml`.
fn certforge(directory: &Path, text: &str, arguments: &[&str]) -> Output {
    let config = directory.join("config.toml");
    fs::write(&config, text.replace("DIR", directory.to_str().unwrap())).unwrap();
    Command::new(env!("CARGO_BIN_EXE_certforge"))
        .args(["--config".as_ref(), config.as_os_str()])
        .args(["--state-dir".as_ref(), directory.join("state").as_os_str()])
        .args(arguments)
        .env_remove("RUST_LOG")
        .output()
        .unwrap()
}

/// The file of an account whose key is `key`.
fn account(key: &[u8]) -> String {
    let key = URL_SAFE_NO_PAD.encode(key);
    format!(
        r#"{{"id":"https://127.0.0.1:1/account/7","key_pkcs8":"{key}","directory":"https://127.0.0.1:1/dir"}}"#
    )
}

/// The names of the files in `directory`.
fn files(directory: &Path) -> Vec<String> {
    let files = fs::read_dir(directory).unwrap();
    let mut files: Vec<_> = files
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    files
}

#[test]
fn says_what_it_would_do_and_does_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let run = |text: String, arguments: &[&str]| certforge(path, &text, arguments);

    let due = run(format!("{CONFIG}{CERTIFICATE}"), &["--dry-run", "renew"]);
    let log = String::from_utf8(due.stderr).unwrap();
    assert_eq!(due.status.code(), Some(0), "{log}");
    for line in [
        "dry-run: would register an ACME account",
        "dry-run: would issue certificate",
        "dry-run: would write a new private key",
        "dry-run: would run command",
    ] {
        assert_eq!(log.matches(line).count(), 1, "{line:?} in:\n{log}");
    }
    assert!(!log.contains("renewed successfully"), "{log}");

    // Without a certificate, a run that isn't dry does nothing either.
    let nothing = run(CONFIG.to_owned(), &["renew"]);
    let log = String::from_utf8(nothing.stderr).unwrap();
    assert_eq!(nothing.status.code(), Some(0), "{log}");
    assert!(log.contains("no certificate is due"), "{log}");

    assert_eq!(files(path), ["config.toml"]);
}

#[test]
fn says_that_it_would_put_a_kept_certificate_in_place() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let names = vec!["mail.example.com".to_owned()];
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let certificate = rcgen::CertificateParams::new(names).unwrap();
    let certificate = certificate.self_signed(&pair).unwrap();
    let kept = path.join("state/issued");
    fs::create_dir_all(&kept).unwrap();
    fs::write(kept.join("mail.pem"), certificate.pem()).unwrap();
    fs::write(kept.join("mail.key"), pair.serialize_pem()).unwrap();

    let text = format!("{CONFIG}{CERTIFICATE}");
    let output = certforge(path, &text, &["--dry-run", "renew"]);
    let log = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{log}");
    for line in [
        "dry-run: would put the certificate in place that an earlier run kept",
        "dry-run: would write a new private key",
        "dry-run: would run command",
    ] {
        assert_eq!(log.matches(line).count(), 1, "{line:?} in:\n{log}");
    }
    let said = log.matches("dry-run: would").count();
    assert_eq!(said, 3, "{log}");
    assert_eq!(files(path), ["config.toml", "state"]);
    assert_eq!(files(&kept), ["mail.key", "mail.pem"]);
}

#[test]
fn says_what_it_would_try_again() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let names = vec!["mail.example.com".to_owned()];
    let certificate = rcgen::generate_simple_self_signed(names).unwrap();
    fs::write(path.join("mail.pem"), certificate.cert.pem()).unwrap();
    let key = certificate.signing_key.serialize_pem();
    fs::write(path.join("mail.key"), key).unwrap();
    fs::set_permissions(path.join("mail.key"), Permissions::from_mode(0o600)).unwrap();
    fs::create_dir(path.join("state")).unwrap();
    let state = r#"{"tlsa_to_publish": ["mail"], "inline_hooks_to_run": ["mail"]}"#;
    fs::write(path.join("state/state.json"), state).unwrap();

    let text = format!("{CONFIG}{DNS}{CERTIFICATE}{DANE}");
    let output = certforge(path, &text, &["--dry-run", "renew"]);
    let log = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{log}");
    for line in [
        "dry-run: would try again to publish DANE TLSA records",
        "dry-run: would run the inline hooks again",
        "dry-run: would run command",
        "only what an earlier run left undone is tried again",
    ] {
        assert_eq!(log.matches(line).count(), 1, "{line:?} in:\n{log}");
    }
    let said = log.matches("dry-run: would").count();
    assert_eq!(said, 3, "{log}");
    assert!(!log.contains("no certificate is due"), "{log}");
    let after = fs::read_to_string(path.join("state/state.json")).unwrap();
    assert_eq!(after, state);
}

#[test]
fn leaves_the_account_alone() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let file = path.join("account.key");
    let assert_says = |arguments: &[&str], lines: &[&str]| {
        let output = certforge(path, CONFIG, arguments);
        let log = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(0), "{arguments:?}: {log}");
        for line in lines {
            assert_eq!(log.matches(line).count(), 1, "{line:?} in:\n{log}");
        }
        let said = log.matches("dry-run: would").count();
        assert_eq!(said, lines.len(), "{log}");
    };

    let create = ["--dry-run", "account", "create"];
    let register = "dry-run: would register an ACME account \
                    directory=https://127.0.0.1:1/dir \
                    contact=[\"mailto:admin@example.com\"]";
    assert_says(
        &create,
        &[register, "dry-run: would write the account file"],
    );
    let deactivate = ["--dry-run", "account", "deactivate"];
    let output = certforge(path, CONFIG, &deactivate);
    let error = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{error}");
    let missing = format!("Error: ACME account not found at {}\n", file.display());
    assert!(error.ends_with(&missing), "{error}");
    assert_eq!(files(path), ["config.toml"]);

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let account = account(&key.serialize_der());
    fs::write(&file, &account).unwrap();
    assert_says(
        &create,
        &[register, "dry-run: would replace the account file"],
    );
    let id = "dry-run: would deactivate the ACME account id=https://127.0.0.1:1/account/7";
    assert_says(&deactivate, &[id, "dry-run: would remove the account file"]);
    assert_eq!(fs::read_to_string(&file).unwrap(), account);
    assert_eq!(files(path), ["account.key", "config.toml"]);
}

#[test]
fn fails_for_an_account_that_the_run_cant_use() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let file = path.join("account.key");
    let account = account(b"no key");
    fs::write(&file, &account).unwrap();

    let config = format!("{CONFIG}{CERTIFICATE}");
    let expected = format!(
        "Error: failed to load the ACME account from {}: ACME error: invalid key bytes\n",
        file.display()
    );
    for command in [
        &["renew"][..],
        &["issue", "--name", "mail"],
        &["account", "deactivate"],
    ] {
        let output = certforge(path, &config, &[&["--dry-run"], command].concat());
        let log = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{command:?}: {log}");
        assert!(log.ends_with(&expected), "{command:?}: {log}");
    }

    let output = certforge(path, &config, &["--dry-run", "account", "create"]);
    let log = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{log}");
    assert!(log.contains("would replace the account file"), "{log}");
    assert_eq!(fs::read_to_string(&file).unwrap(), account);
    assert_eq!(files(path), ["account.key", "config.toml"]);
}

#[test]
fn prints_the_tlsa_records_and_publishes_none() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let names = vec!["mail.example.com".to_owned()];
    let certificate = rcgen::generate_simple_self_signed(names).unwrap();
    fs::write(path.join("mail.pem"), certificate.cert.pem()).unwrap();

    let config = format!("{CONFIG}{DNS}{CERTIFICATE}{DANE}");
    let output = certforge(path, &config, &["--dry-run", "dane-publish"]);
    let printed = String::from_utf8(output.stdout).unwrap();
    let error = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{printed}{error}");
    let lines: Vec<_> = printed.lines().collect();
    let record = "_25._tcp.mail.example.com. IN TLSA 3 1 1 ";
    assert!(
        lines.len() == 1 && lines[0].starts_with(record),
        "a dry run prints the record and nothing else:\n{printed}"
    );
    assert_eq!(files(path), ["config.toml", "mail.pem"]);
}
