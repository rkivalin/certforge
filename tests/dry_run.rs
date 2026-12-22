//! What a dry run of the binary says and does, without a CA to ask.

use std::fs;
use std::process::{Command, Output};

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

#[test]
fn says_what_it_would_do_and_does_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let config = path.join("config.toml");
    let run = |text: String, arguments: &[&str]| -> Output {
        fs::write(&config, text.replace("DIR", path.to_str().unwrap())).unwrap();
        Command::new(env!("CARGO_BIN_EXE_certforge"))
            .args(["--config".as_ref(), config.as_os_str()])
            .args(["--state-dir".as_ref(), path.join("state").as_os_str()])
            .args(arguments)
            .env_remove("RUST_LOG")
            .output()
            .unwrap()
    };

    let due = run(format!("{CONFIG}{CERTIFICATE}"), &["--dry-run", "renew"]);
    let log = String::from_utf8(due.stdout).unwrap();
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
    let log = String::from_utf8(nothing.stdout).unwrap();
    assert_eq!(nothing.status.code(), Some(0), "{log}");
    assert!(log.contains("no certificate is due"), "{log}");

    let files = fs::read_dir(path).unwrap();
    let files: Vec<_> = files.map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(files, ["config.toml"]);
}
