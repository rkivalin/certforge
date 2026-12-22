//! What the exit status of the binary tells a script.

use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
fn dane_check_fails_for_a_certificate_that_isnt_there() {
    let config = Path::new(env!("CARGO_TARGET_TMPDIR")).join("dane-check.toml");
    let missing = Path::new(env!("CARGO_TARGET_TMPDIR")).join("missing.pem");
    fs::write(
        &config,
        format!(
            r#"
            [acme]
            account_key_path = "account.json"
            contact = ["mailto:admin@example.com"]

            [dns.main]
            server = "127.0.0.1"
            zone = "example.com"
            tsig_key_path = "tsig.key"
            tsig_key_name = "certforge."

            [solver.dns]
            type = "dns-01"
            dns = "main"

            [[certificate]]
            name = "mail"
            domains = ["mail.example.com"]
            solver = "dns"
            key_path = "mail.key"
            cert_path = {missing:?}

              [[certificate.dane]]
              dns = "main"
              names = ["_25._tcp.mail.example.com"]
            "#
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_certforge"))
        .arg("--config")
        .arg(&config)
        .arg("dane-check")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Certificate not found"), "{stdout}");
    assert_eq!(
        output.status.code(),
        Some(1),
        "a record that can't be checked isn't one that is right"
    );
}
