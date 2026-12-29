//! What the exit status of the binary tells a script.

use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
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

#[test]
fn dane_check_goes_on_past_a_server_that_it_cant_ask() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let dns = |name: &str, key: &str| {
        format!(
            r#"
            [dns.{name}]
            server = "127.0.0.1"
            port = 1
            zone = "example.com"
            tsig_key_path = "DIR/{key}"
            tsig_key_name = "certforge."
            "#
        )
    };
    let certificate = |name: &str, dns: &str, tlsa_names: &str| {
        format!(
            r#"
            [[certificate]]
            name = "{name}"
            domains = ["{name}.example.com"]
            solver = "web"
            key_path = "DIR/{name}.key"
            cert_path = "DIR/cert.pem"

              [[certificate.dane]]
              dns = "{dns}"
              names = [{tlsa_names}]
            "#
        )
    };
    let acme = r#"
        [acme]
        account_key_path = "DIR/account.key"
        contact = ["mailto:admin@example.com"]

        [solver.web]
        type = "http-01"
        webroot = "DIR/webroot"
        "#;
    let mail = r#""_25._tcp.mail.example.com", "_465._tcp.mail.example.com""#;
    let text = [
        acme.to_owned(),
        dns("keyless", "missing.key"),
        dns("down", "tsig.key"),
        certificate("mail", "keyless", mail),
        certificate("www", "down", r#""_443._tcp.www.example.com""#),
    ];
    let config = path.join("config.toml");
    let text = text.concat().replace("DIR", path.to_str().unwrap());
    fs::write(&config, text).unwrap();
    fs::write(path.join("tsig.key"), "c2VjcmV0").unwrap();
    let names = vec!["mail.example.com".to_owned()];
    let pem = rcgen::generate_simple_self_signed(names)
        .unwrap()
        .cert
        .pem();
    fs::write(path.join("cert.pem"), pem).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_certforge"))
        .arg("--config")
        .arg(&config)
        .arg("dane-check")
        .env_remove("RUST_LOG")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let missing = path.join("missing.key").display().to_string();
    let missing = format!("credential {missing} not found at {missing}");
    let refused = "DNS update failed: TCP connection failed: \
                   io error: Connection refused (os error 111)";
    let expected = format!(
        "Certificate: mail\n  \
           _25._tcp.mail.example.com: ERROR ({missing})\n  \
           _465._tcp.mail.example.com: ERROR ({missing})\n\n\
         Certificate: www\n  \
           _443._tcp.www.example.com: ERROR ({refused})\n\n"
    );
    assert_eq!(stdout, expected, "{stderr}");
    assert_eq!(output.status.code(), Some(1), "{stderr}");
}

#[test]
fn every_command_refuses_a_name_that_no_certificate_has() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let port = server.local_addr().unwrap().port();
    let certificate = |name: &str| {
        format!(
            r#"
            [[certificate]]
            name = "{name}"
            domains = ["{name}.example.com"]
            key_path = "DIR/{name}.key"
            cert_path = "DIR/{name}.pem"

              [[certificate.dane]]
              dns = "main"
              names = ["_25._tcp.{name}.example.com"]
            "#
        )
    };
    let head = format!(
        r#"
        default_solver = "dns"

        [acme]
        directory_url = "https://127.0.0.1:{port}/dir"
        account_key_path = "DIR/account.key"
        contact = ["mailto:admin@example.com"]

        [dns.main]
        server = "127.0.0.1"
        port = {port}
        zone = "example.com"
        tsig_key_path = "DIR/tsig.key"
        tsig_key_name = "certforge."

        [solver.dns]
        type = "dns-01"
        dns = "main"
        "#
    );
    let write = |name: &str, certificates: &str| {
        let text = format!("{head}{certificates}").replace("DIR", path.to_str().unwrap());
        fs::write(path.join(name), text).unwrap();
    };
    write(
        "config.toml",
        &format!("{}{}", certificate("mail"), certificate("www")),
    );
    write("empty.toml", "");
    fs::write(path.join("tsig.key"), "c2VjcmV0").unwrap();
    // A run that got as far as the files would set its mode.
    let key = path.join("mail.key");
    fs::write(&key, "").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();

    let run = |config: &str, arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_certforge"))
            .arg("--config")
            .arg(path.join(config))
            .arg("--state-dir")
            .arg(path.join("state"))
            .args(arguments)
            .env_remove("RUST_LOG")
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    for command in ["renew", "issue", "status", "dane-publish", "dane-check"] {
        for (config, known) in [
            ("config.toml", "mail, www"),
            ("empty.toml", "no certificate"),
        ] {
            for dry_run in [&[][..], &["--dry-run"]] {
                let arguments = [dry_run, &[command, "--name", "mial"]].concat();
                let error =
                    format!("Error: no certificate is named 'mial': the configuration has {known}");
                let (status, stdout, stderr) = run(config, &arguments);
                assert_eq!(status, Some(1), "{arguments:?}: {stdout}{stderr}");
                assert_eq!(stderr.trim_end(), error, "{arguments:?}");
                assert_eq!(stdout, "", "{arguments:?}");
            }
        }
    }
    let mut files: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(files, ["config.toml", "empty.toml", "mail.key", "tsig.key"]);
    let mode = fs::metadata(&key).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o644, "the mode of a file changed");
    let connection = server.accept().map_err(|error| error.kind());
    assert_eq!(
        connection.unwrap_err(),
        ErrorKind::WouldBlock,
        "the CA or the DNS server is asked"
    );

    let (status, stdout, _) = run("config.toml", &["status", "--name", "www"]);
    assert_eq!(status, Some(0));
    assert!(
        stdout.contains("Certificate: www\n") && !stdout.contains("Certificate: mail\n"),
        "{stdout}"
    );
}
