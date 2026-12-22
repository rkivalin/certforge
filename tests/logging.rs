//! What the binary writes to the standard error and to the standard output,
//! when one of them is the journal's stream, and when neither is.

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A configuration that certforge takes, with a warning of two lines.
const WARNS: &str = r#"
[acme]
account_key_path = "account.json"
contact = ["mailto:admin@example.com"]

[solver."two\nlines"]
type = "http-01"
listen = "127.0.0.1:5002"
"#;

/// A configuration that certforge refuses, with an error of several lines.
const FAILS: &str = "[acme]\ncontact = 5\n";

/// What `config-check` prints for [`WARNS`].
const RESULT: &str = "Configuration is valid. 0 certificate(s) configured.\n";

/// Runs `config-check` with its output and its errors in files, whose names
/// start with `test`, and returns what they hold. `JOURNAL_STREAM` names the
/// file that stands for `journal`, or with none a stream that is neither.
fn config_check(test: &str, config: &str, journal: Option<Stream>) -> (String, String) {
    let file = |name: &str| -> PathBuf {
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{test}-{name}"))
    };
    fs::write(file("config.toml"), config).unwrap();
    let stdout = File::create(file("stdout")).unwrap();
    let stderr = File::create(file("stderr")).unwrap();
    let name = |stream: &File| {
        let metadata = stream.metadata().unwrap();
        format!("{}:{}", metadata.dev(), metadata.ino())
    };
    let journal = match journal {
        Some(Stream::Stdout) => name(&stdout),
        Some(Stream::Stderr) => name(&stderr),
        None => "0:0".to_owned(),
    };
    Command::new(env!("CARGO_BIN_EXE_certforge"))
        .arg("--config")
        .arg(file("config.toml"))
        .arg("config-check")
        .env_remove("RUST_LOG")
        .env_remove("NO_COLOR")
        .env("JOURNAL_STREAM", journal)
        .stdout(stdout)
        .stderr(stderr)
        .status()
        .unwrap();
    (
        fs::read_to_string(file("stdout")).unwrap(),
        fs::read_to_string(file("stderr")).unwrap(),
    )
}

enum Stream {
    Stdout,
    Stderr,
}

#[test]
fn logs_with_priorities_to_the_stream_of_the_journal() {
    let (stdout, stderr) = config_check("journal-log", WARNS, Some(Stream::Stderr));
    assert_eq!(
        stderr,
        "<4>certforge::config: solver 'two\n\
         <4>lines' is defined but not referenced by any certificate\n",
        "each line of the log has its priority when JOURNAL_STREAM names the \
         standard error"
    );
    assert_eq!(stdout, RESULT, "the result has no priority");
}

#[test]
fn logs_with_the_time_and_the_level_and_no_color_to_a_file() {
    for (test, journal) in [("file-log", None), ("journal-output", Some(Stream::Stdout))] {
        let (stdout, stderr) = config_check(test, WARNS, journal);
        let (time, rest) = stderr.split_once(' ').expect("the log is empty");
        assert!(
            time.starts_with("20") && time.ends_with('Z'),
            "{test}: a line starts with its time when JOURNAL_STREAM names \
             another stream than the standard error: {stderr:?}"
        );
        assert_eq!(
            rest,
            " WARN certforge::config: solver 'two\n\
             lines' is defined but not referenced by any certificate\n",
            "{test}: a line has its level, and no color or priority, when \
             JOURNAL_STREAM names another stream than the standard error"
        );
        assert_eq!(stdout, RESULT, "{test}");
    }
}

/// The two ends of a new terminal: the one that reads what is written to it,
/// and the terminal itself.
fn terminal() -> (File, OwnedFd) {
    let (mut reader, mut terminal) = (0, 0);
    let none = std::ptr::null_mut();
    let opened =
        unsafe { libc::openpty(&mut reader, &mut terminal, none, none.cast(), none.cast()) };
    assert_eq!(opened, 0, "{}", std::io::Error::last_os_error());
    unsafe { (File::from_raw_fd(reader), OwnedFd::from_raw_fd(terminal)) }
}

#[test]
fn logs_with_colors_when_the_standard_error_is_a_terminal() {
    let config = Path::new(env!("CARGO_TARGET_TMPDIR")).join("terminal-config.toml");
    fs::write(&config, WARNS).unwrap();
    let certforge = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_certforge"));
        command
            .arg("--config")
            .arg(&config)
            .arg("config-check")
            .env_remove("RUST_LOG")
            .env_remove("NO_COLOR")
            .env_remove("JOURNAL_STREAM");
        command
    };

    let (mut reader, terminal_end) = terminal();
    let mut log = Vec::new();
    let output = certforge().stderr(terminal_end).output().unwrap();
    // Reading fails, rather than ends, once nothing has the terminal open.
    let _ = reader.read_to_end(&mut log);
    let log = String::from_utf8(log).unwrap();
    assert!(log.contains("\x1b["), "the log has colors: {log:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), RESULT);

    let (_reader, terminal_end) = terminal();
    let output = certforge().stdout(terminal_end).output().unwrap();
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(
        log.contains(" WARN ") && !log.contains('\x1b'),
        "the log has no color when only the standard output is a terminal: {log:?}"
    );
}

/// A certificate with a TLSA record, whose files are in `DIR`.
const MAIL: &str = r#"
[dns.main]
server = "127.0.0.1"
port = 1
zone = "example.com"
tsig_key_path = "DIR/tsig.key"
tsig_key_name = "certforge."

[solver.dns]
type = "dns-01"
dns = "main"

[[certificate]]
name = "mail"
domains = ["mail.example.com"]
solver = "dns"
key_path = "DIR/mail.key"
cert_path = "DIR/mail.pem"

  [[certificate.dane]]
  dns = "main"
  names = ["_25._tcp.mail.example.com"]
"#;

#[test]
fn prints_the_result_of_a_command_apart_from_the_log() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let config = path.join("config.toml");
    let text = format!("{WARNS}{MAIL}").replace("DIR", path.to_str().unwrap());
    fs::write(&config, text).unwrap();
    let certificate = rcgen::generate_simple_self_signed(["mail.example.com".to_owned()]);
    fs::write(path.join("mail.pem"), certificate.unwrap().cert.pem()).unwrap();

    let result_of = |arguments: &[&str], logged: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_certforge"))
            .arg("--config")
            .arg(&config)
            .arg("--state-dir")
            .arg(path.join("state"))
            .args(arguments)
            .env_remove("RUST_LOG")
            .output()
            .unwrap();
        let log = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(0), "{arguments:?}: {log}");
        for line in [" WARN certforge::config: ", logged] {
            assert!(log.contains(line), "{arguments:?} logs {line:?}: {log}");
        }
        String::from_utf8(output.stdout).unwrap()
    };

    let status = result_of(&["status"], "");
    assert!(
        status.starts_with("Certificate: mail\n") && !status.contains("WARN"),
        "{status}"
    );
    assert_eq!(
        result_of(&["config-check"], ""),
        "Configuration is valid. 1 certificate(s) configured.\n  \
         - mail: 1 domain(s), 1 DANE block(s), 0 hook(s) (0 named, 0 inline)\n"
    );
    let records = result_of(&["--dry-run", "dane-publish"], "");
    assert!(
        records.starts_with("_25._tcp.mail.example.com. IN TLSA 3 1 1 ")
            && records.lines().count() == 1,
        "{records}"
    );
    assert_eq!(
        result_of(
            &["--dry-run", "renew", "--force"],
            " INFO certforge::renew: dry-run: would issue certificate"
        ),
        "",
        "a dry run of renew has no result, only a log"
    );
}

#[test]
fn reports_the_error_that_ends_a_run_with_its_priority_to_the_journal() {
    let (_, stderr) = config_check("journal-error", FAILS, Some(Stream::Stderr));
    let (_, plain) = config_check("file-error", FAILS, None);
    assert!(
        plain.starts_with("Error: config error: failed to parse config: ")
            && plain.lines().count() > 1,
        "the error has several lines and no priority when JOURNAL_STREAM names \
         another stream: {plain:?}"
    );
    let expected: String = plain
        .trim_end()
        .lines()
        .map(|line| format!("<3>{line}\n"))
        .collect();
    assert_eq!(
        stderr, expected,
        "each line of the error has the priority of an error when \
         JOURNAL_STREAM names the standard error"
    );
}
