//! What the binary writes to a stream that is the journal's, and to one that
//! isn't.

use std::fs::{self, File};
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
    let (stdout, _) = config_check("journal-log", WARNS, Some(Stream::Stdout));
    assert_eq!(
        stdout,
        "<4>certforge::config: solver 'two\n\
         <4>lines' is defined but not referenced by any certificate\n\
         Configuration is valid. 0 certificate(s) configured.\n",
        "each line of the log has its priority when JOURNAL_STREAM names the \
         standard output, and the result of the command has none"
    );
}

#[test]
fn logs_with_the_time_and_the_level_and_no_color_to_a_file() {
    let (stdout, _) = config_check("file-log", WARNS, None);
    let (time, rest) = stdout.split_once(' ').unwrap();
    assert!(
        time.starts_with("20") && time.ends_with('Z'),
        "a line starts with its time when JOURNAL_STREAM names another stream: {stdout:?}"
    );
    assert_eq!(
        rest,
        " WARN certforge::config: solver 'two\n\
         lines' is defined but not referenced by any certificate\n\
         Configuration is valid. 0 certificate(s) configured.\n",
        "a line has its level, and no color or priority, when JOURNAL_STREAM \
         names another stream"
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
