//! What certforge writes about a run, on the standard error: the log, and the
//! error that ends a run. Both have the form of the systemd journal when that
//! is the journal's stream. The standard output is for the results of the
//! commands.

use std::ffi::OsStr;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{self, IsTerminal, Write as _};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;

use tracing::{Event, Level, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::{Format, Full, Writer};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

/// The variable in which systemd names the journal's stream to a service, as
/// `<device>:<inode>`.
const JOURNAL_STREAM: &str = "JOURNAL_STREAM";

/// Starts logging what `filter` lets through to the standard error: in the
/// form of [`JournalFormat`] when that is the journal's stream, and with
/// colors when it is a terminal and `NO_COLOR` isn't set.
pub fn init(filter: EnvFilter) {
    let stderr = io::stderr();
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr);
    if is_journal(std::env::var_os(JOURNAL_STREAM).as_deref(), &stderr) {
        builder
            .with_ansi(false)
            .event_format(JournalFormat::default())
            .init();
    } else if stderr.is_terminal() {
        builder.init();
    } else {
        builder.with_ansi(false).init();
    }
}

/// Writes the error that ends a run to the standard error, with the priority
/// of an error on each line when that is the journal's stream.
pub fn report(error: &anyhow::Error) {
    let stderr = io::stderr();
    let mut text = format!("Error: {error:?}\n");
    if is_journal(std::env::var_os(JOURNAL_STREAM).as_deref(), &stderr) {
        text = with_priority(&Level::ERROR, &text);
    }
    let _ = stderr.lock().write_all(text.as_bytes());
}

/// Whether `stream` is the one that `journal_stream`, the value of
/// `JOURNAL_STREAM`, names. A process inherits the variable even when its
/// output goes elsewhere, so the variable alone doesn't tell.
fn is_journal(journal_stream: Option<&OsStr>, stream: impl AsFd) -> bool {
    let Some((device, inode)) = journal_stream
        .and_then(OsStr::to_str)
        .and_then(|value| value.split_once(':'))
    else {
        return false;
    };
    let (Ok(device), Ok(inode)) = (device.parse::<u64>(), inode.parse::<u64>()) else {
        return false;
    };
    stream
        .as_fd()
        .try_clone_to_owned()
        .and_then(|stream| File::from(stream).metadata())
        .is_ok_and(|metadata| metadata.dev() == device && metadata.ino() == inode)
}

/// `text` with the prefix by which the journal takes the priority of `level`
/// at the start of each line, and a newline at its end.
fn with_priority(level: &Level, text: &str) -> String {
    let priority = match *level {
        Level::ERROR => 3,
        Level::WARN => 4,
        Level::INFO => 6,
        Level::DEBUG | Level::TRACE => 7,
    };
    // systemd-journald ends an entry at a NUL too.
    text.trim_end_matches(['\n', '\0'])
        .split(['\n', '\0'])
        .fold(String::new(), |mut lines, line| {
            let _ = writeln!(lines, "<{priority}>{line}");
            lines
        })
}

/// Formats an event for the journal: the priority of its level as a prefix on
/// each line, and no time, level or colors, as the journal keeps the time and
/// the priority of each entry itself.
struct JournalFormat(Format<Full, ()>);

impl Default for JournalFormat {
    fn default() -> Self {
        Self(
            tracing_subscriber::fmt::format()
                .without_time()
                .with_level(false),
        )
    }
}

impl<S, N> FormatEvent<S, N> for JournalFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut text = String::new();
        self.0.format_event(ctx, Writer::new(&mut text), event)?;
        writer.write_str(&with_priority(event.metadata().level(), &text))
    }
}

#[cfg(test)]
pub mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Output {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What `log` logs on this thread, at any level, as the journal gets it.
    pub fn logged(log: impl FnOnce()) -> String {
        let output = Output::default();
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(Level::TRACE)
            .with_ansi(false)
            .event_format(JournalFormat::default())
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, log);
        String::from_utf8(output.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn logs_the_priority_of_each_level_and_no_time_level_or_color() {
        let log = logged(|| {
            tracing::error!(target: "certforge", name = "mail", "one");
            tracing::warn!(target: "certforge", "two");
            tracing::info!(target: "certforge", "three");
            tracing::debug!(target: "certforge", "four");
            tracing::trace!(target: "certforge", "five");
        });
        assert_eq!(
            log,
            "<3>certforge: one name=\"mail\"\n\
             <4>certforge: two\n\
             <6>certforge: three\n\
             <7>certforge: four\n\
             <7>certforge: five\n",
            "the journal takes `<N>` at the start of a line as its priority, \
             and the rest of the line, with no time, level or color, as the message"
        );
    }

    #[test]
    fn logs_the_priority_on_each_line_of_an_event() {
        let error = "exited with exit status: 1: no such host\n  in deploy\0done\n";
        let log = logged(|| tracing::error!(target: "certforge", %error, "hook failed\nbadly"));
        assert_eq!(
            log,
            "<3>certforge: hook failed\n\
             <3>badly error=exited with exit status: 1: no such host\n\
             <3>  in deploy\n\
             <3>done\n",
            "the journal makes an entry of each line, so each needs the prefix of the event"
        );
    }

    #[test]
    fn finds_the_stream_of_the_journal_by_its_device_and_inode() {
        let (stream, other) = UnixStream::pair().unwrap();
        let name = |stream: &UnixStream| {
            let stream = File::from(stream.as_fd().try_clone_to_owned().unwrap());
            let metadata = stream.metadata().unwrap();
            (metadata.dev(), metadata.ino())
        };
        let (device, inode) = name(&stream);
        let (_, other_inode) = name(&other);
        let is = |value: &str| is_journal(Some(OsStr::new(value)), &stream);

        assert!(
            is(&format!("{device}:{inode}")),
            "a stream is the journal's when JOURNAL_STREAM has its device and inode"
        );
        for value in [
            format!("{device}:{other_inode}"),
            format!("{}:{inode}", device + 1),
            format!("{device}:{inode}:"),
            format!("{device}"),
            format!("{device}:"),
            format!(":{inode}"),
            "device:inode".to_owned(),
            String::new(),
        ] {
            assert!(
                !is(&value),
                "JOURNAL_STREAM={value:?} doesn't name the stream {device}:{inode}"
            );
        }
        assert!(
            !is_journal(None, &stream),
            "without JOURNAL_STREAM no stream is the journal's"
        );
    }
}
