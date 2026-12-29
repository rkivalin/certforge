use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An error of a request to the CA. Its message has the causes, so it has
    /// no source to print after it.
    #[error("ACME error: {}", with_causes(.0))]
    Acme(instant_acme::Error),

    #[error("DNS update failed: {0}")]
    DnsUpdate(String),

    #[error("certificate error: {0}")]
    Certificate(String),

    #[error("key error: {0}")]
    Key(String),

    #[error("config error: {0}")]
    Config(String),

    /// The name that a command was given is that of none of `known`, the names
    /// of the certificates of the configuration.
    #[error("no certificate is named '{name}': the configuration has {}", names(.known))]
    UnknownCertificate { name: String, known: Vec<String> },

    #[error("solver error: {0}")]
    Solver(String),

    /// There is no file at `path` for the secret that `name` says, as in
    /// "TSIG key".
    #[error("{name} not found at {path}")]
    CredentialNotFound { name: String, path: PathBuf },

    #[error("failed to load the {what} from {path}: {cause}")]
    Load {
        what: &'static str,
        path: PathBuf,
        cause: String,
    },

    #[error("systemd-creds failed: {0}")]
    SystemdCreds(String),

    #[error("hook {hook} failed: {message}")]
    Hook { hook: String, message: String },

    #[error("state error: {0}")]
    State(String),

    /// What failed in a run that went on to its end.
    #[error("{} failed: {}", .0.len(), .0.join(", "))]
    Failed(Vec<String>),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl From<instant_acme::Error> for Error {
    fn from(error: instant_acme::Error) -> Self {
        Self::Acme(error)
    }
}

/// The message of an error followed by those of its causes. A cause that ends
/// the message already isn't repeated.
pub fn with_causes(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        let text = error.to_string();
        if !message.ends_with(&text) {
            message = format!("{message}: {text}");
        }
        cause = error.source();
    }
    message
}

fn names(known: &[String]) -> String {
    if known.is_empty() {
        "no certificate".to_owned()
    } else {
        known.join(", ")
    }
}

pub type Result<T> = std::result::Result<T, Error>;
