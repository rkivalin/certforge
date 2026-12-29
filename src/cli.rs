use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "certforge",
    version = crate::VERSION,
    about = "ACME certificate manager with DANE and systemd integration"
)]
pub struct Cli {
    /// The configuration file
    #[arg(
        short,
        long,
        value_name = "FILE",
        default_value = "/etc/certforge/config.toml"
    )]
    pub config: PathBuf,

    /// Log more: `-v` adds the debug messages, `-vv` the trace messages, and
    /// `-vvv` those of the libraries too
    ///
    /// The log goes to the standard error, and what a command prints to the
    /// standard output. `RUST_LOG` in the environment takes the place of these
    /// levels, as in `RUST_LOG=certforge=debug`.
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Say what the command would do, and do none of it
    ///
    /// `renew`, `issue`, `account create` and `account deactivate` log what
    /// they would do, and `dane-publish` prints the records. They read the
    /// files and do nothing else: they ask neither the CA nor a DNS server,
    /// write no file and run no hook. The other commands change nothing, with
    /// the option or without it.
    #[arg(short = 'n', long)]
    pub dry_run: bool,

    /// The directory of the state that certforge keeps between runs
    ///
    /// It holds what the next run goes on with, such as a key rotation that
    /// waits for its TLSA records.
    #[arg(long, value_name = "DIR", default_value = "/var/lib/certforge")]
    pub state_dir: PathBuf,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Renew the certificates that are due, then run the hooks that they
    /// trigger
    ///
    /// A certificate is due when its file is missing or can't be read, when it
    /// expires within its `renew_before_days`, when its names aren't those of its
    /// `domains`, or when it isn't for the key that is in place. After trying
    /// each of them, it exits with 1 when a renewal, the TLSA records of a
    /// renewed certificate or a hook failed. The next run tries those records
    /// and hooks again.
    Renew {
        /// Renew only the certificate of this name; a name that no
        /// certificate has is an error
        #[arg(long)]
        name: Option<String>,

        /// Renew whether or not the time has come
        #[arg(long)]
        force: bool,
    },

    /// Show each certificate, when it expires and whether it is due
    ///
    /// It reads the files and asks no server.
    Status {
        /// Show only the certificate of this name; a name that no
        /// certificate has is an error
        #[arg(long)]
        name: Option<String>,
    },

    /// Renew a certificate now, as `renew --name NAME --force` does
    Issue {
        /// The certificate to renew, by its name; a name that no
        /// certificate has is an error
        #[arg(long)]
        name: String,
    },

    /// Publish the TLSA records of the certificates as their files have them
    DanePublish {
        /// Publish only those of the certificate of this name; a name that no
        /// certificate has is an error
        #[arg(long)]
        name: Option<String>,
    },

    /// Check the TLSA records that the DNS server has, and exit with 1 when
    /// one is missing or differs, or its certificate has no file
    DaneCheck {
        /// Check only those of the certificate of this name; a name that no
        /// certificate has is an error
        #[arg(long)]
        name: Option<String>,
    },

    /// Check the configuration, and print a line for each certificate
    ConfigCheck,

    /// Manage the ACME account
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
}

#[derive(Subcommand)]
pub enum AccountAction {
    /// Register a new account at the CA, and write it over the account file
    Create,
    /// Print the URL that the CA knows the account by
    Show,
    /// Deactivate the account at the CA, for good, and delete its file
    Deactivate,
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::*;

    #[test]
    fn version_flags_print_the_version() {
        for flag in ["--version", "-V"] {
            let Err(error) = Cli::try_parse_from(["certforge", flag]) else {
                panic!("{flag} parsed as a command");
            };
            assert_eq!(error.kind(), ErrorKind::DisplayVersion);
            assert_eq!(error.to_string(), format!("certforge {}\n", crate::VERSION));
        }
    }
}
