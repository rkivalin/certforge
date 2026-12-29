mod acme;
mod certs;
mod cli;
mod config;
mod credentials;
mod dane;
mod dns;
mod error;
mod files;
mod hooks;
mod keys;
mod logging;
mod permissions;
#[cfg(test)]
#[allow(dead_code)]
mod reference;
#[cfg(test)]
mod reference_data;
mod renew;
mod solver;
mod state;
#[cfg(test)]
mod test_ca;

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use instant_acme::Account;
use tracing_subscriber::EnvFilter;

use acme::AcmeClient;
use cli::{AccountAction, Cli, Command};

/// The version of this build: the release version, such as `1.240`, that the
/// build is given as `CERTFORGE_VERSION`, or the version in `Cargo.toml` for a
/// build without it.
const VERSION: &str = match option_env!("CERTFORGE_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            logging::report(&error);
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let filter = match cli.verbose {
        0 => "certforge=info",
        1 => "certforge=debug",
        2 => "certforge=trace",
        _ => "trace",
    };
    logging::init(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter)));

    match cli.command {
        Command::Renew { name, force } => {
            let config = config::Config::load(&cli.config)?;
            renew::run(&config, &cli.state_dir, name.as_deref(), force, cli.dry_run).await?;
        }

        Command::Status { name } => {
            let config = config::Config::load(&cli.config)?;
            print_status(&config, name.as_deref()).await?;
        }

        Command::Issue { name } => {
            let config = config::Config::load(&cli.config)?;
            renew::run(&config, &cli.state_dir, Some(&name), true, cli.dry_run).await?;
        }

        Command::DanePublish { name } => {
            let config = config::Config::load(&cli.config)?;
            dane_publish(&config, &cli.state_dir, name.as_deref(), cli.dry_run).await?;
        }

        Command::DaneCheck { name } => {
            let config = config::Config::load(&cli.config)?;
            dane_check(&config, name.as_deref()).await?;
        }

        Command::ConfigCheck => {
            let config = config::Config::load(&cli.config)?;
            println!(
                "Configuration is valid. {} certificate(s) configured.",
                config.certificates.len()
            );
            for cert in &config.certificates {
                println!(
                    "  - {}: {} domain(s), {} DANE block(s), {} hook(s) ({} named, {} inline)",
                    cert.name,
                    cert.domains.len(),
                    cert.dane.len(),
                    cert.hooks.len() + cert.inline_hooks.len(),
                    cert.hooks.len(),
                    cert.inline_hooks.len()
                );
            }
        }

        Command::Account { action } => {
            let config = config::Config::load(&cli.config)?;
            account(&Account::builder, &config.acme, action, cli.dry_run).await?;
        }
    }

    Ok(())
}

/// Runs a command of `account`, at the CA that `builder` connects to.
///
/// With `dry_run`, one that changes something logs what it would do, and asks
/// the CA nothing.
async fn account(
    builder: acme::Builder<'_>,
    config: &config::AcmeConfig,
    action: AccountAction,
    dry_run: bool,
) -> anyhow::Result<()> {
    match action {
        AccountAction::Create if dry_run => {
            tracing::info!(directory = %config.directory_url, contact = ?config.contact, "dry-run: would register an ACME account");
            let path = acme::account_path(config);
            if path.exists() {
                tracing::info!(path = %path.display(), "dry-run: would replace the account file");
            } else {
                tracing::info!(path = %path.display(), "dry-run: would write the account file");
            }
        }
        AccountAction::Deactivate if dry_run => {
            let id = acme::account_id(config).await?;
            tracing::info!(%id, "dry-run: would deactivate the ACME account");
            let files = [&config.account_key_credential, &config.account_key_path];
            for path in files.into_iter().flatten().filter(|path| path.exists()) {
                tracing::info!(path = %path.display(), "dry-run: would remove the account file");
            }
        }
        AccountAction::Create => {
            let client = AcmeClient::create(config, builder).await?;
            println!("Account ID: {}", client.account().id());
        }
        AccountAction::Show => {
            let client = AcmeClient::load(config, builder).await?;
            println!("Account ID: {}", client.account().id());
        }
        AccountAction::Deactivate => {
            let client = AcmeClient::load(config, builder).await?;
            let id = client.account().id().to_string();
            client.deactivate().await?;

            // Remove local credentials so show/renew don't use the stale account
            if let Some(path) = &config.account_key_credential
                && path.exists()
            {
                std::fs::remove_file(path)?;
                tracing::info!(path = %path.display(), "removed account credential");
            }
            if let Some(path) = &config.account_key_path
                && path.exists()
            {
                std::fs::remove_file(path)?;
                tracing::info!(path = %path.display(), "removed account key file");
            }

            println!("Account {id} deactivated");
        }
    }

    Ok(())
}

/// What `status` says of a certificate whose file it could read.
async fn describe_status(
    config: &config::Config,
    cert_config: &config::CertificateConfig,
    info: &certs::CertInfo,
) -> String {
    if let Some(change) = info.name_change(&cert_config.domains) {
        format!("NEEDS RENEWAL (domains changed: {change})")
    } else if info.expires_within_days(cert_config.renew_before_days) {
        "NEEDS RENEWAL".to_owned()
    } else if has_other_key(config, cert_config, info).await {
        "NEEDS RENEWAL (the private key doesn't match)".to_owned()
    } else {
        "OK".to_owned()
    }
}

/// Whether the file of `key_path` has another key than that of the certificate.
/// A key that can't be read isn't another, and neither is an encrypted one or one
/// that certificates share.
async fn has_other_key(
    config: &config::Config,
    cert_config: &config::CertificateConfig,
    info: &certs::CertInfo,
) -> bool {
    if cert_config.key_credential.is_some() || config.shares_key(cert_config) {
        return false;
    }
    let path = cert_config.key_path.as_deref();
    let key = keys::CertKeyPair::load(None, path, &cert_config.key_type).await;
    key.and_then(|key| key.fits(info)).is_ok_and(|fits| !fits)
}

async fn print_status(config: &config::Config, name: Option<&str>) -> anyhow::Result<()> {
    for cert_config in config.certificates_named(name)? {
        println!("Certificate: {}", cert_config.name);
        println!("  Domains: {}", cert_config.domains.join(", "));
        println!("  Key type: {}", cert_config.key_type);
        println!("  Rotate key: {}", cert_config.rotate_key);
        println!("  Cert path: {}", cert_config.cert_path.display());

        match certs::CertInfo::load(&cert_config.cert_path) {
            Ok(info) => {
                let days = info.days_until_expiry();
                println!(
                    "  Expires: {} ({days} days)",
                    info.not_after.format("%Y-%m-%d %H:%M UTC")
                );
                println!(
                    "  Status: {}",
                    describe_status(config, cert_config, &info).await
                );
                if !info.san.is_empty() {
                    println!("  SANs: {}", info.san.join(", "));
                }
            }
            Err(_) => {
                println!("  Status: NOT ISSUED");
            }
        }

        for (i, dane) in cert_config.dane.iter().enumerate() {
            println!(
                "  DANE block {} (dns={}): {}/{}/{}",
                i, dane.dns, dane.usage, dane.selector, dane.matching
            );
            println!("    Names: {}", dane.names.join(", "));
            println!("    TTL: {}, Pre-publish: {}", dane.ttl, dane.pre_publish);
        }

        println!();
    }

    Ok(())
}

/// Publishes the TLSA records of the certificates as their files have them, so
/// that the next run has no reason to try it again, or, with `dry_run`, prints
/// them.
async fn dane_publish(
    config: &config::Config,
    state_dir: &Path,
    name: Option<&str>,
    dry_run: bool,
) -> anyhow::Result<()> {
    for cert_config in config.certificates_named(name)? {
        if cert_config.dane.is_empty() {
            continue;
        }

        let cert_info = certs::CertInfo::load(&cert_config.cert_path)?;

        for dane_config in &cert_config.dane {
            if dry_run {
                let records = dane::compute_tlsa_records(&cert_info, dane_config)?;
                for (name, record) in dane_config.names.iter().zip(records.iter()) {
                    println!("{name}. IN TLSA {}", record.to_rdata_string());
                }
                continue;
            }

            dane::publish(config, dane_config, &cert_info, None).await?;
        }

        if !dry_run {
            tracing::info!(name = %cert_config.name, "DANE TLSA records published");
            if let Err(e) = state::State::forget_tlsa(state_dir, &cert_config.name) {
                tracing::warn!(name = %cert_config.name, error = %e, "the next run may publish the DANE TLSA records again");
            }
        }
    }

    Ok(())
}

async fn dane_check(config: &config::Config, name: Option<&str>) -> anyhow::Result<()> {
    let mut all_ok = true;

    for cert_config in config.certificates_named(name)? {
        if cert_config.dane.is_empty() {
            continue;
        }

        println!("Certificate: {}", cert_config.name);

        let cert_result = certs::CertInfo::load(&cert_config.cert_path);

        for dane_config in &cert_config.dane {
            let expected = match &cert_result {
                Ok(cert_info) => dane::compute_tlsa_records(cert_info, dane_config)?,
                Err(_) => {
                    println!("  Certificate not found, cannot compute expected TLSA records");
                    all_ok = false;
                    continue;
                }
            };
            let expected_record = &expected[0];

            let dns_config = config.dns_client(&dane_config.dns)?;
            let connection = async {
                let signer = dns::tsig::load_tsig_signer(dns_config).await?;
                dns::update::DnsUpdater::connect(dns_config, signer).await
            };
            let mut querier = match connection.await {
                Ok(querier) => querier,
                Err(e) => {
                    for tlsa_name in &dane_config.names {
                        println!("  {tlsa_name}: ERROR ({e})");
                    }
                    all_ok = false;
                    continue;
                }
            };

            for tlsa_name in &dane_config.names {
                let name = hickory_proto::rr::Name::from_ascii(tlsa_name)
                    .map_err(|e| anyhow::anyhow!("invalid TLSA name '{tlsa_name}': {e}"))?;

                match querier.query_tlsa(&name).await {
                    Ok(published) if published.is_empty() => {
                        println!("  {tlsa_name}: MISSING (no TLSA records published)");
                        println!("    expected: {}", expected_record.to_rdata_string());
                        all_ok = false;
                    }
                    Ok(published) => {
                        if published.contains(expected_record) {
                            println!("  {tlsa_name}: OK");
                        } else {
                            println!("  {tlsa_name}: MISMATCH");
                            println!("    expected: {}", expected_record.to_rdata_string());
                            for rec in &published {
                                println!("    found:    {}", rec.to_rdata_string());
                            }
                            all_ok = false;
                        }
                    }
                    Err(e) => {
                        println!("  {tlsa_name}: ERROR ({e})");
                        all_ok = false;
                    }
                }
            }
        }

        println!();
    }

    if !all_ok {
        std::process::exit(1);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::test_ca::TestCa;

    #[test]
    fn version_falls_back_to_the_package_version() {
        if option_env!("CERTFORGE_VERSION").is_none_or(str::is_empty) {
            assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        }
    }

    #[tokio::test]
    async fn says_that_a_key_doesnt_match_its_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.key");
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = test_ca::issue_for(&["mail.example.com".to_owned()], &pair, 90);
        let info = certs::CertInfo::from_pem(&cert).unwrap();
        let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let other = other.serialize_pem();
        let mismatch = "NEEDS RENEWAL (the private key doesn't match)";
        let changed = "NEEDS RENEWAL (domains changed: added imap.example.com; \
                       removed mail.example.com)";
        let (plain, encrypted) = ("key_path = PATH\n", "key_credential = \"mail-key\"\n");
        let both = format!("{encrypted}{plain}");
        let cases = [
            ("the key", plain, "mail", pair.serialize_pem(), "OK"),
            ("another key", plain, "mail", other.clone(), mismatch),
            ("no key", plain, "mail", "broken".to_owned(), "OK"),
            ("an encrypted key", encrypted, "mail", other.clone(), "OK"),
            ("a file that isn't used", &both, "mail", other.clone(), "OK"),
            ("a key that is shared", plain, "mail", other.clone(), "OK"),
            ("another name", plain, "imap", other, changed),
        ];
        for (what, settings, name, contents, expected) in cases {
            fs::write(&path, contents).unwrap();
            let settings = settings.replace("PATH", &format!("{path:?}"));
            let table = |certificate: &str| {
                format!(
                    "[[certificate]]\nname = \"{certificate}\"\n\
                     domains = [\"{name}.example.com\"]\n{settings}\
                     cert_path = \"{certificate}.pem\"\n"
                )
            };
            let mut text = format!(
                "[acme]\naccount_key_path = \"account.key\"\n\
                 contact = [\"mailto:admin@example.com\"]\n{}",
                table("mail")
            );
            if what == "a key that is shared" {
                text += &table("www");
            }
            let config: config::Config = toml::from_str(&text).unwrap();
            let status = describe_status(&config, &config.certificates[0], &info).await;
            assert_eq!(status, expected, "{what}");
        }
    }

    #[tokio::test]
    async fn leaves_the_next_run_no_records_that_it_published() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        fs::write(directory.join("tsig.key"), "c2VjcmV0").unwrap();
        let certificate = |name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = test_ca::issue_for(&[format!("{name}.example.com")], &key, 90);
            fs::write(directory.join(format!("{name}.pem")), cert).unwrap();
            format!(
                "[[certificate]]\nname = \"{name}\"\ndomains = [\"{name}.example.com\"]\n\
                 key_path = \"DIR/{name}.key\"\ncert_path = \"DIR/{name}.pem\"\n\
                 [[certificate.dane]]\ndns = \"main\"\nnames = [\"_25._tcp.{name}.example.com\"]\n"
            )
        };
        let text = format!(
            "[acme]\naccount_key_path = \"DIR/account.key\"\n\
             contact = [\"mailto:admin@example.com\"]\n\
             [dns.main]\nserver = \"127.0.0.1\"\nport = {port}\nzone = \"example.com\"\n\
             tsig_key_path = \"DIR/tsig.key\"\ntsig_key_name = \"certforge.\"\n{}{}",
            certificate("mail"),
            certificate("www")
        );
        let text = text.replace("DIR", directory.to_str().unwrap());
        let config: config::Config = toml::from_str(&text).unwrap();
        let state_dir = directory.join("state");
        let names = |names: &[&str]| names.iter().map(|&name| name.to_owned()).collect();
        let mut before = state::State {
            tlsa_to_publish: names(&["mail", "www"]),
            hooks_to_run: names(&["reload"]),
            ..Default::default()
        };
        before.save(&state_dir).unwrap();
        let load = || state::State::load(&state_dir).unwrap();

        let publish = |dry_run| dane_publish(&config, &state_dir, Some("mail"), dry_run);
        publish(true).await.unwrap();
        assert_eq!(load(), before, "a dry run changed the state");

        let (result, _) = tokio::join!(publish(false), async {
            drop(server.accept().await.unwrap());
        });
        result.expect_err("the server didn't answer");
        assert_eq!(load(), before, "the records are still to be published");

        let answer = dns::update::tests::answer_update(&server);
        let (result, _) = tokio::join!(publish(false), answer);
        result.unwrap();
        let after = state::State {
            tlsa_to_publish: names(&["www"]),
            ..before
        };
        assert_eq!(load(), after);
    }

    #[tokio::test]
    async fn changes_no_account_in_a_dry_run() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.key");
        let config: config::AcmeConfig = toml::from_str(&format!(
            "directory_url = \"{}\"\naccount_key_path = {path:?}\n\
             contact = [\"mailto:admin@example.com\"]\n",
            TestCa::directory_url()
        ))
        .unwrap();
        let ca = TestCa::default();
        let builder = || ca.builder();
        let run = |action, dry_run| account(&builder, &config, action, dry_run);
        let order = async || {
            let client = AcmeClient::load(&config, &builder).await.unwrap();
            let names = ["mail.example.com".to_owned()];
            client.create_order(&names, None).await.map(|_| ())
        };

        run(AccountAction::Create, true).await.unwrap();
        assert!(!path.exists(), "a dry run wrote an account");
        let error = run(AccountAction::Deactivate, true).await.unwrap_err();
        let real = run(AccountAction::Deactivate, false).await.unwrap_err();
        assert_eq!(error.to_string(), real.to_string(), "without an account");
        assert_eq!(ca.requests(), 0, "a dry run asked the CA");

        run(AccountAction::Create, false).await.unwrap();
        let (written, requests) = (fs::read(&path).unwrap(), ca.requests());
        run(AccountAction::Create, true).await.unwrap();
        run(AccountAction::Deactivate, true).await.unwrap();
        assert_eq!(ca.requests(), requests, "a dry run asked the CA");
        assert_eq!(fs::read(&path).unwrap(), written);
        run(AccountAction::Show, true).await.unwrap();
        order().await.expect("the account is still usable");

        run(AccountAction::Deactivate, false).await.unwrap();
        assert!(!path.exists(), "the file of a deactivated account stays");
        fs::write(&path, written).unwrap();
        order().await.expect_err("the account is deactivated");
    }
}
