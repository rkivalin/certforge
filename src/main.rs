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
            print_status(&config, name.as_deref())?;
        }

        Command::Issue { name } => {
            let config = config::Config::load(&cli.config)?;
            renew::run(&config, &cli.state_dir, Some(&name), true, cli.dry_run).await?;
        }

        Command::DanePublish { name } => {
            let config = config::Config::load(&cli.config)?;
            dane_publish(&config, name.as_deref(), cli.dry_run).await?;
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

fn print_status(config: &config::Config, name: Option<&str>) -> anyhow::Result<()> {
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
                if let Some(change) = info.name_change(&cert_config.domains) {
                    println!("  Status: NEEDS RENEWAL (domains changed: {change})");
                } else if info.expires_within_days(cert_config.renew_before_days) {
                    println!("  Status: NEEDS RENEWAL");
                } else {
                    println!("  Status: OK");
                }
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

async fn dane_publish(
    config: &config::Config,
    name: Option<&str>,
    dry_run: bool,
) -> anyhow::Result<()> {
    for cert_config in config.certificates_named(name)? {
        if cert_config.dane.is_empty() {
            continue;
        }

        let cert_info = certs::CertInfo::load(&cert_config.cert_path)?;

        for dane_config in &cert_config.dane {
            let records = dane::compute_tlsa_records(&cert_info, dane_config)?;

            if dry_run {
                for (name, record) in dane_config.names.iter().zip(records.iter()) {
                    println!("{name}. IN TLSA {}", record.to_rdata_string());
                }
                continue;
            }

            let dns_config = config.dns_client(&dane_config.dns)?;
            let signer = dns::tsig::load_tsig_signer(dns_config).await?;
            let mut updater = dns::update::DnsUpdater::connect(dns_config, signer).await?;
            dane::publish_tlsa(&mut updater, dns_config, dane_config, &records).await?;
        }

        if !dry_run {
            tracing::info!(name = %cert_config.name, "DANE TLSA records published");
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
