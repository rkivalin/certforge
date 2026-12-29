use std::collections::HashMap;
use std::fmt::Display;
use std::path::Path;

use instant_acme::{Account, ChallengeType};

use crate::acme::{AcmeClient, Builder, ChallengeInfo};
use crate::certs::CertInfo;
use crate::config::{
    AcmeConfig, CertificateConfig, Config, DaneConfig, DaneSelector, SolverConfig,
};
use crate::credentials;
use crate::dane;
use crate::dns::tsig;
use crate::dns::update::DnsUpdater;
use crate::error::{Error, Result};
use crate::files::{self, Attributes, Committed, Existing, Staged};
use crate::hooks;
use crate::keys::CertKeyPair;
use crate::permissions::{self, KEY_MODE};
use crate::solver::Solver;
use crate::solver::dns01::Dns01Solver;
use crate::solver::http01::{Http01StandaloneSolver, Http01WebrootSolver};
use crate::solver::tls_alpn01::TlsAlpn01Solver;
use crate::state::{Issued, PendingRotation, State};

/// The solvers of a configuration, by their names.
type Solvers = HashMap<String, Box<dyn Solver>>;

/// What the certificates of a run share.
struct Run<'a> {
    config: &'a Config,
    state_dir: &'a Path,
    force: bool,
    dry_run: bool,
    /// One for each solver of the configuration, for the whole run: a solver
    /// that listens keeps its addresses from its first challenge to the end.
    solvers: Solvers,
}

/// Builds the solvers of `config`. None of them binds an address or connects
/// before it has a challenge to present.
fn build_solvers(config: &Config) -> Result<Solvers> {
    let mut solvers = Solvers::new();

    for (name, solver_config) in &config.solver {
        let solver: Box<dyn Solver> = match solver_config {
            SolverConfig::Dns01 {
                dns,
                propagation_delay,
            } => {
                let dns_config = config.dns_client(dns)?;
                Box::new(Dns01Solver::new(
                    dns_config.clone(),
                    std::time::Duration::from_secs(*propagation_delay),
                ))
            }
            SolverConfig::Http01 { listen, webroot } => {
                if let Some(webroot) = webroot {
                    Box::new(Http01WebrootSolver::new(webroot.clone()))
                } else if let Some(addrs) = listen {
                    Box::new(Http01StandaloneSolver::new(addrs.to_vec()))
                } else {
                    return Err(Error::Config(format!(
                        "solver '{name}': HTTP-01 requires either listen or webroot"
                    )));
                }
            }
            SolverConfig::TlsAlpn01 { listen } => Box::new(TlsAlpn01Solver::new(listen.to_vec())),
        };
        solvers.insert(name.to_string(), solver);
    }

    Ok(solvers)
}

/// Map a solver config to its ACME challenge type.
fn solver_challenge_type(config: &Config, solver_name: &str) -> Result<ChallengeType> {
    match config.solver_config(solver_name)? {
        SolverConfig::Dns01 { .. } => Ok(ChallengeType::Dns01),
        SolverConfig::Http01 { .. } => Ok(ChallengeType::Http01),
        SolverConfig::TlsAlpn01 { .. } => Ok(ChallengeType::TlsAlpn01),
    }
}

/// Renews the certificates that are due, or with `force` all of them, and runs
/// their hooks, only for the certificate `name` if it is set. A name that
/// no certificate has is an error, and nothing is done.
///
/// What fails is logged, and the rest goes on. At the end of the run, any
/// failure is an [`Error::Failed`]: a renewal, the names of a renewed
/// certificate, its TLSA records, or a hook. The state remembers the TLSA
/// records and the hooks that failed or that a run that was stopped didn't get
/// to, and the next run tries them again.
pub async fn run(
    config: &Config,
    state_dir: &Path,
    name: Option<&str>,
    force: bool,
    dry_run: bool,
) -> Result<()> {
    run_at(&Account::builder, config, state_dir, name, force, dry_run).await
}

/// [`run`], at the CA that `builder` connects to.
async fn run_at(
    builder: Builder<'_>,
    config: &Config,
    state_dir: &Path,
    name: Option<&str>,
    force: bool,
    dry_run: bool,
) -> Result<()> {
    let certificates = config.certificates_named(name)?;
    let mut state = State::load(state_dir)?;
    state.forget_unconfigured(config);
    let run = Run {
        config,
        state_dir,
        force,
        dry_run,
        solvers: build_solvers(config)?,
    };

    if name.is_none() {
        Issued::remove_unconfigured(state_dir, config, dry_run);
    }

    // Ensure file permissions on existing files before renewal
    for cert_config in &certificates {
        if let Err(e) = permissions::ensure_permissions(cert_config, dry_run) {
            tracing::warn!(name = %cert_config.name, error = %e, "failed to set file permissions");
        }
    }

    let result = run_certificates(builder, &run, &certificates, name.is_some(), &mut state).await;
    if !dry_run && let Err(e) = state.save_changes(state_dir) {
        if result.is_ok() {
            return Err(e);
        }
        tracing::error!(error = %e, "failed to save the state");
    }
    result
}

/// Renews those of `certificates` that are due, tries again what failed for the
/// others after an earlier renewal, and runs the named hooks, only those of
/// `certificates` if they are `limited`. An error may end the run early:
/// `state` then has what is still to be done.
async fn run_certificates(
    builder: Builder<'_>,
    run: &Run<'_>,
    certificates: &[&CertificateConfig],
    limited: bool,
    state: &mut State,
) -> Result<()> {
    let &Run {
        config, dry_run, ..
    } = run;
    let mut account = AccountOfRun {
        builder,
        config: &config.acme,
        client: None,
        described: false,
    };
    let mut any_due = false;
    let mut retried = false;
    let mut failures: Vec<String> = Vec::new();

    for cert_config in certificates {
        let name = &cert_config.name;
        match renew_certificate(&mut account, run, cert_config, state).await? {
            Outcome::Renewed(failed) => {
                any_due = true;
                failures.extend(failed);
                save_progress(run, state);
                continue;
            }
            Outcome::Failed(e) => {
                any_due = true;
                failures.push(format!("the renewal of {name}"));
                tracing::error!(%name, error = %e, "certificate renewal failed");
            }
            Outcome::Deferred => any_due = true,
            Outcome::NotDue => {}
        }
        if state.tlsa_to_publish.contains(name) {
            retried = true;
            failures.extend(retry_records(run, cert_config, state).await);
        }
        if state.inline_hooks_to_run.contains(name) {
            retried = true;
            failures.extend(retry_inline_hooks(run, cert_config, state).await);
        }
        save_progress(run, state);
    }

    // Named hooks run in config definition order, skipping those not triggered
    let triggered: Vec<_> = config
        .hook
        .iter()
        .filter(|hook| state.hooks_to_run.contains(&hook.name))
        .filter(|hook| !limited || certificates.iter().any(|c| c.hooks.contains(&hook.name)))
        .collect();
    if !any_due {
        if retried || !triggered.is_empty() {
            tracing::info!("only what an earlier run left undone is tried again");
        } else {
            tracing::info!("no certificate is due");
        }
    }

    for named_hook in triggered {
        let name = &named_hook.name;
        if dry_run {
            tracing::info!(hook = %name, "dry-run: would run named hook");
        } else {
            tracing::info!(hook = %name, "running named hook");
        }
        for result in hooks::run_hooks(std::slice::from_ref(&named_hook.hook), dry_run).await {
            match result {
                Ok(()) if dry_run => {}
                Ok(()) => {
                    tracing::info!(hook = %name, "named hook succeeded");
                    state.hooks_to_run.remove(name);
                }
                Err(e) => {
                    failures.push(format!("the hook {name}"));
                    tracing::warn!(hook = %name, error = %e, "named hook failed");
                }
            }
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(Error::Failed(failures))
    }
}

/// Saves the state in the middle of a run, for the next one if this one is
/// stopped. When that fails, the run goes on, and its end tries it again.
fn save_progress(run: &Run<'_>, state: &mut State) {
    if !run.dry_run
        && let Err(e) = state.save_changes(run.state_dir)
    {
        tracing::error!(error = %e, "failed to save the state");
    }
}

/// The ACME account of a run, which is loaded or registered for its first
/// order.
struct AccountOfRun<'a> {
    builder: Builder<'a>,
    config: &'a AcmeConfig,
    client: Option<AcmeClient>,
    /// Whether a dry run looked at it already.
    described: bool,
}

impl AccountOfRun<'_> {
    async fn client(&mut self) -> Result<&AcmeClient> {
        Ok(match &mut self.client {
            Some(client) => client,
            client => client.insert(AcmeClient::new(self.config, self.builder).await?),
        })
    }

    /// Logs, once, whether a run that isn't dry would register an account.
    async fn describe(&mut self) -> Result<()> {
        if !self.described && !AcmeClient::has_account(self.config).await? {
            tracing::info!(directory = %self.config.directory_url, "dry-run: would register an ACME account");
        }
        self.described = true;
        Ok(())
    }
}

/// What a run made of a certificate.
enum Outcome {
    /// It isn't due.
    NotDue,
    /// Its key rotation waits for the TTL of its TLSA records.
    Deferred,
    /// It is in its place, but this failed after that. In a dry run, it would
    /// be renewed.
    Renewed(Vec<String>),
    Failed(Error),
}

/// Renews a certificate if it is due, and has `state` note the named hooks that
/// this triggers. An error is one of the account, which ends the run.
async fn renew_certificate(
    account: &mut AccountOfRun<'_>,
    run: &Run<'_>,
    cert_config: &CertificateConfig,
    state: &mut State,
) -> Result<Outcome> {
    let ready = match prepare_renewal(run, cert_config, state).await {
        Ok(Preparation::Ready(ready)) => *ready,
        Ok(Preparation::NotDue) => return Ok(Outcome::NotDue),
        Ok(Preparation::Deferred) => return Ok(Outcome::Deferred),
        Err(e) => return Ok(Outcome::Failed(e)),
    };

    let result = if run.dry_run {
        if matches!(ready, Ready::Order(_)) {
            account.describe().await?;
        }
        describe_renewal(cert_config, &ready).await;
        state.mark_steps(cert_config);
        Ok(Vec::new())
    } else {
        match ready {
            Ready::Order(renewal) => {
                let acme = account.client().await?;
                issue_certificate(run, acme, cert_config, renewal, state).await
            }
            Ready::Kept(kept) => install_kept(run, cert_config, kept, state).await,
        }
    };
    Ok(match result {
        Ok(failed) => {
            if !run.dry_run {
                tracing::info!(name = %cert_config.name, "certificate renewed successfully");
            }
            Outcome::Renewed(failed)
        }
        Err(e) => Outcome::Failed(e),
    })
}

/// Publishes the TLSA records of a certificate as its file has it, which an
/// earlier run left undone. Returns what failed.
async fn retry_records(
    run: &Run<'_>,
    cert_config: &CertificateConfig,
    state: &mut State,
) -> Vec<String> {
    let name = &cert_config.name;
    // The record of a key rotation that waits stays beside that of the certificate.
    let pending = state.pending_rotations.get(name);
    let pending = pending.filter(|pending| pending.published_at.is_some());
    let next_key = pending.map(|pending| load_pending_key(pending, cert_config));
    let next_key = match next_key.transpose() {
        Ok(next_key) => next_key,
        Err(e) => {
            tracing::warn!(%name, error = %e, "can't use the pending key, not publishing DANE TLSA records, which would remove the record of its rotation");
            return vec![format!("the TLSA records of {name}")];
        }
    };
    if run.dry_run {
        for dane_config in &cert_config.dane {
            tracing::info!(%name, names = ?dane_config.names, "dry-run: would try again to publish DANE TLSA records");
        }
        return Vec::new();
    }
    tracing::info!(%name, "trying again to publish DANE TLSA records");
    let cert = CertInfo::load(&cert_config.cert_path);
    let failures = publish_records(run.config, cert_config, cert, next_key.as_ref(), state).await;
    if failures.is_empty() {
        tracing::info!(%name, "published DANE TLSA records that an earlier run left undone");
    }
    failures
}

/// Runs the inline hooks of a certificate, which didn't all succeed in an
/// earlier run. Returns what failed.
async fn retry_inline_hooks(
    run: &Run<'_>,
    cert_config: &CertificateConfig,
    state: &mut State,
) -> Vec<String> {
    let name = &cert_config.name;
    if run.dry_run {
        tracing::info!(%name, "dry-run: would run the inline hooks again");
        hooks::run_hooks(&cert_config.inline_hooks, true).await;
        return Vec::new();
    }
    tracing::info!(%name, "running the inline hooks again");
    let failures = run_inline_hooks(cert_config, state).await;
    if failures.is_empty() {
        tracing::info!(%name, "ran the inline hooks that an earlier run left undone");
    }
    failures
}

/// What a run finds when it looks at a certificate.
enum Preparation<'a> {
    /// The certificate isn't due.
    NotDue,
    /// A key rotation waits for the TTL of its TLSA records.
    Deferred,
    /// The certificate is to be renewed.
    Ready(Box<Ready<'a>>),
}

/// Where a new certificate comes from.
enum Ready<'a> {
    /// It is to be ordered.
    Order(Renewal<'a>),
    /// An earlier run ordered it and couldn't put it in place.
    Kept(Kept),
}

/// A certificate that was issued and isn't in its place.
struct Kept {
    cert_pem: String,
    cert_attributes: Attributes,
    /// Its key, unless that is in its place, and what becomes of a key that is
    /// there.
    key: Option<(CertKeyPair, Existing)>,
    key_attributes: Attributes,
}

/// What the order of a certificate needs.
struct Renewal<'a> {
    key: KeyResult,
    csr: rcgen::CertificateSigningRequest,
    /// The solver of each domain.
    solver_names: Vec<&'a str>,
    /// Each domain, with the type of its challenge.
    desired_types: Vec<(&'a str, ChallengeType)>,
    cert_attributes: Attributes,
    /// The new key, if there is one, except in a dry run.
    staged_key: Option<(Staged, Existing)>,
}

/// Looks at whether a certificate is due, which it always is with `force`, and
/// gets all that its order needs, without asking the CA. A certificate that an
/// earlier run kept takes the place of an order, except with `force`. The TLSA
/// records of a key rotation are published here, a new key is written beside its
/// place, and a certificate that couldn't be written is an error, except in a
/// dry run, which writes nothing.
async fn prepare_renewal<'a>(
    run: &Run<'a>,
    cert_config: &'a CertificateConfig,
    state: &mut State,
) -> Result<Preparation<'a>> {
    let &Run {
        config,
        state_dir,
        force,
        dry_run,
        ..
    } = run;

    if let Some(kept) = take_kept(run, cert_config, state).await? {
        return Ok(Preparation::Ready(Box::new(Ready::Kept(kept))));
    }

    // Check pending key rotation
    if let Some(pending) = state.pending_rotations.get(&cert_config.name) {
        if pending.published_at.is_none() {
            tracing::info!(name = %cert_config.name, "pending key rotation, TLSA not yet pre-published");
        } else if pending.ttl_expired() {
            tracing::info!(name = %cert_config.name, "pending key rotation TTL expired, completing renewal");
        } else {
            tracing::info!(name = %cert_config.name, "pending key rotation, waiting for TTL expiry");
            return Ok(Preparation::Deferred);
        }
    }

    // Check if existing certificate needs renewal
    if !force && let Ok(cert) = CertInfo::load(&cert_config.cert_path) {
        let days = cert.days_until_expiry();
        let mut change = cert.name_change(&cert_config.domains);
        if state.other_names.get(&cert_config.name) == Some(&cert_config.domains)
            && let Some(change) = change.take()
        {
            tracing::warn!(name = %cert_config.name, missing = ?change.added, unexpected = ?change.removed, "the CA issued the certificate for other names than its domains, not renewing for them");
        }
        if let Some(change) = change {
            tracing::info!(name = %cert_config.name, %change, "domains changed, renewing");
        } else if cert.expires_within_days(cert_config.renew_before_days) {
            tracing::info!(name = %cert_config.name, days_remaining = days, "certificate expiring soon, renewing");
        } else if has_other_key(config, cert_config, &cert).await {
            tracing::info!(name = %cert_config.name, "the private key doesn't match the certificate, renewing");
        } else {
            tracing::info!(name = %cert_config.name, days_remaining = days, "certificate does not need renewal");
            return Ok(Preparation::NotDue);
        }
    }

    let cert_attributes = permissions::of_cert(cert_config)?;
    let key_attributes = permissions::of_key(cert_config)?;

    // Resolve solver names for each domain
    let solver_names: Vec<&str> = cert_config
        .domains
        .iter()
        .enumerate()
        .map(|(i, domain)| {
            cert_config
                .solver_for_domain(i, config.default_solver.as_deref())
                .ok_or_else(|| {
                    Error::Config(format!(
                        "certificate {}: no solver configured for domain '{domain}'",
                        cert_config.name
                    ))
                })
        })
        .collect::<Result<Vec<_>>>()?;

    // Determine key pair
    let key = determine_key(config, cert_config, state, state_dir, dry_run).await?;
    let Some(key) = key else {
        return Ok(Preparation::Deferred);
    };

    // Generate CSR
    tracing::debug!(name = %cert_config.name, domains = ?cert_config.domains, key_type = ?cert_config.key_type, "generating CSR");
    let pkcs8_der = rustls_pki_types::PrivatePkcs8KeyDer::from(key.key.pkcs8_der.as_slice());
    let rcgen_alg = match cert_config.key_type {
        crate::config::KeyType::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        crate::config::KeyType::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
        crate::config::KeyType::Rsa2048 | crate::config::KeyType::Rsa4096 => {
            &rcgen::PKCS_RSA_SHA256
        }
    };
    let rcgen_kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8_der, rcgen_alg)
        .map_err(|e| Error::Key(format!("failed to load key for CSR: {e}")))?;
    let mut params = rcgen::CertificateParams::new(cert_config.domains.clone())
        .map_err(|e| Error::Certificate(format!("invalid CSR params: {e}")))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params
        .serialize_request(&rcgen_kp)
        .map_err(|e| Error::Certificate(format!("failed to generate CSR: {e}")))?;

    // Build desired challenge types per identifier
    let desired_types: Vec<(&str, ChallengeType)> = cert_config
        .domains
        .iter()
        .zip(solver_names.iter())
        .map(|(domain, &solver_name)| {
            Ok((domain.as_str(), solver_challenge_type(config, solver_name)?))
        })
        .collect::<Result<Vec<_>>>()?;

    let staged_key = if dry_run {
        None
    } else {
        check_cert_path(cert_config, &cert_attributes)?;
        match key.save {
            Some(existing) => {
                let staged = stage_key(&key.key, cert_config, &key_attributes).await?;
                Some((staged, existing))
            }
            None => None,
        }
    };

    Ok(Preparation::Ready(Box::new(Ready::Order(Renewal {
        key,
        csr,
        solver_names,
        desired_types,
        cert_attributes,
        staged_key,
    }))))
}

/// Whether the key in place is another than that of the certificate in place.
/// A key that doesn't load isn't, which a warning says. Neither is one that
/// certificates share: a renewal of one of them would make the others due.
async fn has_other_key(config: &Config, cert_config: &CertificateConfig, cert: &CertInfo) -> bool {
    if config.shares_key(cert_config) {
        tracing::debug!(name = %cert_config.name, "not checking the private key, which another certificate has too");
        return false;
    }
    let fits = load_key(cert_config).await.and_then(|key| key.fits(cert));
    fits.map(|fits| !fits).unwrap_or_else(|e| {
        tracing::warn!(name = %cert_config.name, error = %e, "can't check the private key of the certificate");
        false
    })
}

/// The certificate that an earlier run kept, if there is one to use. One that
/// can't be used is removed, except in a dry run. With `force`, it stays until
/// another certificate is in place or kept.
async fn take_kept(
    run: &Run<'_>,
    cert_config: &CertificateConfig,
    state: &State,
) -> Result<Option<Kept>> {
    let name = &cert_config.name;
    let reason = match Issued::load(run.state_dir, name) {
        Ok(None) => return Ok(None),
        _ if run.force => {
            tracing::info!(%name, "passing over the certificate that an earlier run kept, as the renewal is forced");
            return Ok(None);
        }
        Ok(Some(issued)) => match check_kept(cert_config, issued, state).await? {
            Ok(kept) => return Ok(Some(kept)),
            Err(reason) => reason,
        },
        Err(e) => e.to_string(),
    };
    if run.dry_run {
        tracing::info!(%name, %reason, "dry-run: would remove the certificate that an earlier run kept");
    } else {
        tracing::warn!(%name, %reason, "removing the certificate that an earlier run kept");
        Issued::remove(run.state_dir, name);
    }
    Ok(None)
}

/// What a kept certificate needs to be put in place, or why it can't be used.
/// Fails when that can't be told, as the key in its place doesn't load.
async fn check_kept(
    cert_config: &CertificateConfig,
    issued: Issued,
    state: &State,
) -> Result<std::result::Result<Kept, String>> {
    let cert = match CertInfo::from_pem(&issued.cert_pem) {
        Ok(cert) => cert,
        Err(e) => return Ok(Err(e.to_string())),
    };
    if let Some(change) = cert.name_change(&cert_config.domains) {
        return Ok(Err(format!("domains changed: {change}")));
    }
    if cert.expires_within_days(cert_config.renew_before_days) {
        let days = cert.days_until_expiry();
        return Ok(Err(format!("it expires in {days} days")));
    }

    let key = match &issued.key {
        Some(key) => match CertKeyPair::from_pem_or_der(key, &cert_config.key_type) {
            Ok(key) if key.fits(&cert)? => Some(key),
            Ok(_) => return Ok(Err("its key doesn't match".to_owned())),
            Err(e) => return Ok(Err(e.to_string())),
        },
        None => None,
    };
    let rotates = cert_config.rotate_key || state.pending_rotations.contains_key(&cert_config.name);
    let key = match key {
        Some(key) if rotates => Some((key, Existing::Replace)),
        key => match (load_key(cert_config).await, key) {
            (Ok(current), _) if current.fits(&cert)? => None,
            (Ok(current), Some(key)) if current.key_type != cert_config.key_type => {
                Some((key, Existing::Replace))
            }
            (Ok(_), _) => {
                return Ok(Err("it isn't for the key that is in place".to_owned()));
            }
            (Err(Error::CredentialNotFound { .. }), Some(key)) => Some((key, Existing::Refuse)),
            (Err(Error::CredentialNotFound { .. }), None) => {
                return Ok(Err("its key is gone".to_owned()));
            }
            (Err(e), _) => return Err(e),
        },
    };
    Ok(Ok(Kept {
        cert_pem: issued.cert_pem,
        cert_attributes: permissions::of_cert(cert_config)?,
        key,
        key_attributes: permissions::of_key(cert_config)?,
    }))
}

/// Logs what a run that isn't dry would do for a certificate that is due.
async fn describe_renewal(cert_config: &CertificateConfig, ready: &Ready<'_>) {
    let name = &cert_config.name;
    let new_key = match ready {
        Ready::Order(renewal) => {
            tracing::info!(%name, domains = ?cert_config.domains, "dry-run: would issue certificate");
            renewal.key.save.is_some()
        }
        Ready::Kept(kept) => {
            tracing::info!(%name, "dry-run: would put the certificate in place that an earlier run kept");
            kept.key.is_some()
        }
    };
    if new_key {
        tracing::info!(%name, "dry-run: would write a new private key");
    }
    for dane_config in &cert_config.dane {
        tracing::info!(%name, names = ?dane_config.names, "dry-run: would publish DANE TLSA records");
    }
    hooks::run_hooks(&cert_config.inline_hooks, true).await;
}

/// Orders a certificate, writes it, publishes its TLSA records and runs its
/// inline hooks. Returns what failed after its files were written. When they
/// can't be written, what was issued is kept for the next run.
async fn issue_certificate(
    run: &Run<'_>,
    acme: &AcmeClient,
    cert_config: &CertificateConfig,
    mut renewal: Renewal<'_>,
    state: &mut State,
) -> Result<Vec<String>> {
    let cert_pem = order_certificate(run, acme, cert_config, &renewal).await?;
    let staged_key = renewal.staged_key.take();
    if let Err(e) = install(cert_config, &cert_pem, &renewal.cert_attributes, staged_key) {
        keep_issued(run, cert_config, cert_pem, &renewal.key);
        return Err(e);
    }
    Ok(finish_renewal(run, cert_config, &cert_pem, state).await)
}

/// Puts a certificate that an earlier run kept in its place, and goes on as
/// [`issue_certificate`] does.
async fn install_kept(
    run: &Run<'_>,
    cert_config: &CertificateConfig,
    kept: Kept,
    state: &mut State,
) -> Result<Vec<String>> {
    tracing::info!(name = %cert_config.name, "putting the certificate in place that an earlier run kept");
    let staged_key = match &kept.key {
        Some((key, existing)) => {
            let staged = stage_key(key, cert_config, &kept.key_attributes).await?;
            Some((staged, *existing))
        }
        None => None,
    };
    install(
        cert_config,
        &kept.cert_pem,
        &kept.cert_attributes,
        staged_key,
    )?;
    Ok(finish_renewal(run, cert_config, &kept.cert_pem, state).await)
}

/// Keeps a certificate that couldn't be put in place, with its key if that is
/// new.
fn keep_issued(run: &Run<'_>, cert_config: &CertificateConfig, cert_pem: String, key: &KeyResult) {
    let name = &cert_config.name;
    let key = key.save.map(|_| key.key.to_pem().into_bytes());
    match (Issued { cert_pem, key }).save(run.state_dir, name) {
        Ok(()) => {
            tracing::info!(%name, "kept the issued certificate, which the next run puts in place");
        }
        Err(e) => {
            tracing::error!(%name, error = %e, "failed to keep the issued certificate");
        }
    }
}

/// Orders a certificate at the CA and returns its chain.
async fn order_certificate(
    run: &Run<'_>,
    acme: &AcmeClient,
    cert_config: &CertificateConfig,
    renewal: &Renewal<'_>,
) -> Result<String> {
    let Renewal {
        csr,
        solver_names,
        desired_types,
        ..
    } = renewal;

    // Create ACME order
    tracing::debug!(name = %cert_config.name, domains = ?cert_config.domains, "creating ACME order");
    let mut order = acme
        .create_order(&cert_config.domains, cert_config.profile.as_deref())
        .await?;

    let mut by_solver: Vec<(&str, Vec<ChallengeInfo>)> = Vec::new();
    let mut tried = 0;
    let order_result = async {
        for (domain, challenge) in AcmeClient::collect_challenges(&mut order, desired_types).await?
        {
            let name = solver_names[domain];
            match by_solver.iter_mut().find(|(solver, _)| *solver == name) {
                Some((_, challenges)) => challenges.push(challenge),
                None => by_solver.push((name, vec![challenge])),
            }
        }
        for (solver, challenges) in &by_solver {
            tried += 1;
            run.solvers[*solver].present_all(challenges).await?;
        }

        // Wait for DNS propagation (use the longest delay of the solvers that presented one)
        let delays = by_solver
            .iter()
            .filter_map(|(solver, _)| run.solvers[*solver].propagation_delay());
        if let Some(delay) = delays.max() {
            tracing::debug!(seconds = delay.as_secs(), "waiting for DNS propagation");
            tokio::time::sleep(delay).await;
        }

        if !by_solver.is_empty() {
            tracing::debug!(name = %cert_config.name, "setting challenges ready");
            AcmeClient::set_challenges_ready(&mut order, desired_types).await?;
        }

        tracing::debug!(name = %cert_config.name, "finalizing order");
        AcmeClient::finalize_order(&mut order, csr.der()).await?;

        tracing::debug!(name = %cert_config.name, "downloading certificate");
        AcmeClient::download_certificate(&mut order).await
    }
    .await;

    // Clean up what was presented, whatever failed, and what may have been when that failed
    for (solver, challenges) in &by_solver[..tried] {
        run.solvers[*solver].cleanup_all(challenges).await;
    }

    order_result
}

/// Does what follows once a new certificate is in its place: checks its names,
/// ends its key rotation, publishes its TLSA records and runs its inline hooks.
/// Returns what failed. What there is to do is in the saved state before any of
/// it is done.
async fn finish_renewal(
    run: &Run<'_>,
    cert_config: &CertificateConfig,
    cert_pem: &str,
    state: &mut State,
) -> Vec<String> {
    let &Run {
        config, state_dir, ..
    } = run;
    let mut failures = Vec::new();
    state.mark_steps(cert_config);
    let cert = CertInfo::from_pem(cert_pem);

    let change = cert.as_ref().ok();
    let change = change.and_then(|cert| cert.name_change(&cert_config.domains));
    if let Some(change) = change {
        failures.push(format!("the names of {}", cert_config.name));
        tracing::error!(name = %cert_config.name, missing = ?change.added, unexpected = ?change.removed, "the CA issued the certificate for other names than its domains");
        let domains = cert_config.domains.clone();
        state.other_names.insert(cert_config.name.clone(), domains);
    } else {
        state.other_names.remove(&cert_config.name);
    }
    finish_rotation(state, state_dir, &cert_config.name);
    save_progress(run, state);
    Issued::remove(state_dir, &cert_config.name);

    // What fails here doesn't keep the hooks from running
    failures.extend(publish_records(config, cert_config, cert, None, state).await);
    failures.extend(run_inline_hooks(cert_config, state).await);
    failures
}

/// Publishes the TLSA records of the certificate `cert`, beside those of
/// `next_key` in the blocks that pre-publish it. Returns what failed. `state`
/// has them as still to be published until nothing fails.
async fn publish_records(
    config: &Config,
    cert_config: &CertificateConfig,
    cert: Result<CertInfo>,
    next_key: Option<&CertKeyPair>,
    state: &mut State,
) -> Vec<String> {
    let name = &cert_config.name;
    if cert_config.dane.is_empty() {
        return Vec::new();
    }
    let mut failures = Vec::new();
    match cert {
        Ok(cert) => {
            for dane_config in &cert_config.dane {
                let next_key = next_key.filter(|_| pre_publishes(dane_config));
                if let Err(e) = dane::publish(config, dane_config, &cert, next_key).await {
                    let names = dane_config.names.join(" and ");
                    failures.push(format!("the TLSA records of {name} at {names}"));
                    tracing::error!(%name, error = %e, "failed to publish DANE TLSA records");
                }
            }
        }
        Err(e) => {
            failures.push(format!("the TLSA records of {name}"));
            tracing::error!(%name, error = %e, "failed to parse certificate for DANE");
        }
    }
    if failures.is_empty() {
        state.tlsa_to_publish.remove(name);
    }
    failures
}

/// Runs the inline hooks of a certificate. Returns what failed. `state` has them
/// as still to run until nothing fails.
async fn run_inline_hooks(cert_config: &CertificateConfig, state: &mut State) -> Vec<String> {
    let name = &cert_config.name;
    let mut failures = Vec::new();
    for result in hooks::run_hooks(&cert_config.inline_hooks, false).await {
        if let Err(e) = result {
            failures.push(format!("an inline hook of {name}"));
            tracing::warn!(%name, error = %e, "inline hook failed");
        }
    }
    if failures.is_empty() {
        state.inline_hooks_to_run.remove(name);
    }
    failures
}

/// Key determination result.
struct KeyResult {
    key: CertKeyPair,
    /// Whether the key is new (generated or rotated) and needs to be saved,
    /// and what becomes of a key that is there.
    save: Option<Existing>,
}

/// Determine the key pair for a certificate, handling key rotation and pre-publication.
/// Returns None if renewal is deferred due to DANE pre-publication.
async fn determine_key(
    config: &Config,
    cert_config: &CertificateConfig,
    state: &mut State,
    state_dir: &Path,
    dry_run: bool,
) -> Result<Option<KeyResult>> {
    let pending = state.pending_rotations.get(&cert_config.name);
    let published = pending.is_some_and(|p| p.published_at.is_some());
    let pending_key = pending.and_then(|p| {
        load_pending_key(p, cert_config)
            .inspect_err(|e| {
                tracing::warn!(name = %cert_config.name, error = %e, "can't use the pending key, starting the key rotation over");
            })
            .ok()
    });

    if published && let Some(key) = pending_key {
        return Ok(Some(KeyResult {
            key,
            save: Some(Existing::Replace),
        }));
    }

    if cert_config.rotate_key {
        let needs_pre_publish = cert_config.dane.iter().any(pre_publishes);

        let keep_key = pending_key.is_none();
        let new_key = match pending_key {
            Some(key) => key,
            None => CertKeyPair::generate(&cert_config.key_type)?,
        };

        if needs_pre_publish {
            if dry_run {
                let blocks = cert_config.dane.iter().filter(|dane| pre_publishes(dane));
                for dane_config in blocks {
                    tracing::info!(name = %cert_config.name, names = ?dane_config.names, "dry-run: would pre-publish TLSA for key rotation");
                }
            } else {
                tracing::info!(name = %cert_config.name, "pre-publishing TLSA for key rotation");
                if keep_key {
                    let pending_dir = state_dir.join("pending");
                    let pending_key_path = pending_dir.join(format!("{}.key", cert_config.name));
                    files::write(
                        &pending_key_path,
                        new_key.to_pem().as_bytes(),
                        &Attributes::mode(KEY_MODE),
                    )
                    .map_err(|e| {
                        Error::Key(format!(
                            "failed to write key to {}: {e}",
                            pending_key_path.display()
                        ))
                    })?;

                    state.pending_rotations.insert(
                        cert_config.name.clone(),
                        PendingRotation {
                            pending_key_path,
                            published_at: None,
                            old_ttl: 0,
                        },
                    );
                    state.save(state_dir)?;
                }

                let max_ttl = pre_publish_dane(config, cert_config, &new_key).await?;

                if let Some(pending) = state.pending_rotations.get_mut(&cert_config.name) {
                    pending.published_at = Some(chrono::Utc::now());
                    pending.old_ttl = max_ttl;
                }
                state.save(state_dir)?;
                tracing::info!(name = %cert_config.name, "TLSA pre-published, renewal deferred to next run");
            }

            return Ok(None);
        }

        return Ok(Some(KeyResult {
            key: new_key,
            save: Some(Existing::Replace),
        }));
    }

    // Load existing key or generate if first time
    match load_key(cert_config).await {
        Ok(key) if key.key_type == cert_config.key_type => Ok(Some(KeyResult { key, save: None })),
        Ok(key) => {
            tracing::info!(name = %cert_config.name, from = %key.key_type, to = %cert_config.key_type, "key_type changed, generating new key pair");
            Ok(Some(KeyResult {
                key: CertKeyPair::generate(&cert_config.key_type)?,
                save: Some(Existing::Replace),
            }))
        }
        Err(Error::CredentialNotFound { .. }) => {
            tracing::info!(name = %cert_config.name, "generating new key pair");
            Ok(Some(KeyResult {
                key: CertKeyPair::generate(&cert_config.key_type)?,
                save: Some(Existing::Refuse),
            }))
        }
        Err(e) => Err(e),
    }
}

/// Loads the key that is in the place that the configuration names.
async fn load_key(cert_config: &CertificateConfig) -> Result<CertKeyPair> {
    CertKeyPair::load(
        cert_config.key_credential.as_deref(),
        cert_config.key_path.as_deref(),
        &cert_config.key_type,
    )
    .await
}

fn load_pending_key(
    pending: &PendingRotation,
    cert_config: &CertificateConfig,
) -> Result<CertKeyPair> {
    let path = &pending.pending_key_path;
    let key_data = std::fs::read(path).map_err(|e| {
        Error::Key(format!(
            "failed to read pending key {}: {e}",
            path.display()
        ))
    })?;
    CertKeyPair::from_pem_or_der(&key_data, &cert_config.key_type)
}

/// End the key rotation of a certificate that has been issued, if it has one:
/// forget it, and delete the copy of its key in the state directory.
fn finish_rotation(state: &mut State, state_dir: &Path, name: &str) {
    let Some(pending) = state.pending_rotations.remove(name) else {
        return;
    };
    let result = state.save(state_dir).and_then(|()| {
        std::fs::remove_file(&pending.pending_key_path)?;
        Ok(())
    });
    if let Err(e) = result {
        tracing::warn!(%name, error = %e, "failed to clean up the key rotation");
    }
}

/// Fails when a certificate can't be written where it goes, with the error that
/// writing it would have. Leaves nothing there.
fn check_cert_path(cert_config: &CertificateConfig, attributes: &Attributes) -> Result<()> {
    // About the size of a chain, for a file system that is full.
    let contents = [0; 8000];
    Staged::new(&cert_config.cert_path, &contents, attributes)
        .map(drop)
        .map_err(|e| cert_write_error(cert_config, e))
}

async fn stage_key(
    key: &CertKeyPair,
    cert_config: &CertificateConfig,
    attributes: &Attributes,
) -> Result<Staged> {
    credentials::stage_secret(
        key.to_pem().as_bytes(),
        cert_config.key_credential.as_deref(),
        cert_config.key_path.as_deref(),
        attributes,
    )
    .await
    .map_err(|e| key_write_error(cert_config, e))
}

/// Writes a new certificate and puts it in its place, with its key if that is
/// new.
fn install(
    cert_config: &CertificateConfig,
    cert_pem: &str,
    attributes: &Attributes,
    key: Option<(Staged, Existing)>,
) -> Result<()> {
    let cert = Staged::new(&cert_config.cert_path, cert_pem.as_bytes(), attributes)
        .map_err(|e| cert_write_error(cert_config, e))?;
    put_in_place(key, cert, cert_config)
}

/// Puts a new certificate in its place, and the new key before it if there is
/// one. When the certificate can't follow, the old key comes back.
///
/// A run that is killed between the two leaves the new key with the old
/// certificate, which makes the certificate due, so that the next run mends the
/// pair. The other way around, the key of the new certificate would be lost.
fn put_in_place(
    key: Option<(Staged, Existing)>,
    cert: Staged,
    cert_config: &CertificateConfig,
) -> Result<()> {
    let key = key
        .map(|(key, existing)| key.commit(existing))
        .transpose()
        .map_err(|e| key_write_error(cert_config, e))?;
    let cert = match cert.commit(Existing::Replace) {
        Ok(cert) => cert,
        Err(e) => {
            if let Some(Err(e)) = key.map(Committed::undo) {
                tracing::error!(name = %cert_config.name, error = %e, "failed to put the old key back");
            }
            return Err(cert_write_error(cert_config, e));
        }
    };
    cert.sync();
    tracing::info!(path = %cert_config.cert_path.display(), "saved certificate");
    if let Some(key) = key {
        key.sync();
        if let Some(cred_path) = &cert_config.key_credential {
            tracing::info!(path = %cred_path.display(), "saved private key (encrypted)");
        } else if let Some(key_path) = &cert_config.key_path {
            tracing::info!(path = %key_path.display(), "saved private key");
        }
    }
    Ok(())
}

fn key_write_error(cert_config: &CertificateConfig, error: impl Display) -> Error {
    let path = cert_config.key_credential.as_ref();
    let path = path.or(cert_config.key_path.as_ref());
    let path = path.map(|path| path.display().to_string());
    Error::Key(format!(
        "failed to write key to {}: {error}",
        path.unwrap_or_default()
    ))
}

fn cert_write_error(cert_config: &CertificateConfig, error: impl Display) -> Error {
    Error::Certificate(format!(
        "failed to write certificate to {}: {error}",
        cert_config.cert_path.display()
    ))
}

/// Whether the records of a DANE block are published ahead of a new key.
fn pre_publishes(dane: &DaneConfig) -> bool {
    dane.pre_publish && dane.selector == DaneSelector::Spki
}

async fn pre_publish_dane(
    config: &Config,
    cert_config: &CertificateConfig,
    new_key: &CertKeyPair,
) -> Result<u32> {
    let mut max_ttl = 0;

    for dane_config in cert_config.dane.iter().filter(|dane| pre_publishes(dane)) {
        max_ttl = max_ttl.max(dane_config.ttl);

        let records = dane::compute_tlsa_from_key(new_key, dane_config)?;
        let record = &records[0];

        let dns_config = config.dns_client(&dane_config.dns)?;
        let signer = tsig::load_tsig_signer(dns_config).await?;
        let mut updater = DnsUpdater::connect(dns_config, signer).await?;

        dane::add_tlsa(&mut updater, dns_config, dane_config, record).await?;
    }

    Ok(max_ttl)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::SystemTime;

    use hickory_proto::op::{Message, ResponseCode, UpdateMessage};
    use hickory_proto::rr::{DNSClass, RecordType};
    use serde_json::{Value, json};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;
    use crate::config::KeyType;
    use crate::dns::update::tests::{answer_update, answer_update_with};
    use crate::solver::tls_alpn01::tests::free_address;
    use crate::test_ca::TestCa;

    /// Takes one update as a DNS server that fails before it answers, and
    /// returns the data of the record that the update adds.
    async fn take_update(listener: &TcpListener) -> String {
        let limit = std::time::Duration::from_secs(5);
        let connection = tokio::time::timeout(limit, listener.accept()).await;
        let (mut stream, _) = connection.expect("no update is sent").unwrap();
        let length = stream.read_u16().await.unwrap();
        let mut bytes = vec![0; length.into()];
        stream.read_exact(&mut bytes).await.unwrap();
        let message = Message::from_vec(&bytes).unwrap();
        message.updates()[0].data.to_string()
    }

    /// A directory of the test's own, deleted at its end.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("certforge-renew-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("tsig.key"), "c2VjcmV0").unwrap();
            Self(dir)
        }

        /// A certificate whose key rotation pre-publishes a TLSA record at a
        /// DNS server on `port` of the loopback interface.
        fn config(&self, key_type: &str, port: u16) -> Config {
            let dir = self.0.display();
            toml::from_str(&format!(
                r#"
[acme]
account_key_path = "{dir}/account.json"
contact = ["mailto:admin@example.com"]

[dns.main]
server = "127.0.0.1"
port = {port}
zone = "example.com"
tsig_key_path = "{dir}/tsig.key"
tsig_key_name = "certforge."

[[certificate]]
name = "mail"
domains = ["mail.example.com"]
key_type = "{key_type}"
rotate_key = true
key_path = "{dir}/mail.key"
cert_path = "{dir}/mail.pem"

[[certificate.dane]]
dns = "main"
names = ["_25._tcp.mail.example.com"]
pre_publish = true
"#
            ))
            .unwrap()
        }

        /// The key that a run of its own chooses, which starts from the state
        /// that the one before saved.
        async fn determine_key(&self, config: &Config) -> Result<Option<KeyResult>> {
            let mut state = State::load(&self.0).unwrap();
            determine_key(config, &config.certificates[0], &mut state, &self.0, false).await
        }

        fn pending_key(&self) -> Vec<u8> {
            std::fs::read(self.0.join("pending/mail.key")).unwrap()
        }

        /// Saves the state that a run leaves once the records are published.
        fn set_published(&self) {
            let mut state = State::load(&self.0).unwrap();
            let pending = state.pending_rotations.get_mut("mail").unwrap();
            pending.published_at = Some(chrono::Utc::now());
            state.save(&self.0).unwrap();
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn keeps_the_pending_key_when_the_pre_publication_fails() {
        for key_type in ["ecdsa-p256", "rsa-2048"] {
            assert_keeps_the_pending_key(key_type).await;
        }
    }

    async fn assert_keeps_the_pending_key(key_type: &str) {
        let dir = TestDir::new(&format!("unpublished-{key_type}"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = dir.config(key_type, listener.local_addr().unwrap().port());

        let mut keys = Vec::new();
        for _ in 0..2 {
            let (result, record) = tokio::join!(dir.determine_key(&config), take_update(&listener));
            assert!(result.is_err());

            let state = State::load(&dir.0).unwrap();
            let pending = &state.pending_rotations["mail"];
            assert_eq!(pending.published_at, None);
            assert!(!pending.ttl_expired());

            let certificate = &config.certificates[0];
            let key = load_pending_key(pending, certificate).unwrap();
            let expected = dane::compute_tlsa_from_key(&key, &certificate.dane[0]).unwrap();
            assert_eq!(
                record.to_lowercase(),
                expected[0].to_rdata_string(),
                "the record isn't that of the pending key"
            );
            let metadata = fs::metadata(&pending.pending_key_path).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o7777, KEY_MODE);
            keys.push(dir.pending_key());
        }
        assert!(keys[0] == keys[1], "the second run made another key");
    }

    #[tokio::test]
    async fn keeps_a_published_rotation_until_the_certificate_is_issued() {
        let dir = TestDir::new("published");
        let config = dir.config("ecdsa-p256", 0);
        assert!(dir.determine_key(&config).await.is_err());
        dir.set_published();

        let mut state = State::load(&dir.0).unwrap();
        for _ in 0..2 {
            let result = determine_key(&config, &config.certificates[0], &mut state, &dir.0, false)
                .await
                .unwrap()
                .expect("the renewal is deferred");
            assert_eq!(result.save, Some(Existing::Replace));
            assert_eq!(result.key.to_pem().as_bytes(), dir.pending_key());
        }

        finish_rotation(&mut state, &dir.0, "mail");
        assert!(State::load(&dir.0).unwrap().pending_rotations.is_empty());
        assert!(!dir.0.join("pending/mail.key").exists());
    }

    #[tokio::test]
    async fn starts_a_rotation_over_when_its_key_is_of_another_type() {
        let dir = TestDir::new("key-type");
        assert!(
            dir.determine_key(&dir.config("ecdsa-p256", 0))
                .await
                .is_err()
        );
        for key_type in [KeyType::EcdsaP384, KeyType::Rsa2048, KeyType::EcdsaP256] {
            dir.set_published();
            let config = dir.config(&key_type.to_string(), 0);
            assert!(dir.determine_key(&config).await.is_err());
            CertKeyPair::from_pem_or_der(&dir.pending_key(), &key_type).unwrap();
            let state = State::load(&dir.0).unwrap();
            assert_eq!(state.pending_rotations["mail"].published_at, None);
        }
    }

    #[test]
    fn reads_the_state_of_a_rotation_that_is_published() {
        let state: State = serde_json::from_str(
            r#"{"pending_rotations": {"mail": {
                "pending_key_path": "/var/lib/certforge/pending/mail.key",
                "published_at": "2026-01-15T03:12:45.608277Z",
                "old_ttl": 300
            }}}"#,
        )
        .unwrap();
        assert!(state.pending_rotations["mail"].ttl_expired());
    }

    /// A certificate `mail` whose files are in `directory`, with `settings`
    /// among its own.
    fn certificate(directory: &Path, settings: &str) -> CertificateConfig {
        let directory = directory.display();
        toml::from_str(&format!(
            "name = \"mail\"\n\
             domains = [\"mail.example.com\"]\n\
             key_path = \"{directory}/mail.key\"\n\
             cert_path = \"{directory}/mail.pem\"\n\
             {settings}"
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn leaves_the_old_pair_when_the_new_one_cant_be_written() {
        let directory = tempfile::tempdir().unwrap();
        let config = certificate(directory.path(), "");
        let (key_path, cert_path) = (config.key_path.clone().unwrap(), config.cert_path.clone());
        let attributes = Attributes::mode(KEY_MODE);
        let key = CertKeyPair::generate(&config.key_type).unwrap();
        for old_key in [None, Some("old key")] {
            if let Some(old_key) = old_key {
                fs::write(&key_path, old_key).unwrap();
            }
            let staged_key = stage_key(&key, &config, &attributes).await.unwrap();
            let staged_cert = Staged::new(&cert_path, b"new", &attributes).unwrap();
            // A directory can't be replaced by a file, so the second rename fails.
            fs::create_dir(&cert_path).unwrap();
            let error = put_in_place(Some((staged_key, Existing::Replace)), staged_cert, &config)
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .starts_with("certificate error: failed to write certificate to "),
                "{error}"
            );
            assert_eq!(
                fs::read_to_string(&key_path).ok().as_deref(),
                old_key,
                "the key that was there, if any, is there again when its certificate can't follow"
            );
            fs::remove_dir(&cert_path).unwrap();
            let left = fs::read_dir(directory.path()).unwrap().count();
            assert_eq!(left, usize::from(old_key.is_some()), "no temporary file");
        }

        let staged_key = stage_key(&key, &config, &attributes).await.unwrap();
        let staged_cert = Staged::new(&cert_path, b"new", &attributes).unwrap();
        put_in_place(Some((staged_key, Existing::Replace)), staged_cert, &config).unwrap();
        assert_eq!(fs::read_to_string(&key_path).unwrap(), key.to_pem());
        assert_eq!(fs::read_to_string(&cert_path).unwrap(), "new");
    }

    /// A configuration whose files are in `directory`, at the CA of the tests,
    /// with `certificates` after a solver `web` that it starts with.
    fn config(directory: &Path, certificates: &str) -> Config {
        let text = format!(
            "default_solver = \"web\"\n\
             [acme]\n\
             directory_url = \"{}\"\n\
             account_key_path = \"DIR/account.key\"\n\
             contact = [\"mailto:admin@example.com\"]\n\
             [solver.web]\n\
             type = \"http-01\"\n\
             webroot = \"DIR/webroot\"\n\
             {certificates}",
            TestCa::directory_url()
        );
        toml::from_str(&text.replace("DIR", directory.to_str().unwrap())).unwrap()
    }

    const MAIL: &str = "[[certificate]]\n\
         name = \"mail\"\n\
         domains = [\"mail.example.com\"]\n\
         key_path = \"DIR/mail.key\"\n\
         cert_path = \"DIR/mail.pem\"\n";

    fn spki_of_key(path: &Path) -> Vec<u8> {
        let key = fs::read(path).unwrap();
        let mut types = KeyType::ALL.iter();
        let key = types.find_map(|each| CertKeyPair::from_pem_or_der(&key, each).ok());
        key.unwrap().spki_der().unwrap()
    }

    fn spki_of_cert(path: &Path) -> Vec<u8> {
        CertInfo::load(path).unwrap().spki_der
    }

    /// Runs `issue --name mail` at `ca`.
    async fn issue(ca: &TestCa, config: &Config, directory: &Path) {
        let state = directory.join("state");
        run_at(&|| ca.builder(), config, &state, Some("mail"), true, false)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn makes_a_key_once_and_another_when_its_type_changes() {
        let directory = tempfile::tempdir().unwrap();
        let (key, cert) = (
            directory.path().join("mail.key"),
            directory.path().join("mail.pem"),
        );
        let ca = TestCa::default();
        let mut last = Vec::new();
        for (done, key_type) in ["ecdsa-p256", "rsa-2048", "ecdsa-p384"].iter().enumerate() {
            let table = format!("{MAIL}key_type = \"{key_type}\"\n");
            let config = config(directory.path(), &table);
            issue(&ca, &config, directory.path()).await;
            let new = fs::read(&key).unwrap();
            assert_ne!(new, last, "the key is still the one before {key_type}");
            CertKeyPair::from_pem_or_der(&new, &config.certificates[0].key_type).unwrap();
            assert_eq!(spki_of_key(&key), spki_of_cert(&cert), "{key_type}");
            let mode = fs::metadata(&key).unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, KEY_MODE, "{key_type}");

            issue(&ca, &config, directory.path()).await;
            assert_eq!(fs::read(&key).unwrap(), new, "{key_type}");
            assert_eq!(spki_of_key(&key), spki_of_cert(&cert), "{key_type}");
            assert_eq!(ca.orders().len(), 2 * (done + 1));
            last = new;
        }
    }

    /// The configuration of the certificate `name`, for `name.example.com`,
    /// with `settings`.
    fn certificate_table(name: &str, settings: &str) -> String {
        format!("{}{settings}", MAIL.replace("mail", name))
    }

    /// Runs `renew` at `ca`, and returns the error that ends it.
    async fn renew(ca: &TestCa, config: &Config, directory: &Path) -> Option<String> {
        let state = directory.join("state");
        run_at(&|| ca.builder(), config, &state, None, false, false)
            .await
            .err()
            .map(|error| error.to_string())
    }

    #[tokio::test]
    async fn renews_a_certificate_whose_domains_changed() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let ca = TestCa::default();
        let with =
            |domains: &str| config(directory, &MAIL.replace("\"mail.example.com\"", domains));
        let steps = [
            ("\"mail.example.com\"", 1),
            ("\"mail.example.com\"", 1),
            ("\"mail.example.com\", \"imap.example.com\"", 2),
            ("\"imap.example.com\", \"mail.example.com\"", 2),
            ("\"imap.example.com\"", 3),
            ("\"imap.example.com\"", 3),
        ];
        for (domains, orders) in steps {
            assert_eq!(renew(&ca, &with(domains), directory).await, None);
            assert_eq!(
                ca.orders().len(),
                orders,
                "certificates issued so far, after a run with the domains {domains}"
            );
        }
        let san = CertInfo::load(&directory.join("mail.pem")).unwrap().san;
        assert_eq!(san, ["imap.example.com"]);
    }

    #[tokio::test]
    async fn orders_once_when_the_ca_gives_other_names() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let ca = TestCa::default();
        ca.rename("mail.example.com", "www.example.com");
        let failed = Some("1 failed: the names of mail");
        let other = MAIL.replace(
            "mail.example.com\"",
            "mail.example.com\", \"a.example.com\"",
        );
        // It is due in every run.
        let expiring = format!("{MAIL}renew_before_days = 100\n");
        let steps = [
            ("the first run", MAIL, failed, 1),
            ("the second run", MAIL, None, 1),
            ("the third run", MAIL, None, 1),
            ("with other domains", &other, failed, 2),
            ("again with other domains", &other, None, 2),
            ("with the first domains", MAIL, failed, 3),
            ("near its expiry", &expiring, failed, 4),
        ];
        for (what, table, expected, orders) in steps {
            let error = renew(&ca, &config(directory, table), directory).await;
            assert_eq!(error.as_deref(), expected, "{what}");
            assert_eq!(ca.orders().len(), orders, "{what}: orders so far");
        }

        ca.rename("mail.example.com", "mail.example.com");
        issue(&ca, &config(directory, MAIL), directory).await;
        let state = State::load(&directory.join("state")).unwrap();
        assert!(state.other_names.is_empty(), "the names are right");
        assert_eq!(renew(&ca, &config(directory, MAIL), directory).await, None);
        assert_eq!(ca.orders().len(), 5);
    }

    #[tokio::test]
    async fn answers_for_every_certificate_of_a_run_from_one_server() {
        for (host, challenge_type) in [(3, "http-01"), (4, "tls-alpn-01")] {
            let directory = tempfile::tempdir().unwrap();
            let directory = directory.path();
            let address = free_address(host);
            let ca = TestCa::default();
            ca.check(challenge_type, address);
            let solver =
                format!("[solver.server]\ntype = \"{challenge_type}\"\nlisten = \"{address}\"\n");
            let tables =
                ["one", "two"].map(|name| certificate_table(name, "solver = \"server\"\n"));
            let config = config(directory, &format!("{solver}{}", tables.concat()));

            assert_eq!(
                renew(&ca, &config, directory).await,
                None,
                "{challenge_type}"
            );
            assert_eq!(ca.orders().len(), 2, "{challenge_type}");
        }
    }

    /// What the solvers of a test are asked to do, as `<solver> presents
    /// <identifier>` and `<solver> cleans up <identifier>`.
    type Journal = Arc<Mutex<Vec<String>>>;

    /// A solver that writes down what it is asked to do, and fails to do what
    /// is in `failing`.
    struct Recorder {
        name: String,
        journal: Journal,
        failing: Vec<String>,
    }

    impl Recorder {
        fn note(&self, what: &str, challenge: &ChallengeInfo) -> Result<()> {
            let line = format!("{} {what} {}", self.name, challenge.identifier);
            self.journal.lock().unwrap().push(line.clone());
            if self.failing.contains(&line) {
                return Err(Error::Solver(line));
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl Solver for Recorder {
        async fn present(&self, challenge: &ChallengeInfo) -> Result<()> {
            self.note("presents", challenge)
        }

        async fn cleanup(&self, challenge: &ChallengeInfo) -> Result<()> {
            self.note("cleans up", challenge)
        }
    }

    /// Renews the first certificate of `config` at `ca` with recorders in place
    /// of its solvers, which fail to do what is in `failing`. Returns the error
    /// of the renewal, if any, and what they were asked to do.
    async fn record(
        ca: &TestCa,
        config: &Config,
        directory: &Path,
        failing: &[&str],
    ) -> (Option<String>, Vec<String>) {
        let journal = Journal::default();
        let recorder = |name: &String| -> Box<dyn Solver> {
            Box::new(Recorder {
                name: name.clone(),
                journal: journal.clone(),
                failing: failing.iter().map(|&line| line.to_owned()).collect(),
            })
        };
        let names = config.solver.keys();
        let solvers = names.map(|name| (name.clone(), recorder(name))).collect();
        let error = order(ca, config, directory, solvers).await;
        let lines = journal.lock().unwrap().clone();
        (error, lines)
    }

    /// Renews the first certificate of `config` at `ca` with `solvers`, and
    /// returns the error of the renewal, if any.
    async fn order(
        ca: &TestCa,
        config: &Config,
        directory: &Path,
        solvers: Solvers,
    ) -> Option<String> {
        let run = Run {
            config,
            state_dir: &directory.join("state"),
            force: true,
            dry_run: false,
            solvers,
        };
        let acme = AcmeClient::new(&config.acme, &|| ca.builder())
            .await
            .unwrap();
        let mut state = State::default();
        let certificate = &config.certificates[0];
        let preparation = prepare_renewal(&run, certificate, &mut state).await;
        let Ok(Preparation::Ready(ready)) = preparation else {
            panic!("the certificate isn't ready to be ordered");
        };
        let Ready::Order(renewal) = *ready else {
            panic!("a kept certificate is used in a forced renewal");
        };
        let result = issue_certificate(&run, &acme, certificate, renewal, &mut state).await;
        result.err().map(|error| error.to_string())
    }

    const ALL_SOLVERS: &str = "[dns.main]\nserver = \"127.0.0.1\"\nzone = \"example.com\"\n\
         tsig_key_path = \"DIR/none\"\ntsig_key_name = \"certforge.\"\n\
         [solver.dns]\ntype = \"dns-01\"\ndns = \"main\"\n\
         [solver.tls]\ntype = \"tls-alpn-01\"\nlisten = \"127.0.0.1:443\"\n";

    #[tokio::test]
    async fn gives_each_challenge_to_the_solver_of_its_domain() {
        let directory = tempfile::tempdir().unwrap();
        let pairs = [
            ("example.com", "web"),
            ("*.example.com", "dns"),
            ("192.0.2.53", "tls"),
            ("2001:0DB8:0:0::1", "web"),
            ("Mail.Example.com", "tls"),
        ];
        let settings = format!(
            "domains = {:?}\nsolvers = {:?}\n",
            pairs.map(|(domain, _)| domain),
            pairs.map(|(_, solver)| solver)
        );
        let table = MAIL.replace("domains = [\"mail.example.com\"]\n", &settings);
        let config = config(directory.path(), &format!("{ALL_SOLVERS}{table}"));

        let ca = TestCa::default();
        let (error, journal) = record(&ca, &config, directory.path(), &[]).await;
        assert_eq!(error, None);
        // The CA lists the authorizations from the last domain to the first.
        let expected = [
            "tls presents mail.example.com",
            "tls presents 192.0.2.53",
            "web presents 2001:db8::1",
            "web presents example.com",
            "dns presents *.example.com",
            "tls cleans up mail.example.com",
            "tls cleans up 192.0.2.53",
            "web cleans up 2001:db8::1",
            "web cleans up example.com",
            "dns cleans up *.example.com",
        ];
        assert_eq!(journal, expected);
    }

    /// The certificate `mail` for `one.example.com` and `two.example.com`, of
    /// which the CA lists the second first.
    fn two_names(settings: &str) -> String {
        let names = "\"one.example.com\", \"two.example.com\"";
        format!("{}{settings}", MAIL.replace("\"mail.example.com\"", names))
    }

    #[tokio::test]
    async fn answers_no_challenge_of_a_valid_authorization() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let config = config(directory, &two_names(""));
        let ca = TestCa::default();

        ca.authorize("one.example.com", "valid");
        let (error, journal) = record(&ca, &config, directory, &[]).await;
        assert_eq!(error, None);
        let pending = [
            "web presents two.example.com",
            "web cleans up two.example.com",
        ];
        assert_eq!(journal, pending);

        ca.authorize("two.example.com", "valid");
        let (error, journal) = record(&ca, &config, directory, &[]).await;
        assert_eq!(error, None);
        assert_eq!(journal, [""; 0]);

        ca.authorize("one.example.com", "expired");
        let (error, journal) = record(&ca, &config, directory, &[]).await;
        let expected = "ACME error: the authorization for one.example.com is expired";
        assert_eq!(error.as_deref(), Some(expected));
        assert_eq!(journal, [""; 0]);
    }

    #[tokio::test]
    async fn cleans_up_what_it_tried_whatever_fails() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let config = config(directory, &two_names(""));
        let ca = TestCa::default();
        let both = [
            "web presents two.example.com",
            "web presents one.example.com",
            "web cleans up two.example.com",
            "web cleans up one.example.com",
        ];

        let (error, journal) = record(&ca, &config, directory, &both[1..3]).await;
        assert_eq!(
            error.as_deref(),
            Some("solver error: web presents one.example.com"),
            "the first error, and not that of the cleanup"
        );
        assert_eq!(journal, both, "what failed is cleaned up too");

        let (error, journal) = record(&ca, &config, directory, &both[..1]).await;
        assert!(error.is_some());
        assert_eq!(journal, [both[0], both[2], both[3]]);

        let (error, journal) = record(&ca, &config, directory, &both[2..]).await;
        assert_eq!(error, None, "a cleanup that fails fails no renewal");
        assert_eq!(journal, both);

        let table = two_names("solvers = [\"web\", \"tls\"]\n");
        let two_solvers = self::config(directory, &format!("{ALL_SOLVERS}{table}"));
        let failing = ["tls presents two.example.com"];
        let (error, journal) = record(&ca, &two_solvers, directory, &failing).await;
        assert!(error.is_some());
        let tried = [failing[0], "tls cleans up two.example.com"];
        assert_eq!(
            journal, tried,
            "a solver that wasn't tried has nothing to do"
        );

        // Nothing listens there.
        ca.check("http-01", free_address(30));
        let (error, journal) = record(&ca, &config, directory, &[]).await;
        let expected = "ACME error: the CA refused \
             the http-01 challenge for two.example.com: no valid answer from two.example.com \
             (urn:ietf:params:acme:error:unauthorized); \
             the http-01 challenge for one.example.com: no valid answer from one.example.com \
             (urn:ietf:params:acme:error:unauthorized)";
        assert_eq!(error.as_deref(), Some(expected));
        assert_eq!(journal, both);
    }

    #[tokio::test(start_paused = true)]
    async fn cleans_up_what_it_presented_when_the_ca_stops_answering() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let config = config(directory, MAIL);
        let ca = TestCa::default();
        let steps = [
            (
                "challenge",
                "to check the http-01 challenge for mail.example.com",
            ),
            ("order", "for the state of the order"),
            ("finalize", "to finalize the order"),
            ("certificate", "for the certificate"),
        ];
        for (resource, what) in steps {
            ca.ignore(Some(resource));
            // The clock reaches the limit at once when nothing else is left to
            // wait for.
            let limit = std::time::Duration::from_secs(24 * 60 * 60);
            let run = tokio::time::timeout(limit, record(&ca, &config, directory, &[]));
            let (error, journal) = run
                .await
                .unwrap_or_else(|_| panic!("the request {what} waits without end"));
            let expected =
                format!("ACME error: the CA didn't answer the request {what} within 60s");
            assert_eq!(error, Some(expected));
            let cleaned = [
                "web presents mail.example.com",
                "web cleans up mail.example.com",
            ];
            assert_eq!(journal, cleaned, "{what}");
        }
    }

    #[tokio::test]
    async fn says_why_the_ca_refused_a_challenge() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let table = MAIL.replace("mail.example.com", "*.example.com");
        let table = format!("{ALL_SOLVERS}{table}solver = \"dns\"\n");
        let config = config(directory, &table);
        let ca = TestCa::default();
        let kind = "urn:ietf:params:acme:error:unauthorized";
        let detail = "Incorrect TXT record \"abc\" found at _acme-challenge.example.com";
        let cases = [
            (
                json!({ "type": kind, "detail": detail }),
                "the dns-01 challenge for *.example.com: \
                 Incorrect TXT record \"abc\" found at _acme-challenge.example.com \
                 (urn:ietf:params:acme:error:unauthorized)",
            ),
            (
                json!({ "type": kind }),
                "the dns-01 challenge for *.example.com: \
                 urn:ietf:params:acme:error:unauthorized",
            ),
            (
                json!({ "detail": detail }),
                "the dns-01 challenge for *.example.com: \
                 Incorrect TXT record \"abc\" found at _acme-challenge.example.com",
            ),
            (
                json!({}),
                "the dns-01 challenge for *.example.com: no reason given",
            ),
            (
                Value::Null,
                "the challenge for *.example.com: no reason given",
            ),
        ];
        for (problem, expected) in cases {
            ca.fail("*.example.com", problem.clone());
            let (error, journal) = record(&ca, &config, directory, &[]).await;
            let expected = format!("ACME error: the CA refused {expected}");
            assert_eq!(error, Some(expected), "{problem}");
            let cleaned = ["dns presents *.example.com", "dns cleans up *.example.com"];
            assert_eq!(journal, cleaned, "{problem}");
        }
    }

    #[tokio::test]
    async fn gives_the_reason_of_an_order_unless_a_challenge_has_it() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let config = config(directory, &two_names(""));
        let ca = TestCa::default();
        ca.fail("one.example.com", json!({ "detail": "it is down" }));
        ca.fail("two.example.com", json!({ "detail": "it is slow" }));
        let challenges = "ACME error: the CA refused \
             the http-01 challenge for two.example.com: it is slow; \
             the http-01 challenge for one.example.com: it is down";
        let cases = [
            ("it is slow", ""),
            ("it is down", ""),
            ("no more today", "; the order: no more today"),
        ];
        for (detail, order) in cases {
            ca.fail_order(json!({ "detail": detail }));
            let (error, _) = record(&ca, &config, directory, &[]).await;
            assert_eq!(error, Some(format!("{challenges}{order}")), "{detail}");
        }
    }

    #[tokio::test]
    async fn says_why_the_ca_refused_an_order_that_it_was_to_finalize() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let config = config(directory, MAIL);
        let ca = TestCa::default();
        let caa = json!({
            "type": "urn:ietf:params:acme:error:caa",
            "detail": "CAA record for mail.example.com prevents issuance",
        });
        let cases = [
            (
                caa,
                "ACME error: the CA refused the order: \
                 CAA record for mail.example.com prevents issuance \
                 (urn:ietf:params:acme:error:caa)",
            ),
            (Value::Null, "ACME error: order became invalid"),
        ];
        for (problem, expected) in cases {
            ca.fail_finalization(problem.clone());
            let (error, _) = record(&ca, &config, directory, &[]).await;
            assert_eq!(error.as_deref(), Some(expected), "{problem}");
            assert!(!directory.join("mail.pem").exists(), "{problem}");
        }
    }

    #[tokio::test]
    async fn leaves_no_file_in_a_webroot_when_another_solver_fails() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let held = std::net::TcpListener::bind("127.87.37.31:0").unwrap();
        let address = held.local_addr().unwrap();
        let server = format!("[solver.server]\ntype = \"tls-alpn-01\"\nlisten = \"{address}\"\n");
        let table = two_names("solvers = [\"server\", \"web\"]\n");
        let config = config(directory, &format!("{server}{table}"));

        let error = renew(&TestCa::default(), &config, directory).await;
        assert_eq!(error.as_deref(), Some("1 failed: the renewal of mail"));
        let tokens = directory.join("webroot/.well-known/acme-challenge");
        assert_eq!(fs::read_dir(tokens).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn waits_for_no_delay_of_a_solver_that_a_certificate_doesnt_use() {
        let directory = tempfile::tempdir().unwrap();
        let slow = "[solver.slow]\ntype = \"dns-01\"\ndns = \"main\"\npropagation_delay = 3600\n";
        let config = config(directory.path(), &format!("{ALL_SOLVERS}{slow}{MAIL}"));
        let ca = TestCa::default();
        let run = renew(&ca, &config, directory.path());
        let limit = std::time::Duration::from_secs(30);
        let result = tokio::time::timeout(limit, run).await;
        assert_eq!(result.expect("the run waits"), None);
    }

    #[tokio::test]
    async fn fails_at_the_end_when_a_certificate_failed() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let ca = TestCa::default();
        ca.refuse("one.example.com");
        let tables = ["one", "two"].map(|name| certificate_table(name, ""));
        let config = config(directory, &tables.concat());

        let error = renew(&ca, &config, directory).await;
        assert_eq!(error.as_deref(), Some("1 failed: the renewal of one"));
        assert!(!directory.join("one.pem").exists());
        assert!(
            directory.join("two.pem").exists(),
            "the certificate after the one that failed is renewed"
        );

        fs::remove_file(directory.join("two.pem")).unwrap();
        ca.refuse("two.example.com");
        let error = renew(&ca, &config, directory).await;
        let both = "2 failed: the renewal of one, the renewal of two";
        assert_eq!(error.as_deref(), Some(both));
    }

    #[tokio::test]
    async fn fails_at_the_end_when_a_hook_or_the_tlsa_records_failed() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let hook = |command: &str| format!("type = \"command\"\ncommand = [\"{command}\"]\n");
        let hooks = format!(
            "[[hook]]\nname = \"bad\"\n{}[[hook]]\nname = \"good\"\n{}",
            hook("false"),
            hook("true")
        );
        // The TSIG key is missing, so nothing connects to the server.
        let dns = "[dns.main]\nserver = \"127.0.0.1\"\nzone = \"example.com\"\n\
             tsig_key_path = \"DIR/none\"\ntsig_key_name = \"certforge.\"\n";
        let failing = format!(
            "hooks = [\"bad\", \"good\"]\n\
             [[certificate.dane]]\ndns = \"main\"\nnames = [\"_25._tcp.one.example.com\"]\n\
             [[certificate.hook]]\n{}[[certificate.hook]]\n{}",
            hook("true"),
            hook("false")
        );
        let one = certificate_table("one", &failing);
        let two = certificate_table("two", "hooks = [\"good\"]\n");
        let config = config(directory, &format!("{hooks}{dns}{one}{two}"));
        let ca = TestCa::default();

        for run in ["the renewal", "the next run"] {
            let error = renew(&ca, &config, directory).await;
            assert_eq!(
                error.as_deref(),
                Some(
                    "3 failed: the TLSA records of one at _25._tcp.one.example.com, \
                     an inline hook of one, the hook bad"
                ),
                "{run}"
            );
        }
        assert_eq!(ca.orders().len(), 2, "no certificate is ordered again");
    }

    const DNS: &str = "[dns.main]\nserver = \"127.0.0.1\"\nport = PORT\nzone = \"example.com\"\n\
         tsig_key_path = \"DIR/tsig.key\"\ntsig_key_name = \"certforge.\"\n";

    /// A DNS server of a test, and `DNS` for it, whose secret goes into
    /// `directory`.
    async fn dns_server(directory: &Path) -> (TcpListener, String) {
        fs::write(directory.join("tsig.key"), "c2VjcmV0").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, DNS.replace("PORT", &port.to_string()))
    }

    /// The records that an update leaves at its name.
    fn records(update: &Message) -> Vec<String> {
        let updates = update.updates();
        assert_eq!(
            updates[0].dns_class,
            DNSClass::ANY,
            "the old records are deleted"
        );
        let data = updates[1..].iter().map(|record| record.data.to_string());
        data.map(|data| data.to_lowercase()).collect()
    }

    async fn assert_unasked(server: &TcpListener, what: &str) {
        let limit = std::time::Duration::from_millis(50);
        let connection = tokio::time::timeout(limit, server.accept()).await;
        assert!(connection.is_err(), "{what}: the DNS server is asked");
    }

    /// The state that the last run in `directory` left.
    fn state(directory: &Path) -> State {
        State::load(&directory.join("state")).unwrap()
    }

    /// A solver `name` that answers DNS-01 through the DNS client `dns`, with no
    /// delay.
    fn dns_solver(name: &str, dns: &str) -> String {
        format!("[solver.{name}]\ntype = \"dns-01\"\ndns = \"{dns}\"\npropagation_delay = 0\n")
    }

    /// The certificate `mail`, with each of its domains and the solver of it.
    fn solved(pairs: &[(&str, &str)]) -> String {
        let (domains, solvers): (Vec<_>, Vec<_>) = pairs.iter().copied().unzip();
        let settings = format!("domains = {domains:?}\nsolvers = {solvers:?}\n");
        MAIL.replace("domains = [\"mail.example.com\"]\n", &settings)
    }

    /// Orders the first certificate of `config` with its own solvers, while
    /// `server` answers one update with each of `codes`. Returns the error of
    /// the renewal, if any, and the updates, after which there is no other.
    async fn order_with_updates<const N: usize>(
        config: &Config,
        directory: &Path,
        server: &TcpListener,
        codes: [ResponseCode; N],
    ) -> (Option<String>, [TxtUpdate; N]) {
        let ca = TestCa::default();
        let solvers = build_solvers(config).unwrap();
        let answers = async {
            let mut updates = Vec::new();
            for code in codes {
                updates.push(txt_update(&answer_update_with(server, code).await));
            }
            updates.try_into().unwrap()
        };
        let (error, updates) = tokio::join!(order(&ca, config, directory, solvers), answers);
        assert_unasked(server, "after the updates").await;
        (error, updates)
    }

    /// What an update does to TXT records: its zone, the class of its records,
    /// which is `IN` to add them and `NONE` to delete them, and their names and
    /// values.
    type TxtUpdate = (String, DNSClass, Vec<(String, String)>);

    fn txt_update(message: &Message) -> TxtUpdate {
        let updates = message.updates();
        let class = updates[0].dns_class;
        assert!(updates.iter().all(|record| record.dns_class == class));
        assert!(updates.iter().all(|r| r.record_type() == RecordType::TXT));
        let records = updates
            .iter()
            .map(|record| (record.name.to_string(), record.data.to_string()));
        let zone = message.zones()[0].name().to_string();
        (zone, class, records.collect())
    }

    /// Checks that an update adds one record at each of `names` in `zone`, and
    /// returns the update that deletes them.
    fn assert_adds(update: &TxtUpdate, zone: &str, names: &[&str]) -> TxtUpdate {
        let (updated, class, records) = update;
        assert_eq!((updated.as_str(), *class), (zone, DNSClass::IN));
        assert!(records.iter().map(|(name, _)| name).eq(names));
        (updated.clone(), DNSClass::NONE, records.clone())
    }

    #[tokio::test]
    async fn sends_the_txt_records_of_a_zone_in_one_update() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let (server, dns) = dns_server(directory).await;
        let table = solved(&[("example.com", "dns"), ("*.example.com", "dns")]);
        let config = config(
            directory,
            &format!("{dns}{}{table}", dns_solver("dns", "main")),
        );

        let codes = [ResponseCode::NoError; 2];
        let (error, [added, deleted]) =
            order_with_updates(&config, directory, &server, codes).await;
        assert_eq!(error, None);
        let name = "_acme-challenge.example.com.";
        assert_eq!(deleted, assert_adds(&added, "example.com.", &[name, name]));
        let (_, _, records) = added;
        assert_ne!(
            records[0], records[1],
            "both have the value of one challenge"
        );
    }

    #[tokio::test]
    async fn sends_an_update_for_each_zone_of_a_dns_client() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let (server, dns) = dns_server(directory).await;
        let dns = format!("{dns}zones = [\"example.org\"]\n");
        // The CA lists the authorizations from the last domain to the first.
        let table = solved(&[
            ("one.example.com", "dns"),
            ("example.org", "dns"),
            ("two.example.com", "dns"),
        ]);
        let config = config(
            directory,
            &format!("{dns}{}{table}", dns_solver("dns", "main")),
        );
        let com = [
            "_acme-challenge.two.example.com.",
            "_acme-challenge.one.example.com.",
        ];
        let org = ["_acme-challenge.example.org."];

        let codes = [ResponseCode::NoError; 4];
        let (error, [first, second, third, fourth]) =
            order_with_updates(&config, directory, &server, codes).await;
        assert_eq!(error, None);
        assert_eq!(third, assert_adds(&first, "example.com.", &com));
        assert_eq!(fourth, assert_adds(&second, "example.org.", &org));

        // The second zone refuses the records, and the first its cleanup.
        fs::remove_file(directory.join("mail.pem")).unwrap();
        let (done, refused) = (ResponseCode::NoError, ResponseCode::Refused);
        let codes = [done, refused, refused, done];
        let (error, [first, second, third, fourth]) =
            order_with_updates(&config, directory, &server, codes).await;
        let error = error.expect("the order goes on without the records of a zone");
        let expected = "DNS update failed: failed to add TXT record: update REFUSED by server";
        assert!(error.starts_with(expected), "{error}");
        assert!(!directory.join("mail.pem").exists());
        assert_eq!(third, assert_adds(&first, "example.com.", &com));
        assert_eq!(fourth, assert_adds(&second, "example.org.", &org));
    }

    #[tokio::test]
    async fn sends_an_update_for_each_solver() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let (one, first) = dns_server(directory).await;
        let (two, second) = dns_server(directory).await;
        let second = second.replace("dns.main", "dns.other");
        let table = solved(&[("example.com", "one"), ("*.example.com", "two")]);
        let solvers = dns_solver("one", "main") + &dns_solver("two", "other");
        let config = config(directory, &format!("{first}{second}{solvers}{table}"));

        let ca = TestCa::default();
        let solvers = build_solvers(&config).unwrap();
        let answers = async |server: &TcpListener| {
            let added = answer_update(server).await;
            [txt_update(&added), txt_update(&answer_update(server).await)]
        };
        let (error, updates_of_one, updates_of_two) = tokio::join!(
            order(&ca, &config, directory, solvers),
            answers(&one),
            answers(&two)
        );
        assert_eq!(error, None);
        for (server, [added, deleted]) in [(one, &updates_of_one), (two, &updates_of_two)] {
            let names = ["_acme-challenge.example.com."];
            assert_eq!(*deleted, assert_adds(added, "example.com.", &names));
            assert_unasked(&server, "after the updates").await;
        }
        assert_ne!(updates_of_one, updates_of_two, "both have one challenge");
    }

    #[tokio::test]
    async fn presents_dns_01_and_http_01_for_one_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let (server, dns) = dns_server(directory).await;
        let address = free_address(50);
        let http = format!("[solver.http]\ntype = \"http-01\"\nlisten = \"{address}\"\n");
        let table = solved(&[("example.com", "http"), ("*.example.com", "dns")]);
        let solver = dns_solver("dns", "main");
        let config = config(directory, &format!("{dns}{solver}{http}{table}"));

        let ca = TestCa::default();
        ca.check("http-01", address);
        let answers = async { [answer_update(&server).await, answer_update(&server).await] };
        let (error, updates) = tokio::join!(renew(&ca, &config, directory), answers);
        assert_eq!(error, None);
        let [added, deleted] = updates.each_ref().map(txt_update);
        let names = ["_acme-challenge.example.com."];
        assert_eq!(deleted, assert_adds(&added, "example.com.", &names));
        assert_unasked(&server, "after the updates").await;
    }

    #[tokio::test]
    async fn publishes_records_that_failed_in_the_next_run() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let (server, dns) = dns_server(directory).await;
        let block = |port: u16| {
            format!(
                "[[certificate.dane]]\ndns = \"main\"\n\
                 names = [\"_{port}._tcp.mail.example.com\"]\n"
            )
        };
        let config = config(
            directory,
            &format!("{dns}{MAIL}{}{}", block(25), block(443)),
        );
        let ca = TestCa::default();

        let failed = "1 failed: the TLSA records of mail at _443._tcp.mail.example.com";
        for run in ["the renewal", "the next run"] {
            let (error, _) = tokio::join!(renew(&ca, &config, directory), async {
                answer_update(&server).await;
                take_update(&server).await;
            });
            assert_eq!(error.as_deref(), Some(failed), "{run}");
        }

        let (error, updates) = tokio::join!(renew(&ca, &config, directory), async {
            [answer_update(&server).await, answer_update(&server).await]
        });
        assert_eq!(error, None);
        let cert = CertInfo::load(&directory.join("mail.pem")).unwrap();
        let expected = dane::compute_tlsa_records(&cert, &config.certificates[0].dane[0]);
        let expected = expected.unwrap()[0].to_rdata_string();
        for (update, port) in updates.iter().zip([25, 443]) {
            assert_eq!(records(update), [expected.as_str()]);
            let name = update.updates()[1].name.to_string();
            assert_eq!(name, format!("_{port}._tcp.mail.example.com."));
        }

        assert_eq!(renew(&ca, &config, directory).await, None);
        assert_unasked(&server, "a run after the records were published").await;
        assert_eq!(ca.orders().len(), 1);
    }

    #[tokio::test]
    async fn leaves_the_record_of_a_rotation_that_waits() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let (server, dns) = dns_server(directory).await;
        let ca = TestCa::default();
        issue(&ca, &config(directory, MAIL), directory).await;
        let config = config(
            directory,
            &format!(
                "{dns}{MAIL}rotate_key = true\n[[certificate.dane]]\ndns = \"main\"\n\
                 names = [\"_25._tcp.mail.example.com\"]\npre_publish = true\n"
            ),
        );
        let next = CertKeyPair::generate(&KeyType::EcdsaP256).unwrap();
        let rotation = PendingRotation {
            pending_key_path: directory.join("next.key"),
            published_at: Some(chrono::Utc::now()),
            old_ttl: 300,
        };
        fs::write(&rotation.pending_key_path, next.to_pem()).unwrap();
        let mut before = State::default();
        before.tlsa_to_publish.insert("mail".to_owned());
        before.pending_rotations.insert("mail".to_owned(), rotation);
        before.save(&directory.join("state")).unwrap();

        let (error, update) = tokio::join!(renew(&ca, &config, directory), answer_update(&server));
        assert_eq!(error, None);
        let block = &config.certificates[0].dane[0];
        let cert = CertInfo::load(&directory.join("mail.pem")).unwrap();
        let expected = [
            dane::compute_tlsa_records(&cert, block).unwrap(),
            dane::compute_tlsa_from_key(&next, block).unwrap(),
        ];
        let expected = expected.map(|records| records[0].to_rdata_string());
        assert_eq!(
            records(&update),
            expected,
            "the records of the certificate and of the next key"
        );
        let after = state(directory);
        assert!(after.tlsa_to_publish.is_empty());
        assert_eq!(after.pending_rotations, before.pending_rotations);
    }

    /// A hook that writes a line to `DIR/<file>` and fails until `DIR/up` is
    /// there.
    fn counting_hook(file: &str) -> String {
        format!(
            "type = \"command\"\n\
             command = [\"sh\", \"-c\", \"echo ran >> DIR/{file}; test -e DIR/up\"]\n"
        )
    }

    /// How often a [`counting_hook`] ran.
    fn count(directory: &Path, file: &str) -> usize {
        let lines = fs::read_to_string(directory.join(file)).unwrap_or_default();
        lines.lines().count()
    }

    #[tokio::test]
    async fn runs_hooks_that_failed_again_in_the_next_run() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let hook = format!("[[hook]]\nname = \"named\"\n{}", counting_hook("named"));
        let good = "[[certificate.hook]]\ntype = \"command\"\n\
             command = [\"sh\", \"-c\", \"echo ran >> DIR/good\"]\n";
        let inline = format!("{good}[[certificate.hook]]\n{}", counting_hook("inline"));
        let one = certificate_table("one", &format!("hooks = [\"named\"]\n{inline}"));
        let two = certificate_table("two", "hooks = [\"named\"]\n");
        let three = certificate_table("three", "");
        let config = config(directory, &format!("{hook}{one}{two}{three}"));
        let ca = TestCa::default();
        let run = async |name| {
            let state = directory.join("state");
            let result = run_at(&|| ca.builder(), &config, &state, name, false, false).await;
            result.err().map(|error| error.to_string())
        };
        let ran = || ["good", "inline", "named"].map(|file| count(directory, file));

        let both = Some("2 failed: an inline hook of one, the hook named");
        assert_eq!(run(None).await.as_deref(), both);
        assert_eq!(ran(), [1, 1, 1], "after the renewals");
        assert_eq!(run(None).await.as_deref(), both);
        assert_eq!(ran(), [2, 2, 2], "after the next run");
        assert_eq!(run(Some("three")).await, None, "it has no hook");
        assert_eq!(ran(), [2, 2, 2], "after a run for another certificate");

        fs::remove_file(directory.join("two.pem")).unwrap();
        assert_eq!(run(None).await.as_deref(), both);
        assert_eq!(ran(), [3, 3, 3], "after a run that renews one of the two");
        assert_eq!(
            run(Some("two")).await.as_deref(),
            Some("1 failed: the hook named")
        );
        assert_eq!(ran(), [3, 3, 4], "after a run for a certificate with it");

        fs::write(directory.join("up"), "").unwrap();
        for what in ["they succeed", "nothing is left"] {
            assert_eq!(run(None).await, None, "{what}");
            assert_eq!(ran(), [4, 4, 5], "{what}");
        }
        assert_eq!(state(directory), State::default());
        assert_eq!(ca.orders().len(), 4);
    }

    #[tokio::test]
    async fn remembers_only_what_the_last_renewal_left() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let hook = format!("[[certificate.hook]]\n{}", counting_hook("inline"));
        let config = config(directory, &format!("{MAIL}{hook}"));
        let ca = TestCa::default();
        let failed = "1 failed: an inline hook of mail";
        assert_eq!(
            renew(&ca, &config, directory).await.as_deref(),
            Some(failed)
        );
        fs::write(directory.join("up"), "").unwrap();
        issue(&ca, &config, directory).await;
        assert_eq!(count(directory, "inline"), 2);
        assert_eq!(state(directory), State::default());
    }

    #[tokio::test]
    async fn forgets_what_the_configuration_no_longer_has() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let config = config(directory, MAIL);
        let ca = TestCa::default();
        issue(&ca, &config, directory).await;
        let names = ["mail", "gone"].map(str::to_owned);
        let mut before = State {
            tlsa_to_publish: names.clone().into(),
            inline_hooks_to_run: names.clone().into(),
            hooks_to_run: names.into(),
            ..State::default()
        };
        before.save(&directory.join("state")).unwrap();
        assert_eq!(renew(&ca, &config, directory).await, None);
        assert_eq!(state(directory), State::default(), "nothing is left to do");
    }

    #[tokio::test]
    async fn goes_on_with_what_a_stopped_run_left() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let (server, dns) = dns_server(directory).await;
        let hook = format!("[[hook]]\nname = \"named\"\n{}", counting_hook("named"));
        let one = certificate_table(
            "one",
            &format!(
                "hooks = [\"named\"]\n[[certificate.dane]]\ndns = \"main\"\n\
                 names = [\"_25._tcp.one.example.com\"]\n[[certificate.hook]]\n{}",
                counting_hook("inline")
            ),
        );
        let two = certificate_table(
            "two",
            "[[certificate.hook]]\ntype = \"command\"\n\
             command = [\"sh\", \"-c\", \"echo ran >> DIR/slow; test -e DIR/up || exec sleep 10\"]\n",
        );
        let config = config(directory, &format!("{hook}{dns}{one}{two}"));
        let ca = TestCa::default();
        ca.rename("one.example.com", "www.example.com");

        // Its records and its hook fail, and the run is dropped in the hook of
        // the next certificate.
        let stopped = async {
            tokio::select! {
                result = renew(&ca, &config, directory) => panic!("the run ended: {result:?}"),
                () = async {
                    take_update(&server).await;
                    while count(directory, "slow") == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                } => {}
            }
        };
        let limit = std::time::Duration::from_secs(30);
        tokio::time::timeout(limit, stopped).await.unwrap();
        let expected = State {
            other_names: [("one".to_owned(), vec!["one.example.com".to_owned()])].into(),
            tlsa_to_publish: ["one".to_owned()].into(),
            inline_hooks_to_run: ["one".to_owned(), "two".to_owned()].into(),
            hooks_to_run: ["named".to_owned()].into(),
            ..State::default()
        };
        assert_eq!(state(directory), expected, "what the stopped run left");

        fs::write(directory.join("up"), "").unwrap();
        let (error, _) = tokio::join!(renew(&ca, &config, directory), answer_update(&server));
        assert_eq!(error, None);
        let ran = ["inline", "slow", "named"].map(|file| count(directory, file));
        assert_eq!(ran, [2, 2, 1]);
        assert_eq!(ca.orders().len(), 2, "no certificate is ordered again");
    }

    #[tokio::test]
    async fn saves_that_a_hook_succeeded_after_a_save_in_between() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        fs::write(directory.join("up"), "").unwrap();
        let hook = format!("[[hook]]\nname = \"named\"\n{}", counting_hook("named"));
        // The TSIG key is missing, so nothing is published ahead.
        let dns = "[dns.main]\nserver = \"127.0.0.1\"\nzone = \"example.com\"\n\
             tsig_key_path = \"DIR/none\"\ntsig_key_name = \"certforge.\"\n";
        let one = certificate_table("one", "hooks = [\"named\"]\n");
        let two = certificate_table(
            "two",
            "rotate_key = true\n[[certificate.dane]]\ndns = \"main\"\n\
             names = [\"_25._tcp.two.example.com\"]\npre_publish = true\n",
        );
        let config = config(directory, &format!("{hook}{dns}{one}{two}"));
        let ca = TestCa::default();
        // The rotation loses its key, so that a run saves the same one again.
        let mut before = State::default();
        let rotation = PendingRotation {
            pending_key_path: directory.join("state/pending/two.key"),
            published_at: None,
            old_ttl: 0,
        };
        before.pending_rotations.insert("two".to_owned(), rotation);
        before.save(&directory.join("state")).unwrap();
        for run in ["the renewal", "the next run"] {
            let error = renew(&ca, &config, directory).await;
            let expected = "1 failed: the renewal of two";
            assert_eq!(error.as_deref(), Some(expected), "{run}");
            assert_eq!(state(directory), before, "the state after {run}");
            assert_eq!(count(directory, "named"), 1, "{run}: the hook succeeded");
        }
    }

    #[tokio::test]
    async fn publishes_nothing_beside_a_rotation_whose_key_doesnt_load() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let (server, dns) = dns_server(directory).await;
        let ca = TestCa::default();
        issue(&ca, &config(directory, MAIL), directory).await;
        let config = config(
            directory,
            &format!(
                "{dns}{MAIL}rotate_key = true\n[[certificate.dane]]\ndns = \"main\"\n\
                 names = [\"_25._tcp.mail.example.com\"]\npre_publish = true\n"
            ),
        );
        let mut before = State::default();
        before.tlsa_to_publish.insert("mail".to_owned());
        let rotation = PendingRotation {
            pending_key_path: directory.join("next.key"),
            published_at: Some(chrono::Utc::now()),
            old_ttl: 300,
        };
        before.pending_rotations.insert("mail".to_owned(), rotation);
        before.save(&directory.join("state")).unwrap();

        let run = renew(&ca, &config, directory);
        let error = tokio::select! {
            error = run => error,
            _ = take_update(&server) => panic!("the record of the rotation is removed"),
        };
        assert_eq!(error.as_deref(), Some("1 failed: the TLSA records of mail"));
        assert_unasked(&server, "a rotation without its key").await;
        assert_eq!(state(directory), before, "they are still to be published");
    }

    #[tokio::test]
    async fn remembers_the_hooks_of_a_run_that_ends_early() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let hook = format!("[[hook]]\nname = \"named\"\n{}", counting_hook("named"));
        let one = certificate_table("one", "hooks = [\"named\"]\n");
        let two = certificate_table("two", "");
        let config = config(directory, &format!("{hook}{one}{two}"));
        let key = CertKeyPair::generate(&KeyType::EcdsaP256).unwrap();
        let pair = rcgen::KeyPair::from_pem(&key.to_pem()).unwrap();
        let names = ["one.example.com".to_owned()];
        let kept = Issued {
            cert_pem: crate::test_ca::issue_for(&names, &pair, 90),
            key: Some(key.to_pem().into_bytes()),
        };
        kept.save(&directory.join("state"), "one").unwrap();
        fs::write(directory.join("account.key"), "{").unwrap();

        let error = renew(&TestCa::default(), &config, directory).await.unwrap();
        let start = "failed to load the ACME account from ";
        assert!(error.starts_with(start), "{error}");
        assert!(directory.join("one.pem").exists());
        assert_eq!(count(directory, "named"), 0);
        let hooks = state(directory).hooks_to_run;
        assert_eq!(hooks, ["named".to_owned()].into(), "it is still to run");
    }

    #[tokio::test]
    async fn asks_the_ca_nothing_when_no_certificate_is_due() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let account = directory.join("account.key");
        let ca = TestCa::default();

        assert_eq!(renew(&ca, &config(directory, ""), directory).await, None);
        assert_eq!(ca.requests(), 0, "no certificate is configured");
        assert!(!account.exists());

        let config = config(directory, MAIL);
        issue(&ca, &config, directory).await;
        let requests = ca.requests();
        fs::write(&account, "{").unwrap();
        assert_eq!(renew(&ca, &config, directory).await, None);
        assert_eq!(ca.requests(), requests, "the certificate isn't due");

        fs::remove_file(directory.join("mail.pem")).unwrap();
        let error = renew(&ca, &config, directory).await.unwrap();
        assert!(
            error.starts_with("failed to load the ACME account from "),
            "an account that doesn't load ends a run that needs it: {error}"
        );
        assert_eq!(ca.requests(), requests);
    }

    /// What is under `directory`: the mode, the time of the last change and,
    /// for a file, the contents of each.
    fn snapshot(directory: &Path) -> BTreeMap<PathBuf, (u32, SystemTime, Option<Vec<u8>>)> {
        let mut found = BTreeMap::new();
        let mut paths = vec![directory.to_owned()];
        while let Some(path) = paths.pop() {
            let metadata = fs::metadata(&path).unwrap();
            if metadata.is_dir() {
                let entries = fs::read_dir(&path).unwrap();
                paths.extend(entries.map(|entry| entry.unwrap().path()));
            }
            let entry = (
                metadata.permissions().mode(),
                metadata.modified().unwrap(),
                fs::read(&path).ok(),
            );
            found.insert(path, entry);
        }
        found
    }

    /// Checks that a dry run of `renew`, with `--force` and without, ends well,
    /// asks the CA and the DNS server at `dns` nothing, and changes nothing in
    /// `directory`, whose files are made read-only for it.
    async fn assert_dry(
        what: &str,
        ca: &TestCa,
        dns: &std::net::TcpListener,
        config: &Config,
        directory: &Path,
    ) {
        let set_mode = |mode| {
            for each in [directory.to_owned(), directory.join("state")] {
                if each.exists() {
                    fs::set_permissions(each, fs::Permissions::from_mode(mode)).unwrap();
                }
            }
        };
        set_mode(0o555);
        let (before, requests) = (snapshot(directory), ca.requests());
        let state = directory.join("state");
        let mut results = Vec::new();
        for force in [true, false] {
            results.push(run_at(&|| ca.builder(), config, &state, None, force, true).await);
        }
        let after = snapshot(directory);
        set_mode(0o755);

        assert!(results.iter().all(Result::is_ok), "{what}: {results:?}");
        for path in before.keys().chain(after.keys()) {
            let same = before.get(path) == after.get(path);
            assert!(same, "{what}: the run changed {}", path.display());
        }
        assert_eq!(ca.requests(), requests, "{what}: requests to the CA");
        let connection = dns.accept().map_err(|error| error.kind());
        let none = std::io::ErrorKind::WouldBlock;
        assert_eq!(
            connection.unwrap_err(),
            none,
            "{what}: the DNS server is asked"
        );
    }

    #[tokio::test]
    async fn changes_nothing_in_a_dry_run() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        fs::write(directory.join("tsig.key"), "c2VjcmV0").unwrap();
        let dns = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        dns.set_nonblocking(true).unwrap();
        let port = dns.local_addr().unwrap().port();
        let hook = "type = \"command\"\ncommand = [\"touch\", \"DIR/hooked\"]\n";
        let tables = |rotate: bool| {
            format!(
                "[dns.main]\nserver = \"127.0.0.1\"\nport = {port}\nzone = \"example.com\"\n\
                 tsig_key_path = \"DIR/tsig.key\"\ntsig_key_name = \"certforge.\"\n\
                 [[hook]]\nname = \"named\"\n{hook}\
                 {MAIL}hooks = [\"named\"]\nrotate_key = {rotate}\n\
                 [[certificate.dane]]\ndns = \"main\"\nnames = [\"_25._tcp.mail.example.com\"]\n\
                 pre_publish = true\n\
                 [[certificate.hook]]\n{hook}"
            )
        };
        let keeps = config(directory, &tables(false));
        let rotates = config(directory, &tables(true));
        let ca = TestCa::default();

        assert_dry("without an account", &ca, &dns, &keeps, directory).await;
        issue(&ca, &config(directory, MAIL), directory).await;
        assert_dry("a certificate that is due", &ca, &dns, &keeps, directory).await;
        assert_dry("a rotation that starts", &ca, &dns, &rotates, directory).await;

        let state_dir = directory.join("state");
        let pending = state_dir.join("pending/mail.key");
        let key = CertKeyPair::generate(&KeyType::EcdsaP256).unwrap();
        files::write(
            &pending,
            key.to_pem().as_bytes(),
            &Attributes::mode(KEY_MODE),
        )
        .unwrap();
        let now = chrono::Utc::now();
        let published = [
            ("a rotation whose records aren't published", None),
            ("a rotation before its TTL", Some(now)),
            (
                "a rotation after its TTL",
                Some(now - chrono::TimeDelta::hours(1)),
            ),
        ];
        for (what, published_at) in published {
            let mut state = State::default();
            let rotation = PendingRotation {
                pending_key_path: pending.clone(),
                published_at,
                old_ttl: 300,
            };
            state.pending_rotations.insert("mail".to_owned(), rotation);
            state.save(&state_dir).unwrap();
            assert_dry(what, &ca, &dns, &rotates, directory).await;
        }
        fs::remove_file(&pending).unwrap();
        assert_dry("a rotation without its key", &ca, &dns, &rotates, directory).await;

        let cert_pem = fs::read_to_string(directory.join("mail.pem")).unwrap();
        for cert_pem in [cert_pem, "broken".to_owned()] {
            let key = Some(fs::read(directory.join("mail.key")).unwrap());
            Issued { cert_pem, key }.save(&state_dir, "mail").unwrap();
            assert_dry("a kept certificate", &ca, &dns, &keeps, directory).await;
        }
        Issued::remove(&state_dir, "mail");

        let mut state = State {
            tlsa_to_publish: ["mail".to_owned()].into(),
            inline_hooks_to_run: ["mail".to_owned(), "gone".to_owned()].into(),
            hooks_to_run: ["named".to_owned()].into(),
            ..State::default()
        };
        state.save(&state_dir).unwrap();
        assert_dry("steps to try again", &ca, &dns, &keeps, directory).await;
    }

    #[tokio::test]
    async fn keeps_a_key_that_doesnt_load() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.key");
        let plain = config(directory.path(), MAIL);
        let encrypted = config(
            directory.path(),
            &MAIL.replace("key_path", "key_credential"),
        );
        let mut state = State::default();
        let mut assert_kept = async |config: &Config, cause: &str| {
            let before = fs::read(&path).ok();
            let certificate = &config.certificates[0];
            let key = determine_key(config, certificate, &mut state, directory.path(), false);
            let Err(error) = key.await else {
                panic!("a key that doesn't load for {cause:?} was replaced");
            };
            let error = error.to_string();
            let start = format!("failed to load the private key from {}: ", path.display());
            assert!(
                error.starts_with(&start) && error.contains(cause),
                "the error names the file and {cause:?}: {error}"
            );
            assert_eq!(fs::read(&path).ok(), before, "the file is as it was");
        };

        for contents in ["", "-----BEGIN PRIVATE KEY-----\nMIGH", "not a key"] {
            fs::write(&path, contents).unwrap();
            assert_kept(&plain, "invalid ECDSA P-256 key").await;
        }
        assert_kept(&encrypted, "systemd-creds decrypt failed").await;
        // A directory can't be read, not even by root.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_kept(&plain, "directory").await;
        assert_kept(&encrypted, "directory").await;
    }

    #[tokio::test]
    async fn places_no_order_when_its_files_cant_be_written() {
        let encrypted = MAIL.replace("key_path", "key_credential");
        let cases = [
            (MAIL.replace("DIR/mail.key", "DIR/locked/mail.key"), "key"),
            (
                MAIL.replace("DIR/mail.pem", "DIR/locked/mail.pem"),
                "certificate",
            ),
            (encrypted, "encrypted key"),
        ];
        for (table, what) in cases {
            // Root writes to every directory.
            if table.contains("locked") && unsafe { libc::geteuid() } == 0 {
                continue;
            }
            let directory = tempfile::tempdir().unwrap();
            let directory = directory.path();
            let locked = directory.join("locked");
            fs::create_dir(&locked).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
            let ca = TestCa::default();
            let error = renew(&ca, &config(directory, &table), directory).await;
            let expected = "1 failed: the renewal of mail";
            assert_eq!(error.as_deref(), Some(expected), "{what}");
            assert_eq!(ca.requests(), 0, "the CA is asked before the {what} fails");
            assert_eq!(fs::read_dir(&locked).unwrap().count(), 0, "{what}");
            for file in ["mail.key", "mail.pem"] {
                assert!(!directory.join(file).exists(), "{what}: {file}");
            }
        }
    }

    /// The names of the files that are kept in the state directory of a test.
    fn kept(directory: &Path) -> Vec<String> {
        let Ok(files) = fs::read_dir(directory.join("state/issued")) else {
            return Vec::new();
        };
        let files = files.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut files: Vec<String> = files.collect();
        files.sort();
        files
    }

    #[tokio::test]
    async fn keeps_what_was_issued_until_it_can_be_put_in_place() {
        let failed = Some("1 failed: the renewal of mail");
        let rotates = format!("{MAIL}rotate_key = true\n");
        for (what, table, with_key) in [
            ("the first key", MAIL, true),
            ("the key that is there", MAIL, false),
            ("a rotated key", &rotates, true),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let directory = directory.path();
            let (key, cert) = (directory.join("mail.key"), directory.join("mail.pem"));
            let old = CertKeyPair::generate(&KeyType::EcdsaP256).unwrap().to_pem();
            let old = (what != "the first key").then_some(old);
            if let Some(old) = &old {
                fs::write(&key, old).unwrap();
            }
            let config = config(directory, table);
            let ca = TestCa::default();
            // A directory can't be replaced by a file.
            let path = cert.clone();
            ca.when_issuing(move || fs::create_dir(&path).unwrap());

            // The second run finds that it still can't be written.
            for run in 1..=2 {
                let error = renew(&ca, &config, directory).await;
                assert_eq!(error.as_deref(), failed, "{what}, run {run}");
                assert_eq!(ca.orders().len(), 1, "{what}: orders after run {run}");
                assert_eq!(fs::read_to_string(&key).ok(), old, "{what}, run {run}");
                let files: &[&str] = if with_key {
                    &["mail.key", "mail.pem"]
                } else {
                    &["mail.pem"]
                };
                assert_eq!(kept(directory), files, "{what}: kept after run {run}");
            }
            if with_key {
                let metadata = fs::metadata(directory.join("state/issued/mail.key")).unwrap();
                assert_eq!(metadata.permissions().mode() & 0o7777, KEY_MODE);
            }

            fs::remove_dir(&cert).unwrap();
            assert_eq!(renew(&ca, &config, directory).await, None, "{what}");
            assert_eq!(spki_of_key(&key), spki_of_cert(&cert), "{what}");
            assert_eq!(kept(directory), [""; 0], "{what}: kept once it is in place");
            assert_eq!(renew(&ca, &config, directory).await, None, "{what}");
            assert_eq!(ca.orders().len(), 1, "{what}: the kept one takes an order");
        }
    }

    #[tokio::test]
    async fn keeps_a_certificate_until_a_forced_renewal_has_another() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let config = config(directory, MAIL);
        let ca = TestCa::default();
        let cert = directory.join("mail.pem");
        let path = cert.clone();
        ca.when_issuing(move || fs::create_dir(&path).unwrap());
        let failed = Some("1 failed: the renewal of mail");
        assert_eq!(renew(&ca, &config, directory).await.as_deref(), failed);
        let files = || ["mail.pem", "mail.key"].map(|f| directory.join("state/issued").join(f));
        let first = files().map(|file| fs::read(file).unwrap());

        // Its path still can't be written, so nothing is ordered.
        let state = directory.join("state");
        let force = async || run_at(&|| ca.builder(), &config, &state, None, true, false).await;
        assert!(force().await.is_err());
        assert_eq!(ca.orders().len(), 1);
        let after = files().map(|file| fs::read(file).unwrap());
        assert_eq!(after, first, "the kept certificate is as it was");

        fs::remove_dir(&cert).unwrap();
        assert!(force().await.is_err());
        assert_eq!(ca.orders().len(), 2);
        let second = files().map(|file| fs::read(file).unwrap());
        assert_ne!(second[0], first[0], "the new one is kept in its place");

        fs::remove_dir(&cert).unwrap();
        ca.when_issuing(|| ());
        force().await.unwrap();
        assert_eq!(ca.orders().len(), 3);
        assert_eq!(kept(directory), [""; 0], "another is in place");
    }

    #[tokio::test]
    async fn removes_what_is_kept_for_a_certificate_that_is_gone() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let (state, issued) = (directory.join("state"), directory.join("state/issued"));
        let config = config(directory, MAIL);
        let ca = TestCa::default();
        issue(&ca, &config, directory).await;
        fs::create_dir_all(issued.join("sub.key")).unwrap();
        for file in [
            "gone.pem",
            "gone.key",
            "gone.txt",
            "mail.key",
            "sub.key/gone.key",
        ] {
            fs::write(issued.join(file), "").unwrap();
        }
        std::os::unix::fs::symlink("gone.txt", issued.join("link.pem")).unwrap();
        fs::create_dir_all(state.join("pending")).unwrap();
        fs::write(state.join("pending/gone.key"), "").unwrap();

        let run = async |name, dry_run| {
            run_at(&|| ca.builder(), &config, &state, name, false, dry_run)
                .await
                .unwrap();
            kept(directory)
        };
        let others = ["gone.txt", "link.pem", "mail.key", "sub.key"];
        let mut all = others.to_vec();
        all.extend(["gone.key", "gone.pem"]);
        all.sort();
        assert_eq!(run(None, true).await, all, "after a dry run");
        assert_eq!(
            run(Some("mail"), false).await,
            all,
            "after a run with a name"
        );
        assert_eq!(run(None, false).await, others);
        assert!(issued.join("sub.key/gone.key").exists());
        assert!(state.join("pending/gone.key").exists());
    }

    #[tokio::test]
    async fn orders_another_when_the_kept_certificate_cant_be_used() {
        let new_key = || CertKeyPair::generate(&KeyType::EcdsaP256).unwrap();
        let issued = |domain: &str, days: u64, key: &CertKeyPair| {
            let pair = rcgen::KeyPair::from_pem(&key.to_pem()).unwrap();
            crate::test_ca::issue_for(&[domain.to_owned()], &pair, days)
        };
        let (own, other) = (new_key(), new_key());
        let right = issued("mail.example.com", 90, &own);
        let (own_key, other_key) = (Some(&own), Some(&other));
        // The certificate, the key that is kept with it and the one in place.
        let cases = [
            (
                "expiring",
                issued("mail.example.com", 20, &own),
                own_key,
                None,
            ),
            (
                "for others",
                issued("imap.example.com", 90, &own),
                own_key,
                None,
            ),
            ("with another key", right.clone(), other_key, None),
            ("without its key", right.clone(), None, None),
            ("not for the key in place", right.clone(), None, other_key),
            (
                "passing over a key in place",
                right.clone(),
                own_key,
                other_key,
            ),
            ("broken", "-----BEGIN".to_owned(), own_key, None),
            ("passed over by force", right.clone(), own_key, None),
        ];
        for (what, cert_pem, key, in_place) in cases {
            let directory = tempfile::tempdir().unwrap();
            let directory = directory.path();
            let key_path = directory.join("mail.key");
            if let Some(key) = in_place {
                fs::write(&key_path, key.to_pem()).unwrap();
            }
            let key = key.map(|key| key.to_pem().into_bytes());
            let state = directory.join("state");
            Issued { cert_pem, key }.save(&state, "mail").unwrap();
            let config = config(directory, MAIL);
            let ca = TestCa::default();
            if what == "passed over by force" {
                issue(&ca, &config, directory).await;
            } else {
                assert_eq!(renew(&ca, &config, directory).await, None, "{what}");
            }
            assert_eq!(ca.orders().len(), 1, "{what}: orders");
            assert_eq!(kept(directory), [""; 0], "{what}: kept files");
            let cert = spki_of_cert(&directory.join("mail.pem"));
            assert_eq!(spki_of_key(&key_path), cert, "{what}");
            if let Some(key) = in_place {
                assert_eq!(key.spki_der().unwrap(), cert, "{what}: the key is replaced");
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let (cert_pem, key) = (right, None);
        let state = directory.join("state");
        Issued { cert_pem, key }.save(&state, "mail").unwrap();
        fs::write(directory.join("mail.key"), "not a key").unwrap();
        let ca = TestCa::default();
        let error = renew(&ca, &config(directory, MAIL), directory).await;
        assert_eq!(error.as_deref(), Some("1 failed: the renewal of mail"));
        assert_eq!(ca.requests(), 0);
        assert_eq!(kept(directory), ["mail.pem"], "its key may load again");
    }

    #[tokio::test]
    async fn renews_a_certificate_whose_key_is_another() {
        let rotates = format!("{MAIL}rotate_key = true\n");
        for table in [MAIL, &rotates] {
            let directory = tempfile::tempdir().unwrap();
            let directory = directory.path();
            let config = config(directory, table);
            let (key, cert) = (directory.join("mail.key"), directory.join("mail.pem"));
            let ca = TestCa::default();
            issue(&ca, &config, directory).await;

            let other = CertKeyPair::generate(&KeyType::EcdsaP256).unwrap().to_pem();
            fs::write(&key, &other).unwrap();
            for run in ["the key is another", "it is mended"] {
                assert_eq!(renew(&ca, &config, directory).await, None, "{run}");
                assert_eq!(ca.orders().len(), 2, "{run}");
                assert_eq!(spki_of_key(&key), spki_of_cert(&cert), "{run}");
            }
            let kept = fs::read_to_string(&key).unwrap() == other;
            assert_eq!(kept, table == MAIL, "the key that is there is used again");
        }
    }

    #[tokio::test]
    async fn orders_once_for_certificates_that_share_a_key_file() {
        let rotates = "rotate_key = true\n";
        for (one, two) in [
            (rotates, rotates),
            (rotates, ""),
            ("", rotates),
            ("", "key_type = \"ecdsa-p384\"\n"),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let directory = directory.path();
            let tables = [("one", one), ("two", two)].map(|(name, settings)| {
                let table = certificate_table(name, settings);
                table.replace(&format!("{name}.key"), "shared.key")
            });
            let config = config(directory, &tables.concat());
            let ca = TestCa::default();
            for run in 1..=5 {
                assert_eq!(renew(&ca, &config, directory).await, None);
                let orders = ca.orders().len();
                assert_eq!(orders, 2, "{one:?} and {two:?}: orders after run {run}");
            }
        }
    }

    #[tokio::test]
    async fn orders_nothing_for_a_key_that_doesnt_load() {
        let directory = tempfile::tempdir().unwrap();
        let directory = directory.path();
        let key = directory.join("mail.key");
        let ca = TestCa::default();
        issue(&ca, &config(directory, MAIL), directory).await;
        let encrypted = MAIL.replace("key_path", "key_credential");
        // `systemd-creds` fails in the tests.
        for table in [&encrypted, MAIL] {
            if table == MAIL {
                fs::write(&key, "not a key").unwrap();
            }
            let config = config(directory, table);
            assert_eq!(renew(&ca, &config, directory).await, None, "{table}");
        }
        fs::remove_file(&key).unwrap();
        let config = config(directory, MAIL);
        assert_eq!(renew(&ca, &config, directory).await, None, "without a key");
        assert!(!key.exists());
        assert_eq!(ca.orders().len(), 1);
    }

    #[tokio::test]
    async fn keeps_a_rotation_until_its_key_and_certificate_are_written() {
        let directory = tempfile::tempdir().unwrap();
        let state_dir = directory.path().join("state");
        let pending = state_dir.join("pending/mail.key");
        let config = config(directory.path(), MAIL);
        let cert_path = &config.certificates[0].cert_path;
        let new = CertKeyPair::generate(&KeyType::EcdsaP256).unwrap();
        files::write(
            &pending,
            new.to_pem().as_bytes(),
            &Attributes::mode(KEY_MODE),
        )
        .unwrap();
        let mut state = State::default();
        let rotation = PendingRotation {
            pending_key_path: pending.clone(),
            published_at: Some(chrono::Utc::now()),
            old_ttl: 0,
        };
        state.pending_rotations.insert("mail".to_owned(), rotation);
        state.save(&state_dir).unwrap();
        let ca = TestCa::default();

        // A directory can't be replaced by a file.
        let path = cert_path.clone();
        ca.when_issuing(move || fs::create_dir(&path).unwrap());
        let _ = run_at(
            &|| ca.builder(),
            &config,
            &state_dir,
            Some("mail"),
            true,
            false,
        )
        .await;
        assert_eq!(ca.orders().len(), 1);
        let state = State::load(&state_dir).unwrap();
        assert!(state.pending_rotations.contains_key("mail"));
        assert_eq!(fs::read_to_string(&pending).unwrap(), new.to_pem());

        fs::remove_dir(cert_path).unwrap();
        ca.when_issuing(|| ());
        issue(&ca, &config, directory.path()).await;
        assert_eq!(spki_of_cert(cert_path), new.spki_der().unwrap());
        let state = State::load(&state_dir).unwrap();
        assert!(state.pending_rotations.is_empty());
        assert!(!pending.exists());
    }

    #[tokio::test]
    async fn starts_a_rotation_over_when_its_key_doesnt_load() {
        let dir = TestDir::new("broken-key");
        let config = dir.config("ecdsa-p256", 0);
        let pending = dir.0.join("pending/mail.key");
        assert!(dir.determine_key(&config).await.is_err());
        for contents in [Some("not a key"), None] {
            dir.set_published();
            match contents {
                Some(contents) => fs::write(&pending, contents).unwrap(),
                None => fs::remove_file(&pending).unwrap(),
            }
            assert!(dir.determine_key(&config).await.is_err());
            CertKeyPair::from_pem_or_der(&dir.pending_key(), &KeyType::EcdsaP256).unwrap();
            let state = State::load(&dir.0).unwrap();
            assert_eq!(state.pending_rotations["mail"].published_at, None);
        }
    }
}
