use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier,
    NewAccount, NewOrder, Order, OrderStatus,
};

use crate::certs::canonical;
use crate::config::AcmeConfig;
use crate::credentials;
use crate::error::{Error, Result};
use crate::files::{Attributes, Existing};
use crate::permissions::KEY_MODE;

/// How a client gets its connection to the CA: `&Account::builder`, over
/// HTTPS.
pub type Builder<'a> =
    &'a (dyn Fn() -> std::result::Result<AccountBuilder, instant_acme::Error> + Sync);

pub struct AcmeClient {
    account: Account,
}

/// Generic challenge information for any challenge type.
pub struct ChallengeInfo {
    /// The identifier being validated (domain name or IP address).
    pub identifier: String,
    /// The challenge token.
    pub token: String,
    /// The full key authorization string.
    pub key_authorization: String,
    /// The DNS TXT record value (base64url(sha256(key_auth))). Only meaningful for DNS-01.
    pub dns_value: String,
}

/// The file of the account.
pub fn account_path(config: &AcmeConfig) -> &Path {
    let credential = config.account_key_credential.as_deref();
    let path = credential.or(config.account_key_path.as_deref());
    path.unwrap_or(Path::new(""))
}

/// What the errors of loading the account call it.
const WHAT: &str = "ACME account";

/// Reads the file of the account.
async fn load_credentials(config: &AcmeConfig) -> Result<AccountCredentials> {
    let data = credentials::load_secret(
        WHAT,
        config.account_key_credential.as_deref(),
        config.account_key_path.as_deref(),
    )
    .await?;
    serde_json::from_slice(&data)
        .map_err(|e| credentials::load_error(WHAT, account_path(config), e))
}

/// The URL that the CA knows the account by. Reads its file and asks the CA
/// nothing.
pub async fn account_id(config: &AcmeConfig) -> Result<String> {
    let credentials = load_credentials(config).await?;
    let credentials = serde_json::to_value(&credentials)
        .map_err(|e| credentials::load_error(WHAT, account_path(config), e))?;
    Ok(credentials["id"].as_str().unwrap_or_default().to_owned())
}

/// The index of the domain that an authorization is for. `identifier` is its
/// name, with `*.` before that of a wildcard.
fn domain_index(identifier: &str, domains: &[(&str, ChallengeType)]) -> Result<usize> {
    let identifier = canonical(identifier);
    let mut domains = domains.iter().map(|(domain, _)| canonical(domain));
    domains
        .position(|domain| domain == identifier)
        .ok_or_else(|| {
            Error::Acme(instant_acme::Error::Other(
                format!("the CA asks to validate {identifier}, which isn't among the domains")
                    .into(),
            ))
        })
}

impl AcmeClient {
    /// Load existing account or create a new one if credentials don't exist.
    /// Credentials that exist and don't load are an error, and stay as they are.
    pub async fn new(config: &AcmeConfig, builder: Builder<'_>) -> Result<Self> {
        match Self::load(config, builder).await {
            Err(Error::CredentialNotFound { .. }) => {
                Self::create_with(config, builder, Existing::Refuse).await
            }
            loaded => loaded,
        }
    }

    /// Whether there is an account that [`AcmeClient::new`] would load rather
    /// than register one. Reads its file and asks the CA nothing. An account
    /// that can't be read is an error.
    pub async fn has_account(config: &AcmeConfig) -> Result<bool> {
        match load_credentials(config).await {
            Ok(_) => Ok(true),
            Err(Error::CredentialNotFound { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Load an existing account from credentials. Errors if no credentials exist.
    pub async fn load(config: &AcmeConfig, builder: Builder<'_>) -> Result<Self> {
        let creds = load_credentials(config).await?;
        let path = account_path(config);
        let account = builder()?
            .from_credentials(creds)
            .await
            .map_err(|e| credentials::load_error(WHAT, path, Error::Acme(e)))?;
        tracing::info!(id = %account.id(), "loaded existing ACME account");
        Ok(Self { account })
    }

    /// Create a new ACME account and save credentials, over those that exist.
    pub async fn create(config: &AcmeConfig, builder: Builder<'_>) -> Result<Self> {
        Self::create_with(config, builder, Existing::Replace).await
    }

    async fn create_with(
        config: &AcmeConfig,
        builder: Builder<'_>,
        existing: Existing,
    ) -> Result<Self> {
        tracing::info!(directory = %config.directory_url, "creating new ACME account");
        let (account, creds) = builder()?
            .create(
                &NewAccount {
                    contact: &config
                        .contact
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>(),
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                config.directory_url.clone(),
                None,
            )
            .await?;

        tracing::info!(id = %account.id(), "created new ACME account");

        let creds_json = serde_json::to_vec(&creds)
            .map_err(|e| Error::Config(format!("failed to serialize credentials: {e}")))?;

        let write_error = |e: Error| {
            let path = account_path(config).display();
            Error::Config(format!("failed to write the ACME account to {path}: {e}"))
        };
        credentials::stage_secret(
            &creds_json,
            config.account_key_credential.as_deref(),
            config.account_key_path.as_deref(),
            &Attributes::mode(KEY_MODE),
        )
        .await
        .map_err(write_error)?
        .commit(existing)
        .map_err(|e| write_error(e.into()))?
        .sync();
        if let Some(cred_path) = &config.account_key_credential {
            tracing::info!(path = %cred_path.display(), "saved account credentials (encrypted)");
        } else if let Some(file_path) = &config.account_key_path {
            tracing::info!(path = %file_path.display(), "saved account credentials");
        }

        Ok(Self { account })
    }

    /// Create a new ACME order for the given domains/IPs.
    pub async fn create_order(&self, domains: &[String], profile: Option<&str>) -> Result<Order> {
        let identifiers: Vec<Identifier> = domains
            .iter()
            .map(|d| {
                if let Ok(ip) = d.parse::<IpAddr>() {
                    Identifier::Ip(ip)
                } else {
                    Identifier::Dns(d.clone())
                }
            })
            .collect();

        let mut new_order = NewOrder::new(&identifiers);
        if let Some(profile) = profile {
            new_order = new_order.profile(profile);
        }

        let order = self.account.new_order(&new_order).await?;

        Ok(order)
    }

    /// Collect info on the challenges of an order that are to be answered, each
    /// with the index in `desired_types` of the domain that it validates. A
    /// domain whose authorization is valid already has none, and neither has an
    /// order that is ready. An authorization that can't become valid any more
    /// is an error.
    ///
    /// `desired_types` has the domains of the order, each with the challenge
    /// type to use for it. The CA lists the authorizations in any order.
    pub async fn collect_challenges(
        order: &mut Order,
        desired_types: &[(&str, ChallengeType)],
    ) -> Result<Vec<(usize, ChallengeInfo)>> {
        let mut challenges = Vec::new();
        if order.state().status == OrderStatus::Ready {
            return Ok(challenges);
        }

        let mut auths = order.authorizations();
        while let Some(auth_result) = auths.next().await {
            let mut auth = auth_result?;
            let identifier = auth.identifier().to_string();
            let index = domain_index(&identifier, desired_types)?;
            let desired = desired_types[index].1.clone();

            match auth.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => {
                    tracing::debug!(%identifier, "the CA has a valid authorization, no challenge to answer");
                    continue;
                }
                status => {
                    let status = format!("{status:?}").to_lowercase();
                    return Err(Error::Acme(instant_acme::Error::Other(
                        format!("the authorization for {identifier} is {status}").into(),
                    )));
                }
            }

            let challenge = auth.challenge(desired.clone()).ok_or_else(|| {
                Error::Acme(instant_acme::Error::Other(
                    format!("no {desired:?} challenge for {identifier}").into(),
                ))
            })?;

            let key_auth = challenge.key_authorization();
            let token = challenge.token.clone();
            let dns_value = key_auth.dns_value();
            let key_authorization = key_auth.as_str().to_string();

            let challenge = ChallengeInfo {
                identifier,
                token,
                key_authorization,
                dns_value,
            };
            challenges.push((index, challenge));
        }

        Ok(challenges)
    }

    /// Set the challenges that `collect_challenges` returned as ready.
    pub async fn set_challenges_ready(
        order: &mut Order,
        desired_types: &[(&str, ChallengeType)],
    ) -> Result<()> {
        let mut auths = order.authorizations();
        while let Some(auth_result) = auths.next().await {
            let mut auth = auth_result?;
            if auth.status != AuthorizationStatus::Pending {
                continue;
            }
            let index = domain_index(&auth.identifier().to_string(), desired_types)?;
            let desired = desired_types[index].1.clone();

            if let Some(mut ch) = auth.challenge(desired) {
                ch.set_ready().await?;
            }
        }
        Ok(())
    }

    pub async fn finalize_order(order: &mut Order, csr_der: &[u8]) -> Result<()> {
        let mut retries = 20;
        loop {
            let state = order.refresh().await?;
            match state.status {
                OrderStatus::Ready => break,
                OrderStatus::Pending => {
                    if retries == 0 {
                        return Err(Error::Acme(instant_acme::Error::Other(
                            "order still pending after max retries".into(),
                        )));
                    }
                    retries -= 1;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                OrderStatus::Invalid => {
                    return Err(Error::Acme(instant_acme::Error::Other(
                        "order became invalid".into(),
                    )));
                }
                OrderStatus::Processing | OrderStatus::Valid => break,
            }
        }

        order.finalize_csr(csr_der).await?;
        Ok(())
    }

    pub async fn download_certificate(order: &mut Order) -> Result<String> {
        let mut retries = 20;
        loop {
            let state = order.refresh().await?;
            match state.status {
                OrderStatus::Valid => {
                    let cert = order.certificate().await?.ok_or_else(|| {
                        Error::Acme(instant_acme::Error::Other(
                            "order valid but no certificate available".into(),
                        ))
                    })?;
                    return Ok(cert);
                }
                OrderStatus::Processing => {
                    if retries == 0 {
                        return Err(Error::Acme(instant_acme::Error::Other(
                            "certificate still processing after max retries".into(),
                        )));
                    }
                    retries -= 1;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                status => {
                    return Err(Error::Acme(instant_acme::Error::Other(
                        format!("unexpected order status: {status:?}").into(),
                    )));
                }
            }
        }
    }

    pub fn account(&self) -> &Account {
        &self.account
    }

    pub async fn deactivate(self) -> Result<()> {
        self.account.deactivate().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::test_ca::TestCa;

    fn config(settings: &str) -> AcmeConfig {
        toml::from_str(&format!(
            "directory_url = \"{}\"\n\
             contact = [\"mailto:admin@example.com\"]\n\
             {settings}",
            TestCa::directory_url()
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn registers_an_account_only_when_it_has_none() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("new/account.key");
        let config = config(&format!("account_key_path = {path:?}"));
        let ca = TestCa::default();

        let first = AcmeClient::new(&config, &|| ca.builder()).await.unwrap();
        let written = fs::read(&path).unwrap();
        let second = AcmeClient::new(&config, &|| ca.builder()).await.unwrap();
        assert_eq!(first.account().id(), second.account().id());
        assert_eq!(ca.accounts(), 1);
        assert_eq!(fs::read(&path).unwrap(), written);
    }

    #[tokio::test]
    async fn refuses_an_authorization_for_no_domain_of_the_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.key");
        let config = config(&format!("account_key_path = {path:?}"));
        let ca = TestCa::default();
        let client = AcmeClient::new(&config, &|| ca.builder()).await.unwrap();
        let names = ["example.com", "*.example.com"].map(str::to_owned);
        let mut order = client.create_order(&names, None).await.unwrap();

        let known = [("example.com", ChallengeType::Dns01)];
        let result = AcmeClient::collect_challenges(&mut order, &known).await;
        let error = result.err().expect("a wildcard is taken for its base");
        assert_eq!(
            error.to_string(),
            "ACME error: the CA asks to validate *.example.com, \
             which isn't among the domains"
        );
    }

    /// Fails unless the account of `config` doesn't load, for a reason that
    /// has `cause` in it, and its file at `path` stays as it is.
    async fn assert_kept(ca: &TestCa, config: &AcmeConfig, path: &Path, cause: &str) {
        let before = fs::read(path).ok();
        let registered = ca.accounts();
        let Err(error) = AcmeClient::new(config, &|| ca.builder()).await else {
            panic!("an account that doesn't load for {cause:?} was replaced");
        };
        let error = error.to_string();
        let start = format!("failed to load the ACME account from {}: ", path.display());
        assert!(
            error.starts_with(&start) && error.contains(cause),
            "the error names the file and {cause:?}: {error}"
        );
        assert_eq!(fs::read(path).ok(), before, "the file is as it was");
        assert_eq!(ca.accounts(), registered, "no account is registered");
    }

    #[tokio::test]
    async fn keeps_an_account_that_doesnt_load() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.key");
        let plain = config(&format!("account_key_path = {path:?}"));
        let encrypted = config(&format!("account_key_credential = {path:?}"));
        let ca = TestCa::default();

        for contents in ["", "{", "{}"] {
            fs::write(&path, contents).unwrap();
            assert_kept(&ca, &plain, &path, "line 1").await;
        }
        fs::remove_file(&path).unwrap();
        AcmeClient::new(&plain, &|| ca.builder()).await.unwrap();
        // The next request, which a new account would send, gets its answer.
        ca.go_down_for(1);
        assert_kept(&ca, &plain, &path, "the network is down").await;
        assert_kept(&ca, &encrypted, &path, "systemd-creds decrypt failed").await;

        let Err(error) = AcmeClient::create_with(&plain, &|| ca.builder(), Existing::Refuse).await
        else {
            panic!("an account that appeared meanwhile was replaced");
        };
        let expected = format!("failed to write the ACME account to {}: ", path.display());
        assert!(error.to_string().contains(&expected), "{error}");

        // A directory can't be read, not even by root.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_kept(&ca, &plain, &path, "directory").await;
        assert_kept(&ca, &encrypted, &path, "directory").await;
    }
}
