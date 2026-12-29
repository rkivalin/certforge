use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use hyper::Uri;
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationHandle, AuthorizationStatus,
    Authorizations, ChallengeType, Identifier, Key, NewAccount, NewOrder, Order, OrderStatus,
    Problem,
};
use tokio::time;

use crate::certs::canonical;
use crate::config::AcmeConfig;
use crate::credentials;
use crate::error::{Error, Result, with_causes};
use crate::files::{Attributes, Existing};
use crate::permissions::KEY_MODE;

/// How a client gets its connection to the CA: `&Account::builder`, over
/// HTTPS.
pub type Builder<'a> =
    &'a (dyn Fn() -> std::result::Result<AccountBuilder, instant_acme::Error> + Sync);

/// How long the CA has for its answer to a request, together with those that
/// instant-acme makes for it, such as the one for a nonce.
const ANSWER_LIMIT: Duration = Duration::from_secs(60);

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

/// Checks what instant-acme needs of the file of an account before its first
/// request, with the errors that it has for it.
fn check(credentials: &AccountCredentials) -> std::result::Result<(), instant_acme::Error> {
    Key::from_pkcs8_der(credentials.private_key().clone_key())?;
    let fields = serde_json::to_value(credentials)?;
    match fields["directory"].as_str() {
        Some(url) => {
            url.parse::<Uri>()?;
        }
        None if fields["urls"].is_null() => return Err("no server URLs found".into()),
        None => {}
    }
    Ok(())
}

/// Reads the file of the account. One that instant-acme can't use is an error.
async fn load_credentials(config: &AcmeConfig) -> Result<AccountCredentials> {
    let data = credentials::load_secret(
        WHAT,
        config.account_key_credential.as_deref(),
        config.account_key_path.as_deref(),
    )
    .await?;
    let path = account_path(config);
    let credentials =
        serde_json::from_slice(&data).map_err(|e| credentials::load_error(WHAT, path, e))?;
    check(&credentials).map_err(|e| credentials::load_error(WHAT, path, Error::Acme(e)))?;
    Ok(credentials)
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

/// The name that ACME has for a type of challenge.
fn type_name(challenge_type: &ChallengeType) -> &str {
    match challenge_type {
        ChallengeType::Dns01 => "dns-01",
        ChallengeType::Http01 => "http-01",
        ChallengeType::TlsAlpn01 => "tls-alpn-01",
        ChallengeType::DeviceAttest01 => "device-attest-01",
        ChallengeType::Unknown(name) => name,
        _ => "unknown",
    }
}

/// The error of a request that got no answer. `what` says which one, as in
/// "the request for a new order".
fn unanswered(what: &str) -> instant_acme::Error {
    let message = format!("the CA didn't answer the request {what} within {ANSWER_LIMIT:?}");
    instant_acme::Error::Other(message.into())
}

/// Waits [`ANSWER_LIMIT`] at most for the answer to a request, which `what`
/// names as [`unanswered`] does.
async fn answered<T>(
    what: &str,
    answer: impl Future<Output = std::result::Result<T, instant_acme::Error>>,
) -> std::result::Result<T, instant_acme::Error> {
    let answer = time::timeout(ANSWER_LIMIT, answer).await;
    answer.unwrap_or_else(|_| Err(unanswered(what)))
}

/// The next authorization of an order, for which the CA has [`ANSWER_LIMIT`].
async fn next_authorization<'a>(
    auths: &'a mut Authorizations<'_>,
) -> Option<std::result::Result<AuthorizationHandle<'a>, instant_acme::Error>> {
    let next = time::timeout(ANSWER_LIMIT, auths.next()).await;
    next.unwrap_or_else(|_| Some(Err(unanswered("for an authorization"))))
}

/// What a CA says in a problem that isn't the answer to a request: its words,
/// then the type, then the subproblems. What is empty counts as absent.
fn reason(problem: &Problem) -> String {
    let detail = problem.detail.as_deref().filter(|text| !text.is_empty());
    let kind = problem.r#type.as_deref().filter(|text| !text.is_empty());
    let reason = match (detail, kind) {
        (Some(detail), Some(kind)) => format!("{detail} ({kind})"),
        (Some(only), None) | (None, Some(only)) => only.to_owned(),
        (None, None) => "no reason given".to_owned(),
    };

    let subproblems = problem.subproblems.iter().cloned().map(|mut subproblem| {
        subproblem.detail.take_if(|text| text.is_empty());
        subproblem.r#type.take_if(|text| text.is_empty());
        let text = subproblem.to_string();
        // instant-acme starts one that names no identifier with the colon.
        text.strip_prefix(": ").unwrap_or(&text).trim().to_owned()
    });
    let subproblems: Vec<String> = subproblems.filter(|text| !text.is_empty()).collect();
    if subproblems.is_empty() {
        reason
    } else {
        format!("{reason}: {}", subproblems.join(", "))
    }
}

/// The error of what the CA refused, such as a challenge, with the reason.
fn refusal(refused: &str) -> Error {
    let message = format!("the CA refused {refused}");
    Error::Acme(instant_acme::Error::Other(message.into()))
}

/// The error of an order that became invalid, with the reason of each
/// challenge that failed, and then the order's own unless it repeats one of
/// them. The order has to be fresh from the CA: it keeps the authorizations
/// that were read since it was last refreshed. One that can't be read is
/// logged and left out.
async fn invalid_order(order: &mut Order) -> Error {
    let mut own = order.state().error.as_ref().map(reason);
    let mut refused = Vec::new();
    let mut auths = order.authorizations();
    while let Some(auth) = next_authorization(&mut auths).await {
        let auth = match auth {
            Ok(auth) => auth,
            Err(e) => {
                tracing::warn!(error = %with_causes(&e), "failed to read an authorization of the invalid order");
                continue;
            }
        };
        if auth.status != AuthorizationStatus::Invalid {
            continue;
        }
        let identifier = auth.identifier();
        let failed: Vec<String> = auth
            .challenges
            .iter()
            .filter_map(|challenge| {
                let reason = reason(challenge.error.as_ref()?);
                // Pebble gives the error of a challenge as that of the order too.
                own.take_if(|own| *own == reason);
                let name = type_name(&challenge.r#type);
                Some(format!("the {name} challenge for {identifier}: {reason}"))
            })
            .collect();
        if failed.is_empty() {
            refused.push(format!("the challenge for {identifier}: no reason given"));
        }
        refused.extend(failed);
    }
    refused.extend(own.map(|reason| format!("the order: {reason}")));

    if refused.is_empty() {
        Error::Acme(instant_acme::Error::Other("order became invalid".into()))
    } else {
        refusal(&refused.join("; "))
    }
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
    /// whose file can't be used is an error.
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
        let account = answered("for its directory", builder()?.from_credentials(creds))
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
        let contact: Vec<&str> = config.contact.iter().map(|s| s.as_str()).collect();
        let new_account = NewAccount {
            contact: &contact,
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let creation = builder()?.create(&new_account, config.directory_url.clone(), None);
        let (account, creds) = answered("for a new account", creation).await?;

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

        let order = answered("for a new order", self.account.new_order(&new_order)).await?;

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
        while let Some(auth_result) = next_authorization(&mut auths).await {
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
                let name = type_name(&desired);
                Error::Acme(instant_acme::Error::Other(
                    format!("no {name} challenge for {identifier}").into(),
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

    /// Set the challenges that `collect_challenges` returned as ready. One that
    /// the CA refuses in its answer is an error that names it.
    pub async fn set_challenges_ready(
        order: &mut Order,
        desired_types: &[(&str, ChallengeType)],
    ) -> Result<()> {
        let mut auths = order.authorizations();
        while let Some(auth_result) = next_authorization(&mut auths).await {
            let mut auth = auth_result?;
            if auth.status != AuthorizationStatus::Pending {
                continue;
            }
            let index = domain_index(&auth.identifier().to_string(), desired_types)?;
            let desired = desired_types[index].1.clone();

            if let Some(mut ch) = auth.challenge(desired) {
                let name = type_name(&ch.r#type);
                let challenge = format!("the {name} challenge for {}", ch.identifier());
                let what = format!("to check {challenge}");
                answered(&what, ch.set_ready()).await.map_err(|e| match e {
                    instant_acme::Error::Api(problem) => {
                        refusal(&format!("{challenge}: {}", reason(&problem)))
                    }
                    e => Error::Acme(e),
                })?;
            }
        }
        Ok(())
    }

    pub async fn finalize_order(order: &mut Order, csr_der: &[u8]) -> Result<()> {
        let mut retries = 20;
        loop {
            let state = answered("for the state of the order", order.refresh()).await?;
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
                OrderStatus::Invalid => return Err(invalid_order(order).await),
                OrderStatus::Processing | OrderStatus::Valid => break,
            }
        }

        answered("to finalize the order", order.finalize_csr(csr_der)).await?;
        Ok(())
    }

    pub async fn download_certificate(order: &mut Order) -> Result<String> {
        let mut retries = 20;
        loop {
            let state = answered("for the state of the order", order.refresh()).await?;
            match state.status {
                OrderStatus::Valid => {
                    let cert = answered("for the certificate", order.certificate())
                        .await?
                        .ok_or_else(|| {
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
                OrderStatus::Invalid => return Err(invalid_order(order).await),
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
        answered("to deactivate the account", self.account.deactivate()).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::fs;
    use std::sync::Arc;

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rustls::ServerConfig;
    use rustls::crypto::aws_lc_rs;
    use rustls_pki_types::PrivatePkcs8KeyDer;
    use serde_json::json;
    use tokio::net::TcpListener;
    use tokio::runtime::Builder;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::logging::tests::logged;
    use crate::solver::tls_alpn01::tests::free_address;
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

    /// Has the port of `listener` answer with TLS, and a certificate for
    /// `127.0.0.1` that no authority signs.
    async fn serve_self_signed(listener: TcpListener) {
        let names = vec!["127.0.0.1".to_owned()];
        let certified = rcgen::generate_simple_self_signed(names).unwrap();
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let provider = Arc::new(aws_lc_rs::default_provider());
        let server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key.into())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(stream).await;
        }
    }

    #[tokio::test]
    async fn says_why_the_connection_to_the_ca_fails() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root.pem");
        let mut authority = rcgen::CertificateParams::default();
        authority.distinguished_name = rcgen::DistinguishedName::new();
        let authority = authority.self_signed(&rcgen::KeyPair::generate().unwrap());
        fs::write(&root, authority.unwrap().pem()).unwrap();
        let builder = || Account::builder_with_root(&root);

        let refusing = free_address(3);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let untrusted = listener.local_addr().unwrap();
        tokio::spawn(serve_self_signed(listener));

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key = URL_SAFE_NO_PAD.encode(key.serialize_der());
        for (address, cause) in [
            (
                refusing,
                "tcp connect error: Connection refused (os error 111)",
            ),
            (untrusted, "invalid peer certificate: UnknownIssuer"),
        ] {
            let url = format!("https://{address}/dir");
            let path = directory.path().join(format!("{}.key", address.port()));
            let mut config = config(&format!("account_key_path = {path:?}"));
            config.directory_url = url.clone();
            let expected = format!("ACME error: client error (Connect): {cause}");

            let registered = AcmeClient::new(&config, &builder).await.err().unwrap();
            assert_eq!(registered.to_string(), expected, "without an account");
            assert!(
                registered.source().is_none(),
                "the end of a run prints the causes again"
            );

            let account = json!({ "id": "1", "key_pkcs8": key, "directory": url });
            fs::write(&path, account.to_string()).unwrap();
            let loaded = AcmeClient::new(&config, &builder).await.err().unwrap();
            let path = path.display();
            assert_eq!(
                loaded.to_string(),
                format!("failed to load the ACME account from {path}: {expected}")
            );
        }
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

    #[tokio::test]
    async fn names_the_type_of_a_challenge_that_the_ca_doesnt_offer() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.key");
        let config = config(&format!("account_key_path = {path:?}"));
        let ca = TestCa::default();
        let client = AcmeClient::new(&config, &|| ca.builder()).await.unwrap();
        let names = ["*.example.com".to_owned()];
        for (challenge_type, name) in [
            (ChallengeType::Http01, "http-01"),
            (ChallengeType::TlsAlpn01, "tls-alpn-01"),
        ] {
            let mut order = client.create_order(&names, None).await.unwrap();
            let types = [("*.example.com", challenge_type)];
            let result = AcmeClient::collect_challenges(&mut order, &types).await;
            let error = result.err().expect("a wildcard has a challenge but DNS-01");
            assert_eq!(
                error.to_string(),
                format!("ACME error: no {name} challenge for *.example.com")
            );
        }
    }

    #[tokio::test]
    async fn names_a_challenge_that_the_ca_refuses_at_once() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.key");
        let config = config(&format!("account_key_path = {path:?}"));
        let ca = TestCa::default();
        ca.answer_with_the_result();
        issue(&ca, &config).await.unwrap();

        let kind = "urn:ietf:params:acme:error:connection";
        let problem = json!({ "type": kind, "detail": "Connection refused" });
        ca.fail("mail.example.com", problem);
        let error = issue(&ca, &config).await;
        assert_eq!(
            error.expect_err("the challenge failed").to_string(),
            "ACME error: the CA refused the http-01 challenge for mail.example.com: \
             Connection refused (urn:ietf:params:acme:error:connection)"
        );
    }

    /// Has a new certificate for `mail.example.com` issued at `ca`, by the
    /// account of `config`.
    async fn issue(ca: &TestCa, config: &AcmeConfig) -> Result<String> {
        let client = AcmeClient::new(config, &|| ca.builder()).await?;
        let types = [("mail.example.com", ChallengeType::Http01)];
        let names = types.each_ref().map(|(name, _)| (*name).to_owned());
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(names.to_vec()).unwrap();
        let csr = params.serialize_request(&key).unwrap();

        let mut order = client.create_order(&names, None).await?;
        AcmeClient::collect_challenges(&mut order, &types).await?;
        AcmeClient::set_challenges_ready(&mut order, &types).await?;
        AcmeClient::finalize_order(&mut order, csr.der()).await?;
        AcmeClient::download_certificate(&mut order).await
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_on_a_ca_that_never_answers() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.key");
        let config = config(&format!("account_key_path = {path:?}"));
        let ca = TestCa::default();
        // The limit of the test itself, which the clock reaches at once when
        // nothing else is left to wait for.
        let limit = Duration::from_secs(24 * 60 * 60);

        let steps = [
            ("new-account", "for a new account"),
            ("new-order", "for a new order"),
            ("authorization", "for an authorization"),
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
            let start = time::Instant::now();
            let error = time::timeout(limit, issue(&ca, &config))
                .await
                .unwrap_or_else(|_| panic!("the request {what} waits without end"))
                .expect_err("a certificate without an answer");
            assert_eq!(
                error.to_string(),
                format!("ACME error: the CA didn't answer the request {what} within 60s")
            );
            assert_eq!(start.elapsed().as_secs(), 60, "{what}");
        }
        ca.ignore(None);
        issue(&ca, &config).await.unwrap();

        let client = AcmeClient::load(&config, &|| ca.builder()).await.unwrap();
        ca.ignore(Some("account"));
        let error = time::timeout(limit, client.deactivate()).await;
        assert_eq!(
            error
                .expect("it waits without end")
                .unwrap_err()
                .to_string(),
            "ACME error: the CA didn't answer the request to deactivate the account within 60s"
        );
        ca.ignore(Some("dir"));
        let loaded = time::timeout(limit, AcmeClient::load(&config, &|| ca.builder())).await;
        let error = loaded.expect("it waits without end").err();
        assert_eq!(
            error.expect("the CA said nothing").to_string(),
            format!(
                "failed to load the ACME account from {}: \
                 ACME error: the CA didn't answer the request for its directory within 60s",
                path.display()
            )
        );
    }

    #[test]
    fn words_a_problem_with_what_it_has() {
        let kind = "urn:ietf:params:acme:error:dns";
        let subproblems = json!([
            {
                "type": kind,
                "detail": "no such name",
                "identifier": { "type": "dns", "value": "one.example.com" },
            },
            { "detail": "try again" },
        ]);
        let cases = [
            (
                json!({ "type": kind, "detail": "no TXT record" }),
                "no TXT record (urn:ietf:params:acme:error:dns)",
            ),
            (json!({ "type": kind }), kind),
            (json!({ "detail": "no TXT record" }), "no TXT record"),
            (json!({}), "no reason given"),
            (
                json!({ "type": kind, "detail": "two failed", "subproblems": subproblems }),
                "two failed (urn:ietf:params:acme:error:dns): \
                 for \"one.example.com\": no such name (urn:ietf:params:acme:error:dns), \
                 try again",
            ),
            (json!({ "type": "t", "detail": "" }), "t"),
            (json!({ "type": "", "detail": "d" }), "d"),
            (json!({ "type": "", "detail": "" }), "no reason given"),
            (
                json!({ "type": "t", "detail": "d", "subproblems": [{ "type": "u" }] }),
                "d (t): (u)",
            ),
            (
                json!({ "type": "t", "detail": "d", "subproblems": [{}, { "detail": "" }] }),
                "d (t)",
            ),
            (
                json!({ "detail": "d", "subproblems": [{}, { "type": "", "detail": "e" }] }),
                "d: e",
            ),
        ];
        for (problem, expected) in cases {
            let parsed: Problem = serde_json::from_value(problem.clone()).unwrap();
            assert_eq!(reason(&parsed), expected, "{problem}");
        }
    }

    #[test]
    fn calls_a_type_of_challenge_what_acme_does() {
        for name in [
            "dns-01",
            "http-01",
            "tls-alpn-01",
            "device-attest-01",
            "dns-account-01",
        ] {
            let parsed: ChallengeType = serde_json::from_value(json!(name)).unwrap();
            assert_eq!(type_name(&parsed), name);
        }
    }

    #[test]
    fn says_that_an_order_is_invalid_when_the_reason_cant_be_read() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.key");
        let config = config(&format!("account_key_path = {path:?}"));
        let ca = TestCa::default();
        let client = runtime.block_on(AcmeClient::new(&config, &|| ca.builder()));
        let client = client.unwrap();
        let names = ["one.example.com", "two.example.com"];
        for name in names {
            ca.fail(name, json!({ "detail": "no TXT record" }));
        }

        // The CA lists the authorization of the second name first.
        let expected = [
            "ACME error: the CA refused \
             the dns-01 challenge for two.example.com: no TXT record; \
             the dns-01 challenge for one.example.com: no TXT record",
            "ACME error: the CA refused \
             the dns-01 challenge for one.example.com: no TXT record",
            "ACME error: order became invalid",
        ];
        for (unanswered, expected) in expected.into_iter().enumerate() {
            let domains = names.map(str::to_owned);
            let types = names.map(|name| (name, ChallengeType::Dns01));
            let order = runtime.block_on(async {
                let mut order = client.create_order(&domains, None).await?;
                AcmeClient::set_challenges_ready(&mut order, &types).await?;
                order.refresh().await?;
                Ok::<_, Error>(order)
            });
            let mut order = order.unwrap();

            ca.go_down_for(unanswered);
            let mut error = String::new();
            let log = logged(|| {
                error = runtime.block_on(invalid_order(&mut order)).to_string();
            });
            assert_eq!(error, expected, "{unanswered} get no answer");
            let warning = "<4>certforge::acme: \
                 failed to read an authorization of the invalid order \
                 error=missing data: the network is down\n";
            assert_eq!(log, warning.repeat(unanswered), "one for each");
        }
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
    async fn finds_a_damaged_account_without_the_ca() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.key");
        let config = config(&format!("account_key_path = {path:?}"));
        let ca = TestCa::default();
        AcmeClient::new(&config, &|| ca.builder()).await.unwrap();
        let sound: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(AcmeClient::has_account(&config).await.unwrap());

        // One that instant-acme wrote before it kept the URL of the directory.
        let mut old = sound.clone();
        old["directory"] = json!(null);
        old["urls"] = json!({ "newNonce": "n", "newAccount": "a", "newOrder": "o" });
        fs::write(&path, old.to_string()).unwrap();
        assert!(AcmeClient::has_account(&config).await.unwrap());

        let requests = ca.requests();
        for (field, value, cause) in [
            ("key_pkcs8", json!("AAAA"), "invalid key bytes"),
            (
                "directory",
                json!(null),
                "missing data: no server URLs found",
            ),
            (
                "directory",
                json!("https://ca.test dir"),
                "invalid URI: invalid uri character",
            ),
        ] {
            let mut damaged = sound.clone();
            damaged[field] = value;
            fs::write(&path, damaged.to_string()).unwrap();
            let expected = format!(
                "failed to load the ACME account from {}: ACME error: {cause}",
                path.display()
            );
            for (run, error) in [
                ("a dry run", AcmeClient::has_account(&config).await.err()),
                ("a dry run of deactivate", account_id(&config).await.err()),
                (
                    "a real run",
                    AcmeClient::new(&config, &|| ca.builder()).await.err(),
                ),
            ] {
                let error = error.unwrap_or_else(|| panic!("{run} takes a damaged {field}"));
                assert_eq!(error.to_string(), expected, "{run}");
            }
        }
        assert_eq!(ca.requests(), requests, "the CA is asked");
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
