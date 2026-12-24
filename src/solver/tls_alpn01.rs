use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};

use rcgen::{CertificateParams, CustomExtension, KeyPair, SanType};
use ring::digest;
use rustls::crypto::aws_lc_rs;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::acme::ChallengeInfo;
use crate::error::{Error, Result};

// OID for id-pe-acmeIdentifier (1.3.6.1.5.5.7.1.31)
const ACME_IDENTIFIER_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 31];

// ALPN protocol for ACME TLS-ALPN-01
const ACME_TLS_ALPN_PROTO: &[u8] = b"acme-tls/1";

/// The certificates of the challenges, by the server name that the CA asks for.
type ChallengeCerts = Arc<RwLock<HashMap<String, Arc<CertifiedKey>>>>;

/// TLS-ALPN-01 solver with dynamic certificate resolution.
pub struct TlsAlpn01Solver {
    listen: Vec<SocketAddr>,
    certs: ChallengeCerts,
    _server_handle: tokio::sync::OnceCell<tokio::task::JoinHandle<()>>,
    server_started: Arc<tokio::sync::Notify>,
}

impl TlsAlpn01Solver {
    pub fn new(listen: Vec<SocketAddr>) -> Self {
        Self {
            listen,
            certs: Arc::new(RwLock::new(HashMap::new())),
            _server_handle: tokio::sync::OnceCell::new(),
            server_started: Arc::new(tokio::sync::Notify::new()),
        }
    }

    async fn ensure_server_running(&self) -> Result<()> {
        self._server_handle.get_or_try_init(|| async {
            let mut listeners = Vec::new();
            let mut errors = Vec::new();

            for addr in &self.listen {
                match TcpListener::bind(addr).await {
                    Ok(listener) => {
                        tracing::info!(listen = %addr, "TLS-ALPN-01 challenge server listening");
                        listeners.push(listener);
                    }
                    Err(e) => {
                        tracing::warn!(listen = %addr, error = %e, "TLS-ALPN-01 solver: failed to bind address");
                        errors.push(format!("{addr}: {e}"));
                    }
                }
            }

            if listeners.is_empty() {
                return Err(Error::Solver(format!(
                    "TLS-ALPN-01 failed to bind any address: {}",
                    errors.join(", ")
                )));
            }

            let certs = self.certs.clone();
            let started = self.server_started.clone();

            let resolver = Arc::new(AcmeResolver {
                certs: certs.clone(),
            });

            let provider = Arc::new(aws_lc_rs::default_provider());
            let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| Error::Solver(format!("TLS-ALPN-01 failed to configure TLS: {e}")))?
                .with_no_client_auth()
                .with_cert_resolver(resolver);
            tls_config.alpn_protocols = vec![ACME_TLS_ALPN_PROTO.to_vec()];
            let tls_config = Arc::new(tls_config);

            let acceptor = TlsAcceptor::from(tls_config);

            // Register the listener before spawning so we don't miss the notification
            let notified = self.server_started.notified();

            let handle = tokio::spawn(async move {
                started.notify_waiters();
                let mut handles = Vec::new();
                for listener in listeners {
                    let acceptor = acceptor.clone();
                    handles.push(tokio::spawn(async move {
                        loop {
                            let Ok((stream, _addr)) = listener.accept().await else {
                                continue;
                            };
                            let acceptor = acceptor.clone();
                            tokio::spawn(async move {
                                let _ = acceptor.accept(stream).await;
                            });
                        }
                    }));
                }
                for h in handles {
                    let _ = h.await;
                }
            });

            notified.await;

            Ok::<_, Error>(handle)
        }).await?;
        Ok(())
    }
}

/// Dynamic certificate resolver for TLS-ALPN-01 challenges. It has no
/// certificate for a client that asks for no protocol, which rustls would
/// serve all the same, while it refuses one that asks for others alone.
#[derive(Debug)]
struct AcmeResolver {
    certs: ChallengeCerts,
}

impl ResolvesServerCert for AcmeResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let _ = client_hello.alpn()?;
        let server_name = client_hello.server_name()?;
        let certs = self.certs.read().unwrap_or_else(PoisonError::into_inner);
        certs.get(server_name).cloned()
    }
}

/// The server name that a CA sends to validate an identifier: a domain as it
/// is, in lower case, and an IP address as its reverse name, such as
/// `53.2.0.192.in-addr.arpa` (RFC 8738, section 6).
fn validation_server_name(identifier: &str) -> String {
    match identifier.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        Ok(IpAddr::V6(ip)) => {
            let mut name = String::new();
            for octet in ip.octets().iter().rev() {
                name.push_str(&format!("{:x}.{:x}.", octet & 0xf, octet >> 4));
            }
            name + "ip6.arpa"
        }
        Err(_) => identifier.to_ascii_lowercase(),
    }
}

/// Generate a self-signed certificate for TLS-ALPN-01 validation.
///
/// The certificate contains:
/// - SAN matching the identifier (domain or IP)
/// - Critical acmeIdentifier extension with SHA-256(key_authorization)
fn generate_acme_cert(identifier: &str, key_authorization: &str) -> Result<CertifiedKey> {
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| Error::Certificate(format!("failed to generate ALPN cert key: {e}")))?;

    let mut params = if let Ok(ip) = identifier.parse::<IpAddr>() {
        let mut p = CertificateParams::default();
        p.subject_alt_names = vec![SanType::IpAddress(ip)];
        p
    } else {
        CertificateParams::new(vec![identifier.to_string()])
            .map_err(|e| Error::Certificate(format!("invalid ALPN cert params: {e}")))?
    };

    params.distinguished_name = rcgen::DistinguishedName::new();

    // acmeIdentifier extension: DER-encoded ASN.1 OCTET STRING of SHA-256(key_authorization)
    // RFC 8737 Section 3: The value is the SHA-256 digest, wrapped in an ASN.1 OCTET STRING
    let auth_hash = digest::digest(&digest::SHA256, key_authorization.as_bytes());
    let mut der_value = Vec::new();
    der_value.push(0x04); // OCTET STRING tag
    der_value.push(auth_hash.as_ref().len() as u8);
    der_value.extend_from_slice(auth_hash.as_ref());

    let mut ext = CustomExtension::from_oid_content(ACME_IDENTIFIER_OID, der_value);
    ext.set_criticality(true);
    params.custom_extensions = vec![ext];

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| Error::Certificate(format!("failed to generate ALPN cert: {e}")))?;

    let cert_der = rustls_pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());

    let signing_key = aws_lc_rs::sign::any_supported_type(&key_der.into())
        .map_err(|e| Error::Certificate(format!("failed to create signing key: {e}")))?;

    Ok(CertifiedKey::new(vec![cert_der], signing_key))
}

#[async_trait::async_trait]
impl super::Solver for TlsAlpn01Solver {
    async fn present(&self, challenge: &ChallengeInfo) -> Result<()> {
        self.ensure_server_running().await?;

        tracing::debug!(
            identifier = %challenge.identifier,
            "presenting TLS-ALPN-01 challenge"
        );

        let certified_key =
            generate_acme_cert(&challenge.identifier, &challenge.key_authorization)?;

        self.certs
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                validation_server_name(&challenge.identifier),
                Arc::new(certified_key),
            );

        Ok(())
    }

    async fn cleanup(&self, challenge: &ChallengeInfo) -> Result<()> {
        self.certs
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&validation_server_name(&challenge.identifier));
        tracing::debug!(
            identifier = %challenge.identifier,
            "cleaned up TLS-ALPN-01 challenge"
        );
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::version::TLS12;
    use rustls::{
        AlertDescription, ClientConfig, ConfigBuilder, DigitallySignedStruct, SignatureScheme,
        WantsVerifier,
    };
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
    use sha2::{Digest, Sha256};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use x509_parser::prelude::*;

    use super::super::Solver;
    use super::*;

    /// Takes any certificate, for the test to look at. The checks of rustls
    /// refuse a critical extension that they don't know, as acmeIdentifier.
    #[derive(Debug)]
    struct AnyCertificate;

    impl ServerCertVerifier for AnyCertificate {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// A free port of an address of the loopback network that `host` makes the
    /// test's own.
    pub fn free_address(host: u8) -> SocketAddr {
        let listener = std::net::TcpListener::bind((IpAddr::from([127, 87, 37, host]), 0));
        let listener = listener.unwrap();
        let address = listener.local_addr().unwrap();
        free(listener);
        address
    }

    /// Closes a listener, and returns once its address can be bound again. A
    /// program that another test starts meanwhile, such as a hook, keeps a copy
    /// of the listener open for an instant.
    pub fn free(listener: std::net::TcpListener) {
        let address = listener.local_addr().unwrap();
        drop(listener);
        while std::net::TcpStream::connect(address).is_ok() {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    pub fn challenge(identifier: &str) -> ChallengeInfo {
        ChallengeInfo {
            identifier: identifier.into(),
            token: "token".into(),
            key_authorization: format!("token.thumbprint-{identifier}"),
            dns_value: String::new(),
        }
    }

    /// Connects as a CA does, with the server name `sni` and the protocols
    /// `alpn`, and returns the protocol that the solver agrees to and the
    /// certificate that it presents.
    pub async fn handshake(
        address: SocketAddr,
        sni: Option<&str>,
        alpn: &[&[u8]],
    ) -> std::io::Result<(Option<Vec<u8>>, Vec<u8>)> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider);
        let config = config.with_safe_default_protocol_versions().unwrap();
        handshake_with(config, address, sni, alpn).await
    }

    /// `handshake` with the versions of TLS and the key exchanges of `config`.
    async fn handshake_with(
        config: ConfigBuilder<ClientConfig, WantsVerifier>,
        address: SocketAddr,
        sni: Option<&str>,
        alpn: &[&[u8]],
    ) -> std::io::Result<(Option<Vec<u8>>, Vec<u8>)> {
        let mut config = config
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate))
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        config.enable_sni = sni.is_some();

        let name = ServerName::try_from(sni.unwrap_or("unnamed.example.com").to_string()).unwrap();
        let stream = TcpStream::connect(address).await?;
        let stream = TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await?;
        let (_, connection) = stream.get_ref();
        Ok((
            connection.alpn_protocol().map(|p| p.to_vec()),
            connection.peer_certificates().unwrap()[0].to_vec(),
        ))
    }

    /// Checks that the server refuses a handshake as `handshake` starts it, with
    /// the alert `expected`.
    async fn assert_refused(
        what: &str,
        address: SocketAddr,
        sni: Option<&str>,
        alpn: &[&[u8]],
        expected: AlertDescription,
    ) {
        let Err(error) = handshake(address, sni, alpn).await else {
            panic!("a handshake {what} is accepted");
        };
        match error.get_ref().and_then(|e| e.downcast_ref()) {
            Some(rustls::Error::AlertReceived(alert)) => assert_eq!(*alert, expected, "{what}"),
            _ => panic!("a handshake {what} ends without an alert: {error}"),
        }
    }

    /// Checks that a CA that connects with `config` to a solver at `address`
    /// gets the certificate of its challenge.
    async fn assert_validates(
        config: ConfigBuilder<ClientConfig, WantsVerifier>,
        address: SocketAddr,
    ) {
        let name = "test.example.com";
        let solver = TlsAlpn01Solver::new(vec![address]);
        solver.present(&challenge(name)).await.unwrap();
        let (protocol, der) = handshake_with(config, address, Some(name), &[ACME_TLS_ALPN_PROTO])
            .await
            .unwrap_or_else(|e| panic!("the handshake failed: {e}"));
        assert_eq!(protocol.as_deref(), Some(ACME_TLS_ALPN_PROTO));
        assert_answers(&X509Certificate::from_der(&der).unwrap().1, name);
    }

    /// Checks that a certificate answers the challenge of `identifier`.
    fn assert_answers(cert: &X509Certificate, identifier: &str) {
        let extension = cert
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .unwrap_or_else(|| panic!("{identifier}: no acmeIdentifier extension"));
        assert!(extension.critical, "{identifier}");
        let mut value = vec![0x04, 32];
        value.extend(Sha256::digest(challenge(identifier).key_authorization));
        assert_eq!(extension.value, value, "{identifier}");
    }

    #[tokio::test]
    async fn presents_the_certificate_of_a_challenge_to_the_ca() {
        let v6_name = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
        let identifiers = [
            (
                "test.example.com",
                "test.example.com",
                GeneralName::DNSName("test.example.com"),
            ),
            (
                "192.0.2.53",
                "53.2.0.192.in-addr.arpa",
                GeneralName::IPAddress(&[192, 0, 2, 53]),
            ),
            (
                "2001:db8::1",
                v6_name,
                GeneralName::IPAddress(&[
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]),
            ),
        ];

        let address = free_address(1);
        let solver = TlsAlpn01Solver::new(vec![address]);
        for (identifier, _, _) in &identifiers {
            solver.present(&challenge(identifier)).await.unwrap();
        }

        for (identifier, sni, san) in &identifiers {
            let (protocol, der) = handshake(address, Some(sni), &[ACME_TLS_ALPN_PROTO])
                .await
                .unwrap_or_else(|e| panic!("{identifier}: the handshake failed: {e}"));
            assert_eq!(protocol.as_deref(), Some(ACME_TLS_ALPN_PROTO));
            let (_, cert) = X509Certificate::from_der(&der).unwrap();

            let names = cert.subject_alternative_name().unwrap().unwrap();
            assert_eq!(
                names.value.general_names,
                std::slice::from_ref(san),
                "{identifier}"
            );

            assert_answers(&cert, identifier);
        }
    }

    #[tokio::test]
    async fn answers_a_ca_without_the_post_quantum_key_exchange() {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let config = ClientConfig::builder_with_provider(Arc::new(provider));
        let config = config.with_safe_default_protocol_versions().unwrap();
        assert_validates(config, free_address(7)).await;
    }

    #[tokio::test]
    async fn answers_a_ca_that_speaks_tls_1_2_alone() {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider);
        let config = config.with_protocol_versions(&[&TLS12]).unwrap();
        assert_validates(config, free_address(8)).await;
    }

    #[tokio::test]
    async fn refuses_a_handshake_that_asks_for_no_challenge() {
        let name = "test.example.com";
        let address = free_address(2);
        let solver = TlsAlpn01Solver::new(vec![address]);
        solver.present(&challenge(name)).await.unwrap();

        let acme: &[&[u8]] = &[ACME_TLS_ALPN_PROTO];
        for (what, sni, alpn, expected) in [
            (
                "without ALPN",
                Some(name),
                &[] as &[&[u8]],
                AlertDescription::AccessDenied,
            ),
            (
                "for another protocol",
                Some(name),
                &[b"h2"],
                AlertDescription::NoApplicationProtocol,
            ),
            (
                "for a name without a challenge",
                Some("other.example.com"),
                acme,
                AlertDescription::AccessDenied,
            ),
            ("without a name", None, acme, AlertDescription::AccessDenied),
        ] {
            assert_refused(what, address, sni, alpn, expected).await;
        }

        handshake(address, Some(name), acme).await.unwrap();
        solver.cleanup(&challenge(name)).await.unwrap();
        assert_refused(
            "for a challenge that is cleaned up",
            address,
            Some(name),
            acme,
            AlertDescription::AccessDenied,
        )
        .await;
    }
}
