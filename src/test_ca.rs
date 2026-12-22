//! A certificate authority in memory, for the tests: an HTTP client that
//! answers the requests of ACME itself and sends nothing.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Datelike;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Request, Response, StatusCode};
use instant_acme::{Account, AccountBuilder, BodyWrapper, BytesResponse, HttpClient};
use rcgen::{CertificateParams, KeyPair, PublicKeyData, SignatureAlgorithm};
use serde_json::{Value, json};
use x509_parser::prelude::{FromDer, X509CertificationRequest};

const URL: &str = "https://ca.test";

/// A CA that takes every account and issues each certificate that it is asked
/// for without looking at a challenge, unless it was told to refuse.
#[derive(Clone, Default)]
pub struct TestCa(Arc<Mutex<Inner>>);

#[derive(Default)]
struct Inner {
    /// How many more requests get no answer.
    unreachable: usize,
    refused: HashSet<String>,
    accounts: usize,
    orders: Vec<Order>,
}

struct Order {
    names: Vec<String>,
    certificate: Option<String>,
}

impl TestCa {
    /// The URL of the directory of the CA.
    pub fn directory_url() -> String {
        format!("{URL}/dir")
    }

    /// Has the next `requests` fail, as with a network that is down.
    pub fn go_down_for(&self, requests: usize) {
        self.0.lock().unwrap().unreachable = requests;
    }

    /// Has the CA refuse the orders with this name.
    pub fn refuse(&self, name: &str) {
        self.0.lock().unwrap().refused.insert(name.to_owned());
    }

    /// How many accounts were registered.
    pub fn accounts(&self) -> usize {
        self.0.lock().unwrap().accounts
    }

    /// The names of each order that was placed and not refused.
    pub fn orders(&self) -> Vec<Vec<String>> {
        let inner = self.0.lock().unwrap();
        inner.orders.iter().map(|each| each.names.clone()).collect()
    }

    /// The builder of an account that asks this CA.
    pub fn builder(&self) -> Result<AccountBuilder, instant_acme::Error> {
        Ok(Account::builder_with_http(Box::new(self.clone())))
    }

    fn answer(&self, path: &str, payload: &Value) -> Response<String> {
        let inner = &mut *self.0.lock().unwrap();
        let mut parts = path.trim_start_matches('/').split('/');
        let resource = parts.next().unwrap_or_default();
        let number: usize = parts.next().map_or(0, |part| part.parse().unwrap());
        let mut response = Response::builder().header("Replay-Nonce", "nonce");
        let body = match resource {
            "dir" => json!({
                "newNonce": format!("{URL}/nonce"),
                "newAccount": format!("{URL}/new-account"),
                "newOrder": format!("{URL}/new-order"),
            }),
            "nonce" => Value::Null,
            "new-account" => {
                inner.accounts += 1;
                let account = format!("{URL}/account/{}", inner.accounts);
                response = response
                    .status(StatusCode::CREATED)
                    .header("Location", account);
                json!({ "status": "valid" })
            }
            "new-order" => {
                let identifiers = payload["identifiers"].as_array().unwrap();
                let names: Vec<String> = identifiers
                    .iter()
                    .map(|each| each["value"].as_str().unwrap().to_owned())
                    .collect();
                if let Some(name) = names.iter().find(|name| inner.refused.contains(*name)) {
                    let problem = json!({
                        "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                        "detail": format!("no certificate for {name}"),
                    });
                    let response = response.status(StatusCode::FORBIDDEN);
                    return response.body(problem.to_string()).unwrap();
                }
                inner.orders.push(Order {
                    names,
                    certificate: None,
                });
                let number = inner.orders.len() - 1;
                response = response
                    .status(StatusCode::CREATED)
                    .header("Location", format!("{URL}/order/{number}"));
                inner.orders[number].state(number)
            }
            "order" => inner.orders[number].state(number),
            "authorization" => {
                let which: usize = parts.next().unwrap().parse().unwrap();
                let name = &inner.orders[number].names[which];
                let kind = match name.parse::<std::net::IpAddr>() {
                    Ok(_) => "ip",
                    Err(_) => "dns",
                };
                json!({
                    "status": "pending",
                    "identifier": { "type": kind, "value": name },
                    "challenges": [{
                        "type": "http-01",
                        "url": format!("{URL}/challenge"),
                        "token": format!("token-{number}-{which}"),
                        "status": "pending",
                    }],
                })
            }
            "challenge" => json!({
                "type": "http-01",
                "url": format!("{URL}/challenge"),
                "token": "token",
                "status": "processing",
            }),
            "finalize" => {
                let csr = URL_SAFE_NO_PAD.decode(payload["csr"].as_str().unwrap());
                let order = &mut inner.orders[number];
                order.certificate = Some(issue(&order.names, &csr.unwrap()));
                order.state(number)
            }
            "certificate" => {
                let certificate = inner.orders[number].certificate.clone();
                return response.body(certificate.unwrap()).unwrap();
            }
            _ => panic!("the CA has no {path}"),
        };
        response.body(body.to_string()).unwrap()
    }
}

impl Order {
    fn state(&self, number: usize) -> Value {
        let authorizations: Vec<String> = (0..self.names.len())
            .map(|which| format!("{URL}/authorization/{number}/{which}"))
            .collect();
        json!({
            "status": if self.certificate.is_some() { "valid" } else { "ready" },
            "authorizations": authorizations,
            "finalize": format!("{URL}/finalize/{number}"),
            "certificate": format!("{URL}/certificate/{number}"),
        })
    }
}

/// The certificate of 90 days for `names` and the key that `csr` has, as PEM.
fn issue(names: &[String], csr: &[u8]) -> String {
    let (_, csr) = X509CertificationRequest::from_der(csr).unwrap();
    let key = &csr
        .certification_request_info
        .subject_pki
        .subject_public_key;
    issue_for(names, &PublicKey(key.data.to_vec()), 90)
}

/// The certificate for `names` and `key` that expires in `days`, as PEM.
pub fn issue_for(names: &[String], key: &impl PublicKeyData, days: u64) -> String {
    let issuer_key = KeyPair::generate().unwrap();
    let issuer = CertificateParams::default().self_signed(&issuer_key);
    let expiry = chrono::Utc::now() + chrono::Days::new(days);
    let mut params = CertificateParams::new(names.to_vec()).unwrap();
    params.not_after =
        rcgen::date_time_ymd(expiry.year(), expiry.month() as u8, expiry.day() as u8);
    let certificate = params.signed_by(key, &issuer.unwrap(), &issuer_key);
    certificate.unwrap().pem()
}

/// A point of P-256 or P-384, uncompressed.
struct PublicKey(Vec<u8>);

impl PublicKeyData for PublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &SignatureAlgorithm {
        match self.0.len() {
            65 => &rcgen::PKCS_ECDSA_P256_SHA256,
            _ => &rcgen::PKCS_ECDSA_P384_SHA384,
        }
    }
}

impl HttpClient for TestCa {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let ca = self.clone();
        Box::pin(async move {
            {
                let mut inner = ca.0.lock().unwrap();
                if inner.unreachable > 0 {
                    inner.unreachable -= 1;
                    return Err(instant_acme::Error::Str("the network is down"));
                }
            }
            let path = request.uri().path().to_owned();
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let payload = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|jws| URL_SAFE_NO_PAD.decode(jws["payload"].as_str()?).ok())
                .and_then(|payload| serde_json::from_slice(&payload).ok())
                .unwrap_or_default();
            let response = ca.answer(&path, &payload);
            Ok(BytesResponse::from(
                response.map(|body| Full::new(Bytes::from(body))),
            ))
        })
    }
}
