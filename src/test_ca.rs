//! A certificate authority in memory, for the tests: an HTTP client that
//! answers the requests of ACME itself and sends nothing.

use std::collections::{HashMap, HashSet};
use std::future::{Future, pending};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Datelike;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Request, Response, StatusCode};
use instant_acme::{Account, AccountBuilder, BodyWrapper, BytesResponse, HttpClient};
use rcgen::{CertificateParams, Issuer, KeyPair, PublicKeyData, SignatureAlgorithm};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use x509_parser::prelude::{FromDer, X509CertificationRequest};

use crate::solver::tls_alpn01::tests::handshake;

const URL: &str = "https://ca.test";

/// A CA that takes every account and issues each certificate that it is asked
/// for, unless it was told to refuse, once the challenges are set ready. It
/// checks only those that it was told to check, and fails those that it was
/// told to fail. It lists the authorizations of an order from the last name to
/// the first.
#[derive(Clone, Default)]
pub struct TestCa(Arc<Mutex<Inner>>);

#[derive(Default)]
struct Inner {
    requests: usize,
    /// How many more requests get no answer.
    unreachable: usize,
    /// The resource whose requests are never answered.
    ignored: Option<&'static str>,
    refused: HashSet<String>,
    /// The status that the authorizations of a name start with, if they aren't
    /// pending.
    statuses: HashMap<String, &'static str>,
    /// Where to check the challenges, by their type.
    checked: HashMap<String, SocketAddr>,
    /// The error of the challenges that fail, by the name that they are for.
    failing: HashMap<String, Value>,
    /// Whether the answer to a challenge that is set ready has the result of
    /// its check already.
    prompt: bool,
    /// The error of the orders that have a challenge that fails, if any.
    order_error: Option<Value>,
    /// The error of the orders that are finalized, if they become invalid.
    finalization: Option<Value>,
    /// The names that certificates have in place of those of their orders.
    renamed: HashMap<String, String>,
    /// What happens each time a certificate is issued.
    issuing: Option<Box<dyn Fn() + Send>>,
    accounts: usize,
    /// The URLs of the accounts that were deactivated, whose requests fail.
    deactivated: HashSet<String>,
    orders: Vec<Order>,
}

struct Order {
    authorizations: Vec<Authorization>,
    /// The error of the order itself, which is invalid when it has one, if
    /// only null.
    error: Option<Value>,
    certificate: Option<String>,
}

struct Authorization {
    name: String,
    status: &'static str,
    /// The type of the challenge that failed, and its error.
    failed: Option<(String, Value)>,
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

    /// Has the CA take the requests for `resource`, the first part of the path
    /// such as `new-order`, and never answer them. None ends that.
    pub fn ignore(&self, resource: Option<&'static str>) {
        self.0.lock().unwrap().ignored = resource;
    }

    /// Has the CA refuse the orders with this name.
    pub fn refuse(&self, name: &str) {
        self.0.lock().unwrap().refused.insert(name.to_owned());
    }

    /// Has the authorization for this name be `status` in each new order, such
    /// as `valid` for one that the CA uses again.
    pub fn authorize(&self, name: &str, status: &'static str) {
        let statuses = &mut self.0.lock().unwrap().statuses;
        statuses.insert(name.to_owned(), status);
    }

    /// Has the CA check the challenges of a type, `http-01` or `tls-alpn-01`,
    /// at `address`, whatever the name to validate. Those of the types that it
    /// isn't told to check pass.
    pub fn check(&self, challenge_type: &str, address: SocketAddr) {
        let checked = &mut self.0.lock().unwrap().checked;
        checked.insert(challenge_type.to_owned(), address);
    }

    /// Has the challenges for this name fail, of any type and unchecked, with
    /// the problem `error`, or with none if it is null.
    pub fn fail(&self, name: &str, error: Value) {
        let failing = &mut self.0.lock().unwrap().failing;
        failing.insert(name.to_owned(), error);
    }

    /// Has the CA answer a challenge that is set ready once it is checked, with
    /// the result, and not with the challenge still in progress.
    pub fn answer_with_the_result(&self) {
        self.0.lock().unwrap().prompt = true;
    }

    /// Has each order with a challenge that fails have the problem `error` of
    /// its own, which at Pebble is that of the challenge.
    pub fn fail_order(&self, error: Value) {
        self.0.lock().unwrap().order_error = Some(error);
    }

    /// Has each order become invalid when it is finalized, with the problem
    /// `error`, or with none if it is null.
    pub fn fail_finalization(&self, error: Value) {
        self.0.lock().unwrap().finalization = Some(error);
    }

    /// Has the CA issue the certificates that are ordered for `name` for
    /// `other` in its place.
    pub fn rename(&self, name: &str, other: &str) {
        let renamed = &mut self.0.lock().unwrap().renamed;
        renamed.insert(name.to_owned(), other.to_owned());
    }

    /// Calls `action` each time a certificate is issued, before it can be
    /// downloaded.
    pub fn when_issuing(&self, action: impl Fn() + Send + 'static) {
        self.0.lock().unwrap().issuing = Some(Box::new(action));
    }

    /// How many requests were sent, whether or not they got an answer.
    pub fn requests(&self) -> usize {
        self.0.lock().unwrap().requests
    }

    /// How many accounts were registered.
    pub fn accounts(&self) -> usize {
        self.0.lock().unwrap().accounts
    }

    /// The names of each order that was placed and not refused.
    pub fn orders(&self) -> Vec<Vec<String>> {
        let inner = self.0.lock().unwrap();
        inner.orders.iter().map(Order::names).collect()
    }

    /// The builder of an account that asks this CA.
    pub fn builder(&self) -> Result<AccountBuilder, instant_acme::Error> {
        Ok(Account::builder_with_http(Box::new(self.clone())))
    }

    /// Validates the authorization of a challenge that is set ready, at
    /// `/challenge/<order>/<authorization>/<type>`.
    async fn validate(&self, challenge: &str) {
        let parts: Vec<&str> = challenge.split('/').collect();
        let [order, which, challenge_type] = parts[2..] else {
            panic!("the CA has no {challenge}");
        };
        let (order, which): (usize, usize) = (order.parse().unwrap(), which.parse().unwrap());
        let (name, address, failing) = {
            let inner = self.0.lock().unwrap();
            let name = inner.orders[order].authorizations[which].name.clone();
            assert_eq!(
                inner.orders[order].authorizations[which].status, "pending",
                "the challenge of {name} is set ready again"
            );
            let failing = inner.failing.get(&name).cloned();
            (name, inner.checked.get(challenge_type).copied(), failing)
        };
        let passed = match (address, challenge_type) {
            _ if failing.is_some() => false,
            (None, _) => true,
            (Some(address), "http-01") => serves(address, &name, &token(order, which)).await,
            (Some(address), "tls-alpn-01") => handshake(address, Some(&name), &[b"acme-tls/1"])
                .await
                .is_ok(),
            (Some(_), other) => panic!("the CA can't check {other}"),
        };
        let inner = &mut *self.0.lock().unwrap();
        let order = &mut inner.orders[order];
        let authorization = &mut order.authorizations[which];
        if passed {
            authorization.status = "valid";
            return;
        }
        let error = failing.unwrap_or_else(|| {
            json!({
                "type": "urn:ietf:params:acme:error:unauthorized",
                "detail": format!("no valid answer from {name}"),
            })
        });
        order.error = inner.order_error.clone();
        authorization.status = "invalid";
        authorization.failed = Some((challenge_type.to_owned(), error));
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
            "account" => {
                let status = payload["status"].as_str().unwrap();
                assert_eq!(status, "deactivated", "the CA changes nothing else");
                inner.deactivated.insert(format!("{URL}{path}"));
                json!({ "status": status })
            }
            "new-order" => {
                let identifiers = payload["identifiers"].as_array().unwrap();
                let names: Vec<String> = identifiers
                    .iter()
                    .map(|each| each["value"].as_str().unwrap().to_ascii_lowercase())
                    .collect();
                if let Some(name) = names.iter().find(|name| inner.refused.contains(*name)) {
                    let problem = json!({
                        "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                        "detail": format!("no certificate for {name}"),
                    });
                    let response = response.status(StatusCode::FORBIDDEN);
                    return response.body(problem.to_string()).unwrap();
                }
                let authorizations = names.into_iter().map(|name| Authorization {
                    status: inner.statuses.get(&name).copied().unwrap_or("pending"),
                    name,
                    failed: None,
                });
                inner.orders.push(Order {
                    authorizations: authorizations.collect(),
                    error: None,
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
                let Authorization {
                    name,
                    status,
                    failed,
                } = &inner.orders[number].authorizations[which];
                let wildcard = name.strip_prefix("*.");
                let (kind, types) = match name.parse::<IpAddr>() {
                    Ok(_) => ("ip", &["http-01", "tls-alpn-01"][..]),
                    Err(_) if wildcard.is_some() => ("dns", &["dns-01"][..]),
                    Err(_) => ("dns", &["dns-01", "http-01", "tls-alpn-01"][..]),
                };
                let challenges = types.iter().map(|&each| match failed {
                    Some((tried, error)) if tried == each => {
                        challenge(number, which, each, "invalid", error)
                    }
                    _ if *status == "valid" => {
                        challenge(number, which, each, "valid", &Value::Null)
                    }
                    _ => challenge(number, which, each, "pending", &Value::Null),
                });
                let mut authorization = json!({
                    "status": status,
                    "identifier": { "type": kind, "value": wildcard.unwrap_or(name) },
                    "challenges": challenges.collect::<Vec<_>>(),
                });
                if wildcard.is_some() {
                    authorization["wildcard"] = true.into();
                }
                authorization
            }
            "challenge" => {
                let which: usize = parts.next().unwrap().parse().unwrap();
                let challenge_type = parts.next().unwrap();
                let authorization = &inner.orders[number].authorizations[which];
                let (status, error) = match &authorization.failed {
                    _ if !inner.prompt => ("processing", &Value::Null),
                    Some((_, error)) => (authorization.status, error),
                    None => (authorization.status, &Value::Null),
                };
                challenge(number, which, challenge_type, status, error)
            }
            "finalize" => {
                let csr = URL_SAFE_NO_PAD.decode(payload["csr"].as_str().unwrap());
                let order = &mut inner.orders[number];
                assert_eq!(order.status(), "ready", "the order is finalized too early");
                match &inner.finalization {
                    Some(error) => order.error = Some(error.clone()),
                    None => {
                        let mut names = order.names();
                        for name in &mut names {
                            if let Some(other) = inner.renamed.get(name) {
                                name.clone_from(other);
                            }
                        }
                        order.certificate = Some(issue(&names, &csr.unwrap()));
                        inner.issuing.iter().for_each(|action| action());
                    }
                }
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

fn token(order: usize, which: usize) -> String {
    format!("token-{order}-{which}")
}

/// A challenge of an authorization. `error` is null for one that didn't fail.
fn challenge(
    order: usize,
    which: usize,
    challenge_type: &str,
    status: &str,
    error: &Value,
) -> Value {
    json!({
        "type": challenge_type,
        "url": format!("{URL}/challenge/{order}/{which}/{challenge_type}"),
        "token": token(order, which),
        "status": status,
        "error": error,
    })
}

/// Whether the server at `address` answers the challenge of `name` that has
/// `token`, over HTTP.
async fn serves(address: SocketAddr, name: &str, token: &str) -> bool {
    let request = format!(
        "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\n\
         Host: {name}\r\nConnection: close\r\n\r\n"
    );
    let mut answer = String::new();
    let fetched = async {
        let mut stream = TcpStream::connect(address).await?;
        stream.write_all(request.as_bytes()).await?;
        stream.read_to_string(&mut answer).await
    };
    fetched.await.is_ok()
        && answer.starts_with("HTTP/1.1 200 ")
        && answer.contains(&format!("\r\n\r\n{token}."))
}

impl Order {
    fn names(&self) -> Vec<String> {
        let names = self.authorizations.iter().map(|each| each.name.clone());
        names.collect()
    }

    fn status(&self) -> &'static str {
        let mut statuses = self.authorizations.iter().map(|each| each.status);
        if self.error.is_some() {
            "invalid"
        } else if self.certificate.is_some() {
            "valid"
        } else if statuses.clone().all(|status| status == "valid") {
            "ready"
        } else if statuses.all(|status| ["valid", "pending"].contains(&status)) {
            "pending"
        } else {
            "invalid"
        }
    }

    fn state(&self, number: usize) -> Value {
        let authorizations: Vec<String> = (0..self.authorizations.len())
            .rev()
            .map(|which| format!("{URL}/authorization/{number}/{which}"))
            .collect();
        json!({
            "status": self.status(),
            "error": self.error,
            "authorizations": authorizations,
            "finalize": format!("{URL}/finalize/{number}"),
            "certificate": format!("{URL}/certificate/{number}"),
        })
    }
}

/// The certificate of 90 days for `names` and the key that `csr` has, as PEM.
fn issue(names: &[String], csr: &[u8]) -> String {
    let (_, csr) = X509CertificationRequest::from_der(csr).unwrap();
    let info = &csr.certification_request_info;
    let key = PublicKey(info.subject_pki.subject_public_key.data.to_vec());
    UnparsedPublicKey::new(key.verification(), &key.0)
        .verify(info.raw, &csr.signature_value.data)
        .expect("the request isn't signed with its key");
    issue_for(names, &key, 90)
}

/// The certificate for `names` and `key` that expires in `days`, as PEM.
pub fn issue_for(names: &[String], key: &impl PublicKeyData, days: u64) -> String {
    let issuer = Issuer::new(CertificateParams::default(), KeyPair::generate().unwrap());
    let expiry = chrono::Utc::now() + chrono::Days::new(days);
    let mut params = CertificateParams::new(names.to_vec()).unwrap();
    params.not_after =
        rcgen::date_time_ymd(expiry.year(), expiry.month() as u8, expiry.day() as u8);
    let certificate = params.signed_by(key, &issuer);
    certificate.unwrap().pem()
}

/// A point of P-256 or P-384, uncompressed, or an RSA key as PKCS#1 has it.
struct PublicKey(Vec<u8>);

impl PublicKey {
    /// How to check a signature of the key by [`PublicKeyData::algorithm`].
    fn verification(&self) -> &'static dyn VerificationAlgorithm {
        match self.0.len() {
            65 => &signature::ECDSA_P256_SHA256_ASN1,
            97 => &signature::ECDSA_P384_SHA384_ASN1,
            _ => &signature::RSA_PKCS1_2048_8192_SHA256,
        }
    }
}

impl PublicKeyData for PublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self.0.len() {
            65 => &rcgen::PKCS_ECDSA_P256_SHA256,
            97 => &rcgen::PKCS_ECDSA_P384_SHA384,
            _ => &rcgen::PKCS_RSA_SHA256,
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
            let path = request.uri().path().to_owned();
            let ignored = {
                let mut inner = ca.0.lock().unwrap();
                inner.requests += 1;
                if inner.unreachable > 0 {
                    inner.unreachable -= 1;
                    return Err(instant_acme::Error::Str("the network is down"));
                }
                inner.ignored
            };
            if ignored.is_some() && path.split('/').nth(1) == ignored {
                pending::<()>().await;
            }
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let jws: Value = serde_json::from_slice(&body).unwrap_or_default();
            let part = |name: &str| -> Value {
                let part = jws[name].as_str().unwrap_or_default();
                let part = URL_SAFE_NO_PAD.decode(part).unwrap_or_default();
                serde_json::from_slice(&part).unwrap_or_default()
            };
            let payload = part("payload");
            if let Some(account) = part("protected")["kid"].as_str()
                && ca.0.lock().unwrap().deactivated.contains(account)
            {
                let problem = json!({
                    "type": "urn:ietf:params:acme:error:unauthorized",
                    "detail": "the account is deactivated",
                });
                let response = Response::builder().status(StatusCode::FORBIDDEN);
                let body = Full::new(Bytes::from(problem.to_string()));
                return Ok(BytesResponse::from(response.body(body).unwrap()));
            }
            if path.starts_with("/challenge/") {
                ca.validate(&path).await;
            }
            let response = ca.answer(&path, &payload);
            Ok(BytesResponse::from(
                response.map(|body| Full::new(Bytes::from(body))),
            ))
        })
    }
}
