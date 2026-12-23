use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use x509_parser::prelude::*;

use crate::error::{Error, Result};

/// Parsed certificate information.
pub struct CertInfo {
    /// DER-encoded leaf certificate
    pub leaf_der: Vec<u8>,
    /// Not-after (expiry) timestamp
    pub not_after: chrono::DateTime<chrono::Utc>,
    /// Subject Alternative Names
    pub san: Vec<String>,
    /// SubjectPublicKeyInfo DER bytes
    pub spki_der: Vec<u8>,
}

/// How the names of a certificate differ from those that it is to have.
#[derive(Debug, PartialEq, Eq)]
pub struct NameChange {
    /// The names that the certificate doesn't have yet.
    pub added: Vec<String>,
    /// The names that the certificate has and isn't to have.
    pub removed: Vec<String>,
}

impl std::fmt::Display for NameChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lists = [("added", &self.added), ("removed", &self.removed)];
        let lists: Vec<String> = lists
            .into_iter()
            .filter(|(_, names)| !names.is_empty())
            .map(|(what, names)| format!("{what} {}", names.join(", ")))
            .collect();
        f.write_str(&lists.join("; "))
    }
}

impl CertInfo {
    /// Load and parse a certificate from a PEM file.
    pub fn load(path: &Path) -> Result<Self> {
        let pem_chain = std::fs::read_to_string(path).map_err(|e| {
            Error::Certificate(format!("failed to read cert {}: {e}", path.display()))
        })?;
        Self::from_pem(&pem_chain)
    }

    /// Parse a certificate from PEM data.
    pub fn from_pem(pem_data: &str) -> Result<Self> {
        let pem_blocks: Vec<::pem::Pem> = ::pem::parse_many(pem_data.as_bytes())
            .map_err(|e| Error::Certificate(format!("failed to parse PEM: {e}")))?;

        if pem_blocks.is_empty() {
            return Err(Error::Certificate(
                "no certificates found in PEM data".into(),
            ));
        }

        let leaf_der = pem_blocks[0].contents().to_vec();
        let (_, cert) = X509Certificate::from_der(&leaf_der)
            .map_err(|e| Error::Certificate(format!("failed to parse X.509: {e}")))?;

        let not_after = asn1_time_to_chrono(cert.validity().not_after)?;

        let san = extract_san(&cert);

        let spki_der = cert.public_key().raw.to_vec();

        Ok(Self {
            leaf_der,
            not_after,
            san,
            spki_der,
        })
    }

    /// How the names of the certificate differ from `domains`, if they do.
    /// Neither the order nor the case of the names matters, nor the form of an
    /// IP address.
    pub fn name_change(&self, domains: &[String]) -> Option<NameChange> {
        let has: BTreeSet<String> = self.san.iter().map(|name| canonical(name)).collect();
        let wants: BTreeSet<String> = domains.iter().map(|name| canonical(name)).collect();
        (has != wants).then(|| NameChange {
            added: wants.difference(&has).cloned().collect(),
            removed: has.difference(&wants).cloned().collect(),
        })
    }

    /// Check if the certificate expires within the given number of days.
    /// Uses rounded day count so that renew_before_days = 3 triggers
    /// renewal when days_until_expiry() reports 3 or less.
    pub fn expires_within_days(&self, days: u32) -> bool {
        self.days_until_expiry() <= days as i64
    }

    /// Days until expiry, rounded to nearest day (negative if already expired).
    /// Rounding provides a half-day buffer that absorbs systemd timer
    /// randomization without missing the renewal window.
    pub fn days_until_expiry(&self) -> i64 {
        let now = chrono::Utc::now();
        let secs = (self.not_after - now).num_seconds();
        let half_day = 43200; // 12 * 60 * 60
        if secs >= 0 {
            (secs + half_day) / 86400
        } else {
            (secs - half_day) / 86400
        }
    }
}

/// The one form of a name or an IP address that others are compared in.
pub fn canonical(name: &str) -> String {
    match name.parse::<IpAddr>() {
        Ok(address) => address.to_string(),
        Err(_) => name.trim_end_matches('.').to_ascii_lowercase(),
    }
}

/// The names of a certificate, and none when one of them can't be read.
fn extract_san(cert: &X509Certificate) -> Vec<String> {
    let mut names = Vec::new();

    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => names.push(dns.to_string()),
                GeneralName::IPAddress(ip) => {
                    // IP addresses come as byte slices
                    if ip.len() == 4 {
                        names.push(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                    } else if ip.len() == 16 {
                        let parts: Vec<String> = ip
                            .chunks(2)
                            .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
                            .collect();
                        names.push(parts.join(":"));
                    }
                }
                GeneralName::Invalid(..) => return Vec::new(),
                _ => {}
            }
        }
    }

    names
}

fn asn1_time_to_chrono(time: ASN1Time) -> Result<chrono::DateTime<chrono::Utc>> {
    let ts = time.timestamp();
    chrono::DateTime::from_timestamp(ts, 0)
        .ok_or_else(|| Error::Certificate(format!("invalid timestamp: {ts}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_cert() -> String {
        use rcgen::{CertificateParams, KeyPair};

        let mut params = CertificateParams::new(vec!["test.example.com".to_string()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        cert.pem()
    }

    #[test]
    fn parse_cert() {
        let pem_data = generate_test_cert();
        let info = CertInfo::from_pem(&pem_data).unwrap();
        assert!(info.san.contains(&"test.example.com".to_string()));
        assert!(!info.spki_der.is_empty());
        assert!(info.days_until_expiry() > 0);
    }

    #[test]
    fn finds_a_change_of_the_names() {
        let certificate = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
            let key = rcgen::KeyPair::generate().unwrap();
            CertInfo::from_pem(&crate::test_ca::issue_for(&names, &key, 90)).unwrap()
        };
        let change = |has: &[&str], wants: &[&str]| {
            let wants: Vec<String> = wants.iter().map(|&name| name.to_owned()).collect();
            let change = certificate(has).name_change(&wants);
            change.map(|change| change.to_string())
        };
        let has = [
            "a.example.com",
            "*.example.com",
            "203.0.113.1",
            "2001:db8::1",
        ];
        for same in [
            has,
            [
                "2001:db8::1",
                "203.0.113.1",
                "*.example.com",
                "a.example.com",
            ],
            [
                "A.Example.com",
                "*.EXAMPLE.com",
                "203.0.113.1",
                "2001:0DB8:0:0::1",
            ],
        ] {
            assert_eq!(change(&has, &same), None, "{same:?} are the same names");
        }
        let changes: [(&[&str], &[&str], &str); 5] = [
            (
                &["a.example.com"],
                &["a.example.com", "B.example.com"],
                "added b.example.com",
            ),
            (
                &["a.example.com", "b.example.com"],
                &["a.example.com"],
                "removed b.example.com",
            ),
            (
                &["a.example.com"],
                &["b.example.com", "c.example.com"],
                "added b.example.com, c.example.com; removed a.example.com",
            ),
            (
                &["example.com"],
                &["*.example.com"],
                "added *.example.com; removed example.com",
            ),
            (
                &["203.0.113.1"],
                &["203.0.113.1", "2001:db8::1"],
                "added 2001:db8::1",
            ),
        ];
        for (has, wants, expected) in changes {
            assert_eq!(change(has, wants).as_deref(), Some(expected));
        }
    }

    #[test]
    fn has_no_names_when_one_cant_be_read() {
        let names = |last: &[u8]| {
            // The names of the type dNSName, [2], of an extension subjectAltName
            let mut list = b"\x82\x0da.example.com".to_vec();
            list.extend([0x82, last.len() as u8]);
            list.extend(last);
            let mut value = vec![0x30, list.len() as u8];
            value.extend(list);
            let mut params = rcgen::CertificateParams::default();
            let extension = rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 17], value);
            params.custom_extensions = vec![extension];
            let key = rcgen::KeyPair::generate().unwrap();
            let certificate = params.self_signed(&key).unwrap();
            CertInfo::from_pem(&certificate.pem()).unwrap().san
        };
        assert_eq!(names(b"b.example.com"), ["a.example.com", "b.example.com"]);
        assert_eq!(names(b"\xff.example.com"), [""; 0]);
    }

    #[test]
    fn expiry_check() {
        let pem_data = generate_test_cert();
        let info = CertInfo::from_pem(&pem_data).unwrap();
        // Cert expires in 2030, so it should not expire within 30 days
        assert!(!info.expires_within_days(30));
    }
}
