use sha2::{Digest, Sha256, Sha512};

use crate::config::{DaneMatching, DaneSelector, DaneUsage};
use crate::error::Result;

/// Represents a TLSA record's rdata fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsaRecord {
    pub usage: u8,
    pub selector: u8,
    pub matching_type: u8,
    pub association_data: Vec<u8>,
}

impl TlsaRecord {
    /// Compute a TLSA record from a DER-encoded certificate.
    pub fn from_certificate(
        cert_der: &[u8],
        spki_der: &[u8],
        usage: &DaneUsage,
        selector: &DaneSelector,
        matching: &DaneMatching,
    ) -> Result<Self> {
        let data = match selector {
            DaneSelector::Full => cert_der.to_vec(),
            DaneSelector::Spki => spki_der.to_vec(),
        };

        let association_data = match matching {
            DaneMatching::Full => data,
            DaneMatching::Sha256 => {
                let mut hasher = Sha256::new();
                hasher.update(&data);
                hasher.finalize().to_vec()
            }
            DaneMatching::Sha512 => {
                let mut hasher = Sha512::new();
                hasher.update(&data);
                hasher.finalize().to_vec()
            }
        };

        Ok(Self {
            usage: usage.to_u8(),
            selector: selector.to_u8(),
            matching_type: matching.to_u8(),
            association_data,
        })
    }

    /// Compute a TLSA record from a public key's SPKI DER.
    /// Only valid with Selector::Spki.
    pub fn from_spki(spki_der: &[u8], usage: &DaneUsage, matching: &DaneMatching) -> Result<Self> {
        let association_data = match matching {
            DaneMatching::Full => spki_der.to_vec(),
            DaneMatching::Sha256 => {
                let mut hasher = Sha256::new();
                hasher.update(spki_der);
                hasher.finalize().to_vec()
            }
            DaneMatching::Sha512 => {
                let mut hasher = Sha512::new();
                hasher.update(spki_der);
                hasher.finalize().to_vec()
            }
        };

        Ok(Self {
            usage: usage.to_u8(),
            selector: DaneSelector::Spki.to_u8(),
            matching_type: matching.to_u8(),
            association_data,
        })
    }

    /// Format the association data as a hex string (for display / DNS zone format).
    pub fn association_data_hex(&self) -> String {
        hex::encode(&self.association_data)
    }

    /// Format as a DNS record data string: "usage selector matching hex"
    pub fn to_rdata_string(&self) -> String {
        format!(
            "{} {} {} {}",
            self.usage,
            self.selector,
            self.matching_type,
            self.association_data_hex()
        )
    }
}

impl DaneUsage {
    pub fn to_u8(&self) -> u8 {
        match self {
            DaneUsage::PkixTa => 0,
            DaneUsage::PkixEe => 1,
            DaneUsage::Ta => 2,
            DaneUsage::Ee => 3,
        }
    }
}

impl DaneSelector {
    pub fn to_u8(&self) -> u8 {
        match self {
            DaneSelector::Full => 0,
            DaneSelector::Spki => 1,
        }
    }
}

impl DaneMatching {
    pub fn to_u8(&self) -> u8 {
        match self {
            DaneMatching::Full => 0,
            DaneMatching::Sha256 => 1,
            DaneMatching::Sha512 => 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlsa_from_spki_sha256() {
        let fake_spki = b"this is a fake spki for testing";
        let record =
            TlsaRecord::from_spki(fake_spki, &DaneUsage::Ee, &DaneMatching::Sha256).unwrap();

        assert_eq!(record.usage, 3);
        assert_eq!(record.selector, 1);
        assert_eq!(record.matching_type, 1);
        assert_eq!(record.association_data.len(), 32); // SHA-256 output
    }

    #[test]
    fn tlsa_from_spki_sha512() {
        let fake_spki = b"this is a fake spki for testing";
        let record =
            TlsaRecord::from_spki(fake_spki, &DaneUsage::Ee, &DaneMatching::Sha512).unwrap();

        assert_eq!(record.association_data.len(), 64); // SHA-512 output
    }

    #[test]
    fn tlsa_rdata_string() {
        let record = TlsaRecord {
            usage: 3,
            selector: 1,
            matching_type: 1,
            association_data: vec![0xab, 0xcd, 0xef],
        };
        assert_eq!(record.to_rdata_string(), "3 1 1 abcdef");
    }

    #[test]
    fn tlsa_from_cert_with_spki_selector() {
        use crate::config::KeyType;
        use crate::keys::CertKeyPair;

        let kp = CertKeyPair::generate(&KeyType::EcdsaP256).unwrap();
        let spki = kp.spki_der().unwrap();

        // Generate a self-signed cert to get DER
        let pkcs8_der = rustls_pki_types::PrivatePkcs8KeyDer::from(kp.pkcs8_der.as_slice());
        let rcgen_kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &pkcs8_der,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .unwrap();
        let params = rcgen::CertificateParams::new(vec!["test.example.com".to_string()]).unwrap();
        let cert = params.self_signed(&rcgen_kp).unwrap();
        let cert_der = cert.der().to_vec();

        let record = TlsaRecord::from_certificate(
            &cert_der,
            &spki,
            &DaneUsage::Ee,
            &DaneSelector::Spki,
            &DaneMatching::Sha256,
        )
        .unwrap();

        // SPKI-based TLSA from cert should match SPKI-based TLSA from key
        let record_from_key =
            TlsaRecord::from_spki(&spki, &DaneUsage::Ee, &DaneMatching::Sha256).unwrap();

        assert_eq!(record.association_data, record_from_key.association_data);
    }

    const CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIIBiDCCAS2gAwIBAgIUEZWIVV2KLiwta/Y7JRHTwsTdfiUwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQbWFpbC5leGFtcGxlLmNvbTAeFw0yNjEyMjIwODIzMDJaFw0z
NjEyMTkwODIzMDJaMBsxGTAXBgNVBAMMEG1haWwuZXhhbXBsZS5jb20wWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAASxXWpPKTRXm5n5qpLoCUTddrbOZiAS6/FZjqUr
vS5QRatmpUuUewDvs0GPA0v8oVoCcfdOEIaznvdBUyaOxxqFo08wTTAdBgNVHQ4E
FgQUNZgO7jNSekIrZeGsoKACYvwcDoswDwYDVR0TAQH/BAUwAwEB/zAbBgNVHREE
FDASghBtYWlsLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0kAMEYCIQDZ9rmSzdH6
AVGe+gHBm1tudbVef/HcGBOu/eTwTS0qrQIhAMCAiO4E2NPHRXHAsgUtALcV6Be2
ziBCBOQqEN3mB5lb
-----END CERTIFICATE-----
";

    /// `openssl x509 -noout -pubkey` of the certificate.
    const PUBLIC_KEY: &str = "\
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsV1qTyk0V5uZ+aqS6AlE3Xa2zmYg
EuvxWY6lK70uUEWrZqVLlHsA77NBjwNL/KFaAnH3ThCGs573QVMmjscahQ==
-----END PUBLIC KEY-----
";

    #[test]
    fn computes_the_records_that_openssl_does() {
        let cert = crate::certs::CertInfo::from_pem(CERTIFICATE).unwrap();
        let der = |text: &str| hex::encode(pem::parse(text).unwrap().contents());

        // The digests are those of `openssl dgst` on the DER of each.
        let records = [
            (
                DaneSelector::Full,
                DaneMatching::Full,
                "0 0",
                der(CERTIFICATE),
            ),
            (
                DaneSelector::Full,
                DaneMatching::Sha256,
                "0 1",
                "37d08d8d1061c5096fcfc5410355a5296b66d2a10639fa8e24e78f127a0c4133".into(),
            ),
            (
                DaneSelector::Full,
                DaneMatching::Sha512,
                "0 2",
                "c81988bf9994e9f1ecfbdba0e0926a6f4ba68c258223fd1bb6194154a5f3dd8c\
                 30b6d9950f7ba944e789431d4859e3a1b4f8f9159083b9015abb03098ea23088"
                    .into(),
            ),
            (
                DaneSelector::Spki,
                DaneMatching::Full,
                "1 0",
                der(PUBLIC_KEY),
            ),
            (
                DaneSelector::Spki,
                DaneMatching::Sha256,
                "1 1",
                "b0ede58dd2af21d627f374fad14c0f31d5fae6d588784bde984697f41d881d7b".into(),
            ),
            (
                DaneSelector::Spki,
                DaneMatching::Sha512,
                "1 2",
                "0a059a831210ad3118f41d6cb68605ca910fedad1298ad257da7aadb95178800\
                 737a1eb5e10b498a38e1ca335ce94a6bbb6cdc03a954c7f24c1fa5aa94972973"
                    .into(),
            ),
        ];
        for (usage, number) in [(DaneUsage::Ee, 3), (DaneUsage::PkixEe, 1)] {
            for (selector, matching, numbers, data) in &records {
                let record = TlsaRecord::from_certificate(
                    &cert.leaf_der,
                    &cert.spki_der,
                    &usage,
                    selector,
                    matching,
                )
                .unwrap();
                assert_eq!(
                    record.to_rdata_string(),
                    format!("{number} {numbers} {data}")
                );
            }
        }
    }
}
