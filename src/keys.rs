use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair as _, RsaKeyPair};
use rsa::pkcs8::EncodePrivateKey as _;

use crate::certs::CertInfo;
use crate::config::KeyType;
use crate::credentials;
use crate::error::{Error, Result};
use std::path::Path;

/// A generated or loaded key pair with its type metadata.
pub struct CertKeyPair {
    pub key_type: KeyType,
    /// PKCS#8 v1 DER-encoded private key
    pub pkcs8_der: Vec<u8>,
}

impl CertKeyPair {
    /// Generate a new key pair of the specified type.
    pub fn generate(key_type: &KeyType) -> Result<Self> {
        let rng = SystemRandom::new();

        let pkcs8_der = match key_type {
            KeyType::EcdsaP256 => {
                EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                    .map_err(|e| Error::Key(format!("failed to generate ECDSA P-256 key: {e}")))?
                    .as_ref()
                    .to_vec()
            }
            KeyType::EcdsaP384 => {
                EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                    .map_err(|e| Error::Key(format!("failed to generate ECDSA P-384 key: {e}")))?
                    .as_ref()
                    .to_vec()
            }
            KeyType::Rsa2048 => generate_rsa(2048)?,
            KeyType::Rsa4096 => generate_rsa(4096)?,
        };

        Ok(Self {
            key_type: key_type.clone(),
            pkcs8_der,
        })
    }

    /// Load a key pair from a credential or file path, of `key_type` or of
    /// another type that certforge can use.
    ///
    /// Fails with [`Error::CredentialNotFound`] only when there is no such
    /// file.
    pub async fn load(
        credential: Option<&Path>,
        path: Option<&Path>,
        key_type: &KeyType,
    ) -> Result<Self> {
        const WHAT: &str = "private key";
        let pem_or_der = credentials::load_secret(WHAT, credential, path).await?;
        Self::from_pem_or_der(&pem_or_der, key_type).or_else(|e| {
            KeyType::ALL
                .iter()
                .find_map(|other| Self::from_pem_or_der(&pem_or_der, other).ok())
                .ok_or_else(|| {
                    let path = credential.or(path).unwrap_or(Path::new(""));
                    credentials::load_error(WHAT, path, e)
                })
        })
    }

    /// Parse a key from PEM or raw DER bytes.
    pub fn from_pem_or_der(data: &[u8], key_type: &KeyType) -> Result<Self> {
        // Try PEM first
        let der = if let Ok(pem) = pem::parse(data) {
            pem.contents().to_vec()
        } else {
            data.to_vec()
        };

        // Validate the key can be parsed
        match key_type {
            KeyType::EcdsaP256 => {
                EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &der)
                    .map_err(|e| Error::Key(format!("invalid ECDSA P-256 key: {e}")))?;
            }
            KeyType::EcdsaP384 => {
                EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, &der)
                    .map_err(|e| Error::Key(format!("invalid ECDSA P-384 key: {e}")))?;
            }
            KeyType::Rsa2048 => {
                parse_rsa(&der, 2048)?;
            }
            KeyType::Rsa4096 => {
                parse_rsa(&der, 4096)?;
            }
        }

        Ok(Self {
            key_type: key_type.clone(),
            pkcs8_der: der,
        })
    }

    /// Encode the private key as PEM.
    pub fn to_pem(&self) -> String {
        pem::encode(&pem::Pem::new("PRIVATE KEY", self.pkcs8_der.clone()))
    }

    /// Whether `cert` is a certificate of this key.
    pub fn fits(&self, cert: &CertInfo) -> Result<bool> {
        Ok(self.spki_der()? == cert.spki_der)
    }

    /// Extract the SubjectPublicKeyInfo (SPKI) in DER format.
    pub fn spki_der(&self) -> Result<Vec<u8>> {
        match self.key_type {
            KeyType::EcdsaP256 => {
                let kp = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                    &self.pkcs8_der,
                )
                .map_err(|e| Error::Key(format!("failed to parse key for SPKI: {e}")))?;
                // aws-lc-rs's public_key() returns the raw public key bytes.
                // We need to wrap it in SPKI ASN.1 structure.
                Ok(wrap_spki(EC_P256_ALGORITHM, kp.public_key().as_ref()))
            }
            KeyType::EcdsaP384 => {
                let kp = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
                    &self.pkcs8_der,
                )
                .map_err(|e| Error::Key(format!("failed to parse key for SPKI: {e}")))?;
                Ok(wrap_spki(EC_P384_ALGORITHM, kp.public_key().as_ref()))
            }
            KeyType::Rsa2048 | KeyType::Rsa4096 => {
                let kp = RsaKeyPair::from_pkcs8(&self.pkcs8_der)
                    .map_err(|e| Error::Key(format!("failed to parse key for SPKI: {e}")))?;
                Ok(wrap_spki(RSA_ALGORITHM, kp.public_key().as_ref()))
            }
        }
    }
}

/// Generates an RSA key whose modulus has `bits` bits, as PKCS#8 v1 DER.
fn generate_rsa(bits: usize) -> Result<Vec<u8>> {
    let error = |e: String| Error::Key(format!("failed to generate RSA {bits} key: {e}"));
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, bits)
        .map_err(|e| error(e.to_string()))?
        .to_pkcs8_der()
        .map_err(|e| error(e.to_string()))?;
    Ok(key.as_bytes().to_vec())
}

/// Parses an RSA key from PKCS#8 DER. One whose modulus doesn't have `bits`
/// bits is an error.
fn parse_rsa(der: &[u8], bits: usize) -> Result<RsaKeyPair> {
    let error = |e: String| Error::Key(format!("invalid RSA {bits} key: {e}"));
    let key = RsaKeyPair::from_pkcs8(der).map_err(|e| error(e.to_string()))?;
    let modulus = key.public_key().modulus();
    let modulus = modulus.big_endian_without_leading_zero();
    let has = modulus.len() * 8 - modulus[0].leading_zeros() as usize;
    if has != bits {
        return Err(error(format!("it has {has} bits")));
    }
    Ok(key)
}

/// The AlgorithmIdentifier of a key on secp256r1, without its header:
/// id-ecPublicKey (1.2.840.10045.2.1) and secp256r1 (1.2.840.10045.3.1.7).
const EC_P256_ALGORITHM: &[u8] = &[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // secp256r1
];

/// The AlgorithmIdentifier of a key on secp384r1, without its header:
/// id-ecPublicKey (1.2.840.10045.2.1) and secp384r1 (1.3.132.0.34).
const EC_P384_ALGORITHM: &[u8] = &[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, // secp384r1
];

/// The AlgorithmIdentifier of an RSA key, without its header: rsaEncryption
/// (1.2.840.113549.1.1.1) and NULL.
const RSA_ALGORITHM: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, // rsaEncryption
    0x05, 0x00, // NULL
];

/// Wrap a public key in a SubjectPublicKeyInfo ASN.1 structure.
///
/// SPKI = SEQUENCE {
///   algorithm AlgorithmIdentifier = SEQUENCE { algorithm },
///   subjectPublicKey BIT STRING
/// }
fn wrap_spki(algorithm: &[u8], public_key_bytes: &[u8]) -> Vec<u8> {
    let mut alg_id = vec![0x30]; // SEQUENCE
    encode_asn1_length(algorithm.len(), &mut alg_id);
    alg_id.extend_from_slice(algorithm);

    // BIT STRING wrapping the public key
    // BIT STRING = 0x03 | length | 0x00 (no unused bits) | public_key_bytes
    let bit_string_content_len = 1 + public_key_bytes.len();
    let mut bit_string = vec![0x03];
    encode_asn1_length(bit_string_content_len, &mut bit_string);
    bit_string.push(0x00); // no unused bits
    bit_string.extend_from_slice(public_key_bytes);

    // SPKI = SEQUENCE { alg_id, bit_string }
    let spki_content_len = alg_id.len() + bit_string.len();
    let mut spki = vec![0x30]; // SEQUENCE
    encode_asn1_length(spki_content_len, &mut spki);
    spki.extend_from_slice(&alg_id);
    spki.extend_from_slice(&bit_string);

    spki
}

fn encode_asn1_length(len: usize, buf: &mut Vec<u8>) {
    if len < 0x80 {
        buf.push(len as u8);
    } else if len < 0x100 {
        buf.push(0x81);
        buf.push(len as u8);
    } else {
        buf.push(0x82);
        buf.push((len >> 8) as u8);
        buf.push(len as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_ecdsa_p256() {
        let kp = CertKeyPair::generate(&KeyType::EcdsaP256).unwrap();
        assert!(!kp.pkcs8_der.is_empty());
        let pem = kp.to_pem();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));

        let spki = kp.spki_der().unwrap();
        assert!(!spki.is_empty());
        // SPKI should start with SEQUENCE tag
        assert_eq!(spki[0], 0x30);
    }

    #[test]
    fn generate_ecdsa_p384() {
        let kp = CertKeyPair::generate(&KeyType::EcdsaP384).unwrap();
        assert!(!kp.pkcs8_der.is_empty());
        let spki = kp.spki_der().unwrap();
        assert!(!spki.is_empty());
    }

    #[test]
    fn roundtrip_pem() {
        let kp = CertKeyPair::generate(&KeyType::EcdsaP256).unwrap();
        let pem_str = kp.to_pem();
        let kp2 = CertKeyPair::from_pem_or_der(pem_str.as_bytes(), &KeyType::EcdsaP256).unwrap();
        assert_eq!(kp.pkcs8_der, kp2.pkcs8_der);
    }

    #[test]
    fn wraps_the_public_key_as_a_certificate_has_it() {
        for (key_type, algorithm) in [
            (KeyType::EcdsaP256, &rcgen::PKCS_ECDSA_P256_SHA256),
            (KeyType::EcdsaP384, &rcgen::PKCS_ECDSA_P384_SHA384),
            (KeyType::Rsa2048, &rcgen::PKCS_RSA_SHA256),
        ] {
            let key = CertKeyPair::generate(&key_type).unwrap();
            let der = rustls_pki_types::PrivatePkcs8KeyDer::from(key.pkcs8_der.as_slice());
            let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, algorithm).unwrap();
            let certificate = rcgen::CertificateParams::default().self_signed(&pair);
            let certificate = CertInfo::from_pem(&certificate.unwrap().pem()).unwrap();
            assert_eq!(key.spki_der().unwrap(), certificate.spki_der, "{key_type}");
            assert!(key.fits(&certificate).unwrap(), "{key_type}");
            let other = CertKeyPair::generate(&key_type).unwrap();
            assert!(!other.fits(&certificate).unwrap(), "{key_type}");
        }
    }

    #[tokio::test]
    async fn loads_a_key_of_another_type_as_what_it_is() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.key");
        for (has, wants) in [
            (KeyType::Rsa2048, KeyType::Rsa2048),
            (KeyType::Rsa2048, KeyType::Rsa4096),
            (KeyType::Rsa2048, KeyType::EcdsaP256),
            (KeyType::EcdsaP384, KeyType::Rsa2048),
        ] {
            let key = CertKeyPair::generate(&has).unwrap();
            for contents in [key.to_pem().into_bytes(), key.pkcs8_der.clone()] {
                std::fs::write(&path, contents).unwrap();
                let loaded = CertKeyPair::load(None, Some(&path), &wants).await.unwrap();
                assert_eq!(loaded.key_type, has, "loaded for {wants}");
                assert_eq!(loaded.pkcs8_der, key.pkcs8_der);
            }
        }
    }

    #[test]
    fn refuses_an_rsa_key_of_another_size() {
        let key = CertKeyPair::generate(&KeyType::Rsa2048).unwrap();
        let error = CertKeyPair::from_pem_or_der(&key.pkcs8_der, &KeyType::Rsa4096).err();
        assert_eq!(
            error.expect("a key of 2048 bits is taken").to_string(),
            "key error: invalid RSA 4096 key: it has 2048 bits"
        );
    }

    #[test]
    fn refuses_an_rsa_key_a_few_bits_short() {
        for (key_type, bits, reason) in [
            (KeyType::Rsa2048, 2047, "TooSmall"),
            (KeyType::Rsa4096, 4094, "it has 4094 bits"),
        ] {
            let der = generate_rsa(bits).unwrap();
            let Err(error) = CertKeyPair::from_pem_or_der(&der, &key_type) else {
                panic!("a key of {bits} bits is taken as {key_type}");
            };
            assert!(error.to_string().ends_with(reason), "{bits} bits: {error}");
        }
    }
}
