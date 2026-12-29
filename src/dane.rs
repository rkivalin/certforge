use hickory_proto::rr::Name;

use crate::certs::CertInfo;
use crate::config::{Config, DaneConfig, DnsClientConfig};
use crate::dns::tlsa::TlsaRecord;
use crate::dns::tsig;
use crate::dns::update::DnsUpdater;
use crate::error::{Error, Result};
use crate::keys::CertKeyPair;

/// Compute all TLSA records needed for a certificate's DANE config.
pub fn compute_tlsa_records(cert: &CertInfo, dane: &DaneConfig) -> Result<Vec<TlsaRecord>> {
    let record = TlsaRecord::from_certificate(
        &cert.leaf_der,
        &cert.spki_der,
        &dane.usage,
        &dane.selector,
        &dane.matching,
    )?;

    Ok(vec![record; dane.names.len()])
}

/// Compute TLSA records from a key pair (for pre-publication before cert issuance).
/// Only valid with SPKI selector.
pub fn compute_tlsa_from_key(key: &CertKeyPair, dane: &DaneConfig) -> Result<Vec<TlsaRecord>> {
    use crate::config::DaneSelector;

    if dane.selector != DaneSelector::Spki {
        return Err(Error::Certificate(
            "DANE pre-publication requires SPKI selector".into(),
        ));
    }

    let spki = key.spki_der()?;
    let record = TlsaRecord::from_spki(&spki, &dane.usage, &dane.matching)?;

    Ok(vec![record; dane.names.len()])
}

fn resolve_zone_for_name<'a>(dns_config: &'a DnsClientConfig, name: &str) -> Result<&'a str> {
    dns_config.find_zone(name).ok_or_else(|| {
        Error::DnsUpdate(format!(
            "no matching zone for '{name}' in zones {:?}",
            dns_config.all_zones()
        ))
    })
}

/// Publishes the record of a certificate at each name of a DANE block, in place
/// of those that are there. With `next_key`, the record of that key goes beside
/// it, in the same update.
pub async fn publish(
    config: &Config,
    dane: &DaneConfig,
    cert: &CertInfo,
    next_key: Option<&CertKeyPair>,
) -> Result<()> {
    let mut records = compute_tlsa_records(cert, dane)?;
    records.truncate(1);
    if let Some(key) = next_key {
        records.extend(compute_tlsa_from_key(key, dane)?.into_iter().take(1));
    }
    let dns_config = config.dns_client(&dane.dns)?;
    let signer = tsig::load_tsig_signer(dns_config).await?;
    let mut updater = DnsUpdater::connect(dns_config, signer).await?;
    replace_tlsa(&mut updater, dns_config, dane, &records).await
}

/// Has each name of a DANE block have `records` and no other TLSA record. The
/// zone is taken from the DnsClientConfig.
async fn replace_tlsa(
    updater: &mut DnsUpdater,
    dns_config: &DnsClientConfig,
    dane: &DaneConfig,
    records: &[TlsaRecord],
) -> Result<()> {
    for name_str in &dane.names {
        let zone_str = resolve_zone_for_name(dns_config, name_str)?;
        let zone = Name::from_ascii(zone_str)
            .map_err(|e| Error::DnsUpdate(format!("invalid zone '{zone_str}': {e}")))?;
        let name = Name::from_ascii(name_str)
            .map_err(|e| Error::DnsUpdate(format!("invalid TLSA name {name_str}: {e}")))?;

        updater
            .replace_tlsa_records(&zone, &name, records, dane.ttl)
            .await?;
    }

    Ok(())
}

/// Add TLSA records alongside existing ones (for pre-publication).
pub async fn add_tlsa(
    updater: &mut DnsUpdater,
    dns_config: &DnsClientConfig,
    dane: &DaneConfig,
    record: &TlsaRecord,
) -> Result<()> {
    for name_str in &dane.names {
        let zone_str = resolve_zone_for_name(dns_config, name_str)?;
        let zone = Name::from_ascii(zone_str)
            .map_err(|e| Error::DnsUpdate(format!("invalid zone '{zone_str}': {e}")))?;
        let name = Name::from_ascii(name_str)
            .map_err(|e| Error::DnsUpdate(format!("invalid TLSA name {name_str}: {e}")))?;

        updater
            .add_tlsa_record(&zone, &name, record, dane.ttl)
            .await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyType;
    use crate::test_ca::issue_for;

    #[test]
    fn computes_the_same_records_from_a_key_as_from_its_certificate() {
        for (key_type, algorithm) in [
            (KeyType::EcdsaP256, &rcgen::PKCS_ECDSA_P256_SHA256),
            (KeyType::Rsa2048, &rcgen::PKCS_RSA_SHA256),
        ] {
            let key = CertKeyPair::generate(&key_type).unwrap();
            let der = rustls_pki_types::PrivatePkcs8KeyDer::from(key.pkcs8_der.as_slice());
            let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, algorithm).unwrap();
            let certificate = issue_for(&["mail.example.com".to_owned()], &pair, 90);
            let certificate = CertInfo::from_pem(&certificate).unwrap();
            let block = |selector: &str, matching: &str| -> DaneConfig {
                toml::from_str(&format!(
                    "dns = \"main\"\nnames = [\"_25._tcp.mail.example.com\"]\n\
                     selector = \"{selector}\"\nmatching = \"{matching}\"\n"
                ))
                .unwrap()
            };
            for matching in ["full", "sha256", "sha512"] {
                let block = block("spki", matching);
                assert_eq!(
                    compute_tlsa_from_key(&key, &block).unwrap(),
                    compute_tlsa_records(&certificate, &block).unwrap(),
                    "{key_type}, {matching}"
                );
            }
            compute_tlsa_from_key(&key, &block("full", "sha256"))
                .expect_err("no certificate, no record of it");
        }
    }
}
