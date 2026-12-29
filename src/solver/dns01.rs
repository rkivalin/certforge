use std::slice;
use std::time::Duration;

use hickory_proto::rr::Name;

use crate::acme::ChallengeInfo;
use crate::config::DnsClientConfig;
use crate::dns::tsig;
use crate::dns::update::DnsUpdater;
use crate::error::{Error, Result};

/// DNS-01 challenge solver using RFC 2136 dynamic updates.
///
/// It sends the records of an order in one update for each zone, so that a
/// zone changes once: BIND notifies the secondaries of a change that follows
/// another only `notify-delay` later, 5 seconds by default.
pub struct Dns01Solver {
    dns_config: DnsClientConfig,
    propagation_delay: Duration,
}

impl Dns01Solver {
    pub fn new(dns_config: DnsClientConfig, propagation_delay: Duration) -> Self {
        Self {
            dns_config,
            propagation_delay,
        }
    }

    /// Strip wildcard prefix for DNS-01 challenge name.
    /// Per RFC 8555 §8.4, the challenge for *.example.com uses _acme-challenge.example.com.
    fn base_domain(identifier: &str) -> &str {
        identifier.strip_prefix("*.").unwrap_or(identifier)
    }

    fn resolve_zone(&self, txt_name: &str) -> Result<&str> {
        self.dns_config.find_zone(txt_name).ok_or_else(|| {
            Error::DnsUpdate(format!(
                "no matching zone for '{txt_name}' in zones {:?}",
                self.dns_config.all_zones()
            ))
        })
    }

    /// The TXT records of `challenges`, by their zones.
    fn by_zone<'a>(&'a self, challenges: &'a [ChallengeInfo]) -> Result<Vec<ZoneRecords<'a>>> {
        let mut zones: Vec<ZoneRecords> = Vec::new();
        for challenge in challenges {
            let base = Self::base_domain(&challenge.identifier);
            let txt_name = format!("_acme-challenge.{base}");
            let zone = self.resolve_zone(&txt_name)?;
            let name = Name::from_ascii(&txt_name)
                .map_err(|e| Error::DnsUpdate(format!("invalid TXT name: {e}")))?;

            let index = match zones.iter().position(|each| each.zone == zone) {
                Some(index) => index,
                None => {
                    zones.push(ZoneRecords {
                        zone,
                        origin: Name::from_ascii(zone)
                            .map_err(|e| Error::DnsUpdate(format!("invalid zone: {e}")))?,
                        identifiers: Vec::new(),
                        records: Vec::new(),
                    });
                    zones.len() - 1
                }
            };
            zones[index].identifiers.push(&challenge.identifier);
            zones[index].records.push((name, &challenge.dns_value));
        }
        Ok(zones)
    }

    async fn connect(&self) -> Result<DnsUpdater> {
        let signer = tsig::load_tsig_signer(&self.dns_config).await?;
        DnsUpdater::connect(&self.dns_config, signer).await
    }

    async fn publish(&self, records: &ZoneRecords<'_>) -> Result<()> {
        for (identifier, txt_name) in records.names() {
            tracing::debug!(
                %identifier,
                zone = %records.zone,
                server = %self.dns_config.server,
                %txt_name,
                "publishing DNS-01 challenge TXT record"
            );
        }
        let mut updater = self.connect().await?;
        updater
            .add_txt_records(&records.origin, &records.records, 60)
            .await
    }

    async fn delete(&self, records: &ZoneRecords<'_>) -> Result<()> {
        for (identifier, txt_name) in records.names() {
            tracing::debug!(
                %identifier,
                %txt_name,
                "cleaning up DNS-01 challenge TXT record"
            );
        }
        let mut updater = self.connect().await?;
        updater
            .delete_txt_records(&records.origin, &records.records)
            .await
    }
}

/// The TXT records of the challenges whose names are in one zone.
struct ZoneRecords<'a> {
    zone: &'a str,
    origin: Name,
    /// What each record validates.
    identifiers: Vec<&'a str>,
    /// Each record, as its name and its value.
    records: Vec<(Name, &'a str)>,
}

impl ZoneRecords<'_> {
    /// What each record validates, and its name.
    fn names(&self) -> impl Iterator<Item = (&str, &Name)> {
        let names = self.records.iter().map(|(name, _)| name);
        self.identifiers.iter().copied().zip(names)
    }
}

#[async_trait::async_trait]
impl super::Solver for Dns01Solver {
    async fn present(&self, challenge: &ChallengeInfo) -> Result<()> {
        self.present_all(slice::from_ref(challenge)).await
    }

    async fn cleanup(&self, challenge: &ChallengeInfo) -> Result<()> {
        for records in self.by_zone(slice::from_ref(challenge))? {
            self.delete(&records).await?;
        }
        Ok(())
    }

    async fn present_all(&self, challenges: &[ChallengeInfo]) -> Result<()> {
        for records in self.by_zone(challenges)? {
            self.publish(&records).await?;
        }
        Ok(())
    }

    async fn cleanup_all(&self, challenges: &[ChallengeInfo]) {
        let zones = match self.by_zone(challenges) {
            Ok(zones) => zones,
            Err(e) => {
                tracing::warn!(error = %e, "failed to clean up challenges");
                return;
            }
        };
        for records in zones {
            if let Err(e) = self.delete(&records).await {
                let identifier = records.identifiers.join(", ");
                tracing::warn!(%identifier, error = %e, "failed to clean up challenge");
            }
        }
    }

    fn propagation_delay(&self) -> Option<Duration> {
        Some(self.propagation_delay)
    }
}
