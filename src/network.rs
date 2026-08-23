use std::{collections::HashSet, fs, path::Path};

use keri_controller::{IdentifierPrefix, LocationScheme};
use keri_core::oobi::Scheme;
use serde::{Deserialize, Serialize};
use url::Url;

const NETWORK_SCHEMA: &str = "hearsay.network/v2";

#[derive(Debug, thiserror::Error)]
pub enum NetworkConfigError {
    #[error("cannot read network configuration {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid network configuration JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported network schema {0:?}")]
    Schema(String),
    #[error("the network requires at least one witness, found {0}")]
    WitnessCount(usize),
    #[error("witness threshold must be between 1 and {witnesses}, found {threshold}")]
    WitnessThreshold { threshold: u64, witnesses: usize },
    #[error("witness AID {0} is not a non-transferable basic prefix")]
    TransferableWitness(String),
    #[error("witness AID {0} is configured more than once")]
    DuplicateWitness(String),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub schema: String,
    pub witness_threshold: u64,
    pub witnesses: Vec<NetworkEndpoint>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEndpoint {
    pub aid: IdentifierPrefix,
    pub url: Url,
}

impl NetworkConfig {
    pub fn load(path: &Path) -> Result<Self, NetworkConfigError> {
        let bytes = fs::read(path).map_err(|source| NetworkConfigError::Read {
            path: path.display().to_string(),
            source,
        })?;
        let config: Self = serde_json::from_slice(&bytes)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), NetworkConfigError> {
        if self.schema != NETWORK_SCHEMA {
            return Err(NetworkConfigError::Schema(self.schema.clone()));
        }
        if self.witnesses.is_empty() {
            return Err(NetworkConfigError::WitnessCount(self.witnesses.len()));
        }
        if self.witness_threshold == 0 || self.witness_threshold > self.witnesses.len() as u64 {
            return Err(NetworkConfigError::WitnessThreshold {
                threshold: self.witness_threshold,
                witnesses: self.witnesses.len(),
            });
        }
        let mut configured = HashSet::new();
        for witness in &self.witnesses {
            if !matches!(witness.aid, IdentifierPrefix::Basic(_)) {
                return Err(NetworkConfigError::TransferableWitness(
                    witness.aid.to_string(),
                ));
            }
            if !configured.insert(witness.aid.to_string()) {
                return Err(NetworkConfigError::DuplicateWitness(
                    witness.aid.to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn witness_oobis(&self) -> Vec<LocationScheme> {
        self.witnesses.iter().map(NetworkEndpoint::oobi).collect()
    }
}

impl NetworkEndpoint {
    pub(crate) fn oobi(&self) -> LocationScheme {
        LocationScheme {
            eid: self.aid.clone(),
            scheme: Scheme::Http,
            url: self.url.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASIC_AID: &str = "BC9XftCqV7zskN2wgsjvhpTGw6Z7Yrmdrk26TpgCZbfO";
    const BASIC_AID_2: &str = "BJq7UABlttINuWJh1Xl2lkqZG4NTdUdqnbFJDa6ZyxCC";
    const BASIC_AID_3: &str = "BLY9d_hNrzXD8xTR7FA_OF1oZokIEZZlJFCLi3nF8gEy";

    fn endpoint(aid: &str, port: u16) -> NetworkEndpoint {
        NetworkEndpoint {
            aid: aid.parse().unwrap(),
            url: format!("http://127.0.0.1:{port}/").parse().unwrap(),
        }
    }

    #[test]
    fn accepts_one_or_more_witnesses() {
        let config = NetworkConfig {
            schema: NETWORK_SCHEMA.to_owned(),
            witness_threshold: 1,
            witnesses: vec![endpoint(BASIC_AID, 3232)],
        };

        config.validate().unwrap();
        assert_eq!(config.witness_oobis().len(), 1);

        let multiple = NetworkConfig {
            schema: NETWORK_SCHEMA.to_owned(),
            witness_threshold: 2,
            witnesses: vec![
                endpoint(BASIC_AID, 3232),
                endpoint(BASIC_AID_2, 3233),
                endpoint(BASIC_AID_3, 3234),
            ],
        };
        multiple.validate().unwrap();
    }

    #[test]
    fn rejects_an_empty_witness_set_and_impossible_threshold() {
        let empty = NetworkConfig {
            schema: NETWORK_SCHEMA.to_owned(),
            witness_threshold: 1,
            witnesses: Vec::new(),
        };
        assert!(matches!(
            empty.validate(),
            Err(NetworkConfigError::WitnessCount(0))
        ));

        let config = NetworkConfig {
            schema: NETWORK_SCHEMA.to_owned(),
            witness_threshold: 2,
            witnesses: vec![endpoint(BASIC_AID, 3232)],
        };
        assert!(matches!(
            config.validate(),
            Err(NetworkConfigError::WitnessThreshold {
                threshold: 2,
                witnesses: 1
            })
        ));

        let duplicate = NetworkConfig {
            schema: NETWORK_SCHEMA.to_owned(),
            witness_threshold: 2,
            witnesses: vec![endpoint(BASIC_AID, 3232), endpoint(BASIC_AID, 3233)],
        };
        assert!(matches!(
            duplicate.validate(),
            Err(NetworkConfigError::DuplicateWitness(_))
        ));
    }
}
