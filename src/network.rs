use std::{fs, path::Path};

use keri_controller::{IdentifierPrefix, LocationScheme};
use keri_core::oobi::Scheme;
use serde::{Deserialize, Serialize};
use url::Url;

const NETWORK_SCHEMA: &str = "hearsay.network/v1";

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
    #[error("the MVP requires exactly three witnesses, found {0}")]
    WitnessCount(usize),
    #[error("the MVP witness threshold must be 2, found {0}")]
    WitnessThreshold(u64),
    #[error("witness AID {0} is not a non-transferable basic prefix")]
    TransferableWitness(String),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub schema: String,
    pub witness_threshold: u64,
    pub witnesses: Vec<NetworkEndpoint>,
    pub watcher: NetworkEndpoint,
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
        if self.witnesses.len() != 3 {
            return Err(NetworkConfigError::WitnessCount(self.witnesses.len()));
        }
        if self.witness_threshold != 2 {
            return Err(NetworkConfigError::WitnessThreshold(self.witness_threshold));
        }
        for witness in &self.witnesses {
            if !matches!(witness.aid, IdentifierPrefix::Basic(_)) {
                return Err(NetworkConfigError::TransferableWitness(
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

    fn endpoint(port: u16) -> NetworkEndpoint {
        NetworkEndpoint {
            aid: BASIC_AID.parse().unwrap(),
            url: format!("http://127.0.0.1:{port}/").parse().unwrap(),
        }
    }

    #[test]
    fn accepts_the_mvp_network_shape() {
        let config = NetworkConfig {
            schema: NETWORK_SCHEMA.to_owned(),
            witness_threshold: 2,
            witnesses: vec![endpoint(3232), endpoint(3233), endpoint(3234)],
            watcher: endpoint(3235),
        };

        config.validate().unwrap();
        assert_eq!(config.witness_oobis().len(), 3);
    }

    #[test]
    fn rejects_an_incorrect_threshold() {
        let mut config = NetworkConfig {
            schema: NETWORK_SCHEMA.to_owned(),
            witness_threshold: 1,
            witnesses: vec![endpoint(3232), endpoint(3233), endpoint(3234)],
            watcher: endpoint(3235),
        };

        assert!(matches!(
            config.validate(),
            Err(NetworkConfigError::WitnessThreshold(1))
        ));

        config.witness_threshold = 2;
        config.validate().unwrap();
    }
}
