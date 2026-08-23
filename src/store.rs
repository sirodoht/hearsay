use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use keri_controller::{CesrPrimitive, IdentifierPrefix, SeedPrefix};
use serde::{Deserialize, Serialize};

const IDENTITY_SCHEMA: &str = "hearsay.identity/v1";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("State error: invalid alias {0:?}; use letters, numbers, '-' or '_'")]
    InvalidAlias(String),
    #[error("State error: identity alias {0:?} already exists")]
    IdentityExists(String),
    #[error("State error: identity alias {0:?} does not exist")]
    IdentityMissing(String),
    #[error("State error: organization alias {0:?} already exists")]
    OrganizationExists(String),
    #[error("State error: cannot read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("State error: cannot write {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
    #[error("State error: invalid JSON in {path}: {source}")]
    Json {
        path: String,
        source: serde_json::Error,
    },
    #[error("State error: unsupported identity metadata schema {0:?}")]
    Schema(String),
    #[error("State error: identity {0:?} has an unfinished rotation; rerun identity rotate")]
    PendingRotation(String),
    #[error(
        "Security error: key file {path} has mode {mode:o}; expected 600 (use --allow-insecure-permissions only for this local prototype)"
    )]
    InsecurePermissions { path: String, mode: u32 },
    #[error("State error: {0}")]
    Other(String),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityMetadata {
    pub schema: String,
    pub alias: String,
    pub aid: IdentifierPrefix,
    pub witness_receipts: usize,
}

#[derive(Clone, Debug)]
pub struct StoredIdentity {
    pub metadata: IdentityMetadata,
    pub current_seed: SeedPrefix,
    pub next_seed: SeedPrefix,
    pub db_path: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotationJournal {
    pub schema: String,
    pub aid: IdentifierPrefix,
    pub new_current_seed: SeedPrefix,
    pub new_next_seed: SeedPrefix,
}

#[derive(Clone, Debug)]
pub struct Home {
    root: PathBuf,
    allow_insecure_permissions: bool,
}

pub struct IdentityStaging {
    temp: tempfile::TempDir,
    destination: PathBuf,
}

impl Home {
    pub fn open(
        root: impl Into<PathBuf>,
        allow_insecure_permissions: bool,
    ) -> Result<Self, StoreError> {
        let root = root.into();
        create_private_dir(&root)?;
        create_private_dir(&root.join("keri"))?;
        for directory in [
            "contacts",
            "records",
            "envelopes",
            "organizations",
            "proposals",
            "proofs",
        ] {
            create_private_dir(&root.join(directory))?;
        }
        Ok(Self {
            root,
            allow_insecure_permissions,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.json")
    }

    pub fn begin_identity(&self, alias: &str) -> Result<IdentityStaging, StoreError> {
        validate_alias(alias)?;
        let destination = self.identity_dir(alias);
        if destination.exists() {
            return Err(StoreError::IdentityExists(alias.to_owned()));
        }
        let temp = tempfile::Builder::new()
            .prefix(&format!(".{alias}.creating-"))
            .tempdir_in(self.root.join("keri"))
            .map_err(|source| write_error(self.root.join("keri"), source))?;
        create_private_dir(&temp.path().join("db"))?;
        Ok(IdentityStaging { temp, destination })
    }

    pub fn load_identity(&self, alias: &str) -> Result<StoredIdentity, StoreError> {
        if self.rotation_journal_path(alias).exists() {
            return Err(StoreError::PendingRotation(alias.to_owned()));
        }
        self.load_identity_unchecked(alias)
    }

    pub fn load_identity_for_rotation(
        &self,
        alias: &str,
    ) -> Result<(StoredIdentity, Option<RotationJournal>), StoreError> {
        let stored = self.load_identity_unchecked(alias)?;
        let path = self.rotation_journal_path(alias);
        let journal = path.exists().then(|| read_json(&path)).transpose()?;
        Ok((stored, journal))
    }

    pub fn prepare_rotation(
        &self,
        alias: &str,
        aid: IdentifierPrefix,
        new_current_seed: SeedPrefix,
        new_next_seed: SeedPrefix,
    ) -> Result<RotationJournal, StoreError> {
        let journal = RotationJournal {
            schema: "hearsay.rotation-journal/v1".to_owned(),
            aid,
            new_current_seed,
            new_next_seed,
        };
        let path = self.rotation_journal_path(alias);
        write_private(
            &path,
            &serde_json::to_vec_pretty(&journal).map_err(|source| StoreError::Json {
                path: path.display().to_string(),
                source,
            })?,
        )?;
        Ok(journal)
    }

    pub fn finish_rotation(
        &self,
        alias: &str,
        journal: &RotationJournal,
        witness_receipts: usize,
    ) -> Result<(), StoreError> {
        let directory = self.identity_dir(alias);
        write_private(
            &directory.join("priv_key"),
            format!("{}\n", journal.new_current_seed.to_str()).as_bytes(),
        )?;
        write_private(
            &directory.join("next_priv_key"),
            format!("{}\n", journal.new_next_seed.to_str()).as_bytes(),
        )?;
        let metadata_path = directory.join("identity.json");
        let mut metadata: IdentityMetadata = read_json(&metadata_path)?;
        metadata.witness_receipts = witness_receipts;
        write_private(
            &metadata_path,
            &serde_json::to_vec_pretty(&metadata).map_err(|source| StoreError::Json {
                path: metadata_path.display().to_string(),
                source,
            })?,
        )?;
        fs::remove_file(self.rotation_journal_path(alias))
            .map_err(|source| write_error(self.rotation_journal_path(alias), source))
    }

    fn load_identity_unchecked(&self, alias: &str) -> Result<StoredIdentity, StoreError> {
        validate_alias(alias)?;
        let directory = self.identity_dir(alias);
        if !directory.is_dir() {
            return Err(StoreError::IdentityMissing(alias.to_owned()));
        }
        let metadata_path = directory.join("identity.json");
        let metadata: IdentityMetadata = read_json(&metadata_path)?;
        if metadata.schema != IDENTITY_SCHEMA {
            return Err(StoreError::Schema(metadata.schema));
        }
        if metadata.alias != alias {
            return Err(StoreError::Other(format!(
                "identity metadata alias {:?} does not match directory {alias:?}",
                metadata.alias
            )));
        }
        let current_path = directory.join("priv_key");
        let next_path = directory.join("next_priv_key");
        self.check_key_permissions(&current_path)?;
        self.check_key_permissions(&next_path)?;
        let current_seed = read_seed(&current_path)?;
        let next_seed = read_seed(&next_path)?;
        let id_text = read_text(&directory.join("id"))?;
        if id_text.trim() != metadata.aid.to_str() {
            return Err(StoreError::Other(format!(
                "identity AID file does not match metadata for alias {alias:?}"
            )));
        }
        Ok(StoredIdentity {
            metadata,
            current_seed,
            next_seed,
            db_path: directory.join("db"),
        })
    }

    pub fn verification_db(&self) -> Result<PathBuf, StoreError> {
        let path = self.root.join("keri").join("verification").join("db");
        create_private_dir(&path)?;
        Ok(path)
    }

    pub fn proof_verification_db(&self, root: &str) -> Result<PathBuf, StoreError> {
        let safe = root
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
        if root.is_empty() || !safe {
            return Err(StoreError::Other(
                "invalid proof root for verification store".to_owned(),
            ));
        }
        let path = self
            .root
            .join("keri")
            .join("verification")
            .join("proofs")
            .join(root)
            .join("db");
        create_private_dir(&path)?;
        Ok(path)
    }

    pub fn identity_aliases(&self) -> Result<Vec<String>, StoreError> {
        let root = self.root.join("keri");
        let entries = fs::read_dir(&root).map_err(|source| read_error(&root, source))?;
        let mut aliases = entries
            .filter_map(Result::ok)
            .filter(|entry| entry.path().join("identity.json").is_file())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect::<Vec<_>>();
        aliases.sort();
        Ok(aliases)
    }

    pub fn save_contact(
        &self,
        aid: &IdentifierPrefix,
        contact_json: &[u8],
        kel: &[u8],
    ) -> Result<(), StoreError> {
        let stem = aid.to_str();
        write_private(
            &self.root.join("contacts").join(format!("{stem}.json")),
            contact_json,
        )?;
        write_private(
            &self.root.join("contacts").join(format!("{stem}.cesr")),
            kel,
        )
    }

    pub fn load_contact_kel(&self, aid: &IdentifierPrefix) -> Result<Vec<u8>, StoreError> {
        let path = self
            .root
            .join("contacts")
            .join(format!("{}.cesr", aid.to_str()));
        fs::read(&path).map_err(|source| read_error(path, source))
    }

    pub fn load_contact_json(&self, aid: &IdentifierPrefix) -> Result<Vec<u8>, StoreError> {
        let path = self
            .root
            .join("contacts")
            .join(format!("{}.json", aid.to_str()));
        fs::read(&path).map_err(|source| read_error(path, source))
    }

    pub fn save_record(&self, said: &str, canonical_json: &[u8]) -> Result<(), StoreError> {
        write_private(
            &self.root.join("records").join(format!("{said}.json")),
            canonical_json,
        )
    }

    pub fn load_record(&self, said: &str) -> Result<Vec<u8>, StoreError> {
        validate_record_key(said)?;
        let path = self.root.join("records").join(format!("{said}.json"));
        fs::read(&path).map_err(|source| read_error(path, source))
    }

    pub fn save_envelope(&self, said: &str, bytes: &[u8]) -> Result<(), StoreError> {
        validate_record_key(said)?;
        write_private(
            &self.root.join("envelopes").join(format!("{said}.cesr")),
            bytes,
        )
    }

    pub fn load_envelope(&self, said: &str) -> Result<Vec<u8>, StoreError> {
        validate_record_key(said)?;
        let path = self.root.join("envelopes").join(format!("{said}.cesr"));
        fs::read(&path).map_err(|source| read_error(path, source))
    }

    pub fn save_organization(
        &self,
        alias: &str,
        metadata_json: &[u8],
        kel: &[u8],
    ) -> Result<(), StoreError> {
        validate_alias(alias)?;
        write_private(
            &self
                .root
                .join("organizations")
                .join(format!("{alias}.json")),
            metadata_json,
        )?;
        write_private(
            &self
                .root
                .join("organizations")
                .join(format!("{alias}.cesr")),
            kel,
        )
    }

    pub fn ensure_organization_absent(&self, alias: &str) -> Result<(), StoreError> {
        validate_alias(alias)?;
        if self
            .root
            .join("organizations")
            .join(format!("{alias}.json"))
            .exists()
        {
            return Err(StoreError::OrganizationExists(alias.to_owned()));
        }
        Ok(())
    }

    pub fn load_organization(&self, alias: &str) -> Result<Vec<u8>, StoreError> {
        validate_alias(alias)?;
        let path = self
            .root
            .join("organizations")
            .join(format!("{alias}.json"));
        fs::read(&path).map_err(|source| read_error(path, source))
    }

    pub fn load_organization_kel(&self, alias: &str) -> Result<Vec<u8>, StoreError> {
        validate_alias(alias)?;
        let path = self
            .root
            .join("organizations")
            .join(format!("{alias}.cesr"));
        fs::read(&path).map_err(|source| read_error(path, source))
    }

    pub fn acceptance_was_used(&self, said: &str) -> Result<bool, StoreError> {
        validate_record_key(said)?;
        Ok(self
            .root
            .join("envelopes")
            .join(format!("used-acceptance-{said}"))
            .exists())
    }

    pub fn mark_acceptance_used(&self, said: &str) -> Result<(), StoreError> {
        validate_record_key(said)?;
        write_private(
            &self
                .root
                .join("envelopes")
                .join(format!("used-acceptance-{said}")),
            b"used\n",
        )
    }

    pub fn mark_key_warning_shown(&self) -> Result<bool, StoreError> {
        let marker = self.root.join(".plaintext-key-warning-shown");
        if marker.exists() {
            return Ok(false);
        }
        write_private(&marker, b"acknowledged\n")?;
        Ok(true)
    }

    fn identity_dir(&self, alias: &str) -> PathBuf {
        self.root.join("keri").join(alias)
    }

    fn rotation_journal_path(&self, alias: &str) -> PathBuf {
        self.identity_dir(alias).join("rotation-journal.json")
    }

    fn check_key_permissions(&self, path: &Path) -> Result<(), StoreError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path)
                .map_err(|source| read_error(path, source))?
                .permissions()
                .mode()
                & 0o777;
            if mode & 0o077 != 0 && !self.allow_insecure_permissions {
                return Err(StoreError::InsecurePermissions {
                    path: path.display().to_string(),
                    mode,
                });
            }
        }
        Ok(())
    }
}

impl IdentityStaging {
    pub fn db_path(&self) -> PathBuf {
        self.temp.path().join("db")
    }

    pub fn commit(
        self,
        alias: &str,
        aid: &IdentifierPrefix,
        current_seed: &SeedPrefix,
        next_seed: &SeedPrefix,
        witness_receipts: usize,
    ) -> Result<(), StoreError> {
        let metadata = IdentityMetadata {
            schema: IDENTITY_SCHEMA.to_owned(),
            alias: alias.to_owned(),
            aid: aid.clone(),
            witness_receipts,
        };
        write_private(
            &self.temp.path().join("identity.json"),
            &serde_json::to_vec_pretty(&metadata).map_err(|source| StoreError::Json {
                path: self.temp.path().join("identity.json").display().to_string(),
                source,
            })?,
        )?;
        write_private(
            &self.temp.path().join("id"),
            format!("{}\n", aid.to_str()).as_bytes(),
        )?;
        write_private(
            &self.temp.path().join("priv_key"),
            format!("{}\n", current_seed.to_str()).as_bytes(),
        )?;
        write_private(
            &self.temp.path().join("next_priv_key"),
            format!("{}\n", next_seed.to_str()).as_bytes(),
        )?;

        let temp_path = self.temp.keep();
        fs::rename(&temp_path, &self.destination)
            .map_err(|source| write_error(&self.destination, source))?;
        Ok(())
    }
}

pub fn validate_alias(alias: &str) -> Result<(), StoreError> {
    if alias.is_empty()
        || alias.len() > 64
        || !alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(StoreError::InvalidAlias(alias.to_owned()));
    }
    Ok(())
}

fn validate_record_key(value: &str) -> Result<(), StoreError> {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        Ok(())
    } else {
        Err(StoreError::Other("invalid record key".to_owned()))
    }
}

fn create_private_dir(path: &Path) -> Result<(), StoreError> {
    fs::create_dir_all(path).map_err(|source| write_error(path, source))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|source| write_error(path, source))?;
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let parent = path
        .parent()
        .ok_or_else(|| StoreError::Other(format!("{} has no parent directory", path.display())))?;
    create_private_dir(parent)?;
    let mut temp =
        tempfile::NamedTempFile::new_in(parent).map_err(|source| write_error(parent, source))?;
    temp.write_all(bytes)
        .and_then(|_| temp.as_file().sync_all())
        .map_err(|source| write_error(path, source))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| write_error(path, source))?;
    }
    temp.persist(path)
        .map_err(|error| write_error(path, error.error))?;
    Ok(())
}

fn read_text(path: &Path) -> Result<String, StoreError> {
    fs::read_to_string(path).map_err(|source| read_error(path, source))
}

fn read_seed(path: &Path) -> Result<SeedPrefix, StoreError> {
    read_text(path)?.trim().parse().map_err(|error| {
        StoreError::Other(format!("invalid CESR seed in {}: {error}", path.display()))
    })
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, StoreError> {
    let bytes = fs::read(path).map_err(|source| read_error(path, source))?;
    serde_json::from_slice(&bytes).map_err(|source| StoreError::Json {
        path: path.display().to_string(),
        source,
    })
}

fn read_error(path: impl AsRef<Path>, source: std::io::Error) -> StoreError {
    StoreError::Read {
        path: path.as_ref().display().to_string(),
        source,
    }
}

fn write_error(path: impl AsRef<Path>, source: std::io::Error) -> StoreError {
    StoreError::Write {
        path: path.as_ref().display().to_string(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_alias_path_traversal() {
        for alias in ["", "../theo", "theo/george", ".", "with space"] {
            assert!(validate_alias(alias).is_err(), "accepted {alias:?}");
        }
        for alias in ["theo", "zarinah_2", "embassy-local"] {
            validate_alias(alias).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_readable_key_material() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let home = Home::open(root.path().join("home"), false).unwrap();
        let staging = home.begin_identity("theo").unwrap();
        let aid: IdentifierPrefix = "EDe97LT2jAfzZVorE1rnEHvBc064wWnGelgCY2o5hGSb"
            .parse()
            .unwrap();
        let seed: SeedPrefix = "AK8F6AAiYDpXlWdj2O5F5-6wNCCNJh2A4XOlqwR_HwwH"
            .parse()
            .unwrap();
        staging.commit("theo", &aid, &seed, &seed, 2).unwrap();
        let key_path = home.root().join("keri/theo/priv_key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();

        assert!(matches!(
            home.load_identity("theo"),
            Err(StoreError::InsecurePermissions { mode: 0o640, .. })
        ));
        let override_home = Home::open(home.root(), true).unwrap();
        override_home.load_identity("theo").unwrap();
    }
}
