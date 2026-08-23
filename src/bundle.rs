use std::{
    collections::{BTreeMap, HashSet},
    fs::File,
    io::{Read, Write},
    path::{Component, Path},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::{write::SimpleFileOptions, CompressionMethod, DateTime, ZipArchive, ZipWriter};

const BUNDLE_SCHEMA: &str = "hearsay.bundle/v1";
const MAX_FILES: usize = 128;
const MAX_UNCOMPRESSED_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("Bundle error: cannot read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("Bundle error: cannot write {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
    #[error("Bundle error: invalid ZIP: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("Bundle error: invalid manifest JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Bundle error: unsafe path {0:?}")]
    UnsafePath(String),
    #[error("Bundle error: duplicate path {0:?}")]
    DuplicatePath(String),
    #[error("Bundle error: too many files; maximum is {MAX_FILES}")]
    TooManyFiles,
    #[error("Bundle error: uncompressed data exceeds {MAX_UNCOMPRESSED_BYTES} bytes")]
    TooLarge,
    #[error("Bundle error: nested archives are not supported ({0})")]
    NestedArchive(String),
    #[error("Bundle error: manifest is missing")]
    MissingManifest,
    #[error("Bundle error: unsupported schema {0:?}")]
    Schema(String),
    #[error("Bundle error: manifest kind {found:?}; expected {expected:?}")]
    Kind { expected: String, found: String },
    #[error("Bundle error: manifest does not list {0:?}")]
    UnlistedFile(String),
    #[error("Bundle error: manifest lists missing file {0:?}")]
    MissingFile(String),
    #[error("Bundle error: SHA-256 mismatch for {0:?}")]
    HashMismatch(String),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub kind: String,
    pub root_record: String,
    pub files: Vec<ManifestFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug)]
pub struct Bundle {
    pub manifest: Manifest,
    files: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug)]
pub struct BundleBuilder {
    kind: String,
    root_record: String,
    files: BTreeMap<String, Vec<u8>>,
}

impl BundleBuilder {
    pub fn new(kind: impl Into<String>, root_record: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            root_record: root_record.into(),
            files: BTreeMap::new(),
        }
    }

    pub fn add(
        mut self,
        path: impl Into<String>,
        bytes: impl Into<Vec<u8>>,
    ) -> Result<Self, BundleError> {
        let path = path.into();
        validate_path(&path)?;
        if path == "manifest.json" || self.files.insert(path.clone(), bytes.into()).is_some() {
            return Err(BundleError::DuplicatePath(path));
        }
        enforce_limits(&self.files)?;
        Ok(self)
    }

    pub fn write(self, path: &Path) -> Result<(), BundleError> {
        enforce_limits(&self.files)?;
        let files = self
            .files
            .iter()
            .map(|(path, bytes)| ManifestFile {
                path: path.clone(),
                sha256: sha256(bytes),
            })
            .collect();
        let manifest = Manifest {
            schema: BUNDLE_SCHEMA.to_owned(),
            kind: self.kind,
            root_record: self.root_record,
            files,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(|source| BundleError::Write {
            path: parent.display().to_string(),
            source,
        })?;
        let mut temp =
            tempfile::NamedTempFile::new_in(parent).map_err(|source| BundleError::Write {
                path: path.display().to_string(),
                source,
            })?;
        {
            let mut zip = ZipWriter::new(temp.as_file_mut());
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .last_modified_time(DateTime::default());
            zip.start_file("manifest.json", options)?;
            zip.write_all(&manifest_bytes)
                .map_err(|source| BundleError::Write {
                    path: path.display().to_string(),
                    source,
                })?;
            for (entry_path, bytes) in self.files {
                zip.start_file(entry_path, options)?;
                zip.write_all(&bytes).map_err(|source| BundleError::Write {
                    path: path.display().to_string(),
                    source,
                })?;
            }
            zip.finish()?;
        }
        temp.as_file()
            .sync_all()
            .map_err(|source| BundleError::Write {
                path: path.display().to_string(),
                source,
            })?;
        temp.persist(path).map_err(|error| BundleError::Write {
            path: path.display().to_string(),
            source: error.error,
        })?;
        Ok(())
    }
}

impl Bundle {
    pub fn read(path: &Path, expected_kind: &str) -> Result<Self, BundleError> {
        let bundle = Self::read_any(path)?;
        if bundle.manifest.kind != expected_kind {
            return Err(BundleError::Kind {
                expected: expected_kind.to_owned(),
                found: bundle.manifest.kind,
            });
        }
        Ok(bundle)
    }

    pub fn read_any(path: &Path) -> Result<Self, BundleError> {
        let file = File::open(path).map_err(|source| BundleError::Read {
            path: path.display().to_string(),
            source,
        })?;
        let mut archive = ZipArchive::new(file)?;
        if archive.len().saturating_sub(1) > MAX_FILES {
            return Err(BundleError::TooManyFiles);
        }
        let mut files = BTreeMap::new();
        let mut total = 0_u64;
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index)?;
            let name = entry.name().to_owned();
            validate_path(&name)?;
            if entry.is_dir() {
                return Err(BundleError::UnsafePath(name));
            }
            let remaining = MAX_UNCOMPRESSED_BYTES
                .checked_sub(total)
                .ok_or(BundleError::TooLarge)?;
            if entry.size() > remaining {
                return Err(BundleError::TooLarge);
            }
            let mut bytes = Vec::with_capacity(entry.size() as usize);
            entry
                .by_ref()
                .take(remaining + 1)
                .read_to_end(&mut bytes)
                .map_err(|source| BundleError::Read {
                    path: format!("{}:{name}", path.display()),
                    source,
                })?;
            total = total
                .checked_add(bytes.len() as u64)
                .ok_or(BundleError::TooLarge)?;
            if total > MAX_UNCOMPRESSED_BYTES {
                return Err(BundleError::TooLarge);
            }
            if name != "manifest.json" && bytes.starts_with(b"PK\x03\x04") {
                return Err(BundleError::NestedArchive(name));
            }
            if files.insert(name.clone(), bytes).is_some() {
                return Err(BundleError::DuplicatePath(name));
            }
        }

        let manifest_bytes = files
            .remove("manifest.json")
            .ok_or(BundleError::MissingManifest)?;
        let manifest: Manifest = serde_json::from_slice(&manifest_bytes)?;
        if manifest.schema != BUNDLE_SCHEMA {
            return Err(BundleError::Schema(manifest.schema));
        }
        let mut listed = HashSet::new();
        for listed_file in &manifest.files {
            validate_path(&listed_file.path)?;
            if !listed.insert(listed_file.path.clone()) {
                return Err(BundleError::DuplicatePath(listed_file.path.clone()));
            }
            let bytes = files
                .get(&listed_file.path)
                .ok_or_else(|| BundleError::MissingFile(listed_file.path.clone()))?;
            if sha256(bytes) != listed_file.sha256 {
                return Err(BundleError::HashMismatch(listed_file.path.clone()));
            }
        }
        if let Some(unlisted) = files.keys().find(|path| !listed.contains(*path)) {
            return Err(BundleError::UnlistedFile(unlisted.clone()));
        }
        Ok(Self { manifest, files })
    }

    pub fn file(&self, path: &str) -> Result<&[u8], BundleError> {
        self.files
            .get(path)
            .map(Vec::as_slice)
            .ok_or_else(|| BundleError::MissingFile(path.to_owned()))
    }

    pub fn files(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.files
            .iter()
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
    }
}

fn validate_path(path: &str) -> Result<(), BundleError> {
    let candidate = Path::new(path);
    if path.is_empty()
        || path.contains('\\')
        || candidate.is_absolute()
        || candidate.components().any(|component| {
            matches!(
                component,
                Component::CurDir
                    | Component::ParentDir
                    | Component::RootDir
                    | Component::Prefix(_)
            )
        })
    {
        return Err(BundleError::UnsafePath(path.to_owned()));
    }
    Ok(())
}

fn enforce_limits(files: &BTreeMap<String, Vec<u8>>) -> Result<(), BundleError> {
    if files.len() > MAX_FILES {
        return Err(BundleError::TooManyFiles);
    }
    let total = files
        .values()
        .try_fold(0_u64, |total, bytes| total.checked_add(bytes.len() as u64));
    if !matches!(total, Some(size) if size <= MAX_UNCOMPRESSED_BYTES) {
        return Err(BundleError::TooLarge);
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_is_deterministic_and_hash_checked() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first.hsy");
        let second = root.path().join("second.hsy");
        for path in [&first, &second] {
            BundleBuilder::new("contact", "Eroot")
                .add("contacts/Eroot.json", br#"{"aid":"Eroot"}"#.to_vec())
                .unwrap()
                .write(path)
                .unwrap();
        }
        assert_eq!(
            std::fs::read(&first).unwrap(),
            std::fs::read(&second).unwrap()
        );
        let bundle = Bundle::read(&first, "contact").unwrap();
        assert_eq!(
            bundle.file("contacts/Eroot.json").unwrap(),
            br#"{"aid":"Eroot"}"#
        );
    }

    #[test]
    fn rejects_traversal_and_oversized_inputs() {
        assert!(matches!(
            BundleBuilder::new("contact", "root").add("../secret", b"x".to_vec()),
            Err(BundleError::UnsafePath(_))
        ));
        assert!(matches!(
            BundleBuilder::new("contact", "root")
                .add("large", vec![0; MAX_UNCOMPRESSED_BYTES as usize + 1]),
            Err(BundleError::TooLarge)
        ));
    }

    #[test]
    fn rejects_duplicate_paths_and_nested_archives() {
        assert!(matches!(
            BundleBuilder::new("contact", "root")
                .add("contacts/root.json", b"one".to_vec())
                .unwrap()
                .add("contacts/root.json", b"two".to_vec()),
            Err(BundleError::DuplicatePath(_))
        ));

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nested.hsy");
        BundleBuilder::new("contact", "root")
            .add("nested.zip", b"PK\x03\x04payload".to_vec())
            .unwrap()
            .write(&path)
            .unwrap();
        assert!(matches!(
            Bundle::read_any(&path),
            Err(BundleError::NestedArchive(_))
        ));
    }
}
