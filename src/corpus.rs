mod archive;
mod automatic;
pub(crate) mod bootstrap;
mod catalog;
mod git;
mod manifest;
mod source;

pub(crate) use automatic::prepare_default;

use crate::scanner::overlay_store::{parse_overlay, OverlayError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum CorpusError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("Invalid repository source: {0}")]
    InvalidSource(String),
    #[error("Invalid corpus installation state: {0}")]
    State(String),
    #[error("Git operation failed: {0}")]
    Git(String),
    #[error("Invalid overlay corpus: {0}")]
    InvalidCorpus(String),
    #[error("Corpus archive failed: {0}")]
    Archive(String),
    #[error("Corpus archive not found: {0}")]
    ArchiveMissing(String),
    #[error("Corpus name '{name}' is already used by an installation from {installed}; rerun with --force to replace it, or remove it with 'callpact corpus remove {name}'")]
    NameConflict {
        name: String,
        installed: String,
        requested: String,
    },
    #[error("No corpus source available: {0}")]
    NoSource(String),
    #[error("Unsupported corpus: {0}")]
    UnsupportedCorpus(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct SnapshotId(String);

impl SnapshotId {
    fn new() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct InstalledCorpus {
    pub name: String,
    pub repository: String,
    pub reference: String,
    /// Git commit for a Git source, sha256 of the archive bytes for a release.
    pub commit: String,
    /// How the corpus was obtained. Catalogs written before archive sources
    /// existed omit this; those installations were all Git.
    #[serde(default)]
    pub source: SourceKind,
    pub subdirectory: PathBuf,
    pub snapshot: SnapshotId,
    pub overlay_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<manifest::CorpusManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdirectory_override: Option<PathBuf>,
}

/// Which identity a corpus records. A Git source resolves a commit; a release
/// archive records the digest of its bytes. Naming the kind keeps consumers
/// from inferring it from the shape of the value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SourceKind {
    #[default]
    Git,
    Archive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CorpusStore {
    root: PathBuf,
    timeout: Duration,
}

struct PendingDirectory {
    path: PathBuf,
    published: bool,
}

impl PendingDirectory {
    fn create(path: PathBuf) -> Result<Self, CorpusError> {
        std::fs::create_dir(&path)?;
        Ok(Self {
            path,
            published: false,
        })
    }
}

impl Drop for PendingDirectory {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

impl CorpusStore {
    pub(crate) fn new(config: &crate::config::CallPactConfig) -> Self {
        Self {
            root: config.config_dir.join("corpora"),
            timeout: Duration::from_secs(config.default_timeout),
        }
    }

    pub(crate) fn list(&self) -> Result<Vec<InstalledCorpus>, CorpusError> {
        Ok(catalog::read(&self.root)?.corpora)
    }

    /// Install or replace one corpus.
    ///
    /// `replace` is the operator's consent to overwrite an installation that
    /// uses the same name from a different source. Without it a name collision
    /// is refused, so a fork that keeps `name: cli-permissions` cannot silently
    /// displace the rules a machine already trusts.
    pub(crate) fn install(
        &self,
        repository: &str,
        name: Option<&str>,
        reference: Option<&str>,
        subdirectory: Option<&Path>,
        replace: bool,
    ) -> Result<InstalledCorpus, CorpusError> {
        let resolved = source::resolve(repository, reference)?;
        let use_manifest_name = name.is_none();
        if let Some(name) = name {
            source::validate_name(name)?;
        }
        let name = name.unwrap_or(&resolved.repository.name).to_string();
        source::validate_reference(&resolved.reference)?;
        if let Some(subdirectory) = subdirectory {
            source::validate_subdirectory(subdirectory)?;
        }
        let _lock = catalog::Lock::acquire(&self.root)?;
        let mut catalog = catalog::read(&self.root)?;
        let mut corpus = InstalledCorpus {
            name,
            repository: resolved.repository.location,
            reference: resolved.reference,
            commit: String::new(),
            source: SourceKind::Git,
            subdirectory: subdirectory.unwrap_or(Path::new("overlays")).into(),
            snapshot: SnapshotId::new(),
            overlay_count: 0,
            manifest: None,
            subdirectory_override: subdirectory.map(Path::to_path_buf),
        };
        let staging = self.fetch(&mut corpus)?;
        resolve_installation_name(&mut corpus, use_manifest_name)?;
        let name = corpus.name.clone();
        let mut set_aside = None;
        if let Some(index) = catalog
            .corpora
            .iter()
            .position(|installed| installed.name == corpus.name)
        {
            if !replace {
                return Err(name_conflict(
                    &corpus.name,
                    &corpus.repository,
                    &catalog.corpora[index].repository,
                ));
            }
            // Move the old package aside before the new one claims the name,
            // and keep it until the catalog records the replacement.
            let package = catalog::package_path(&self.root, &name);
            if package.try_exists()? {
                let trash = self.root.join(format!(".replace-{}", uuid::Uuid::new_v4()));
                std::fs::rename(&package, &trash)?;
                set_aside = Some(trash);
            }
            catalog.corpora.remove(index);
        }
        match self.register_installation(catalog, corpus, staging) {
            Ok(installed) => {
                if let Some(trash) = set_aside {
                    let _ = std::fs::remove_dir_all(trash);
                }
                Ok(installed)
            }
            Err(error) => {
                if let Some(trash) = set_aside {
                    let _ = std::fs::rename(trash, catalog::package_path(&self.root, &name));
                }
                Err(error)
            }
        }
    }

    fn register_installation(
        &self,
        mut catalog: catalog::Catalog,
        corpus: InstalledCorpus,
        staging: tempfile::TempDir,
    ) -> Result<InstalledCorpus, CorpusError> {
        let packages = self.root.join("packages");
        std::fs::create_dir_all(&packages)?;
        catalog::reject_symlink(&packages)?;
        let mut package =
            PendingDirectory::create(catalog::package_path(&self.root, &corpus.name))?;
        catalog::write_owner(&self.root, &corpus)?;
        let mut snapshot = self.publish_snapshot(&corpus, staging)?;
        catalog.corpora.push(corpus.clone());
        catalog::save(&self.root, &catalog)?;
        package.published = true;
        snapshot.published = true;
        Ok(corpus)
    }

    pub(crate) fn update(
        &self,
        name: &str,
        reference: Option<&str>,
    ) -> Result<InstalledCorpus, CorpusError> {
        source::validate_name(name)?;
        let _lock = catalog::Lock::acquire(&self.root)?;
        let mut catalog = catalog::read(&self.root)?;
        let index = catalog
            .corpora
            .iter()
            .position(|corpus| corpus.name == name)
            .ok_or_else(|| CorpusError::State(format!("Corpus '{name}' is not installed")))?;
        let mut corpus = catalog.corpora[index].clone();
        if let Some(reference) = reference {
            if source::is_archive_location(&corpus.repository) {
                return Err(CorpusError::InvalidSource(
                    "This corpus was installed from an archive URL; reinstall with the URL of the release you want".into(),
                ));
            }
            source::validate_reference(reference)?;
            corpus.reference = reference.into();
        }
        corpus.snapshot = SnapshotId::new();
        let staging = self.fetch(&mut corpus)?;
        let mut snapshot = self.publish_snapshot(&corpus, staging)?;
        catalog.corpora[index] = corpus.clone();
        catalog::save(&self.root, &catalog)?;
        snapshot.published = true;
        // Older snapshots remain until removal so concurrent scans can finish.
        Ok(corpus)
    }

    pub(crate) fn remove(&self, name: &str) -> Result<(), CorpusError> {
        source::validate_name(name)?;
        let _lock = catalog::Lock::acquire(&self.root)?;
        let mut catalog = catalog::read(&self.root)?;
        let index = catalog
            .corpora
            .iter()
            .position(|corpus| corpus.name == name)
            .ok_or_else(|| CorpusError::State(format!("Corpus '{name}' is not installed")))?;
        let corpus = catalog.corpora.remove(index);
        let package = catalog::package_path(&self.root, &corpus.name);
        let trash = self.root.join(format!(".remove-{}", uuid::Uuid::new_v4()));
        std::fs::rename(&package, &trash)?;
        if let Err(error) = catalog::save(&self.root, &catalog) {
            std::fs::rename(&trash, &package)?;
            return Err(error);
        }
        std::fs::remove_dir_all(trash)?;
        Ok(())
    }

    fn fetch(&self, corpus: &mut InstalledCorpus) -> Result<tempfile::TempDir, CorpusError> {
        let staging = tempfile::tempdir_in(&self.root)?;
        let checkout = staging.path().join("checkout");
        let source = source::from_installed(&corpus.repository, &corpus.reference)?;
        corpus.source = match &source {
            source::InstallSource::Git { .. } => SourceKind::Git,
            source::InstallSource::Archive { .. } => SourceKind::Archive,
        };
        corpus.commit = match source {
            source::InstallSource::Git {
                repository,
                reference,
            } => git::checkout(&repository, &reference, &checkout, self.timeout)?,
            source::InstallSource::Archive { url } => {
                match fetch_release(corpus, &url, &checkout, self.timeout) {
                    Ok(digest) => digest,
                    // Discovery happens once: a repository that publishes no
                    // release is fetched with Git, and the recorded reference
                    // becomes HEAD so a later refresh reproduces that choice
                    // instead of asking the remote again.
                    Err(CorpusError::ArchiveMissing(detail))
                        if source::may_fall_back_to_git(&corpus.repository, &corpus.reference) =>
                    {
                        tracing::warn!(
                            repository = %corpus.repository,
                            %detail,
                            "No release archive; using the repository's Git history"
                        );
                        corpus.reference = source::git_head_reference().into();
                        corpus.source = SourceKind::Git;
                        match git::checkout(
                            &corpus.repository,
                            source::git_head_reference(),
                            &checkout,
                            self.timeout,
                        ) {
                            Ok(commit) => commit,
                            Err(error) => {
                                return Err(CorpusError::NoSource(format!(
                                    "{detail}; the Git fallback also failed: {error}"
                                )))
                            }
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        let next = manifest::read(&checkout)?;
        if source::official_latest(&corpus.repository, &corpus.reference) {
            check_release_progress(corpus.manifest.as_ref(), next.as_ref())?;
        }
        corpus.manifest = next;
        if corpus.subdirectory_override.is_none() {
            if let Some(manifest) = &corpus.manifest {
                corpus.subdirectory = manifest.overlay_directory.clone();
            }
        }
        let overlays = checked_directory(&checkout, &corpus.subdirectory)?;
        corpus.overlay_count = validate_corpus(&overlays, corpus.manifest.as_ref())?;
        Ok(staging)
    }

    fn publish_snapshot(
        &self,
        corpus: &InstalledCorpus,
        staging: tempfile::TempDir,
    ) -> Result<PendingDirectory, CorpusError> {
        let path = catalog::package_path(&self.root, &corpus.name).join(corpus.snapshot.as_str());
        std::fs::rename(staging.path().join("checkout"), &path)?;
        Ok(PendingDirectory {
            path,
            published: false,
        })
    }
}

/// Explain a corpus name collision.
///
/// `--refresh` only reproduces the installation that is already recorded. When
/// the request names a different source, following that advice repeats this
/// same error forever, so the remedy is to remove it or rename the corpus in
/// its manifest.
fn name_conflict(name: &str, requested: &str, installed: &str) -> CorpusError {
    if bootstrap::same_repository(requested, installed) {
        CorpusError::State(format!(
            "Corpus '{name}' is installed; use callpact init --overlays {requested} --refresh"
        ))
    } else {
        CorpusError::NameConflict {
            name: name.into(),
            installed: installed.into(),
            requested: requested.into(),
        }
    }
}

fn resolve_installation_name(
    corpus: &mut InstalledCorpus,
    use_manifest_name: bool,
) -> Result<(), CorpusError> {
    if let Some(manifest) = &corpus.manifest {
        if use_manifest_name {
            corpus.name = manifest.name.clone();
        }
    }
    source::validate_name(&corpus.name)
}

/// A new consumer may arrive before the first schema2 release. Only an
/// actual missing asset permits bootstrapping from the frozen legacy alias.
fn fetch_release(
    corpus: &InstalledCorpus,
    url: &str,
    checkout: &Path,
    timeout: Duration,
) -> Result<String, CorpusError> {
    match archive::fetch(url, checkout, timeout) {
        Err(CorpusError::ArchiveMissing(_))
            if source::official_latest(&corpus.repository, &corpus.reference)
                && corpus
                    .manifest
                    .as_ref()
                    .is_none_or(|m| m.version.starts_with("0.")) =>
        {
            let legacy = url.replace("cli-permissions-schema2.tar.gz", "cli-permissions.tar.gz");
            archive::fetch(&legacy, checkout, timeout)
        }
        result => result,
    }
}

fn check_release_progress(
    previous: Option<&manifest::CorpusManifest>,
    next: Option<&manifest::CorpusManifest>,
) -> Result<(), CorpusError> {
    let Some(next) = next else {
        return Err(CorpusError::InvalidCorpus(
            "Missing official release manifest".into(),
        ));
    };
    if let Some(previous) = previous {
        if let (Ok(old), Ok(new)) = (
            semver::Version::parse(&previous.version),
            semver::Version::parse(&next.version),
        ) {
            if new < old {
                return Err(CorpusError::UnsupportedCorpus(format!(
                    "Refusing automatic corpus downgrade from {old} to {new}"
                )));
            }
        }
    }
    Ok(())
}

fn checked_directory(checkout: &Path, subdirectory: &Path) -> Result<PathBuf, CorpusError> {
    source::validate_subdirectory(subdirectory)?;
    let mut directory = checkout.to_path_buf();
    catalog::reject_symlink(&directory)?;
    for component in subdirectory.components() {
        directory.push(component);
        catalog::reject_symlink(&directory)?;
    }
    if !directory.is_dir() {
        return Err(CorpusError::InvalidCorpus(format!(
            "Missing overlay directory {}",
            directory.display()
        )));
    }
    Ok(directory)
}

fn validate_corpus(
    directory: &Path,
    manifest: Option<&manifest::CorpusManifest>,
) -> Result<usize, CorpusError> {
    let require_features = manifest.is_some_and(|m| m.version.starts_with("1."));
    let mut identities = std::collections::HashSet::new();
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if !matches!(
            path.extension().and_then(|value| value.to_str()),
            Some("json" | "yaml" | "yml")
        ) {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.len() > 1024 * 1024 {
            return Err(CorpusError::InvalidCorpus(format!(
                "Overlay must be a regular file of at most 1 MiB: {}",
                path.display()
            )));
        }
        let identity = validate_document(&path, require_features)?;
        if !identities.insert(identity.clone()) {
            return Err(CorpusError::InvalidCorpus(format!(
                "Duplicate overlay for {}@{}",
                identity.0,
                identity.1.as_str()
            )));
        }
    }
    if identities.is_empty() {
        return Err(CorpusError::InvalidCorpus(
            "No JSON or YAML overlays found".into(),
        ));
    }
    Ok(identities.len())
}

fn validate_document(
    path: &Path,
    require_features: bool,
) -> Result<(String, crate::models::ToolVariant), CorpusError> {
    let document = std::fs::read_to_string(path)?;
    match parse_overlay(&path.display().to_string(), &document) {
        Ok(overlay)
            if require_features
                && overlay.schema_version == "2.0"
                && overlay.requires.is_none() =>
        {
            Err(CorpusError::InvalidCorpus(format!(
                "Published 2.0 overlay lacks requires: {}",
                path.display()
            )))
        }
        Ok(overlay) => Ok((overlay.command, overlay.variant)),
        Err(OverlayError::UnsupportedCapability {
            command,
            variant,
            capability,
            ..
        }) => {
            tracing::warn!(%command, ?variant, %capability, "This variant will be unavailable");
            Ok((command, variant))
        }
        Err(error) => Err(CorpusError::InvalidCorpus(error.to_string())),
    }
}

pub(crate) fn installed_overlay_dirs(config_dir: &Path) -> Result<Vec<PathBuf>, CorpusError> {
    let root = config_dir.join("corpora");
    let mut corpora = catalog::read(&root)?.corpora;
    // Load the automatic default before corpora explicitly installed by the operator.
    corpora.sort_by_key(|corpus| corpus.name != automatic::DEFAULT_NAME);
    corpora
        .iter()
        .map(|corpus| {
            checked_directory(
                &catalog::package_path(&root, &corpus.name).join(corpus.snapshot.as_str()),
                &corpus.subdirectory,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests;
