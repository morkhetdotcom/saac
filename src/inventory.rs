use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

const MAX_INVENTORY: u64 = 8 * 1024 * 1024;

struct InventoryWriter<'a> {
    file: &'a File,
    remaining: u64,
}

impl Write for InventoryWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::other("SAAC inventory exceeds 8 MiB"));
        }
        let written = self.file.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

// Stable over CLI upgrades. This is a lookup identifier, not an authentication token.
pub fn fingerprint(parts: &[&[u8]]) -> String {
    let mut hash = 0xcbf29ce484222325_u64;
    for part in parts {
        for byte in (part.len() as u64).to_le_bytes().iter().chain(*part) {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3);
        }
    }
    format!("{hash:016x}")
}

pub(crate) fn state_directory() -> Result<PathBuf> {
    let directory = match std::env::var_os("SAAC_STATE_DIR") {
        Some(path) => PathBuf::from(path),
        None => {
            let base = std::env::var_os("XDG_STATE_HOME")
                .filter(|path| Path::new(path).is_absolute())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
                })
                .context("set HOME or SAAC_STATE_DIR to store the session inventory")?;
            base.join("saac")
        }
    };
    ensure!(
        directory.is_absolute(),
        "SAAC state directory must be absolute"
    );
    fs::create_dir_all(directory.parent().context("invalid SAAC state directory")?)?;
    match fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error).context("creating SAAC state directory"),
    }
    let metadata = directory.symlink_metadata()?;
    ensure!(
        metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0,
        "SAAC state directory must be a private directory (mode 0700)"
    );
    Ok(directory)
}

pub fn list_sessions() -> Result<()> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(state_directory()?)? {
        let entry = entry?;
        if let Some(id) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            && id.len() == 16
            && id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            ids.push(id.to_owned());
        }
    }
    ids.sort();
    println!("SESSION\tBACKEND\tSTATE");
    for id in ids {
        let result =
            Session::open_named(id.clone(), false, false).and_then(|session| match session {
                Some(session) => session.read().map(|inventory| {
                    inventory.map(|inventory| {
                        let state = if inventory.finalizing {
                            "finalizing"
                        } else if inventory.recovery_required {
                            "recovery"
                        } else if inventory.stopped {
                            "stopped"
                        } else if inventory.starting {
                            "starting"
                        } else {
                            "active"
                        };
                        (inventory.backend, state)
                    })
                }),
                None => Ok(Some(("-".into(), "busy"))),
            });
        match result {
            Ok(Some((backend, state))) => println!("{id}\t{backend}\t{state}"),
            Ok(None) => (),
            Err(error) => {
                println!("{id}\t-\tinvalid");
                eprintln!("session {id}: {error:#}");
            }
        }
    }
    Ok(())
}

pub struct Session {
    pub id: String,
    directory: PathBuf,
    _lock: File,
}

impl Session {
    pub fn open(file: &Path, id: Option<&str>, exclusive: bool) -> Result<Self> {
        Self::open_with_wait(file, id, exclusive, true)
    }

    pub fn open_with_wait(
        file: &Path,
        id: Option<&str>,
        exclusive: bool,
        wait: bool,
    ) -> Result<Self> {
        let id = if let Some(id) = id {
            ensure!(
                id.len() == 16
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
                "invalid SAAC session ID"
            );
            id.to_owned()
        } else {
            let path = match file.canonicalize() {
                Ok(path) => path,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let parent = file
                        .parent()
                        .filter(|path| !path.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    parent
                        .canonicalize()?
                        .join(file.file_name().context("missing composition filename")?)
                }
                Err(error) => return Err(error).context("resolving composition path"),
            };
            fingerprint(&[path.as_os_str().as_bytes()])
        };
        Self::open_named(id, exclusive, wait)?.context("session is busy")
    }

    fn open_named(id: String, exclusive: bool, wait: bool) -> Result<Option<Self>> {
        let directory = state_directory()?;
        loop {
            let coordinator = File::open(&directory)?;
            if wait {
                coordinator.lock()?;
            } else {
                match coordinator.try_lock() {
                    Ok(()) => (),
                    Err(std::fs::TryLockError::WouldBlock) => return Ok(None),
                    Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
                }
            }
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
                )
                .open(directory.join(format!("{id}.lock")))?;
            ensure!(lock.metadata()?.is_file(), "invalid local session lock");
            let acquired = if exclusive {
                lock.try_lock()
            } else {
                lock.try_lock_shared()
            };
            match acquired {
                Ok(()) => {
                    return Ok(Some(Self {
                        id,
                        directory,
                        _lock: lock,
                    }));
                }
                Err(std::fs::TryLockError::WouldBlock) if wait => {
                    drop(lock);
                    drop(coordinator);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(std::fs::TryLockError::WouldBlock) => return Ok(None),
                Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
            }
        }
    }

    fn path(&self) -> PathBuf {
        self.directory.join(format!("{}.json", self.id))
    }

    fn completed_down_path(&self) -> PathBuf {
        self.path().with_extension("down")
    }

    pub fn completed_down(&self) -> Result<Option<String>> {
        let marker = match OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(self.completed_down_path())
        {
            Ok(marker) => marker,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let metadata = marker.metadata()?;
        ensure!(
            metadata.is_file() && metadata.permissions().mode() & 0o077 == 0,
            "invalid SAAC down completion marker"
        );
        let mut backend = String::new();
        marker.take(7).read_to_string(&mut backend)?;
        ensure!(
            matches!(backend.as_str(), "docker" | "podman"),
            "invalid backend in down completion marker"
        );
        Ok(Some(backend))
    }

    pub fn read(&self) -> Result<Option<Inventory>> {
        match OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(self.path())
        {
            Ok(file) => {
                let metadata = file.metadata()?;
                ensure!(
                    metadata.is_file() && metadata.permissions().mode() & 0o077 == 0,
                    "SAAC inventory must be a private regular file"
                );
                ensure!(
                    metadata.len() <= MAX_INVENTORY,
                    "SAAC inventory exceeds 8 MiB"
                );
                let mut data = Vec::new();
                file.take(MAX_INVENTORY + 1).read_to_end(&mut data)?;
                ensure!(
                    data.len() as u64 <= MAX_INVENTORY,
                    "SAAC inventory exceeds 8 MiB"
                );
                let inventory: Inventory =
                    serde_json::from_slice(&data).context("reading SAAC resource inventory")?;
                ensure!(inventory.version == 1, "unsupported SAAC inventory version");
                Ok(Some(inventory))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn write(&self, inventory: &Inventory) -> Result<()> {
        self.publish(inventory)?
            .sync_all()
            .context("synchronizing the published inventory")
    }

    pub fn publish(&self, inventory: &Inventory) -> Result<File> {
        let directory = File::open(&self.directory)?;
        let file = tempfile::NamedTempFile::new_in(&self.directory)?;
        serde_json::to_writer(
            InventoryWriter {
                file: file.as_file(),
                remaining: MAX_INVENTORY,
            },
            inventory,
        )?;
        file.as_file().sync_all()?;
        match fs::remove_file(self.completed_down_path()) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        file.persist(self.path())
            .context("publishing SAAC resource inventory")?;
        Ok(directory)
    }

    pub fn staging_root(&self) -> Result<PathBuf> {
        self.staging_path(None)?;
        let canonical = self.directory.canonicalize()?;
        crate::workspace::bind_mount_path(&canonical, "SAAC staging path")?;
        Ok(canonical)
    }

    fn staging_path(&self, generation: Option<&str>) -> Result<PathBuf> {
        let name = match generation {
            Some(generation) => {
                ensure!(
                    generation.len() == 16
                        && generation.bytes().all(|byte| byte.is_ascii_hexdigit()),
                    "invalid staging generation"
                );
                format!("{}-{generation}.staging", self.id)
            }
            None => format!("{}.staging", self.id),
        };
        let path = self.directory.join(name);
        crate::workspace::bind_mount_path(&path, "SAAC staging path")?;
        Ok(path)
    }

    pub fn start_staging(&self, generation: Option<&str>) -> Result<PathBuf> {
        let path = self.staging_path(generation)?;
        self.staging_root()?;
        fs::DirBuilder::new().mode(0o700).create(&path).context(
            "creating private SAAC staging directory; run down to clean an interrupted start",
        )?;
        Ok(path)
    }

    pub fn staging_process_lock(&self) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(self.directory.join(format!("{}.copy.lock", self.id)))?;
        ensure!(
            file.metadata()?.is_file(),
            "invalid host staging process lock"
        );
        file.try_lock()
            .context("host staging process is still running; retry down after it exits")?;
        Ok(file)
    }

    pub fn clean_staging(&self, generation: Option<&str>) -> Result<()> {
        match fs::remove_dir_all(self.staging_path(generation)?) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("removing SAAC session staging directory"),
        }
    }

    pub fn clear(&self, backend: &str) -> Result<()> {
        let coordinator = File::open(&self.directory)?;
        coordinator.lock()?;
        let mut marker = tempfile::NamedTempFile::new_in(&self.directory)?;
        marker.write_all(backend.as_bytes())?;
        marker.as_file().sync_all()?;
        marker.persist(self.completed_down_path())?;
        coordinator.sync_all()?;
        fs::remove_file(self.path())?;
        for suffix in ["lock", "copy.lock"] {
            match fs::remove_file(self.directory.join(format!("{}.{suffix}", self.id))) {
                Ok(()) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        coordinator.sync_all()?;
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    version: u8,
    pub backend: String,
    pub backend_id: String,
    pub starting: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub recovery_required: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub finalizing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_manifest: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stopped: bool,
    pub resources: Vec<Resource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stopped_targets: Vec<StatusTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection_image: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub locked_images: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<Box<Inventory>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusTarget {
    pub alias: AccessTarget,
    pub name: String,
    pub owner: String,
}

impl Inventory {
    pub fn new(backend: String, backend_id: String) -> Self {
        Self {
            version: 1,
            backend,
            backend_id,
            starting: true,
            recovery_required: false,
            finalizing: false,
            generation: None,
            capture_manifest: None,
            stopped: false,
            resources: Vec::new(),
            stopped_targets: Vec::new(),
            inspection_image: None,
            locked_images: BTreeMap::new(),
            confirmed: None,
        }
    }

    pub fn status_targets(&self) -> Vec<StatusTarget> {
        if self.stopped {
            if !self.stopped_targets.is_empty() {
                return self.stopped_targets.clone();
            }
            // Version 1 inventories written before stopped_targets still know workspace owners.
            return self
                .resources
                .iter()
                .filter_map(|item| {
                    let alias = item.access.as_ref()?;
                    (alias.kind == "workspace").then(|| StatusTarget {
                        alias: AccessTarget {
                            kind: "agent".into(),
                            name: alias.name.clone(),
                        },
                        name: item.owner.clone(),
                        owner: item.owner.clone(),
                    })
                })
                .collect();
        }
        self.resources
            .iter()
            .rev()
            .filter(|item| item.kind.runtime_name() == "container")
            .filter_map(|item| {
                item.access.clone().map(|alias| StatusTarget {
                    alias,
                    name: item.name.clone(),
                    owner: item.owner.clone(),
                })
            })
            .collect()
    }

    pub fn should_remove(
        &self,
        item: &Resource,
        remove_home: bool,
        remove_workspaces: bool,
    ) -> bool {
        match self.effective_retention(item) {
            Retention::Transient => true,
            Retention::Home => remove_home || (self.starting && !item.preexisting),
            Retention::Workspace => remove_workspaces || (self.starting && !item.preexisting),
        }
    }
    pub fn effective_retention(&self, item: &Resource) -> Retention {
        if self.starting {
            item.prior_retention.unwrap_or(item.retention)
        } else {
            item.retention
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceTarget>,
    pub kind: Kind,
    pub name: String,
    pub owner: String,
    pub retention: Retention,
    pub preexisting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_retention: Option<Retention>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkspaceTarget {
    pub read_only: bool,
    pub baseline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_policy: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AccessTarget {
    pub kind: String,
    pub name: String,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Container,
    Capture,
    Volume,
    Baseline,
}

impl Kind {
    pub fn runtime_name(self) -> &'static str {
        match self {
            Self::Volume | Self::Baseline => "volume",
            Self::Container | Self::Capture => "container",
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Retention {
    Transient,
    Home,
    Workspace,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_generations_use_distinct_paths_and_recover_independently() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let session = Session {
            id: "0123456789abcdef".into(),
            directory: directory.path().into(),
            _lock: tempfile::tempfile()?,
        };
        let first = Some("0000000000000001");
        let second = Some("0000000000000002");
        let first_path = session.start_staging(first)?;
        session.clean_staging(first)?;
        let second_path = session.start_staging(second)?;
        assert_ne!(first_path, second_path);
        assert!(session.start_staging(second).is_err());
        assert!(session.clean_staging(Some("../another-path")).is_err());
        session.clean_staging(first)?;
        assert!(second_path.is_dir());
        session.clean_staging(second)?;
        assert!(!second_path.exists());
        Ok(())
    }
}
