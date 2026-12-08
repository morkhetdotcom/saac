use crate::persistent_names::tool_image;
use crate::{
    capture::{Capture, CaptureRun},
    codex,
    communication::{self, Broker},
    config::{AgentRuntime, CompositionPlan, Mode, Plan, Resources, SharedVolume},
    gateway::{self, Gateway},
    inventory::{
        self, AccessTarget, Inventory, Kind, Resource, Retention, Session, WorkspaceTarget,
    },
    workspace::{self, Project},
};
use anyhow::{Context, Result, ensure};
use saac::process_output::read_command_output_filtered;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    hash::BuildHasher,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const INSPECTION_IMAGE: &str = "localhost/saac-inspection:0.6.3";
fn inspection_reference(name: &str) -> bool {
    name.strip_prefix("localhost/saac-inspection:")
        .is_some_and(|tag| !tag.is_empty())
}

const IMAGE: &str = "busybox:1.37.0";
const BASELINE_LABEL: &str = "com.morkhet.saac.baseline";
const HOME_LABEL: &str = "com.morkhet.saac.home";
const MAX_IMAGE_LOCK: u64 = 1024 * 1024;
const HELPER_PIDS_FLAG: &str = "--pids-limit=32";
pub(crate) const SERVICE_PIDS_FLAG: &str = "--pids-limit=128";

pub(crate) const LABEL: &str = "com.morkhet.saac.session";

struct WorkspaceSetup<'a> {
    staging: &'a Path,
    existing: bool,
    seed: Option<&'a Path>,
    new_home: Option<&'a str>,
    baseline: Option<&'a str>,
    source_root: &'a crate::config::SourceRoot,
    skill_seeds: &'a BTreeMap<PathBuf, PathBuf>,
}

#[derive(Clone)]
enum Engine {
    Docker(String),
    Podman(Option<String>),
}

#[derive(Clone)]
pub struct Runtime {
    engine: Engine,
    image_lock: Option<ImageLock>,
    inspection_pin: Option<String>,
    status_deadline: Option<std::time::Instant>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageLock {
    version: u8,
    backend: String,
    #[serde(deserialize_with = "unique_image_ids")]
    images: BTreeMap<String, String>,
}

fn unique_image_ids<'de, D>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct UniqueImages;

    impl<'de> serde::de::Visitor<'de> for UniqueImages {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a mapping of unique image names to string IDs")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut images = BTreeMap::new();
            while let Some((name, id)) = map.next_entry()? {
                if images.insert(name, id).is_some() {
                    return Err(serde::de::Error::custom(
                        "duplicate image name in image lock",
                    ));
                }
            }
            Ok(images)
        }
    }

    deserializer.deserialize_map(UniqueImages)
}

pub(crate) struct ResourceLocks {
    coordinator: fs::File,
    files: Vec<(PathBuf, fs::File)>,
    nonblocking: bool,
}

impl Drop for ResourceLocks {
    fn drop(&mut self) {
        // Coordinate opening and unlinking so a contender never locks an old inode.
        let locked = if self.nonblocking {
            self.coordinator.try_lock().is_ok()
        } else {
            self.coordinator.lock().is_ok()
        };
        if locked {
            for (path, _) in &self.files {
                let _ = fs::remove_file(path);
            }
        }
    }
}

fn private_backend_directory(path: &str) -> Result<PathBuf> {
    let uid = rustix::process::geteuid().as_raw();
    private_directory(PathBuf::from(format!("{path}-{uid}")))
}

fn private_directory(directory: PathBuf) -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let uid = rustix::process::geteuid().as_raw();
    match fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    let metadata = directory.symlink_metadata()?;
    ensure!(
        metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
        "SAAC backend lock directory must be owned by the current user and private"
    );
    Ok(directory)
}

fn build_state_directory() -> Result<PathBuf> {
    let uid = rustix::process::geteuid().as_raw().to_string();
    #[cfg(target_os = "linux")]
    let mut account = {
        let mut command = Command::new("getent");
        command.args(["passwd", &uid]);
        command
    };
    #[cfg(target_os = "macos")]
    let mut account = {
        let mut command = Command::new("/usr/bin/id");
        command.args(["-P", &uid]);
        command
    };
    let output = read_command_output_filtered(
        &mut account,
        std::time::Duration::from_secs(5),
        Some(64 * 1024),
        Some(4096),
        None,
    )
    .context("looking up the backend account home")?;
    ensure!(
        output.status.success(),
        "could not determine the backend account home"
    );
    let record = std::str::from_utf8(&output.stdout)?.trim_end_matches('\n');
    let fields: Vec<_> = record.split(':').collect();
    let (field_count, home_field) = if cfg!(target_os = "macos") {
        (10, 8)
    } else {
        (7, 5)
    };
    ensure!(
        fields.len() == field_count && fields[2] == uid && !record.contains('\n'),
        "invalid backend account record"
    );
    let home = Path::new(fields[home_field]);
    ensure!(
        home.is_absolute() && home.is_dir(),
        "backend account home must be an existing absolute directory"
    );
    private_directory(home.canonicalize()?.join(".saac-build-state"))
}

fn open_resource_lock(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    ensure!(file.metadata()?.is_file(), "invalid SAAC resource lock");
    Ok(file)
}

#[derive(Default)]
struct Snapshot {
    containers: BTreeMap<String, (String, String)>,
    volumes: BTreeMap<String, (String, String)>,
}

impl Snapshot {
    fn get(&self, kind: &str, name: &str, owner: &str) -> Result<Option<&str>> {
        let resources = if kind == "container" {
            &self.containers
        } else {
            &self.volumes
        };
        let Some((label, extra)) = resources.get(name) else {
            return Ok(None);
        };
        ensure!(label == owner, "refusing to use unmanaged {kind} {name}");
        Ok(Some(extra))
    }

    fn exists(&self, kind: &str, name: &str, owner: &str) -> Result<bool> {
        Ok(self.get(kind, name, owner)?.is_some())
    }
}

impl Runtime {
    pub(crate) fn command(&self) -> Command {
        match &self.engine {
            Engine::Docker(endpoint) => {
                let mut command = docker_cli();
                command.args(["--host", endpoint]);
                command
            }
            Engine::Podman(Some(socket)) => {
                let mut command = Command::new("podman");
                command
                    .env_remove("CONTAINER_HOST")
                    .env_remove("CONTAINER_CONNECTION")
                    .args(["--url", socket]);
                command
            }
            Engine::Podman(None) => {
                let mut command = Command::new("podman");
                command
                    .env_remove("CONTAINER_HOST")
                    .env_remove("CONTAINER_CONNECTION")
                    .args(["--remote=false", "--default-mounts-file=/dev/null"]);
                command
            }
        }
    }

    pub(crate) fn output(&self, args: &[&str]) -> Result<String> {
        if let Some(deadline) = self.status_deadline {
            return self.output_until(args, deadline);
        }
        command_output(&mut self.command(), args)
    }

    fn staging_generation<'a>(&self, generation: Option<&'a str>) -> Option<&'a str> {
        // Avoid reusing a path recently removed from Docker Desktop's file sharing layer.
        if cfg!(target_os = "macos") && matches!(self.engine, Engine::Docker(_)) {
            generation
        } else {
            None
        }
    }

    fn output_with_staging_mount(&self, args: &[&str], stage: &Path) -> Result<String> {
        let mut result = self.output(args);
        if cfg!(target_os = "macos") && matches!(self.engine, Engine::Docker(_)) {
            // Docker Desktop's file sharing can lag behind a fresh host directory.
            for delay in [100, 250, 500, 1000, 2000] {
                if !result
                    .as_ref()
                    .is_err_and(|error| missing_desktop_staging_mount(error, stage))
                    || !stage.is_dir()
                {
                    break;
                }
                if delay == 100 {
                    eprintln!(
                        "Docker Desktop has not exposed the staging directory yet; retrying the bind mount"
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(delay));
                result = self.output(args);
            }
        }
        result
    }

    pub(crate) fn output_until(
        &self,
        args: &[&str],
        deadline: std::time::Instant,
    ) -> Result<String> {
        Self::command_until(self.command().args(args), deadline)
    }

    fn output_names(
        &self,
        args: &[&str],
        names: BTreeSet<String>,
        deadline: Option<std::time::Instant>,
    ) -> Result<String> {
        let limit = deadline
            .or(self.status_deadline)
            .map_or(std::time::Duration::from_secs(30), |deadline| {
                deadline.saturating_duration_since(std::time::Instant::now())
            });
        ensure!(!limit.is_zero(), "runtime listing deadline expired");
        let output = read_command_output_filtered(
            self.command().args(args),
            limit,
            Some(16 * 1024 * 1024),
            Some(64 * 1024),
            Some(names),
        )?;
        ensure!(
            output.status.success(),
            "runtime listing failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(String::from_utf8(output.stdout)?)
    }

    fn command_until(command: &mut Command, deadline: std::time::Instant) -> Result<String> {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        ensure!(!remaining.is_zero(), "readiness deadline expired");
        let output = bounded_output(command, remaining)?;
        ensure!(
            std::time::Instant::now() <= deadline,
            "readiness deadline expired"
        );
        ensure!(
            output.status.success(),
            "runtime readiness check failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    pub fn docker(
        context: &str,
        host: Option<&str>,
        status_deadline: Option<std::time::Instant>,
    ) -> Result<Self> {
        let endpoint = match host {
            Some(host) => host.to_owned(),
            None => {
                let mut command = docker_cli();
                command.args(["--context", context]);
                let args = [
                    "context",
                    "inspect",
                    "--format",
                    "{{.Endpoints.docker.Host}}",
                    context,
                ];
                if let Some(deadline) = status_deadline {
                    Self::command_until(command.args(args), deadline)?
                } else {
                    command_output(&mut command, &args)?
                }
            }
        };
        ensure!(
            endpoint.starts_with("unix:///"),
            "expected a local Docker Unix socket"
        );
        let docker = Self {
            engine: Engine::Docker(endpoint),
            image_lock: None,
            inspection_pin: None,
            status_deadline,
        };
        #[cfg(target_os = "linux")]
        {
            let options = docker.output(&[
                "info",
                "--format",
                "{{range .SecurityOptions}}{{println .}}{{end}}",
            ])?;
            ensure!(
                options.lines().any(|line| line == "name=rootless"),
                "Docker daemon is not rootless"
            );
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::FileTypeExt;
            let Engine::Docker(endpoint) = &docker.engine else {
                unreachable!()
            };
            ensure!(
                fs::metadata(endpoint.trim_start_matches("unix://"))?
                    .file_type()
                    .is_socket(),
                "Docker endpoint must be a local Unix socket"
            );
            ensure!(
                docker.output(&["info", "--format", "{{.OSType}}/{{.OperatingSystem}}"])?
                    == "linux/Docker Desktop",
                "select a local Docker Desktop Linux engine"
            );
        }
        Ok(docker)
    }

    pub fn podman(status_deadline: Option<std::time::Instant>, _provision: bool) -> Result<Self> {
        #[cfg(target_os = "linux")]
        let socket = None;
        #[cfg(target_os = "macos")]
        let (socket, machine) = {
            use std::os::unix::fs::FileTypeExt;
            let query = |args: &[&str]| {
                let mut command = Command::new("podman");
                command
                    .env_remove("CONTAINER_HOST")
                    .env_remove("CONTAINER_CONNECTION");
                if let Some(deadline) = status_deadline {
                    Self::command_until(command.args(args), deadline)
                } else {
                    command_output(&mut command, args)
                }
            };
            let running = query(&[
                "machine",
                "list",
                "--format",
                "{{if .Running}}{{.Name}}{{end}}",
            ])?;
            let mut machines = running.lines().filter(|line| !line.is_empty());
            let machine = machines
                .next()
                .context("start Podman Machine before using SAAC")?;
            ensure!(machines.next().is_none(), "run exactly one Podman Machine");
            // Podman decorates the default machine name in template output.
            let machine = machine.strip_suffix('*').unwrap_or(machine);
            let path = query(&[
                "machine",
                "inspect",
                "--format",
                "{{.ConnectionInfo.PodmanSocket.Path}}",
                "--",
                machine,
            ])?;
            ensure!(
                Path::new(&path).is_absolute() && fs::metadata(&path)?.file_type().is_socket(),
                "Podman Machine did not provide a local Unix socket"
            );
            let endpoint = format!("unix://{path}");
            if let Some(pinned) = std::env::var_os("SAAC_MACOS_PINNED_ENDPOINT") {
                ensure!(
                    pinned == endpoint.as_str(),
                    "Podman Machine endpoint changed"
                );
            }
            (Some(endpoint), machine.to_owned())
        };
        let podman = Self {
            engine: Engine::Podman(socket),
            image_lock: None,
            inspection_pin: None,
            status_deadline,
        };
        ensure!(
            podman.output(&["info", "--format", "{{.Host.Security.Rootless}}"])? == "true",
            "Podman must be run as a rootless user"
        );
        #[cfg(target_os = "macos")]
        if _provision {
            let output = podman.output(&["info", "--format", "{{.Host.RemoteSocket.Path}}"])?;
            let path = output.strip_prefix("unix://").unwrap_or(&output);
            let uid = path
                .strip_prefix("/run/user/")
                .and_then(|path| path.strip_suffix("/podman/podman.sock"))
                .context("Podman Machine reported an unexpected guest socket")?;
            ensure!(
                !uid.is_empty() && uid.bytes().all(|byte| byte.is_ascii_digit()),
                "Podman Machine reported an invalid guest socket UID"
            );
            let mut ssh = Command::new("podman");
            ssh.env_remove("CONTAINER_HOST")
                .env_remove("CONTAINER_CONNECTION")
                .args(["machine", "ssh", &machine, "sh", "-s", "--", path]);
            let mut input = tempfile::tempfile()?;
            input.write_all(include_bytes!("../scripts/check-podman-machine.sh"))?;
            std::io::Seek::rewind(&mut input)?;
            ssh.stdin(Stdio::from(input));
            let verified = Self::command_until(
                &mut ssh,
                std::time::Instant::now() + std::time::Duration::from_secs(10),
            )
            .context("verifying Podman Machine default mounts")?;
            ensure!(
                verified == "saac-podman-mounts-verified",
                "Podman Machine did not confirm its default mounts configuration"
            );
        }
        Ok(podman)
    }

    pub(crate) fn create(&self) -> Vec<&'static str> {
        self.create_in_network("--network=none")
    }

    pub(crate) fn create_helper(&self) -> Vec<&'static str> {
        self.create_helper_in_network("--network=none")
    }

    pub(crate) fn create_helper_in_network<'a>(&self, network: &'a str) -> Vec<&'a str> {
        self.create_helper_profile(network, HELPER_PIDS_FLAG)
    }

    pub(crate) fn create_helper_profile<'a>(
        &self,
        network: &'a str,
        pids: &'static str,
    ) -> Vec<&'a str> {
        let mut args = self.create_in_network(network);
        args.extend([
            "--cgroupns=private",
            "--cpus=1",
            "--memory=512m",
            "--memory-swap=512m",
            pids,
        ]);
        args
    }

    pub(crate) fn create_in_network<'a>(&self, network: &'a str) -> Vec<&'a str> {
        let mut args = vec![
            "create",
            "--pull=never",
            network,
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt",
            "no-new-privileges",
            "--ipc=private",
        ];
        for setting in [
            "HTTP_PROXY=",
            "http_proxy=",
            "HTTPS_PROXY=",
            "https_proxy=",
            "NO_PROXY=",
            "no_proxy=",
            "ALL_PROXY=",
            "all_proxy=",
            "FTP_PROXY=",
            "ftp_proxy=",
        ] {
            args.extend(["--env", setting]);
        }
        if matches!(self.engine, Engine::Podman(_)) {
            args.extend([
                "--userns=host",
                "--pid=private",
                "--uts=private",
                "--http-proxy=false",
                "--read-only-tmpfs=false",
            ]);
        }
        args
    }

    pub(crate) fn log_options(&self, args: &mut Vec<&str>) {
        match &self.engine {
            Engine::Docker(_) => args.extend([
                "--log-driver=local",
                "--log-opt=max-size=10m",
                "--log-opt=max-file=2",
            ]),
            Engine::Podman(_) => args.extend(["--log-driver=k8s-file", "--log-opt=max-size=10mb"]),
        }
    }

    pub(crate) fn relabel_host_mounts(&self) -> bool {
        matches!(self.engine, Engine::Podman(None))
    }

    pub(crate) fn staging_mount(&self, path: &Path) -> String {
        self.staged_tree_mount(path, "/seed")
    }

    fn staged_tree_mount(&self, path: &Path, target: &str) -> String {
        let mut mount = format!(
            "type=bind,source={},target={target},readonly",
            path.display()
        );
        if self.relabel_host_mounts() {
            mount.push_str(",relabel=private");
        }
        mount
    }

    pub(crate) fn volume_mount(&self, name: &str, target: &str, read_only: bool) -> String {
        let mut mount = format!("type=volume,source={name},target={target}");
        if matches!(self.engine, Engine::Docker(_)) {
            mount.push_str(",volume-nocopy");
        }
        if read_only {
            mount.push_str(",readonly");
        }
        mount
    }

    fn listed_names(
        &self,
        kind: &str,
        broad_args: &[&str],
        selected: BTreeSet<String>,
        deadline: Option<std::time::Instant>,
    ) -> Result<BTreeSet<String>> {
        if selected.is_empty() {
            return Ok(BTreeSet::new());
        }
        match self.output_names(broad_args, selected.clone(), deadline) {
            Ok(output) => Ok(output.lines().map(str::to_owned).collect()),
            Err(error) if error.to_string().starts_with("runtime stdout exceeds") => {
                let mut found = BTreeSet::new();
                for name in selected {
                    if self.resource_is_listed_until(kind, &name, deadline)? {
                        found.insert(name);
                    }
                }
                Ok(found)
            }
            Err(error) => Err(error),
        }
    }

    fn snapshot<'a>(
        &self,
        relevant: impl Iterator<Item = &'a Resource> + Clone,
    ) -> Result<Snapshot> {
        let mut snapshot = Snapshot::default();
        for (kind, format, label_path, extra, records) in [
            (
                "container",
                "{{.Names}}",
                ".Config.Labels",
                HOME_LABEL,
                &mut snapshot.containers,
            ),
            (
                "volume",
                "{{.Name}}",
                ".Labels",
                BASELINE_LABEL,
                &mut snapshot.volumes,
            ),
        ] {
            let mut args = vec![kind, "ls"];
            if kind == "container" {
                args.push("-a");
            }
            args.extend(["--filter", "name=saac-", "--format", format]);
            let selected = relevant
                .clone()
                .filter(|item| item.kind.runtime_name() == kind)
                .map(|item| item.name.clone())
                .collect::<BTreeSet<_>>();
            if selected.is_empty() {
                continue;
            }
            let names = self.listed_names(kind, &args, selected, None)?;
            let names: Vec<_> = names.iter().map(String::as_str).collect();
            let template = format!(
                "{{{{.Name}}}}\t{{{{with index {label_path} \"{LABEL}\"}}}}{{{{.}}}}{{{{end}}}}\t{{{{with index {label_path} \"{extra}\"}}}}{{{{.}}}}{{{{end}}}}\t."
            );
            for names in names.chunks(128) {
                let mut args = vec![kind, "inspect", "--format", &template];
                args.extend_from_slice(names);
                let batch = match self.output(&args) {
                    Ok(batch) => batch,
                    Err(_) => {
                        let mut surviving = String::new();
                        for name in names {
                            match self.output(&[kind, "inspect", "--format", &template, name]) {
                                Ok(line) => {
                                    surviving.push_str(&line);
                                    surviving.push('\n');
                                }
                                Err(_) if !self.resource_is_listed(kind, name)? => {}
                                Err(error) => return Err(error),
                            }
                        }
                        surviving
                    }
                };
                for line in batch.lines() {
                    let fields: Vec<_> = line.split('\t').collect();
                    let [name, owner, metadata, "."] = fields.as_slice() else {
                        anyhow::bail!("invalid {kind} metadata in runtime inventory");
                    };
                    records.insert(
                        name.trim_start_matches('/').to_owned(),
                        ((*owner).to_owned(), (*metadata).to_owned()),
                    );
                }
                for name in names.iter().filter(|name| !records.contains_key(**name)) {
                    ensure!(
                        !self.resource_is_listed(kind, name)?,
                        "missing {kind} metadata in runtime inventory for {name}"
                    );
                }
            }
        }
        Ok(snapshot)
    }

    fn resource_is_listed(&self, kind: &str, name: &str) -> Result<bool> {
        self.resource_is_listed_until(kind, name, None)
    }

    fn resource_is_listed_until(
        &self,
        kind: &str,
        name: &str,
        deadline: Option<std::time::Instant>,
    ) -> Result<bool> {
        let filter = format!("name={name}");
        let mut args = vec![kind, "ls"];
        let format = if kind == "container" {
            args.push("-a");
            "{{.Names}}"
        } else {
            "{{.Name}}"
        };
        args.extend(["--filter", &filter, "--format", format]);
        let names = self.output_names(&args, BTreeSet::from([name.to_owned()]), deadline)?;
        Ok(!names.is_empty())
    }

    pub(crate) fn exists(&self, kind: &str, name: &str, key: &str) -> Result<bool> {
        if !self.resource_is_listed(kind, name)? {
            return Ok(false);
        }
        self.verify_owner(kind, name, key)?;
        Ok(true)
    }

    fn verify_owner(&self, kind: &str, name: &str, key: &str) -> Result<()> {
        let field = if kind == "container" {
            ".Config.Labels"
        } else {
            ".Labels"
        };
        let template = format!("{{{{index {field} \"{LABEL}\"}}}}");
        let owner = self.output(&[kind, "inspect", "--format", &template, name])?;
        ensure!(owner == key, "refusing to use unmanaged {kind} {name}");
        Ok(())
    }

    fn delete(&self, kind: &str, name: &str) -> Result<()> {
        match (kind, &self.engine) {
            ("container", Engine::Docker(_)) => self.output(&[kind, "rm", "-f", name])?,
            ("container", Engine::Podman(_)) => {
                self.output(&[kind, "rm", "-f", "--time=0", name])?
            }
            _ => self.output(&[kind, "rm", name])?,
        };
        Ok(())
    }

    pub(crate) fn remove(&self, kind: &str, name: &str, key: &str) -> Result<()> {
        if self.exists(kind, name, key)? {
            self.delete(kind, name)?;
        }
        Ok(())
    }

    fn image_names(&self, plan: &CompositionPlan) -> (&'static str, &'static str) {
        let uses_codex = plan
            .agents
            .iter()
            .any(|agent| agent.runtime == AgentRuntime::Codex);
        let uses_git_image = plan
            .agents
            .iter()
            .any(|agent| agent.git_repository && agent.runtime == AgentRuntime::Smoke);
        let codex_team = uses_codex && plan.broker.is_some();
        let common = match (&plan.gateway, &plan.broker, &self.engine) {
            (Some(_), Some(_), _) if codex_team => codex::TEAM_IMAGE,
            (_, Some(_), _) if uses_git_image => workspace::GIT_BROKER_IMAGE,
            _ if uses_git_image => workspace::GIT_IMAGE,
            (Some(_), Some(_), _) => gateway::WITH_MYNOFY_IMAGE,
            (Some(_), None, _) => gateway::IMAGE,
            (None, Some(_), _) => communication::IMAGE,
            (None, None, _) if plan.agents.iter().any(|agent| !agent.packages.is_empty()) => {
                gateway::IMAGE
            }
            (None, None, Engine::Docker(_)) => IMAGE,
            (None, None, Engine::Podman(_)) => "docker.io/library/busybox:1.37.0",
        };
        (common, if codex_team { common } else { codex::IMAGE })
    }

    fn gateway_image_name(common: &'static str) -> &'static str {
        match common {
            workspace::GIT_IMAGE | workspace::GIT_BROKER_IMAGE | gateway::WITH_MYNOFY_IMAGE => {
                gateway::IMAGE
            }
            _ => common,
        }
    }

    pub(crate) fn is_podman(&self) -> bool {
        matches!(self.engine, Engine::Podman(_))
    }

    pub(crate) fn image_id(&self, image_name: &str) -> Result<String> {
        let output = read_command_output_filtered(
            self.command()
                .args(["image", "inspect", "--format", "{{.Id}}", image_name]),
            std::time::Duration::from_secs(30),
            Some(256),
            Some(65536),
            None,
        )
        .with_context(|| format!("inspecting local image {image_name}"))?;
        ensure!(
            output.status.success(),
            "load the trusted local image {image_name} before starting"
        );
        let id = std::str::from_utf8(&output.stdout)?.trim().to_owned();
        ensure!(
            !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b":-_.".contains(&byte)),
            "invalid runtime image ID for {image_name}"
        );
        if let Some(lock) = &self.image_lock {
            let expected = lock
                .images
                .get(image_name)
                .with_context(|| format!("image {image_name} is not recorded in the image lock"))?;
            ensure!(
                &id == expected,
                "image ID for {image_name} differs from the reviewed image lock"
            );
        }
        Ok(id)
    }

    fn backend_name(&self) -> &'static str {
        if self.is_podman() { "podman" } else { "docker" }
    }

    pub fn with_image_lock(mut self, path: &Path, required: bool) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;

        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if !required && error.kind() == io::ErrorKind::NotFound => return Ok(self),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("opening image lock {}", path.display()));
            }
        };
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), "image lock must be a regular file");
        ensure!(metadata.len() <= MAX_IMAGE_LOCK, "image lock exceeds 1 MiB");
        let mut bytes = Vec::new();
        file.take(MAX_IMAGE_LOCK + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_IMAGE_LOCK,
            "image lock exceeds 1 MiB"
        );
        let lock: ImageLock = serde_json::from_slice(&bytes).context("reading image lock")?;
        ensure!(
            lock.version == 1 && lock.backend == self.backend_name() && !lock.images.is_empty(),
            "image lock does not match this SAAC version or backend"
        );
        self.image_lock = Some(lock);
        Ok(self)
    }

    pub fn lock_images(&self, plan: &CompositionPlan, path: &Path) -> Result<()> {
        let mut images = BTreeMap::new();
        let (common, codex) = self.image_names(plan);
        self.start_image(&mut images, INSPECTION_IMAGE)?;
        self.start_image(&mut images, common)?;
        if plan.gateway.is_some() {
            self.start_image(&mut images, Self::gateway_image_name(common))?;
        }
        if plan
            .agents
            .iter()
            .any(|agent| agent.runtime == AgentRuntime::Codex)
        {
            self.start_image(&mut images, codex)?;
        }
        if plan.agents.iter().any(|agent| agent.capture) {
            self.start_image(&mut images, crate::capture::IMAGE)?;
        }
        for agent in plan
            .agents
            .iter()
            .filter(|agent| !agent.packages.is_empty())
        {
            let base = if agent.runtime == AgentRuntime::Codex {
                codex
            } else {
                common
            };
            let tag = tool_image(&images[base], &agent.packages);
            self.start_image(&mut images, &tag)?;
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer_pretty(
            file.as_file_mut(),
            &ImageLock {
                version: 1,
                backend: self.backend_name().into(),
                images,
            },
        )?;
        file.as_file_mut().write_all(b"\n")?;
        ensure!(
            file.as_file().metadata()?.len() <= MAX_IMAGE_LOCK,
            "image lock exceeds 1 MiB"
        );
        file.persist(path)
            .with_context(|| format!("publishing image lock {}", path.display()))?;
        Ok(())
    }

    fn read_build_journal(journal: &Path) -> Result<Option<String>> {
        use std::os::unix::fs::OpenOptionsExt;

        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(journal)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        ensure!(file.metadata()?.is_file(), "invalid tool build journal");
        let mut nonce = String::new();
        file.take(17).read_to_string(&mut nonce)?;
        ensure!(
            nonce.len() == 16 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid tool build journal"
        );
        Ok(Some(nonce))
    }

    fn clear_build_journals(&self, journals: &BTreeSet<PathBuf>) -> Result<()> {
        let mut pending = BTreeMap::<String, Vec<&Path>>::new();
        for journal in journals {
            if let Some(nonce) = Self::read_build_journal(journal)? {
                pending.entry(nonce).or_default().push(journal);
            }
        }
        for (nonce, mirrors) in pending {
            self.clear_build_aliases(&nonce)?;
            for mirror in mirrors {
                fs::remove_file(mirror)?;
            }
        }
        Ok(())
    }

    fn clear_build_aliases(&self, nonce: &str) -> Result<()> {
        for repository in ["saac-build-output", "saac-build-base"] {
            let alias = format!("localhost/{repository}:{nonce}");
            let filter = format!("reference={alias}");
            let listed = self.output_names(
                &[
                    "image",
                    "ls",
                    "--filter",
                    &filter,
                    "--format",
                    "{{.Repository}}:{{.Tag}}",
                ],
                BTreeSet::from([alias.clone()]),
                None,
            )?;
            if !listed.is_empty() {
                self.output(&["image", "rm", &alias])?;
            }
        }
        Ok(())
    }

    pub fn build_tools(
        &self,
        plan: &CompositionPlan,
        refresh: bool,
        confirm_recovery: bool,
    ) -> Result<()> {
        let identity = self.store_lock_key()?;
        let backend = self.backend_name();
        let directory = build_state_directory()?;
        let uid = rustix::process::geteuid().as_raw();
        let previous_directory = PathBuf::from(format!("/var/tmp/saac-build-state-{uid}"));
        let key = format!("{backend}-{identity}.build");
        let journal = directory.join(&key);
        let state = inventory::state_directory()?.canonicalize()?;
        let binding = journal.with_extension("build.state");
        let (_, legacy_identity) = self.identity()?;
        let legacy_journals = [
            previous_directory.join(&key),
            state.join(&key),
            state.join(format!("{backend}-{legacy_identity}.build")),
        ];
        let lock_name = journal.with_extension("build.lock");
        let lock = open_resource_lock(&lock_name)?;
        lock.try_lock()
            .context("another tool image build is in progress")?;
        // Every supported version must acquire its original store lock, even on a fresh store.
        let mut inherited_locks = vec![rustix::io::dup(&lock)?];
        for directory in ["/var/tmp/saac-build-state", "/tmp/saac-backend-locks"] {
            let legacy = private_backend_directory(directory)?
                .join(lock_name.file_name().context("missing build lock name")?);
            let legacy_lock = open_resource_lock(&legacy)?;
            legacy_lock
                .try_lock()
                .context("another tool image build is in progress")?;
            inherited_locks.push(rustix::io::dup(&legacy_lock)?);
        }
        let journals: BTreeSet<_> = std::iter::once(journal).chain(legacy_journals).collect();
        use std::os::unix::fs::OpenOptionsExt;
        let recorded = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(&binding)
        {
            Ok(file) => {
                ensure!(
                    file.metadata()?.is_file(),
                    "invalid tool build state binding"
                );
                let mut recorded = Vec::new();
                file.take(4097).read_to_end(&mut recorded)?;
                ensure!(
                    !recorded.is_empty() && recorded.len() <= 4096,
                    "invalid tool build state binding"
                );
                ensure!(
                    recorded == state.as_os_str().as_encoded_bytes(),
                    "tool build recovery requires its original SAAC_STATE_DIR: {}",
                    String::from_utf8_lossy(&recorded)
                );
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        let pending = journals
            .iter()
            .map(|path| Self::read_build_journal(path))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .any(|entry| entry.is_some());
        if pending || recorded {
            ensure!(
                confirm_recovery,
                "an interrupted tool build needs recovery; once backend work has stopped, run saac build --confirm-recovery"
            );
            self.clear_build_journals(&journals)
                .context("recovering temporary tool image aliases")?;
            if recorded {
                fs::remove_file(&binding)?;
            }
        }
        let (common, codex) = self.image_names(plan);
        let mut built = BTreeSet::new();
        let mut bases = BTreeMap::new();
        for agent in plan
            .agents
            .iter()
            .filter(|agent| !agent.packages.is_empty())
        {
            let base = if agent.runtime == AgentRuntime::Codex {
                codex
            } else {
                common
            };
            let base_id = self.start_image(&mut bases, base)?;
            let image = tool_image(&base_id, &agent.packages);
            if built.insert(image.clone()) && (refresh || self.image_id(&image).is_err()) {
                self.build_tool_image(
                    &base_id,
                    &image,
                    &agent.packages,
                    refresh,
                    &journals,
                    (&binding, &state),
                )
                .with_context(|| format!("building role tools for agent {}", agent.agent))?;
            }
            println!("Tools for {}: {image}", agent.agent);
        }
        drop(inherited_locks);
        Ok(())
    }

    fn build_tool_image(
        &self,
        base_id: &str,
        image: &str,
        packages: &BTreeSet<String>,
        refresh: bool,
        journals: &BTreeSet<PathBuf>,
        scope: (&Path, &Path),
    ) -> Result<()> {
        use std::os::unix::process::CommandExt;
        let context = tempfile::tempdir_in("/tmp")?;
        let names = packages
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        let nonce = context
            .path()
            .file_name()
            .context("missing build context ID")?
            .as_encoded_bytes();
        let nonce = inventory::fingerprint(&[nonce]);
        let base = format!("localhost/saac-build-base:{nonce}");
        let candidate = format!("localhost/saac-build-output:{nonce}");
        let (binding, state) = scope;
        let directory = binding.parent().context("missing build state directory")?;
        let mut record = tempfile::NamedTempFile::new_in(directory)?;
        record.write_all(state.as_os_str().as_encoded_bytes())?;
        record.as_file().sync_all()?;
        record.persist_noclobber(binding)?;
        fs::File::open(directory)?.sync_all()?;
        for journal in journals {
            let parent = journal
                .parent()
                .context("missing build journal directory")?;
            let mut pending = tempfile::NamedTempFile::new_in(parent)?;
            pending.write_all(nonce.as_bytes())?;
            pending.as_file().sync_all()?;
            pending.persist_noclobber(journal)?;
            fs::File::open(parent)?.sync_all()?;
        }
        let result = (|| {
            self.output(&["tag", base_id, &base])?;
            ensure!(
                self.image_id(&base)? == base_id,
                "temporary build base differs from its resolved image ID"
            );
            let recipe = format!(
                r#"FROM {base}
LABEL com.morkhet.saac.base-image-id="{base_id}"
USER 0:0
RUN set -eu; apt-get update; for package in {names}; do apt-cache show "$package" | grep -Fxq "Package: $package" || exit 1; done; apt-get install -y --no-install-recommends --no-remove -- {names}; rm -rf /var/lib/apt/lists/*
"#
            );
            let file = context.path().join("Containerfile");
            fs::write(&file, recipe)?;
            let pull = match &self.engine {
                Engine::Docker(_) => "--pull=false",
                Engine::Podman(_) => "--pull=never",
            };
            let mut command = self.command();
            command.args(["build", pull]);
            if refresh {
                command.arg("--no-cache");
            }
            let child = command
                .args(["--tag", &candidate, "--file"])
                .arg(file)
                .arg(context.path())
                .process_group(0)
                .spawn()
                .context("starting tool image build")?;
            let status =
                wait_until_with_group(child, std::time::Instant::now() + SETUP_TIMEOUT, true)
                    .context("waiting for tool image build")?;
            ensure!(status.success(), "tool image build exited with {status}");
            ensure!(
                self.image_id(&base)? == base_id,
                "temporary build base changed during build"
            );
            let built_id = self.image_id(&candidate)?;
            self.output(&["tag", &built_id, image])?;
            Ok(())
        })();
        result.context(
            "tool build outcome requires recovery; once backend work has stopped, run saac build --confirm-recovery",
        )?;
        self.clear_build_journals(journals)
            .context("removing temporary tool image aliases")?;
        fs::remove_file(binding)?;
        Ok(())
    }

    pub(crate) fn setup_name(session: &Session) -> String {
        format!("saac-setup-{}", session.id)
    }

    pub(crate) fn cleanup_setup(&self, session: &Session) -> Result<()> {
        self.remove("container", &Self::setup_name(session), &session.id)
    }

    fn stage_tree(
        session: &Session,
        source: &fs::File,
        target: &Path,
        git_metadata: Option<&Path>,
        skill: bool,
    ) -> Result<()> {
        use std::os::fd::AsRawFd;
        // Keep the source above the standard descriptors while the staging lock remains on stdin.
        let descriptor = rustix::io::fcntl_dupfd_cloexec(source, 3)?;
        rustix::io::fcntl_setfd(&descriptor, rustix::io::FdFlags::empty())?;
        let mut child = Command::new(std::env::current_exe()?);
        child
            .arg("stage-tree")
            .arg(descriptor.as_raw_fd().to_string())
            .arg(target)
            .arg("--parent-pid")
            .arg(std::process::id().to_string())
            .stdin(Stdio::from(session.staging_process_lock()?));
        if skill {
            child.arg("--skill");
        }
        if let Some(metadata) = git_metadata {
            child.arg("--git-metadata").arg(metadata);
        }
        use std::os::unix::process::CommandExt;
        child.process_group(0);
        let process = child.spawn()?;
        drop(descriptor);
        let status =
            wait_until_with_group(process, std::time::Instant::now() + SETUP_TIMEOUT, true)?;
        ensure!(
            status.success(),
            "staging project tree failed with {status}"
        );
        Ok(())
    }

    fn seed_project(
        &self,
        root: &crate::config::SourceRoot,
        project: &Project,
        stage: &Path,
        session: &Session,
        git_image: Option<&str>,
    ) -> Result<()> {
        let Some(git) = &project.git else {
            return Self::stage_tree(
                session,
                &root.open_directory(&project.path)?,
                &stage.join("tree"),
                None,
                false,
            );
        };
        let source = workspace::bind_mount_path(&project.path, "Git source path")?;
        let mut source_mount = format!("type=bind,source={source},target=/repo,readonly");
        if matches!(self.engine, Engine::Docker(_)) {
            source_mount.push_str(",bind-recursive=disabled");
        }
        let mut stage_mount = format!("type=bind,source={},target=/seed", stage.display());
        if self.relabel_host_mounts() {
            stage_mount.push_str(",relabel=private");
        }
        let image = git_image.context("missing resolved Git export image")?;
        let mode = match git.mode {
            workspace::GitMode::Head => "head",
            workspace::GitMode::Worktree => "worktree",
        };
        let setup = Self::setup_name(session);
        let owner = format!("{LABEL}={}", session.id);
        let mut command = self.command();
        let mut args = self.create_helper();
        args[0] = "run";
        args.extend([
            "--rm",
            "--name",
            &setup,
            "--label",
            &owner,
            "--user",
            "0:0",
            "--mount",
            &source_mount,
            "--mount",
            &stage_mount,
            "--entrypoint",
            "/usr/local/bin/saac",
            image,
            "export-git",
            mode,
        ]);
        if !git.include_untracked.is_empty() {
            args.push("--respect-git-ignores");
        }
        args.push("--");
        let status = command_status(
            command.args(args).args(&git.include_untracked),
            SETUP_TIMEOUT,
        )?;
        ensure!(status.success(), "isolated Git export failed with {status}");
        Ok(())
    }

    fn verify_agent_resources(
        &self,
        image: &str,
        limits: Resources,
        pid_flag: &str,
        name: &str,
        owner: &str,
    ) -> Result<()> {
        let flags = resource_flags(limits);
        let cpus = limits.cpus.to_string();
        let memory_bytes = (u64::from(limits.memory_mib.get()) * 1024 * 1024).to_string();
        let pids = pid_flag
            .strip_prefix("--pids-limit=")
            .context("invalid PID limit flag")?;
        let mut args = self.create();
        args[0] = "run";
        let label = format!("{LABEL}={owner}");
        args.extend([
            "--rm",
            "--name",
            name,
            "--label",
            &label,
            "--user",
            "1000:1000",
            pid_flag,
        ]);
        args.extend(flags.iter().map(String::as_str));
        args.extend([
            "--entrypoint",
            "/bin/sh",
            image,
            "-ec",
            r#"cd /sys/fs/cgroup
fail() { printf '%s\n' "$1" >&2; exit 1; }
[ -r cgroup.controllers ] || fail "cgroup v2 is required"
read -r quota period < cpu.max || fail "CPU controller is unavailable"
case $quota in ''|*[!0-9]*) fail "CPU quota is unenforced" ;; esac
[ "$quota" = "$(($1 * period))" ] || fail "CPU quota differs from requested value"
read -r memory < memory.max || fail "memory controller is unavailable"
[ "$memory" = "$2" ] || fail "memory limit differs from requested value"
read -r swap < memory.swap.max || fail "swap controller is unavailable"
[ "$swap" = 0 ] || fail "swap is enabled"
read -r pids < pids.max || fail "PID controller is unavailable"
[ "$pids" = "$3" ] || fail "PID limit differs from requested value""#,
            "saac-resource-check",
            &cpus,
            &memory_bytes,
            pids,
        ]);
        self.output(&args).with_context(|| format!(
            "cannot enforce {} CPU(s), {} MiB memory, zero swap and {pids} PIDs; check rootless cgroup v2 controllers",
            limits.cpus, limits.memory_mib,
        ))?;
        Ok(())
    }

    fn store_lock_key(&self) -> Result<String> {
        let identity = match &self.engine {
            Engine::Docker(_) => self.output(&["info", "--format", "{{.ID}}"])?,
            Engine::Podman(_) => {
                let root = self.output(&["info", "--format", "{{.Store.GraphRoot}}"])?;
                ensure!(
                    !root.is_empty() && Path::new(&root).is_absolute(),
                    "invalid Podman storage root"
                );
                Path::new(&root)
                    .canonicalize()
                    .unwrap_or_else(|_| PathBuf::from(&root))
                    .to_str()
                    .context("invalid Podman storage path")?
                    .to_owned()
            }
        };
        ensure!(!identity.is_empty(), "missing runtime identity");
        Ok(inventory::fingerprint(&[
            self.backend_name().as_bytes(),
            identity.as_bytes(),
        ]))
    }

    pub fn resource_locks<'a>(
        &self,
        session: &Session,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<ResourceLocks> {
        let key = self.store_lock_key()?;
        let directory = private_backend_directory("/tmp/saac-backend-locks")?;
        let mut keys = BTreeSet::from([format!("{key}-session-{}", session.id)]);
        keys.extend(names.into_iter().map(|name| {
            format!(
                "{key}-resource-{}",
                inventory::fingerprint(&[name.as_bytes()])
            )
        }));
        let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
        let open_descriptors = fs::read_dir("/proc/self/fd").map_or(8, |entries| entries.count());
        let required = (keys.len() + open_descriptors + 16) as u64;
        ensure!(
            limit.is_none_or(|limit| limit >= required),
            "resource locks require a file descriptor limit of at least {required} (RLIMIT_NOFILE is {}); raise the limit before retrying",
            limit.unwrap_or_default()
        );
        let coordinator =
            open_resource_lock(&directory.join(format!("coordinator-{}.lock", &key[..1])))?;
        if let Some(status_deadline) = self.status_deadline {
            let deadline = status_deadline
                .min(std::time::Instant::now() + std::time::Duration::from_millis(150));
            loop {
                match coordinator.try_lock() {
                    Ok(()) => break,
                    Err(std::fs::TryLockError::WouldBlock)
                        if std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(
                            std::time::Duration::from_millis(2)
                                .min(deadline.saturating_duration_since(std::time::Instant::now())),
                        );
                    }
                    Err(error) => return Err(error).context("backend lock coordinator is busy"),
                }
            }
        } else {
            coordinator.lock()?;
        }
        let mut held = ResourceLocks {
            coordinator,
            files: Vec::new(),
            nonblocking: self.status_deadline.is_some(),
        };
        let result: Result<()> = (|| {
            for name in keys {
                let path = directory.join(name);
                let lock = open_resource_lock(&path)?;
                lock.try_lock()
                    .context("SAAC session or resource is busy with another lifecycle operation")?;
                held.files.push((path, lock));
            }
            Ok(())
        })();
        held.coordinator.unlock()?;
        result?;
        Ok(held)
    }

    pub fn identity(&self) -> Result<(&'static str, String)> {
        match &self.engine {
            Engine::Docker(endpoint) => {
                let identity = self.output(&["info", "--format", "{{.ID}}"])?;
                ensure!(!identity.is_empty(), "Docker did not report a daemon ID");
                Ok((
                    "docker",
                    inventory::fingerprint(&[endpoint.as_bytes(), identity.as_bytes()]),
                ))
            }
            Engine::Podman(socket) => {
                let identity = self.output(&["info", "--format", "{{.Store.GraphRoot}}"])?;
                ensure!(!identity.is_empty(), "Podman did not report a storage root");
                let key = match socket {
                    Some(endpoint) => {
                        inventory::fingerprint(&[endpoint.as_bytes(), identity.as_bytes()])
                    }
                    None => inventory::fingerprint(&[identity.as_bytes()]),
                };
                Ok(("podman", key))
            }
        }
    }

    fn workspace_baseline(&self, workspace: &str) -> Result<Option<String>> {
        let template =
            format!("{{{{with index .Labels \"{BASELINE_LABEL}\"}}}}{{{{.}}}}{{{{end}}}}");
        let name = self.output(&["volume", "inspect", "--format", &template, workspace])?;
        Ok((!name.is_empty()).then_some(name))
    }

    fn baseline_in_use(&self, baseline: &str) -> Result<bool> {
        let filter = format!("label={BASELINE_LABEL}={baseline}");
        Ok(!self
            .output(&["volume", "ls", "--filter", &filter, "--format", "{{.Name}}"])?
            .is_empty())
    }

    fn remove_baseline_if_unused(&self, baseline: &str) -> Result<()> {
        if !self.baseline_in_use(baseline)? {
            self.remove("volume", baseline, baseline)?;
        }
        Ok(())
    }

    fn create_baseline(
        &self,
        name: &str,
        stage: &Path,
        image: &str,
        session: &Session,
    ) -> Result<()> {
        let label = format!("{LABEL}={name}");
        self.output(&["volume", "create", "--label", &label, name])?;
        let mount = self.volume_mount(name, "/baseline", false);
        let seed = self.staging_mount(stage);
        let setup = Self::setup_name(session);
        let owner = format!("{LABEL}={}", session.id);
        let mut args = self.create_helper();
        args[0] = "run";
        args.extend([
            "--rm",
            "--name",
            &setup,
            "--label",
            &owner,
            "--mount",
            &mount,
            "--mount",
            &seed,
            "--entrypoint",
            "/bin/sh",
            image,
            "-ec",
            "cp -R /seed/tree/. /baseline",
            "saac-baseline",
        ]);
        self.output_with_staging_mount(&args, stage)?;
        Ok(())
    }

    fn resource_positions(resources: &[Resource]) -> BTreeMap<(Kind, String), usize> {
        resources
            .iter()
            .enumerate()
            .map(|(index, item)| ((item.kind, item.name.clone()), index))
            .collect()
    }

    fn inventory(
        &self,
        plan: &CompositionPlan,
        baselines: &BTreeSet<String>,
        snapshot: &Snapshot,
    ) -> Result<Inventory> {
        let (backend, id) = self.identity()?;
        let mut inventory = Inventory::new(backend.into(), id);
        let data_volumes: BTreeSet<_> = plan
            .agents
            .iter()
            .flat_map(|agent| {
                let volumes = Volumes::new(agent);
                [volumes.workspace, volumes.git, volumes.baseline]
            })
            .chain(plan.shares.iter().map(|share| share.key.clone()))
            .collect();
        let mut record = |kind: Kind, name: String, owner: &str, retention| -> Result<()> {
            let data = retention != Retention::Transient
                || (kind == Kind::Volume && data_volumes.contains(&name));
            let preexisting = data && snapshot.exists(kind.runtime_name(), &name, owner)?;
            let prior_retention =
                (preexisting && retention == Retention::Transient).then_some(Retention::Workspace);
            inventory.resources.push(Resource {
                access: None,
                workspace: None,
                kind,
                name,
                owner: owner.into(),
                retention,
                preexisting,
                prior_retention,
            });
            Ok(())
        };
        for agent in plan.agents.iter().rev() {
            let owner = &agent.key;
            let volumes = Volumes::new(agent);
            let retention = if agent.persistent {
                Retention::Workspace
            } else {
                Retention::Transient
            };
            if agent.capture {
                record(
                    Kind::Capture,
                    Capture::container_name(agent),
                    owner,
                    Retention::Transient,
                )?;
            }
            record(Kind::Container, owner.clone(), owner, Retention::Transient)?;
            record(
                Kind::Container,
                format!("{owner}-init"),
                owner,
                Retention::Transient,
            )?;
            record(
                Kind::Volume,
                volumes.instructions,
                owner,
                Retention::Transient,
            )?;
            record(Kind::Volume, volumes.workspace, owner, retention)?;
            record(Kind::Volume, volumes.baseline, owner, retention)?;
            {
                record(Kind::Volume, volumes.git, owner, retention)?;
            }
            if agent.topics.is_some() {
                record(
                    Kind::Volume,
                    Broker::client_volume(agent),
                    owner,
                    Retention::Transient,
                )?;
            }
            if let Some(home) = &agent.home_volume {
                record(Kind::Volume, home.clone(), home, Retention::Home)?;
            }
        }
        for share in &plan.shares {
            let retention = if share.persistent {
                Retention::Workspace
            } else {
                Retention::Transient
            };
            record(Kind::Volume, share.key.clone(), &share.key, retention)?;
        }
        if let Some(gateway) = &plan.gateway {
            record(
                Kind::Container,
                gateway.key.clone(),
                &gateway.key,
                Retention::Transient,
            )?;
            record(
                Kind::Volume,
                Gateway::config_volume(gateway),
                &gateway.key,
                Retention::Transient,
            )?;
            for agent in plan.agents.iter().filter(|agent| !agent.egress.is_empty()) {
                record(
                    Kind::Volume,
                    Gateway::socket_volume(agent),
                    &gateway.key,
                    Retention::Transient,
                )?;
            }
        }
        if let Some(broker) = &plan.broker {
            record(
                Kind::Container,
                broker.key.clone(),
                &broker.key,
                Retention::Transient,
            )?;
            record(
                Kind::Volume,
                Broker::socket_volume(broker),
                &broker.key,
                Retention::Transient,
            )?;
            record(
                Kind::Volume,
                format!("{}-data", broker.key),
                &broker.key,
                Retention::Transient,
            )?;
        }
        for name in baselines {
            record(Kind::Baseline, name.clone(), name, Retention::Transient)?;
        }
        let mut targets = BTreeMap::new();
        for agent in &plan.agents {
            targets.insert(agent.key.clone(), ("agent", agent.agent.as_str()));
            if agent.capture {
                targets.insert(
                    Capture::container_name(agent),
                    ("capture", agent.agent.as_str()),
                );
            }
        }
        if let Some(gateway) = &plan.gateway {
            targets.insert(gateway.key.clone(), ("gateway", "egress"));
        }
        if let Some(broker) = &plan.broker {
            targets.insert(broker.key.clone(), ("broker", "mynofy"));
        }
        for resource in &mut inventory.resources {
            if let Some(&(kind, name)) = targets.get(&resource.name) {
                resource.access = Some(AccessTarget {
                    kind: kind.into(),
                    name: name.into(),
                });
            }
        }
        let positions = Self::resource_positions(&inventory.resources);
        for agent in &plan.agents {
            let volume = Volumes::new(agent);
            if let Some(&index) = positions.get(&(Kind::Volume, volume.workspace.clone())) {
                let item = &mut inventory.resources[index];
                item.access = Some(AccessTarget {
                    kind: "workspace".into(),
                    name: agent.agent.clone(),
                });
                item.workspace = Some(WorkspaceTarget {
                    read_only: agent.mode == Mode::Ro,
                    import_policy: (!snapshot.exists("volume", &volume.workspace, &agent.key)?)
                        .then(|| agent.project.import_policy()),
                    baseline: snapshot
                        .get("volume", &volume.workspace, &agent.key)?
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned),
                });
            }
        }
        for share in &plan.shares {
            if let Some(&index) = positions.get(&(Kind::Volume, share.key.clone())) {
                let item = &mut inventory.resources[index];
                item.access = Some(AccessTarget {
                    kind: "share".into(),
                    name: share.name.clone(),
                });
            }
        }
        Ok(inventory)
    }

    pub fn check_session_backend(&self, inventory: &Inventory) -> Result<()> {
        let (backend, id) = self.identity()?;
        ensure!(
            inventory.backend == backend && inventory.backend_id == id,
            "selected runtime does not match the session backend"
        );
        Ok(())
    }

    pub fn session_status(&self, inventory: &Inventory) -> Result<String> {
        let targets = inventory.status_targets();
        if inventory.stopped && inventory.stopped_targets.is_empty() && !targets.is_empty() {
            eprintln!(
                "historical status reconstructed from workspace owners; other container targets are unavailable"
            );
        }
        ensure!(
            !inventory.stopped || !targets.is_empty(),
            "historical container targets are unavailable in this stopped inventory"
        );
        let rows = targets
            .iter()
            .map(|item| {
                (
                    item.alias.kind.as_str(),
                    item.alias.name.as_str(),
                    item.name.clone(),
                    item.owner.as_str(),
                )
            })
            .collect();
        let volumes: BTreeSet<_> = inventory
            .resources
            .iter()
            .filter(|item| item.kind == Kind::Volume)
            .map(|item| item.name.as_str())
            .collect();
        let online = inventory
            .resources
            .iter()
            .filter_map(|item| {
                let target = item.access.as_ref()?;
                (target.kind == "agent"
                    && volumes.contains(Gateway::socket_volume_name(&item.name).as_str()))
                .then_some(target.name.as_str())
            })
            .collect();
        self.status_rows(rows, online)
    }

    fn generation_marker(session: &Session) -> String {
        format!("saac-generation-{}", session.id)
    }

    pub(crate) fn generation_matches(
        &self,
        session: &Session,
        inventory: Option<&Inventory>,
    ) -> Result<Option<String>> {
        let marker = Self::generation_marker(session);
        let generation = inventory.and_then(|saved| saved.generation.as_deref());
        if !self.resource_is_listed("volume", &marker)? {
            ensure!(
                generation.is_none()
                    || inventory.is_some_and(|saved| saved.starting || saved.finalizing),
                "session generation marker is missing; refusing to use stale inventory"
            );
            return Ok(None);
        }
        let actual = self.output(&[
            "volume",
            "inspect",
            "--format",
            &format!("{{{{index .Labels \"{LABEL}\"}}}}"),
            &marker,
        ])?;
        ensure!(
            generation == Some(actual.as_str())
                || inventory
                    .filter(|saved| saved.starting)
                    .and_then(|saved| saved.confirmed.as_deref())
                    .and_then(|saved| saved.generation.as_deref())
                    == Some(actual.as_str()),
            "session generation changed; refusing to use stale inventory"
        );
        Ok(Some(actual))
    }

    fn set_generation(&self, session: &Session, old: Option<&str>, generation: &str) -> Result<()> {
        let marker = Self::generation_marker(session);
        if let Some(old) = old {
            self.remove("volume", &marker, old)?;
        }
        let label = format!("{LABEL}={generation}");
        self.output(&["volume", "create", "--label", &label, &marker])?;
        self.verify_owner("volume", &marker, generation)
    }

    pub fn down_session(
        &self,
        session: &Session,
        inventory: &Inventory,
        remove_home: bool,
        remove_workspaces: bool,
        confirm_recovery: bool,
    ) -> Result<()> {
        let relevant = inventory.resources.iter().chain(
            inventory
                .confirmed
                .iter()
                .flat_map(|saved| &saved.resources),
        );
        let _locks =
            self.resource_locks(session, relevant.clone().map(|item| item.name.as_str()))?;
        let _copy = session.staging_process_lock()?;
        self.check_session_backend(inventory)?;
        let marker = self.generation_matches(session, Some(inventory))?;
        let snapshot = self.snapshot(relevant.clone())?;
        for item in relevant {
            snapshot.exists(item.kind.runtime_name(), &item.name, &item.owner)?;
        }
        let resumed_from_finalizing = inventory.finalizing;
        let mut resumed;
        let mut marker = marker;
        let inventory = if inventory.finalizing {
            let mut appeared = false;
            for item in &inventory.resources {
                if snapshot.exists(item.kind.runtime_name(), &item.name, &item.owner)?
                    && (item.kind != Kind::Baseline || !self.baseline_in_use(&item.name)?)
                {
                    appeared = true;
                }
            }
            if !appeared {
                if let Some(marker) = marker {
                    self.remove("volume", &Self::generation_marker(session), &marker)?;
                }
                return session.clear(&inventory.backend);
            }
            // Finalization had selected a complete purge. Preserve that cleanup intent.
            resumed = inventory.clone();
            resumed.finalizing = false;
            resumed.starting = true;
            resumed.recovery_required = true;
            resumed.confirmed = None;
            for item in &mut resumed.resources {
                item.preexisting = false;
                item.prior_retention = None;
                item.retention = Retention::Transient;
            }
            session.write(&resumed)?;
            if marker.is_none()
                && let Some(generation) = &resumed.generation
            {
                self.set_generation(session, None, generation)?;
                marker = Some(generation.clone());
            }
            &resumed
        } else {
            inventory
        };

        self.cleanup_inspection(session)?;
        let mut failures = Vec::new();
        for kind in [Kind::Capture, Kind::Container, Kind::Volume, Kind::Baseline] {
            for item in inventory.resources.iter().filter(|item| {
                item.kind == kind && inventory.should_remove(item, remove_home, remove_workspaces)
            }) {
                match snapshot.exists(kind.runtime_name(), &item.name, &item.owner) {
                    Ok(true) => (),
                    Ok(false) if kind == Kind::Capture => (),
                    Ok(false) => continue,
                    Err(error) => {
                        failures.push(format!("{error:#}"));
                        continue;
                    }
                }
                let result = if kind == Kind::Capture {
                    Capture::stop_named(
                        self,
                        &item.name,
                        &item.owner,
                        inventory
                            .capture_manifest
                            .as_deref()
                            .zip(inventory.generation.as_deref())
                            .zip(item.access.as_ref())
                            .map(|((path, generation), target)| {
                                (
                                    CaptureRun {
                                        path,
                                        session: &session.id,
                                        generation,
                                    },
                                    target.name.as_str(),
                                )
                            }),
                        inventory.starting && confirm_recovery,
                    )
                } else if kind == Kind::Baseline {
                    self.remove_baseline_if_unused(&item.name)
                } else {
                    match self.verify_owner(kind.runtime_name(), &item.name, &item.owner) {
                        Ok(()) => self.delete(kind.runtime_name(), &item.name),
                        Err(error) => {
                            match self.resource_is_listed(kind.runtime_name(), &item.name) {
                                Ok(false) => Ok(()),
                                _ => Err(error),
                            }
                        }
                    }
                };
                if let Err(error) = result {
                    failures.push(format!("{error:#}"));
                }
            }
        }
        ensure!(failures.is_empty(), "{}", failures.join("\n"));
        let staging_generation = self.staging_generation(inventory.generation.as_deref());
        session.clean_staging(staging_generation)?;
        if staging_generation.is_some() {
            session.clean_staging(None)?;
        }
        if inventory.starting && (!confirm_recovery || resumed_from_finalizing) {
            let mut pending = inventory.clone();
            pending.recovery_required = true;
            session.write(&pending)?;
            eprintln!(
                "recovery remains open; rerun down --confirm-recovery once the runtime has settled"
            );
            return Ok(());
        }
        let confirmed = inventory.confirmed.as_deref();
        let mut retained = confirmed.unwrap_or(inventory).clone();
        retained.confirmed = None;
        retained.generation = marker.clone();
        retained.starting = false;
        retained.recovery_required = false;
        retained.stopped_targets = confirmed.unwrap_or(inventory).status_targets();
        retained.stopped = true;
        retained.resources.clear();
        let resource_index: BTreeMap<_, _> = confirmed
            .map(|_| {
                inventory
                    .resources
                    .iter()
                    .map(|r| ((r.kind, r.name.as_str(), r.owner.as_str()), r))
                    .collect()
            })
            .unwrap_or_default();
        for item in &confirmed.unwrap_or(inventory).resources {
            let attempted = resource_index
                .get(&(item.kind, item.name.as_str(), item.owner.as_str()))
                .copied()
                .unwrap_or(item);
            let keep = if item.kind == Kind::Baseline {
                self.exists("volume", &item.name, &item.owner)?
            } else {
                !inventory.should_remove(attempted, remove_home, remove_workspaces)
                    && snapshot.exists(item.kind.runtime_name(), &item.name, &item.owner)?
            };
            if keep {
                let mut item = item.clone();
                item.retention = inventory.effective_retention(attempted);
                item.prior_retention = None;
                retained.resources.push(item);
            }
        }
        if retained
            .resources
            .iter()
            .any(|item| item.retention != Retention::Transient)
        {
            if retained.generation.is_none()
                && let Some(generation) = &inventory.generation
            {
                self.set_generation(session, None, generation)?;
                retained.generation = Some(generation.clone());
            }
            session.write(&retained)
        } else {
            let mut finalizing = inventory.clone();
            finalizing.finalizing = true;
            session.write(&finalizing)?;
            if let Some(marker) = marker {
                self.remove("volume", &Self::generation_marker(session), &marker)?;
            }
            session.clear(&inventory.backend)
        }
    }

    pub fn up(
        &self,
        plan: &CompositionPlan,
        capture_dir: Option<&Path>,
        session: &Session,
        explicit_image_lock: bool,
    ) -> Result<()> {
        let previous = session.read()?;
        let requested = self.inventory(plan, &BTreeSet::new(), &Snapshot::default())?;
        let _locks = self.resource_locks(
            session,
            requested
                .resources
                .iter()
                .chain(previous.iter().flat_map(|inventory| &inventory.resources))
                .map(|item| item.name.as_str()),
        )?;
        let mut runtime = self.clone();
        if !explicit_image_lock
            && let Some(saved) = &previous
            && !saved.locked_images.is_empty()
        {
            runtime.image_lock = Some(ImageLock {
                version: 1,
                backend: saved.backend.clone(),
                images: saved.locked_images.clone(),
            });
        }
        runtime.start(
            plan,
            capture_dir,
            session,
            explicit_image_lock,
            previous,
            &requested,
        )
    }

    fn start_image(&self, resolved: &mut BTreeMap<String, String>, name: &str) -> Result<String> {
        if let Some(id) = resolved.get(name) {
            return Ok(id.clone());
        }
        let id = self.image_id(name)?;
        resolved.insert(name.to_owned(), id.clone());
        Ok(id)
    }

    fn start(
        &self,
        plan: &CompositionPlan,
        capture_dir: Option<&Path>,
        session: &Session,
        explicit_image_lock: bool,
        previous: Option<Inventory>,
        requested: &Inventory,
    ) -> Result<()> {
        if let Some(previous) = &previous {
            ensure!(
                previous.stopped,
                "session {} already has an inventory; run down first",
                session.id
            );
            self.check_session_backend(previous)?;
        }
        let gateway_config = plan
            .gateway
            .as_ref()
            .map(|gateway| {
                let addresses = saac::egress_policy::infrastructure_addresses()
                    .context("reading host network addresses")?;
                gateway.config.with_addresses(&addresses)
            })
            .transpose()?;
        let staging = session.staging_root()?;
        for source in plan.agents.iter().flat_map(|agent| {
            (agent.project.git.is_none())
                .then_some(&agent.project.path)
                .into_iter()
                .chain(agent.skills.values())
        }) {
            ensure!(
                !staging.starts_with(source),
                "SAAC state directory overlaps staging source {}",
                source.display()
            );
        }
        let capture_root = if plan.agents.iter().any(|agent| agent.capture) {
            let sources: Vec<_> = plan
                .agents
                .iter()
                .flat_map(|agent| {
                    agent
                        .project
                        .git
                        .as_ref()
                        .is_none_or(|git| git.mode == crate::workspace::GitMode::Worktree)
                        .then_some(agent.project.path.as_path())
                        .into_iter()
                        .chain(agent.skills.values().map(PathBuf::as_path))
                })
                .collect();
            Some(Capture::validate_root(capture_dir, &sources)?)
        } else {
            None
        };
        let mut resolved = BTreeMap::new();
        let old_generation = self.generation_matches(session, previous.as_ref())?;
        let previous_pin = previous
            .as_ref()
            .and_then(|old| old.inspection_image.as_deref());
        let locked_pin = self
            .image_lock
            .as_ref()
            .and_then(|lock| lock.images.get(INSPECTION_IMAGE));
        let use_previous_pin = previous_pin.is_some() && !explicit_image_lock;
        if self.image_lock.is_some() {
            ensure!(
                use_previous_pin || locked_pin.is_some(),
                "image lock is missing the inspection helper"
            );
            if !use_previous_pin {
                self.start_image(&mut resolved, INSPECTION_IMAGE)?;
            }
        }
        let inspection_pin = if use_previous_pin {
            previous_pin
        } else {
            locked_pin.map(String::as_str)
        };
        let mut git_image = inspection_pin
            .map(|pin| self.resolve_inspection_image(Some(pin)))
            .transpose()?;
        let snapshot = self.snapshot(requested.resources.iter())?;
        let previous_resources: BTreeMap<_, _> = previous
            .iter()
            .flat_map(|saved| &saved.resources)
            .map(|old| ((old.kind, old.name.as_str(), old.owner.as_str()), old))
            .collect();
        for item in requested
            .resources
            .iter()
            .filter(|item| item.kind == Kind::Volume)
        {
            if snapshot.exists("volume", &item.name, &item.owner)?
                && !previous_resources.contains_key(&(
                    item.kind,
                    item.name.as_str(),
                    item.owner.as_str(),
                ))
            {
                anyhow::bail!(
                    "volume {} has no matching session inventory; use the original state directory",
                    item.name
                );
            }
        }

        self.cleanup_inspection(session)?;
        let mut workspace_exists = Vec::with_capacity(plan.agents.len());
        let planned_homes: BTreeSet<_> = plan
            .agents
            .iter()
            .filter_map(|agent| agent.home_volume.clone())
            .collect();
        let occupied_homes = if planned_homes.is_empty() {
            BTreeSet::new()
        } else {
            let filter = format!("label={HOME_LABEL}");
            let format = format!("{{{{.Label \"{HOME_LABEL}\"}}}}");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let list = |filter: &str, homes| {
                self.output_names(
                    &[
                        "container",
                        "ls",
                        "-a",
                        "--filter",
                        filter,
                        "--format",
                        &format,
                    ],
                    homes,
                    Some(deadline),
                )
            };
            match list(&filter, planned_homes.clone()) {
                Ok(names) => names.lines().map(str::to_owned).collect(),
                Err(error) if error.to_string().starts_with("runtime stdout exceeds") => {
                    let mut occupied = BTreeSet::new();
                    for home in planned_homes {
                        let filter = format!("label={HOME_LABEL}={home}");
                        if !list(&filter, BTreeSet::from([home.clone()]))?.is_empty() {
                            occupied.insert(home);
                        }
                    }
                    occupied
                }
                Err(error) => return Err(error),
            }
        };
        let mut checked_baselines = BTreeSet::new();
        for agent in &plan.agents {
            let volumes = Volumes::new(agent);
            ensure!(
                !snapshot.exists("container", &agent.key, &agent.key)?,
                "agent {} already exists; use down before starting again",
                agent.agent
            );
            ensure!(
                !snapshot.exists("container", &format!("{}-init", agent.key), &agent.key)?
                    && !snapshot.exists("volume", &volumes.instructions, &agent.key)?
                    && (agent.topics.is_none()
                        || !snapshot.exists(
                            "volume",
                            &Broker::client_volume(agent),
                            &agent.key
                        )?),
                "agent {} has incomplete setup; run down first",
                agent.agent
            );
            if agent.capture {
                ensure!(
                    !snapshot.exists("container", &Capture::container_name(agent), &agent.key)?,
                    "agent {} has a capture container; run down first",
                    agent.agent
                );
            }
            if let Some(home) = &agent.home_volume {
                ensure!(
                    !occupied_homes.contains(home),
                    "agent {} already has a container using its private home; use down with that composition first",
                    agent.agent
                );
            }
            let exists = snapshot.exists("volume", &volumes.workspace, &agent.key)?;
            if exists {
                let saved = previous_resources
                    .get(&(Kind::Volume, volumes.workspace.as_str(), agent.key.as_str()))
                    .and_then(|item| item.workspace.as_ref())
                    .and_then(|target| target.import_policy.as_deref());
                if let Some(saved) = saved {
                    ensure!(
                        agent.project.matches_import_policy(saved),
                        "agent {}: retained workspace uses a different import policy; remove it explicitly or choose a new workspace share",
                        agent.agent
                    );
                } else {
                    eprintln!(
                        "agent {}: reusing a retained workspace whose original import policy is unknown",
                        agent.agent
                    );
                }
            }
            if exists && agent.mode == Mode::Cow {
                let shared = snapshot
                    .get("volume", &volumes.workspace, &agent.key)?
                    .filter(|name| !name.is_empty());
                ensure!(
                    if let Some(name) = shared {
                        if !checked_baselines.contains(name) && self.exists("volume", name, name)? {
                            checked_baselines.insert(name);
                        }
                        checked_baselines.contains(name)
                    } else {
                        snapshot.exists("volume", &volumes.baseline, &agent.key)?
                    },
                    "agent {}: existing workspace has no diff baseline for cow; keep ro or provision a new workspace",
                    agent.agent
                );
            }
            ensure!(
                exists || !snapshot.exists("volume", &volumes.baseline, &agent.key)?,
                "agent {} has a baseline without a workspace; remove this workspace explicitly",
                agent.agent
            );
            if agent.git_repository {
                let git_exists = snapshot.exists("volume", &volumes.git, &agent.key)?;
                ensure!(
                    exists == git_exists,
                    "agent {}: existing workspace and private Git metadata do not match; use a new workspace or remove this workspace explicitly",
                    agent.agent
                );
            }
            workspace_exists.push(exists);
        }
        if plan
            .agents
            .iter()
            .zip(&workspace_exists)
            .any(|(agent, exists)| agent.git_repository && !exists)
        {
            workspace::require_host_git()?;
        }
        let (image_name, codex_name) = self.image_names(plan);
        let image = self.start_image(&mut resolved, image_name)?;
        let gateway_image = plan
            .gateway
            .as_ref()
            .map(|_| self.start_image(&mut resolved, Self::gateway_image_name(image_name)).context("resolving gateway pin; for an existing Git plus Egress session supply the reviewed lock explicitly with --image-lock"))
            .transpose()?;
        let mut agent_images = BTreeMap::new();
        for agent in &plan.agents {
            let base = if agent.runtime == AgentRuntime::Codex && codex_name != image_name {
                self.start_image(&mut resolved, codex_name)?
            } else {
                image.clone()
            };
            let selected = if agent.packages.is_empty() {
                base
            } else {
                self.start_image(&mut resolved, &tool_image(&base, &agent.packages))
                    .with_context(|| {
                        format!(
                            "agent {}: run saac build to prepare role tools",
                            agent.agent
                        )
                    })?
            };
            agent_images.insert(agent.agent.as_str(), selected);
        }
        if git_image.is_none()
            && plan
                .agents
                .iter()
                .zip(&workspace_exists)
                .any(|(agent, exists)| !exists && agent.project.git.is_some())
        {
            git_image = Some(self.start_image(&mut resolved, INSPECTION_IMAGE)?);
        }
        let resource_profiles: BTreeSet<_> = plan
            .agents
            .iter()
            .map(|agent| (agent.resources, SERVICE_PIDS_FLAG))
            .chain(
                plan.gateway
                    .iter()
                    .map(|gateway| (gateway.resources, SERVICE_PIDS_FLAG)),
            )
            .chain(
                plan.broker
                    .iter()
                    .map(|_| (crate::config::HELPER_LIMITS, SERVICE_PIDS_FLAG)),
            )
            .chain([(crate::config::HELPER_LIMITS, HELPER_PIDS_FLAG)])
            .collect();
        let capture_image = plan
            .agents
            .iter()
            .any(|agent| agent.capture)
            .then(|| self.start_image(&mut resolved, crate::capture::IMAGE))
            .transpose()?;
        let mut capture = None;
        let mut new_shares = Vec::new();
        let mut new_homes = Vec::new();
        let mut prepared = Vec::new();
        let mut broker = None;
        // A share is exported once per up so new private copies start from the same tree.
        let mut seeds = BTreeMap::<&Project, PathBuf>::new();
        let nonce = std::hash::RandomState::new()
            .hash_one(&session.id)
            .to_le_bytes();
        let mut new_baselines = BTreeMap::new();
        let mut all_baselines = BTreeSet::new();
        for (agent, exists) in plan.agents.iter().zip(&workspace_exists) {
            if *exists {
                if let Some(name) = snapshot
                    .get("volume", &Volumes::new(agent).workspace, &agent.key)?
                    .filter(|name| !name.is_empty())
                {
                    all_baselines.insert(name.to_owned());
                }
            } else if agent.mode == Mode::Cow && !new_baselines.contains_key(&agent.project) {
                let name = format!(
                    "saac-{}-baseline",
                    inventory::fingerprint(&[agent.key.as_bytes(), &nonce])
                );
                ensure!(
                    !self.exists("volume", &name, &name)?,
                    "baseline ID collision"
                );
                all_baselines.insert(name.clone());
                new_baselines.insert(&agent.project, name);
            }
        }
        let mut inventory = self.inventory(plan, &all_baselines, &snapshot)?;
        let positions = Self::resource_positions(&inventory.resources);
        for agent in &plan.agents {
            if let Some(baseline) = new_baselines.get(&agent.project)
                && let Some(&index) = positions.get(&(Kind::Volume, Volumes::new(agent).workspace))
            {
                let item = &mut inventory.resources[index];
                if !item.preexisting
                    && let Some(workspace) = &mut item.workspace
                    && !workspace.read_only
                {
                    workspace.baseline = Some(baseline.clone());
                }
            }
        }
        if let Some(previous) = &previous {
            let agents_by_owner: BTreeMap<_, _> = plan
                .agents
                .iter()
                .map(|agent| (agent.key.as_str(), agent))
                .collect();
            let mut aliases: BTreeSet<_> = inventory
                .resources
                .iter()
                .filter_map(|item| item.access.as_ref())
                .map(|alias| (alias.kind.clone(), alias.name.clone()))
                .collect();
            for item in &previous.resources {
                if let Some(&index) = positions.get(&(item.kind, item.name.clone())) {
                    let current = &mut inventory.resources[index];
                    if current.preexisting {
                        current.prior_retention = Some(item.retention);
                        if let Some(workspace) = &mut current.workspace {
                            workspace.import_policy = item
                                .workspace
                                .as_ref()
                                .and_then(|old| old.import_policy.as_ref())
                                .and_then(|_| agents_by_owner.get(current.owner.as_str()))
                                .map(|agent| agent.project.import_policy());
                        }
                    }
                } else {
                    let mut item = item.clone();
                    item.preexisting = true;
                    if item.access.as_ref().is_some_and(|alias| {
                        !aliases.insert((alias.kind.clone(), alias.name.clone()))
                    }) {
                        item.access = None;
                    }
                    inventory.resources.push(item);
                }
            }
        }
        inventory.inspection_image = inspection_pin.map(str::to_owned);
        inventory.locked_images = self
            .image_lock
            .as_ref()
            .map_or_else(BTreeMap::new, |_| resolved.clone());
        if use_previous_pin && let (Some(old), Some(pin)) = (&previous, &inventory.inspection_image)
        {
            inventory.locked_images.extend(
                old.locked_images
                    .iter()
                    .filter(|(name, id)| inspection_reference(name) && *id == pin)
                    .map(|(name, id)| (name.clone(), id.clone())),
            );
        }
        inventory.confirmed = previous.clone().map(Box::new);
        for name in [
            Self::setup_name(session),
            format!("saac-inspect-{}", session.id),
        ] {
            inventory.resources.push(Resource {
                access: None,
                workspace: None,
                kind: Kind::Container,
                name,
                owner: session.id.clone(),
                retention: Retention::Transient,
                preexisting: false,
                prior_retention: None,
            });
        }
        let generation = format!(
            "{:016x}",
            std::hash::RandomState::new().hash_one(&session.id)
        );
        inventory.generation = Some(generation.clone());
        session.write(&inventory)?;
        println!("Session: {}", session.id);
        let mut gateway_started = false;
        let mut committed = false;
        let result = (|| {
            self.set_generation(session, old_generation.as_deref(), &generation)?;
            let setup = Self::setup_name(session);
            for (limits, pids) in resource_profiles {
                self.verify_agent_resources(&image, limits, pids, &setup, &session.id)?;
            }
            let staging_generation = self.staging_generation(Some(&generation));
            let staging = session.start_staging(staging_generation)?;
            for (agent, exists) in plan.agents.iter().zip(&workspace_exists) {
                if !exists && !seeds.contains_key(&agent.project) {
                    let stage = tempfile::tempdir_in(&staging)?.keep();
                    self.seed_project(
                        &plan.source_root,
                        &agent.project,
                        &stage,
                        session,
                        git_image.as_deref(),
                    )?;
                    seeds.insert(&agent.project, stage);
                }
            }
            for (project, name) in &new_baselines {
                self.create_baseline(name, &seeds[project], &image, session)?;
            }
            broker = plan
                .broker
                .as_ref()
                .map(|broker_plan| {
                    Broker::start(self, broker_plan, &plan.agents, &image, session, &staging)
                })
                .transpose()?;

            if let Some(gateway) = &plan.gateway {
                Gateway::start(
                    self,
                    gateway,
                    &plan.agents,
                    gateway_image.as_deref().context("missing gateway image")?,
                    session,
                    &staging,
                    gateway_config
                        .as_deref()
                        .context("missing gateway configuration")?,
                )?;
                gateway_started = true;
            }

            for share in &plan.shares {
                if !self.exists("volume", &share.key, &share.key)? {
                    let label = format!("{LABEL}={}", share.key);
                    new_shares.push(share);
                    self.output(&["volume", "create", "--label", &label, &share.key])?;
                }
            }
            for home in plan
                .agents
                .iter()
                .filter_map(|agent| agent.home_volume.as_deref())
            {
                if !self.exists("volume", home, home)? {
                    let label = format!("{LABEL}={home}");
                    new_homes.push(home);
                    self.output(&["volume", "create", "--label", &label, home])?;
                }
            }
            let mut skill_seeds = BTreeMap::new();
            for source in plan
                .agents
                .iter()
                .flat_map(|agent| agent.skills.values())
                .collect::<BTreeSet<_>>()
            {
                let seed = tempfile::tempdir_in(&staging)?.keep().join("tree");
                Self::stage_tree(
                    session,
                    &plan.registry_root.open_directory(source)?,
                    &seed,
                    None,
                    true,
                )
                .with_context(|| format!("staging skill {}", source.display()))?;
                skill_seeds.insert(source.clone(), seed);
            }
            for (agent, existed) in plan.agents.iter().zip(workspace_exists) {
                self.prepare_agent(
                    agent,
                    &image,
                    broker.as_ref(),
                    session,
                    WorkspaceSetup {
                        staging: &staging,
                        source_root: &plan.source_root,
                        skill_seeds: &skill_seeds,
                        existing: existed,
                        seed: seeds.get(&agent.project).map(PathBuf::as_path),
                        baseline: if agent.mode == Mode::Cow {
                            new_baselines.get(&agent.project).map(String::as_str)
                        } else {
                            None
                        },
                        new_home: agent
                            .home_volume
                            .as_deref()
                            .filter(|home| new_homes.contains(home)),
                    },
                )
                .with_context(|| format!("preparing agent {}", agent.agent))?;
                prepared.push((agent, existed));
            }
            for agent in &plan.agents {
                self.create_agent(agent, &agent_images[agent.agent.as_str()], broker.as_ref())
                    .with_context(|| format!("creating agent {}", agent.agent))?;
            }
            if let Some(image) = capture_image.as_deref() {
                let root = capture_root.as_deref().context("missing capture root")?;
                let mut prepared_capture = Capture::prepare(image, root)?;
                prepared_capture.record(&session.id, &generation)?;
                inventory.capture_manifest = Some(prepared_capture.manifest_path());
                session.write(&inventory)?;
                capture = Some(prepared_capture);
            }
            for &index in &plan.start_order {
                let agent = &plan.agents[index];
                self.output(&["start", &agent.key])
                    .with_context(|| format!("starting agent {}", agent.agent))?;
                if agent.runtime == AgentRuntime::Codex {
                    codex::wait_ready(self, agent)?;
                }
                if agent.capture {
                    capture.as_ref().context("missing capture context")?.start(
                        self,
                        agent,
                        &session.id,
                        &generation,
                    )?;
                } else if !agent.egress.is_empty() {
                    Gateway::wait_for_forwarder(self, agent, &agent.key)?;
                }
                println!("Started {}", agent.agent);
            }
            session
                .clean_staging(staging_generation)
                .context("cleaning staging before start commit")?;
            let mut active = inventory.clone();
            active.starting = false;
            active.confirmed = None;
            for item in &mut active.resources {
                item.prior_retention = None;
            }
            let directory = session
                .publish(&active)
                .context("committing session start")?;
            committed = true;
            directory.sync_all().with_context(|| format!(
                "session {} is running and its inventory was published, but directory synchronization failed; inspect or down this session", session.id
            ))?;
            Ok(())
        })();
        if result.is_err() && !committed {
            if let Err(error) = self.cleanup_setup(session) {
                eprintln!("cleanup: {error:#}");
            }
            for (agent, _) in prepared.iter().rev() {
                if let Err(error) = self.remove_agent(
                    agent,
                    inventory
                        .capture_manifest
                        .as_deref()
                        .map(|path| CaptureRun {
                            path,
                            session: &session.id,
                            generation: &generation,
                        }),
                ) {
                    eprintln!("cleanup: {error:#}");
                }
            }
            for (agent, existed) in prepared {
                if !existed && let Err(error) = self.remove_workspace(agent) {
                    eprintln!("cleanup: {error:#}");
                }
            }
            if broker.is_some()
                && let Some(plan) = &plan.broker
                && let Err(error) = Broker::stop(self, plan)
            {
                eprintln!("cleanup: {error:#}");
            }
            if gateway_started
                && let Some(gateway) = &plan.gateway
                && let Err(error) = Gateway::stop(self, gateway, &plan.agents)
            {
                eprintln!("cleanup: {error:#}");
            }
            for home in new_homes {
                if let Err(error) = self.remove("volume", home, home) {
                    eprintln!("cleanup: {error:#}");
                }
            }
            for share in new_shares {
                if let Err(error) = self.remove("volume", &share.key, &share.key) {
                    eprintln!("cleanup: {error:#}");
                }
            }
            for name in new_baselines.values() {
                if let Err(error) = self.remove_baseline_if_unused(name) {
                    eprintln!("cleanup: {error:#}");
                }
            }
            inventory.recovery_required = true;
            if let Err(error) = session.write(&inventory) {
                eprintln!("could not update recovery status: {error:#}");
            }
            eprintln!("startup outcome requires recovery; run down before retrying");
        } else if let Some(capture) = capture {
            capture.keep();
        }
        result
    }

    fn prepare_agent(
        &self,
        plan: &Plan,
        image: &str,
        broker: Option<&Broker<'_>>,
        session: &Session,
        setup: WorkspaceSetup<'_>,
    ) -> Result<()> {
        let WorkspaceSetup {
            staging,
            existing,
            seed,
            new_home,
            baseline,
            source_root,
            skill_seeds,
        } = setup;
        let volumes = Volumes::new(plan);
        let init = format!("{}-init", plan.key);
        let label = format!("{LABEL}={}", plan.key);
        let secret_volume = Broker::client_volume(plan);
        let mut created_volumes = Vec::new();
        let result = (|| {
            let staged = tempfile::tempdir_in(staging)?.keep();
            let source_mount = seed.filter(|_| !existing).map(|seed| match baseline {
                Some(name) => self.volume_mount(name, "/workspace-source", true),
                None => self.staged_tree_mount(&seed.join("tree"), "/workspace-source"),
            });
            if !existing {
                ensure!(source_mount.is_some(), "missing staged project seed");
                if plan.git_repository {
                    let project = staged.join("workspace");
                    let seed = seed.context("missing staged project seed")?;
                    Self::stage_tree(
                        session,
                        &fs::File::open(seed.join("tree"))?,
                        &project,
                        Some(&staged.join("git-meta")),
                        false,
                    )?;
                }
                created_volumes.push(volumes.workspace.as_str());
                let mut args = vec!["volume", "create", "--label", &label];
                let baseline_label = baseline.map(|name| format!("{BASELINE_LABEL}={name}"));
                if let Some(baseline_label) = &baseline_label {
                    args.extend(["--label", baseline_label]);
                }
                args.push(&volumes.workspace);
                self.output(&args)?;
            }
            let instructions = staged.join("AGENTS.md");
            copy_staging_input(source_root, &plan.instructions, &instructions)?;
            created_volumes.push(volumes.instructions.as_str());
            self.output(&["volume", "create", "--label", &label, &volumes.instructions])?;
            let workspace = self.volume_mount(&volumes.workspace, "/workspace", false);
            let instruction_mount =
                self.volume_mount(&volumes.instructions, "/instructions", false);
            let staging_mount = self.staging_mount(staged.as_path());
            let mut script =
                String::from("install -m 0444 /seed/AGENTS.md /instructions/AGENTS.md");
            if let Some(rules) = &plan.rules {
                script.push_str(" && mkdir -m 0755 /instructions/codex-rules");
                if matches!(rules.mode, crate::config::RulesMode::Static)
                    && plan.home_volume.is_none()
                {
                    script.push_str(concat!(
                        " && mkdir -m 0700 /instructions/codex-home",
                        " && mkdir -m 0700 /instructions/codex-home/.codex",
                        " && mkdir -m 0700 /instructions/codex-home/.codex/rules",
                        " && chown -R 1000:1000 /instructions/codex-home"
                    ));
                }

                if let Some(source) = &rules.source {
                    copy_staging_input(source_root, source, &staged.join("default.rules"))?;
                    script.push_str(" && install -m 0444 /seed/default.rules /instructions/codex-rules/default.rules");
                }
            }
            let mut skill_mounts = Vec::new();
            if !plan.skills.is_empty() {
                script.push_str(" && mkdir -m 0755 /instructions/skills");
                for (name, source) in &plan.skills {
                    let seed = skill_seeds
                        .get(source)
                        .context("missing prepared skill seed")?;
                    let mount = format!("/skill-seed/{name}");
                    skill_mounts.push(self.staged_tree_mount(seed, &mount));
                    use std::fmt::Write;
                    write!(script, " && cp -R {mount} /instructions/skills/{name}")?;
                }
            }
            if !existing {
                script.push_str(concat!(
                    " && (if cp --help 2>&1 | grep -q -- --reflink; ",
                    "then cp -R --reflink=auto /workspace-source/. /workspace; ",
                    "else cp -R /workspace-source/. /workspace; fi)",
                    " && chown -R 1000:1000 /workspace"
                ));
            }
            let shared_init_mount = plan.shared.as_ref().map(|share| {
                script.push_str(" && chown 1000:1000 /shared");
                self.volume_mount(&share.key, "/shared", false)
            });
            let secret_mount = if let Some(broker) = broker.filter(|_| plan.topics.is_some()) {
                broker.write_agent_key(plan, &staged.join("mynofy.pk8"))?;
                created_volumes.push(secret_volume.as_str());
                self.output(&["volume", "create", "--label", &label, &secret_volume])?;
                script.push_str(" && install -m 0400 /seed/mynofy.pk8 /secrets/mynofy.pk8 && chown 1000:1000 /secrets/mynofy.pk8");
                Some(self.volume_mount(&secret_volume, "/secrets", false))
            } else {
                None
            };
            let git_mount = if plan.git_repository && !existing {
                created_volumes.push(volumes.git.as_str());
                self.output(&["volume", "create", "--label", &label, &volumes.git])?;
                script.push_str(
                    " && cp -R /seed/git-meta/. /git-meta && chown -R 1000:1000 /git-meta",
                );
                Some(self.volume_mount(&volumes.git, "/git-meta", false))
            } else {
                None
            };
            let static_rules = plan
                .rules
                .as_ref()
                .is_some_and(|rules| matches!(rules.mode, crate::config::RulesMode::Static));
            let home_mount = plan
                .home_volume
                .as_deref()
                .filter(|_| new_home.is_some() || static_rules)
                .map(|home| {
                    if new_home.is_some() {
                        script.push_str(
                            " && chmod 0700 /runtime-home && chown 1000:1000 /runtime-home",
                        );
                    }
                    if static_rules {
                        script.push_str(concat!(
                            " && test ! -L /runtime-home/.codex",
                            " && (test -d /runtime-home/.codex || ",
                            "(mkdir -m 0700 /runtime-home/.codex && chown 1000:1000 /runtime-home/.codex))",
                            " && test ! -L /runtime-home/.codex/rules",
                            " && (test -d /runtime-home/.codex/rules || ",
                            "(mkdir -m 0700 /runtime-home/.codex/rules && chown 1000:1000 /runtime-home/.codex/rules))"
                        ));
                    }
                    self.volume_mount(home, "/runtime-home", false)
                });
            let mut args = self.create_helper();
            args.extend([
                "--name",
                &init,
                "--label",
                &label,
                "--user",
                "0:0",
                "--entrypoint",
                "/bin/sh",
                "--cap-add=CHOWN",
                "--mount",
                &workspace,
                "--mount",
                &instruction_mount,
                "--mount",
                &staging_mount,
            ]);
            for mount in &skill_mounts {
                args.extend(["--mount", mount]);
            }
            if let Some(mount) = &source_mount {
                args.extend(["--mount", mount]);
            }
            if let Some(mount) = &shared_init_mount {
                args.extend(["--mount", mount]);
            }
            if let Some(mount) = &secret_mount {
                args.extend(["--mount", mount]);
            }
            if let Some(mount) = &git_mount {
                args.extend(["--mount", mount]);
            }
            if let Some(mount) = &home_mount {
                args.extend(["--mount", mount]);
                if static_rules {
                    args.push("--cap-add=DAC_OVERRIDE");
                }
            }
            if !plan.exported_paths.is_empty() {
                script.push_str(
                    r#" || exit
for path do
    directory=/workspace
    rest=$path
    while :; do
        directory=$directory/${rest%%/*}
        if [ -L "$directory" ] || [ ! -d "$directory" ]; then
            printf 'Invalid live workspace directory: %s\n' "$path" >&2
            exit 1
        fi
        case $rest in
            */*) rest=${rest#*/} ;;
            *) break ;;
        esac
    done
done"#,
                );
            }
            args.extend([image, "-c", &script, "saac-init"]);
            args.extend(plan.exported_paths.iter().map(String::as_str));
            self.output_with_staging_mount(&args, &staged)?;
            self.output(&["start", "-a", &init])?;
            ensure!(
                self.output(&["inspect", "--format", "{{.State.ExitCode}}", &init])? == "0",
                "workspace initialization failed"
            );
            self.remove("container", &init, &plan.key)?;
            fs::remove_dir_all(&staged)?;
            Ok(())
        })();
        if result.is_err() {
            if let Err(error) = self.remove("container", &init, &plan.key) {
                eprintln!("cleanup: {error:#}");
            }
            for name in created_volumes {
                if let Err(error) = self.remove("volume", name, &plan.key) {
                    eprintln!("cleanup: {error:#}");
                }
            }
        }
        result
    }

    fn create_agent(&self, plan: &Plan, image: &str, broker: Option<&Broker<'_>>) -> Result<()> {
        let volumes = Volumes::new(plan);
        let label = format!("{LABEL}={}", plan.key);
        let workspace = self.volume_mount(&volumes.workspace, "/workspace", plan.mode == Mode::Ro);
        let instructions = self.volume_mount(&volumes.instructions, "/instructions", true);
        let mut args = self.create();
        let resource_flags = resource_flags(plan.resources);
        args.extend(resource_flags.iter().map(String::as_str));
        self.log_options(&mut args);
        let communication_mounts = broker.filter(|_| plan.topics.is_some()).map(|broker| {
            [
                broker.agent_socket_mount(self),
                self.volume_mount(&Broker::client_volume(plan), "/secrets", true),
            ]
        });
        if let Some(mounts) = &communication_mounts {
            for mount in mounts {
                args.extend(["--mount", mount]);
            }
        }
        let shared_mount = plan
            .shared
            .as_ref()
            .map(|share| self.volume_mount(&share.key, "/shared", share.mode == Mode::Ro));
        if let Some(mount) = &shared_mount {
            args.extend(["--mount", mount]);
        }
        let is_codex = plan.runtime == AgentRuntime::Codex;
        let static_rules = plan
            .rules
            .as_ref()
            .is_some_and(|rules| matches!(rules.mode, crate::config::RulesMode::Static));
        let home_mount = match &plan.home_volume {
            Some(home) => Some(self.volume_mount(home, "/home/saac-agent", false)),
            None if static_rules => Some(self.volume_subpath_mount(
                &volumes.instructions,
                "/home/saac-agent",
                "codex-home",
                false,
            )),
            None => None,
        };
        let home_label = plan
            .home_volume
            .as_ref()
            .map(|home| format!("{HOME_LABEL}={home}"));
        if let Some(mount) = &home_mount {
            args.extend(["--mount", mount]);
        }
        if let Some(label) = &home_label {
            args.extend(["--label", label]);
        }
        let codex_home_mount = static_rules.then(|| {
            let (volume, path) = plan.home_volume.as_deref().map_or(
                (volumes.instructions.as_str(), "codex-home/.codex"),
                |home| (home, ".codex"),
            );
            self.volume_subpath_mount(volume, "/home/saac-agent/.codex", path, false)
        });
        let static_rules_mount = static_rules.then(|| {
            self.volume_subpath_mount(
                &volumes.instructions,
                "/home/saac-agent/.codex/rules",
                "codex-rules",
                true,
            )
        });
        if let (Some(home), Some(rules)) = (&codex_home_mount, &static_rules_mount) {
            args.extend(["--mount", home, "--mount", rules]);
        }
        if is_codex {
            args.extend(["--env", "TERM=xterm-256color"]);
            if home_mount.is_none() {
                args.extend(["--tmpfs", "/home:rw,nosuid,nodev,mode=1777,size=128m"]);
            }
        }
        args.extend([
            "-it",
            "--name",
            &plan.key,
            "--label",
            &label,
            "--user",
            "1000:1000",
            SERVICE_PIDS_FLAG,
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=64m",
            "--env",
            if is_codex || home_mount.is_some() {
                "HOME=/home/saac-agent"
            } else {
                "HOME=/tmp"
            },
            "--workdir",
            "/workspace",
            "--mount",
            &workspace,
            "--mount",
            &instructions,
            "--entrypoint",
            if is_codex { codex::START } else { "/bin/sh" },
        ]);
        let git_mount = plan
            .git_repository
            .then(|| self.volume_mount(&volumes.git, "/workspace/.git", false));
        if let Some(mount) = &git_mount {
            args.extend(["--mount", mount]);
        }
        let proxy_mount =
            (!plan.egress.is_empty() && !plan.capture).then(|| Gateway::agent_mount(self, plan));
        let proxy_environments = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"]
            .map(|name| format!("{name}={}", gateway::PROXY_URL));
        if let Some(mount) = &proxy_mount {
            args.extend(["--mount", mount]);
        }
        if !plan.egress.is_empty() {
            for setting in &proxy_environments {
                args.extend(["--env", setting]);
            }
        }
        let live_mounts: Vec<_> = plan
            .live
            .iter()
            .map(|mount| self.volume_subpath_mount(&mount.volume, &mount.target, &mount.path, true))
            .collect();
        for mount in &live_mounts {
            args.extend(["--mount", mount]);
        }
        if is_codex {
            let rules = plan
                .rules
                .as_ref()
                .map_or("default", |rules| rules.mode.name());
            args.extend([image, rules]);
            if proxy_mount.is_some() {
                args.push(gateway::AGENT_SOCKET);
            }
        } else if proxy_mount.is_some() {
            args.extend([
                image,
                "-c",
                r#"/usr/local/bin/saac-egress forward "$1" & exec /bin/sh -i"#,
                "saac-agent",
                gateway::AGENT_SOCKET,
            ]);
        } else {
            args.extend([image, "-i"]);
        }
        self.output(&args)?;
        Ok(())
    }

    fn volume_subpath_mount(
        &self,
        volume: &str,
        target: &str,
        path: &str,
        read_only: bool,
    ) -> String {
        let mount = self.volume_mount(volume, target, read_only);
        if path.is_empty() {
            return mount;
        }
        let field = match &self.engine {
            Engine::Docker(_) => "volume-subpath",
            Engine::Podman(_) => "subpath",
        };
        format!("{mount},{field}={path}")
    }

    pub fn cleanup_inspection(&self, session: &Session) -> Result<()> {
        self.remove(
            "container",
            &format!("saac-inspect-{}", session.id),
            &session.id,
        )
    }

    pub fn with_inspection_pin(mut self, inventory: &Inventory) -> Result<Self> {
        if let (Some(pin), Some(lock)) = (&inventory.inspection_image, &self.image_lock) {
            let mut recorded = inventory
                .locked_images
                .iter()
                .filter(|(name, id)| inspection_reference(name) && *id == pin)
                .peekable();
            let matches = if recorded.peek().is_some() {
                recorded.any(|(name, _)| lock.images.get(name) == Some(pin))
            } else {
                lock.images
                    .iter()
                    .any(|(name, id)| inspection_reference(name) && id == pin)
            };
            ensure!(
                matches,
                "supplied image lock differs from the session inspection image"
            );
        }
        self.inspection_pin = inventory.inspection_image.clone();
        Ok(self)
    }

    fn inspection_image_id(&self) -> Result<String> {
        self.resolve_inspection_image(self.inspection_pin.as_deref())
    }

    fn resolve_inspection_image(&self, pin: Option<&str>) -> Result<String> {
        let Some(pin) = pin else {
            return self.image_id(INSPECTION_IMAGE);
        };
        let id = self
            .output(&["image", "inspect", "--format", "{{.Id}}", pin])
            .context(
                "the session's reviewed inspection image is unavailable; restore the pinned image",
            )?;
        ensure!(
            id == pin,
            "the session's reviewed inspection image is unavailable; restore the pinned image"
        );
        Ok(id)
    }

    fn inspection_command(
        &self,
        session: &Session,
        entrypoint: &str,
        mounts: &[String],
    ) -> Result<Command> {
        self.cleanup_inspection(session)?;
        if let Some(mut inventory) = session.read()? {
            let name = format!("saac-inspect-{}", session.id);
            if !inventory.resources.iter().any(|item| item.name == name) {
                inventory.resources.push(Resource {
                    access: None,
                    workspace: None,
                    kind: Kind::Container,
                    name,
                    owner: session.id.clone(),
                    retention: Retention::Transient,
                    preexisting: false,
                    prior_retention: None,
                });
                session.write(&inventory)?;
            }
        }
        let image = self.inspection_image_id()?;
        let name = format!("saac-inspect-{}", session.id);
        self.verify_agent_resources(
            &image,
            crate::config::HELPER_LIMITS,
            HELPER_PIDS_FLAG,
            &name,
            &session.id,
        )?;
        let owner = format!("{LABEL}={}", session.id);
        let mut command = self.command();
        command.arg("run").args(&self.create_helper()[1..]).args([
            "--rm",
            "--name",
            &name,
            "--label",
            &owner,
            "--log-driver=none",
            "--user",
            "1000:1000",
            "--entrypoint",
            entrypoint,
        ]);
        for mount in mounts {
            command.args(["--mount", mount]);
        }
        command.arg(image);
        Ok(command)
    }

    fn inspection_result<T>(&self, session: &Session, result: Result<T>) -> Result<T> {
        let cleanup = self.cleanup_inspection(session);
        match result {
            Ok(value) => {
                cleanup?;
                Ok(value)
            }
            Err(error) => Err(error.context(cleanup.err().map_or_else(
                || "inspection failed".to_owned(),
                |cleanup| format!("inspection cleanup also failed: {cleanup:#}"),
            ))),
        }
    }

    pub fn artifacts(
        &self,
        share: &SharedVolume,
        export: Option<(&Path, &Path)>,
        max_bytes: u64,
        session: &Session,
    ) -> Result<Vec<u8>> {
        ensure!(
            self.exists("volume", &share.key, &share.key)?,
            "share {} has no volume",
            share.name
        );
        let mount = self.volume_mount(&share.key, "/share", true);
        let mut command = self.inspection_command(session, "/usr/bin/python3", &[mount])?;
        command.args(["-I", "/usr/local/lib/saac/artifacts.py"]);
        let result = (|| {
            if let Some((path, target)) = export {
                let parent = target
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                let staged = tempfile::NamedTempFile::new_in(parent)?;
                let mut child = command
                    .arg(path)
                    .arg("--verified")
                    .arg(max_bytes.to_string())
                    .stdout(Stdio::piped())
                    .spawn()?;
                let stdout = child
                    .stdout
                    .take()
                    .context("missing artifact export stdout")?;
                let deadline = std::time::Instant::now() + ARTIFACT_TIMEOUT;
                let (send, receive) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let mut staged = staged;
                    let copied = copy_artifact(stdout, staged.as_file_mut(), max_bytes);
                    let _ = send.send(copied.map(|()| staged));
                });
                let result = receive
                    .recv_timeout(ARTIFACT_TIMEOUT)
                    .context("artifact export exceeded its deadline")
                    .and_then(|result| result);
                let staged = match result {
                    Ok(staged) => staged,
                    Err(error) => {
                        terminate(child);
                        return Err(error);
                    }
                };
                let status = wait_until(child, deadline)?;
                ensure!(status.success(), "artifact export failed with {status}");
                Ok((Vec::new(), Some((staged, target))))
            } else {
                command.arg("--list-budget");
                let output = limited_inspection_output(&mut command, ARTIFACT_TIMEOUT)?;
                if !output.status.success()
                    && String::from_utf8_lossy(&output.stderr)
                        .contains("expected PATH --verified MAX_BYTES")
                {
                    anyhow::bail!(
                        "the pinned inspection image does not support bounded artifact listing; stop the session and restart with up --image-lock FILE containing an updated inspection image"
                    );
                }
                ensure!(
                    output.status.success(),
                    "artifact listing failed with {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
                Ok((output.stdout, None))
            }
        })();
        let (output, publication) = self.inspection_result(session, result)?;
        if let Some((staged, target)) = publication {
            staged
                .persist_noclobber(target)
                .with_context(|| format!("publishing export to {}", target.display()))?;
        }
        Ok(output)
    }

    pub fn diff_workspace(
        &self,
        session: &Session,
        workspace: &str,
        owner: &str,
        read_only: bool,
        shared: Option<&str>,
    ) -> Result<Vec<u8>> {
        ensure!(
            self.exists("volume", workspace, owner)?,
            "workspace {workspace} is unavailable"
        );
        let legacy = format!("{owner}-baseline");
        let (baseline, baseline_owner) =
            shared.map_or((legacy.as_str(), owner), |name| (name, name));
        ensure!(
            self.exists("volume", baseline, baseline_owner)?,
            "workspace {workspace} has no saved baseline; {}",
            if read_only {
                "an original read-only workspace has no diff to compare"
            } else {
                "restore the baseline before comparing changes"
            }
        );
        let mounts = [
            self.volume_mount(baseline, "/baseline", true),
            self.volume_mount(workspace, "/workspace", true),
        ];
        let mut command = self.inspection_command(session, "/usr/bin/timeout", &mounts)?;
        command.args([
            "--kill-after=2s",
            "60s",
            "/usr/bin/env",
            "GIT_CONFIG_NOSYSTEM=1",
            "GIT_CONFIG_GLOBAL=/dev/null",
            "GIT_ATTR_NOSYSTEM=1",
            "/usr/bin/git",
            "-C",
            "/",
            "--no-pager",
            "diff",
            "--no-index",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--binary",
            "--",
            "baseline",
            "workspace",
        ]);
        let result = limited_inspection_output(&mut command, DIFF_TIMEOUT).and_then(|output| {
            ensure!(
                output.stderr.is_empty(),
                "workspace diff failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
            ensure!(
                matches!(output.status.code(), Some(0 | 1)),
                "workspace diff failed with {}",
                output.status
            );
            Ok(output.stdout)
        });
        self.inspection_result(session, result)
    }

    pub fn container_id(&self, name: &str, owner: &str) -> Result<String> {
        let template = format!("{{{{.Id}}}}\t{{{{index .Config.Labels \"{LABEL}\"}}}}");
        let details = self.output(&["container", "inspect", "--format", &template, name])?;
        let (id, actual) = details
            .split_once('\t')
            .context("missing container identity")?;
        ensure!(
            actual == owner && !id.is_empty(),
            "refusing to use unmanaged container {name}"
        );
        Ok(id.to_owned())
    }

    pub fn logs_id(&self, id: &str) -> Result<()> {
        let status = self.command().args(["logs", id]).status()?;
        ensure!(status.success(), "runtime logs exited with {status}");
        Ok(())
    }

    pub fn attach_id(&self, name: &str) -> Result<()> {
        let output = self
            .command()
            .args(["attach", "--detach-keys=ctrl-p,ctrl-q", name])
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .output()?;
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        if self.is_attach_detach(output.status.code(), &diagnostic)
            && self.output(&[
                "container",
                "inspect",
                "--format",
                "{{.State.Running}}",
                name,
            ])? == "true"
        {
            return Ok(());
        }
        eprint!("{diagnostic}");
        ensure!(
            output.status.success(),
            "runtime attach exited with {}",
            output.status
        );
        Ok(())
    }

    fn is_attach_detach(&self, code: Option<i32>, diagnostic: &str) -> bool {
        matches!(
            (&self.engine, code, diagnostic.trim()),
            (Engine::Docker(_), Some(1), "read escape sequence")
                | (
                    Engine::Podman(Some(_)),
                    Some(1 | 125),
                    "Error: detached from container"
                )
        )
    }

    pub fn status(&self, plan: &CompositionPlan) -> Result<String> {
        let mut rows = Vec::new();
        for agent in &plan.agents {
            rows.push((
                "agent",
                agent.agent.as_str(),
                agent.key.clone(),
                agent.key.as_str(),
            ));
            if agent.capture {
                rows.push((
                    "capture",
                    agent.agent.as_str(),
                    Capture::container_name(agent),
                    agent.key.as_str(),
                ));
            }
        }
        if let Some(gateway) = &plan.gateway {
            rows.push((
                "gateway",
                "egress",
                gateway.key.clone(),
                gateway.key.as_str(),
            ));
        }
        if let Some(broker) = &plan.broker {
            rows.push(("broker", "mynofy", broker.key.clone(), broker.key.as_str()));
        }

        let online = plan
            .agents
            .iter()
            .filter(|agent| !agent.egress.is_empty())
            .map(|agent| agent.agent.as_str())
            .collect();
        self.status_rows(rows, online)
    }

    fn status_rows(
        &self,
        rows: Vec<(&str, &str, String, &str)>,
        online: BTreeSet<&str>,
    ) -> Result<String> {
        let deadline = self
            .status_deadline
            .unwrap_or_else(|| std::time::Instant::now() + std::time::Duration::from_secs(5));
        let names = match self.output_names(
            &[
                "container",
                "ls",
                "-a",
                "--filter",
                "name=saac-",
                "--format",
                "{{.Names}}",
            ],
            rows.iter().map(|row| row.2.clone()).collect(),
            Some(deadline),
        ) {
            Ok(output) => Some(output.lines().map(str::to_owned).collect::<BTreeSet<_>>()),
            Err(error) if error.to_string().starts_with("runtime stdout exceeds") => None,
            Err(error) => return Err(error),
        };
        let template = format!("{{{{index .Config.Labels \"{LABEL}\"}}}}\t{{{{.State.Status}}}}");
        let mut output = String::from("KIND\tNAME\tSTATE\tCONTAINER\n");
        use std::fmt::Write;
        let mut unmanaged = false;
        let mut states = std::thread::scope(|scope| {
            let workers = rows.len().min(4);
            let handles: Vec<_> = (0..workers)
                .map(|offset| {
                    let rows = &rows;
                    let names = &names;
                    let template = &template;
                    scope.spawn(move || {
                        rows.iter()
                            .enumerate()
                            .skip(offset)
                            .step_by(workers)
                            .map(|(index, &(kind, name, ref container, owner))| {
                                let presence = if let Some(names) = names {
                                    Ok(names.contains(container.as_str()))
                                } else {
                                    self.resource_is_listed_until(
                                        "container",
                                        container,
                                        Some(deadline),
                                    )
                                };
                                let state = match presence {
                                    Ok(false) => "absent".to_owned(),
                                    Err(_) => "unknown".to_owned(),
                                    Ok(true) => {
                                        match self.output_until(
                                            &[
                                                "container",
                                                "inspect",
                                                "--format",
                                                template,
                                                container,
                                            ],
                                            deadline,
                                        ) {
                                            Ok(details) => match details.split_once('\t') {
                                                Some((actual, state))
                                                    if actual == owner && !state.is_empty() =>
                                                {
                                                    state.to_owned()
                                                }
                                                Some((actual, _)) if actual != owner => {
                                                    "unmanaged".to_owned()
                                                }
                                                _ => "unknown".to_owned(),
                                            },
                                            Err(_) => "unknown".to_owned(),
                                        }
                                    }
                                };
                                (index, (kind, name, state, container.clone()))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut ordered: Vec<_> = handles
                .into_iter()
                .flat_map(|handle| handle.join().expect("status worker"))
                .collect();
            ordered.sort_unstable_by_key(|(index, _)| *index);
            ordered
                .into_iter()
                .map(|(_, state)| state)
                .collect::<Vec<_>>()
        });
        let probes: Vec<_> = states
            .iter()
            .enumerate()
            .filter(|(_, (kind, name, state, _))| {
                *kind == "agent" && state == "running" && online.contains(name)
            })
            .map(|(index, (_, _, _, container))| (index, container.as_str()))
            .collect();
        let probes = std::thread::scope(|scope| {
            let deadline =
                deadline.min(std::time::Instant::now() + std::time::Duration::from_secs(2));
            let workers = probes.len().min(4);
            let handles: Vec<_> = (0..workers)
                .map(|offset| {
                    let probes = &probes;
                    scope.spawn(move || {
                        probes
                            .iter()
                            .skip(offset)
                            .step_by(workers)
                            .map(|&(index, container)| {
                                let state = if std::time::Instant::now() >= deadline {
                                    Some("egress-unknown")
                                } else if self
                                    .output_until(
                                        &["exec", container, "/usr/local/bin/saac-egress", "probe"],
                                        deadline,
                                    )
                                    .is_err()
                                {
                                    if std::time::Instant::now() >= deadline {
                                        Some("egress-unknown")
                                    } else {
                                        Some("egress-unavailable")
                                    }
                                } else {
                                    None
                                };
                                (index, state)
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().expect("egress probe worker"))
                .collect::<Vec<_>>()
        });
        for (index, result) in probes {
            if let Some(state) = result {
                states[index].2 = state.to_owned();
            }
        }
        for (kind, name, state, container) in states {
            unmanaged |= state == "unmanaged";
            writeln!(output, "{kind}\t{name}\t{state}\t{container}").expect("writing to a String");
        }
        ensure!(!unmanaged, "refusing to use unmanaged container");
        Ok(output)
    }

    fn remove_agent(&self, plan: &Plan, manifest: Option<CaptureRun<'_>>) -> Result<()> {
        let capture_result = if plan.capture {
            Capture::stop(self, plan, manifest)
        } else {
            Ok(())
        };
        self.remove("container", &plan.key, &plan.key)?;
        self.remove("container", &format!("{}-init", plan.key), &plan.key)?;
        self.remove("volume", &Volumes::new(plan).instructions, &plan.key)?;
        if plan.topics.is_some() {
            self.remove("volume", &Broker::client_volume(plan), &plan.key)?;
        }
        capture_result
    }

    fn remove_workspace(&self, plan: &Plan) -> Result<()> {
        let volumes = Volumes::new(plan);
        let shared_baseline = if self.exists("volume", &volumes.workspace, &plan.key)? {
            self.workspace_baseline(&volumes.workspace)?
        } else {
            None
        };
        self.remove("volume", &volumes.workspace, &plan.key)?;
        self.remove("volume", &volumes.baseline, &plan.key)?;
        if let Some(name) = shared_baseline {
            self.remove_baseline_if_unused(&name)?;
        }
        self.remove("volume", &volumes.git, &plan.key)?;
        Ok(())
    }
}

fn copy_artifact(mut source: impl Read, mut target: impl Write, max_bytes: u64) -> Result<()> {
    io::copy(&mut source.by_ref().take(max_bytes), &mut target)?;
    let mut extra = [0];
    loop {
        match source.read(&mut extra) {
            Ok(0) => return Ok(()),
            Ok(_) => anyhow::bail!("artifact exceeds export limit of {max_bytes} bytes"),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

pub(crate) fn resource_flags(limits: Resources) -> [String; 4] {
    [
        "--cgroupns=private".into(),
        format!("--cpus={}", limits.cpus),
        format!("--memory={}m", limits.memory_mib),
        format!("--memory-swap={}m", limits.memory_mib),
    ]
}

fn docker_cli() -> Command {
    let mut command = Command::new("docker");
    command
        .env_remove("DOCKER_HOST")
        .env_remove("DOCKER_CONTEXT");
    command
}

fn missing_desktop_staging_mount(error: &anyhow::Error, stage: &Path) -> bool {
    let message = error.to_string();
    message.lines().any(|line| {
        line.rsplit_once("Error response from daemon: invalid mount config for type \"bind\": bind source path does not exist: ")
            .is_some_and(|(_, source)| {
                source.strip_prefix("/host_mnt").is_some_and(|path| Path::new(path) == stage)
            })
    })
}

fn command_output(command: &mut Command, args: &[&str]) -> Result<String> {
    let program = command.get_program().to_string_lossy().into_owned();
    command.args(args);
    let limit = match args {
        ["start", "-a", ..] => Some(SETUP_TIMEOUT),
        ["run", ..]
            if args.iter().any(|arg| {
                matches!(
                    *arg,
                    "saac-baseline" | "saac-gateway-setup" | "saac-broker-setup"
                )
            }) =>
        {
            Some(SETUP_TIMEOUT)
        }
        ["run", ..] if !args.contains(&"saac-resource-check") => None,
        _ => Some(std::time::Duration::from_secs(30)),
    };
    let output = match limit {
        Some(limit) => bounded_output(command, limit),
        None => command.output().map_err(anyhow::Error::from),
    }
    .with_context(|| format!("executing {program} CLI"))?;
    ensure!(
        output.status.success(),
        "{program} {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

const SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
const ARTIFACT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
const DIFF_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

fn terminate(mut child: std::process::Child) {
    let _ = child.kill();
    std::thread::spawn(move || {
        let _ = child.wait();
    });
}

fn wait_until(
    child: std::process::Child,
    deadline: std::time::Instant,
) -> Result<std::process::ExitStatus> {
    wait_until_with_group(child, deadline, false)
}

fn wait_until_with_group(
    mut child: std::process::Child,
    deadline: std::time::Instant,
    process_group: bool,
) -> Result<std::process::ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if std::time::Instant::now() >= deadline {
            if process_group
                && let Ok(raw) = i32::try_from(child.id())
                && let Some(pid) = rustix::process::Pid::from_raw(raw)
            {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
            terminate(child);
            anyhow::bail!("runtime operation exceeded its deadline");
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

fn command_status(
    command: &mut Command,
    limit: std::time::Duration,
) -> Result<std::process::ExitStatus> {
    wait_until(command.spawn()?, std::time::Instant::now() + limit)
}

fn copy_staging_input(
    root: &crate::config::SourceRoot,
    source: &Path,
    destination: &Path,
) -> Result<()> {
    const LIMIT: u64 = crate::config::STAGING_INPUT_LIMIT;
    let file = root
        .open_beneath(source, rustix::fs::OFlags::NONBLOCK)
        .with_context(|| format!("opening {} below the composition root", source.display()))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file(),
        "staging input must be a regular file: {}",
        source.display()
    );
    ensure!(
        meta.len() <= LIMIT,
        "staging input exceeds 1 MiB: {}",
        source.display()
    );
    let bytes = io::copy(
        &mut file.take(LIMIT + 1),
        &mut fs::File::create(destination)?,
    )?;
    ensure!(
        bytes <= LIMIT,
        "staging input exceeds 1 MiB: {}",
        source.display()
    );
    Ok(())
}

fn limited_inspection_output(
    command: &mut Command,
    timeout: std::time::Duration,
) -> Result<std::process::Output> {
    read_command_output(command, timeout, Some(24 * 1024 * 1024), Some(8192))
}

fn bounded_output(
    command: &mut Command,
    limit: std::time::Duration,
) -> Result<std::process::Output> {
    read_command_output(command, limit, None, None)
}

fn read_command_output(
    command: &mut Command,
    limit: std::time::Duration,
    max_stdout: Option<u64>,
    max_stderr: Option<u64>,
) -> Result<std::process::Output> {
    read_command_output_filtered(command, limit, max_stdout, max_stderr, None)
}

struct Volumes {
    workspace: String,
    baseline: String,
    git: String,
    instructions: String,
}

impl Volumes {
    fn new(plan: &Plan) -> Self {
        Self {
            workspace: format!("{}-workspace", plan.key),
            baseline: format!("{}-baseline", plan.key),
            git: format!("{}-git", plan.key),
            instructions: format!("{}-instructions", plan.key),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn remote_attach_accepts_only_the_known_detach_error() {
        let runtime = Runtime {
            engine: Engine::Podman(Some("unix:///mock.sock".into())),
            image_lock: None,
            inspection_pin: None,
            status_deadline: None,
        };
        assert!(runtime.is_attach_detach(Some(125), "Error: detached from container\n"));
        assert!(!runtime.is_attach_detach(Some(125), "Error: connection reset"));
        assert!(!runtime.is_attach_detach(None, "Error: detached from container"));
        assert!(
            !runtime.is_attach_detach(Some(125), "Error: detached from container\nother error")
        );
    }

    use super::*;

    #[test]
    fn runtime_listing_retains_only_requested_names_and_limits_raw_output() -> Result<()> {
        let command = || {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", "printf 'other\nselected\nunrelated\nselected\n'"]);
            command
        };
        let names = BTreeSet::from(["selected".to_owned()]);
        let limit = std::time::Duration::from_secs(2);
        let output = read_command_output_filtered(
            &mut command(),
            limit,
            Some(128),
            Some(128),
            Some(names.clone()),
        )?;
        assert_eq!(output.stdout, b"selected\n");
        let error =
            read_command_output_filtered(&mut command(), limit, Some(20), Some(128), Some(names))
                .unwrap_err();
        assert!(error.to_string().contains("runtime stdout exceeds"));
        Ok(())
    }

    #[test]
    fn directory_import_rejects_a_replaced_ancestor() -> Result<()> {
        let root = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let source = root.path().join("parent/project");
        fs::create_dir_all(&source)?;
        let anchored = crate::config::SourceRoot::open(root.path())?;
        fs::rename(root.path().join("parent"), root.path().join("original"))?;
        fs::create_dir(outside.path().join("project"))?;
        std::os::unix::fs::symlink(outside.path(), root.path().join("parent"))?;
        assert!(anchored.open_directory(&source).is_err());
        Ok(())
    }

    #[test]
    fn staging_input_rejects_an_ancestor_replaced_by_a_symlink() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let root = crate::config::SourceRoot::open(directory.path())?;
        let parent = directory.path().join("inputs");
        fs::create_dir(&parent)?;
        fs::write(parent.join("instructions"), "original")?;
        let source = parent.join("instructions").canonicalize()?;
        fs::rename(&parent, directory.path().join("previous"))?;
        fs::write(outside.path().join("instructions"), "outside")?;
        std::os::unix::fs::symlink(outside.path(), parent)?;
        let output = directory.path().join("staged");
        assert!(copy_staging_input(&root, &source, &output).is_err());
        assert!(!output.exists());
        Ok(())
    }

    #[test]
    fn staging_input_rejects_fifo_and_excessive_size() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = crate::config::SourceRoot::open(directory.path())?;
        let source = directory.path().join("instructions");
        let destination = directory.path().join("staged");
        assert!(Command::new("mkfifo").arg(&source).status()?.success());
        let error = copy_staging_input(&root, &source, &destination).unwrap_err();
        assert!(error.to_string().contains("must be a regular file"));
        fs::remove_file(&source)?;
        fs::write(&source, vec![b'a'; 1024 * 1024 + 1])?;
        assert!(
            copy_staging_input(&root, &source, &destination)
                .unwrap_err()
                .to_string()
                .contains("exceeds 1 MiB")
        );
        assert!(!destination.exists());
        Ok(())
    }

    #[test]
    fn inspection_output_bounds_both_streams() {
        for (script, stream) in [("printf 12345", "stdout"), ("printf 12345 >&2", "stderr")] {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            let result = read_command_output(
                &mut command,
                std::time::Duration::from_secs(2),
                Some(4),
                Some(4),
            );
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains(&format!("{stream} exceeds 4 bytes"))
            );
        }
    }

    #[test]
    fn control_command_deadline_does_not_wait_for_a_blocked_child() {
        let moment = std::time::Instant::now();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exec sleep 5"]);
        let error = bounded_output(&mut command, std::time::Duration::from_millis(30)).unwrap_err();
        assert!(error.to_string().contains("exceeded its deadline"));
        assert!(moment.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn container_defaults_override_all_client_proxy_variables() {
        let runtime = Runtime {
            engine: Engine::Docker("unix:///test.sock".into()),
            image_lock: None,
            inspection_pin: None,
            status_deadline: None,
        };
        let args = runtime.create();
        for name in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
            "ALL_PROXY",
            "all_proxy",
            "FTP_PROXY",
            "ftp_proxy",
        ] {
            let value = format!("{name}=");
            assert!(args.windows(2).any(|pair| pair == ["--env", &value]));
        }
    }
}
#[test]
fn desktop_retry_requires_definitive_bind_rejection_for_this_stage() {
    let stage = Path::new("/Users/runner/state/.tmp");
    let error = |path: &str| {
        anyhow::anyhow!(
            "docker create: Error response from daemon: invalid mount config for type \"bind\": bind source path does not exist: {path}"
        )
    };
    assert!(missing_desktop_staging_mount(
        &error("/host_mnt/Users/runner/state/.tmp"),
        stage
    ));
    assert!(!missing_desktop_staging_mount(
        &error("/host_mnt/Users/runner/state/other"),
        stage
    ));
    assert!(!missing_desktop_staging_mount(
        &anyhow::anyhow!("Docker command timed out"),
        stage
    ));
}
