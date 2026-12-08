use crate::persistent_names::resource_key;
use crate::workspace::{GitOptions, Project};
use anyhow::{Context, Result, bail, ensure};
use saac::egress_policy::{AddressClass, Target, address_class};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

pub const STAGING_INPUT_LIMIT: u64 = 1024 * 1024;

const API: &str = "saac.morkhet.com/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Resource<T> {
    api_version: String,
    kind: String,
    metadata: Metadata,
    #[serde(flatten)]
    body: T,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Composition {
    resources: CompositionResources,
    registry: Source,
    shares: Unique<Share>,
    #[serde(default)]
    live_shares: Unique<LiveShare>,
    communication: Option<Communication>,
    network: Option<Network>,
    agents: Unique<Agent>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompositionResources {
    defaults: Resources,
    total: Resources,
    gateway: Option<Resources>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Resources {
    pub cpus: std::num::NonZeroU32,
    #[serde(rename = "memoryMiB")]
    pub memory_mib: std::num::NonZeroU32,
}

pub const HELPER_LIMITS: Resources = Resources {
    cpus: std::num::NonZeroU32::MIN,
    memory_mib: std::num::NonZeroU32::new(512).unwrap(),
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ResourceOverrides {
    cpus: Option<std::num::NonZeroU32>,
    #[serde(rename = "memoryMiB")]
    memory_mib: Option<std::num::NonZeroU32>,
}

impl Resources {
    fn reduce(self, overrides: ResourceOverrides, agent: &str) -> Result<Self> {
        let limits = Self {
            cpus: overrides.cpus.unwrap_or(self.cpus),
            memory_mib: overrides.memory_mib.unwrap_or(self.memory_mib),
        };
        ensure!(
            limits.cpus <= self.cpus,
            "agent {agent}: resources.cpus exceeds composition default"
        );
        ensure!(
            limits.memory_mib <= self.memory_mib,
            "agent {agent}: resources.memoryMiB exceeds composition default"
        );
        Ok(limits)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    source: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Share {
    source: Option<PathBuf>,
    git: Option<GitOptions>,
    #[serde(default)]
    shared: bool,
    persistent: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    policy: NetworkPolicy,
    allowlists: Unique<Allowlist>,
    #[serde(default)]
    dns: saac::egress_policy::DnsLimits,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Allowlist {
    Inline(Vec<Target>),
    File(Source),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowlistFile {
    targets: Vec<Target>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum NetworkPolicy {
    DenyByDefault,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentNetwork {
    #[serde(default)]
    allowlists: BTreeSet<String>,
    #[serde(default)]
    capture: CaptureMode,
    #[serde(default, rename = "allowPlainHttp")]
    allow_plain_http: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CaptureMode {
    #[default]
    Off,
    Pcap,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Communication {
    provider: Provider,
    pub topics: BTreeSet<String>,
    pub operator: Option<TopicRights>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Provider {
    Mynofy,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TopicRights {
    pub publish: BTreeSet<String>,
    pub poll: BTreeSet<String>,
}

impl TopicRights {
    fn check(&self, topics: &BTreeSet<String>, name: &str) -> Result<()> {
        for topic in self.publish.union(&self.poll) {
            ensure!(topics.contains(topic), "{name}: undeclared topic {topic}");
        }
        Ok(())
    }

    fn covers(&self, required: &Self) -> bool {
        required.publish.is_subset(&self.publish) && required.poll.is_subset(&self.poll)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LiveShare {
    agent: String,
    #[serde(default)]
    path: Option<String>,
    readers: Vec<String>,
}

struct Unique<T>(BTreeMap<String, T>);

impl<T> Default for Unique<T> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Unique<T> {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Visitor<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<T> {
            type Value = Unique<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a mapping with unique names")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut items = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, T>()? {
                    if items.insert(key.clone(), value).is_some() {
                        return Err(serde::de::Error::custom(format!("duplicate name: {key}")));
                    }
                }
                Ok(Unique(items))
            }
        }
        de.deserialize_map(Visitor(std::marker::PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent {
    #[serde(default)]
    resources: ResourceOverrides,
    runtime: AgentRuntime,
    auth: Option<CodexAuth>,
    #[serde(default)]
    home: HomeOptions,
    rules: Option<CodexRules>,
    role: String,
    policy: String,
    instructions: PathBuf,
    mounts: Vec<Mount>,
    communication: Option<TopicPermissions>,
    network: Option<AgentNetwork>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct HomeOptions {
    persistent: bool,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexRules {
    #[serde(default)]
    pub mode: RulesMode,
    pub source: Option<PathBuf>,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RulesMode {
    #[default]
    Static,
    Mutable,
}

impl RulesMode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Mutable => "mutable",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentRuntime {
    Smoke,
    Codex,
}

impl AgentRuntime {
    pub fn name(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Codex => "codex",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CodexAuth {
    #[serde(default)]
    method: CodexAuthMethod,
    #[serde(default)]
    allow_agent_access: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CodexAuthMethod {
    #[default]
    ChatgptDevice,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TopicPermissions {
    #[serde(default)]
    required: TopicRights,
    #[serde(default)]
    allow: TopicRights,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mount {
    #[serde(default, rename = "gitRepository")]
    git_repository: bool,
    share: String,
    subpath: Option<String>,
    target: String,
    #[serde(default)]
    mode: Mode,
    persistent: Option<bool>,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Ro,
    Cow,
    Rw,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    permissions: Permissions,
    #[serde(default)]
    tools: Tools,
    #[serde(default)]
    toolsets: BTreeSet<String>,
    #[serde(default)]
    skills: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Toolset {
    packages: BTreeSet<String>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tools {
    #[serde(default)]
    packages: BTreeSet<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Permissions {
    workspace: Access,
    shared: Option<Access>,
    live: Option<Access>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Access {
    Ro,
    Rw,
}

pub struct SourceRoot {
    pub path: PathBuf,
    pub directory: fs::File,
}

impl SourceRoot {
    pub fn open(path: &Path) -> Result<Self> {
        use rustix::fs::{Mode, OFlags, open};
        let directory = open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            path: path.to_owned(),
            directory: directory.into(),
        })
    }
    pub fn open_directory(&self, path: &Path) -> Result<fs::File> {
        use rustix::fs::OFlags;
        if path == self.path {
            return Ok(self.directory.try_clone()?);
        }
        self.open_beneath(path, OFlags::DIRECTORY)
    }

    pub fn open_beneath(&self, path: &Path, flags: rustix::fs::OFlags) -> Result<fs::File> {
        use rustix::fs::{Mode, OFlags};
        let relative = path
            .strip_prefix(&self.path)
            .context("path is outside its source root")?;
        let flags = flags | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;

        #[cfg(target_os = "linux")]
        let opened = rustix::fs::openat2(
            &self.directory,
            relative,
            flags,
            Mode::empty(),
            rustix::fs::ResolveFlags::BENEATH | rustix::fs::ResolveFlags::NO_SYMLINKS,
        )?;

        #[cfg(target_os = "macos")]
        let opened = {
            use rustix::fs::openat;
            use std::path::Component;
            let mut directory = self.directory.try_clone()?;
            let mut components = relative.components().peekable();
            loop {
                let Some(Component::Normal(component)) = components.next() else {
                    anyhow::bail!("expected a file below the source root");
                };
                if components.peek().is_none() {
                    break openat(&directory, component, flags, Mode::empty())?;
                }
                directory = openat(
                    &directory,
                    component,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )?
                .into();
            }
        };

        Ok(opened.into())
    }
}

pub struct CompositionPlan {
    pub source_root: SourceRoot,
    pub registry_root: SourceRoot,
    pub total: Resources,
    pub agents: Vec<Plan>,
    pub start_order: Vec<usize>,
    pub shares: Vec<SharedVolume>,
    pub broker: Option<BrokerPlan>,
    pub gateway: Option<GatewayPlan>,
}

pub struct GatewayPlan {
    pub config: crate::gateway::GatewayConfigBytes,
    pub resources: Resources,
    pub key: String,
}

pub struct BrokerPlan {
    pub key: String,
    pub topics: BTreeSet<String>,
    pub operator: Option<TopicRights>,
}

pub struct SharedVolume {
    pub name: String,
    pub key: String,
    pub persistent: bool,
}

pub struct SharedMount {
    pub name: String,
    pub key: String,
    pub mode: Mode,
}

pub struct LiveMount {
    pub source: String,
    pub target: String,
    pub path: String,
    pub volume: String,
}

pub struct Plan {
    pub resources: Resources,
    pub agent: String,
    pub runtime: AgentRuntime,
    pub home_volume: Option<String>,
    pub rules: Option<CodexRules>,
    pub project: Project,
    pub instructions: PathBuf,
    pub mode: Mode,
    pub persistent: bool,
    pub git_repository: bool,
    pub key: String,
    pub shared: Option<SharedMount>,
    pub live: Vec<LiveMount>,
    pub exported_paths: BTreeSet<String>,
    pub topics: Option<TopicRights>,
    pub egress: Arc<BTreeSet<Target>>,
    pub allow_plain_http: bool,
    pub capture: bool,
    pub packages: BTreeSet<String>,
    pub skills: BTreeMap<String, PathBuf>,
}

fn read_config_text(path: &Path) -> Result<String> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};

    const MAX_YAML: u64 = 1024 * 1024;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file(),
        "configuration must be a regular file: {}",
        path.display()
    );
    ensure!(
        metadata.len() <= MAX_YAML,
        "configuration exceeds 1 MiB: {}",
        path.display()
    );
    let mut contents = String::new();
    file.take(MAX_YAML + 1)
        .read_to_string(&mut contents)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        contents.len() as u64 <= MAX_YAML,
        "configuration exceeds 1 MiB: {}",
        path.display()
    );
    Ok(contents)
}

fn read<T: serde::de::DeserializeOwned>(path: &Path, kind: &str) -> Result<Resource<T>> {
    let contents = read_config_text(path)?;
    let resource: Resource<T> = yaml_serde::from_str(&contents)
        .with_context(|| format!("validating {}", path.display()))?;
    ensure!(
        resource.api_version == API && resource.kind == kind,
        "expected {API} {kind} in {}",
        path.display()
    );
    id(&resource.metadata.name)?;
    Ok(resource)
}

fn id(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 48
            && value.as_bytes()[0].is_ascii_lowercase()
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "invalid identifier: {value}"
    );
    Ok(())
}

fn resolve(root: &Path, relative: &Path) -> Result<PathBuf> {
    ensure!(
        relative.is_relative(),
        "expected relative path: {}",
        relative.display()
    );
    let path = root
        .join(relative)
        .canonicalize()
        .with_context(|| format!("resolving {}", relative.display()))?;
    ensure!(
        path.starts_with(root),
        "path outside configuration root: {}",
        relative.display()
    );
    Ok(path)
}

fn rules(root: &Path, dir: &str, kind: &str, name: &str) -> Result<Rules> {
    id(name)?;
    let path = resolve(root, &Path::new(dir).join(format!("{name}.yaml")))?;
    let resource = read::<Rules>(&path, kind)?;
    ensure!(
        resource.metadata.name == name,
        "{kind} name does not match reference {name}"
    );
    ensure!(
        kind == "Role" || resource.body.toolsets.is_empty(),
        "{kind} {name}: toolsets are role requirements; policies grant exact packages"
    );
    for package in &resource.body.tools.packages {
        ensure!(
            valid_package(package),
            "{kind} {name}: invalid Debian package name {package}"
        );
    }
    Ok(resource.body)
}

fn toolset(root: &Path, name: &str) -> Result<BTreeSet<String>> {
    id(name)?;
    let path = resolve(root, &Path::new("toolsets").join(format!("{name}.yaml")))?;
    let resource = read::<Toolset>(&path, "Toolset")?;
    ensure!(
        resource.metadata.name == name,
        "Toolset name does not match reference {name}"
    );
    for package in &resource.body.packages {
        ensure!(
            valid_package(package),
            "Toolset {name}: invalid Debian package name {package}"
        );
    }
    Ok(resource.body.packages)
}

#[derive(Deserialize)]
struct SkillHeader {
    name: String,
    description: String,
}

fn skill(root: &Path, name: &str) -> Result<PathBuf> {
    id(name)?;
    let path = resolve(root, &Path::new("skills").join(name))?;
    let manifest = path.join("SKILL.md");
    ensure!(
        path.is_dir() && manifest.symlink_metadata()?.is_file(),
        "skill {name} needs a regular SKILL.md"
    );
    let document = read_config_text(&manifest)?;
    let mut lines = document.lines();
    ensure!(
        lines.next() == Some("---"),
        "skill {name}: missing YAML front matter"
    );
    let mut header = String::new();
    loop {
        match lines.next() {
            Some("---") => break,
            Some(line) => {
                header.push_str(line);
                header.push('\n');
            }
            None => bail!("skill {name}: unterminated YAML front matter"),
        }
    }
    let header: SkillHeader = yaml_serde::from_str(&header)
        .with_context(|| format!("skill {name}: invalid SKILL.md metadata"))?;
    ensure!(
        header.name == name && !header.description.trim().is_empty(),
        "skill {name}: SKILL.md must declare the matching name and a description"
    );
    Ok(path)
}

fn valid_package(name: &str) -> bool {
    let bytes = name.as_bytes();
    (2..=128).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && !name.ends_with('-')
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(byte))
}

fn subpath(path: Option<&str>) -> Result<&str> {
    let Some(path) = path else { return Ok("") };
    ensure!(
        path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        }),
        "invalid live workspace path: {path}"
    );
    Ok(path)
}

fn validate_staging_input(path: &Path) -> Result<()> {
    let metadata =
        fs::metadata(path).with_context(|| format!("reading metadata for {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "staging input must be a regular file: {}",
        path.display()
    );
    ensure!(
        metadata.len() <= STAGING_INPUT_LIMIT,
        "staging input exceeds 1 MiB: {}",
        path.display()
    );
    Ok(())
}

fn cached<T: Clone>(
    entries: &mut BTreeMap<String, T>,
    key: &str,
    load: impl FnOnce() -> Result<T>,
) -> Result<T> {
    use std::collections::btree_map::Entry;
    Ok(match entries.entry(key.to_owned()) {
        Entry::Occupied(entry) => entry.get().clone(),
        Entry::Vacant(entry) => entry.insert(load()?).clone(),
    })
}

fn live_start_order(agents: &[Plan]) -> Result<Vec<usize>> {
    let indices: BTreeMap<_, _> = agents
        .iter()
        .enumerate()
        .map(|(i, agent)| (agent.agent.as_str(), i))
        .collect();
    let mut incoming = vec![0; agents.len()];
    let mut sources = vec![BTreeSet::new(); agents.len()];
    for (reader, agent) in agents.iter().enumerate() {
        for mount in &agent.live {
            let source = indices[mount.source.as_str()];
            if sources[reader].insert(source) {
                incoming[source] += 1;
            }
        }
    }
    let mut ready: BTreeSet<_> = (0..agents.len())
        .filter(|&index| incoming[index] == 0)
        .collect();
    let mut ordered = Vec::with_capacity(agents.len());
    while let Some(reader) = ready.pop_first() {
        ordered.push(reader);
        for &source in &sources[reader] {
            incoming[source] -= 1;
            if incoming[source] == 0 {
                ready.insert(source);
            }
        }
    }
    ensure!(
        ordered.len() == agents.len(),
        "cyclic live shares cannot mount readers before their writable sources; use an explicit shared volume"
    );
    Ok(ordered)
}

pub fn load(file: &Path) -> Result<CompositionPlan> {
    let file = file.canonicalize().context("resolving composition path")?;
    let root = file.parent().context("composition has no parent")?;
    let source_root = SourceRoot::open(root).context("opening composition source directory")?;
    let config = read::<Composition>(&file, "Composition")?;
    let body = config.body;
    ensure!(
        !body.agents.0.is_empty(),
        "composition requires at least one agent"
    );
    let registry = root
        .join(&body.registry.source)
        .canonicalize()
        .context("resolving local registry directory")?;
    let registry_root = SourceRoot::open(&registry).context("opening registry directory")?;

    let broker = body
        .communication
        .map(|comm| -> Result<_> {
            let Provider::Mynofy = comm.provider;
            ensure!(!comm.topics.is_empty(), "declare at least one mynofy topic");
            for topic in &comm.topics {
                ensure!(
                    topic.starts_with("local/") && topic.len() <= 128,
                    "mynofy topic {topic}: expected local/<name>"
                );
                for part in topic.split('/') {
                    id(part)?;
                }
            }
            if let Some(operator) = &comm.operator {
                operator.check(&comm.topics, "operator")?;
            }
            Ok(BrokerPlan {
                key: resource_key("broker", &file, &[&config.metadata.name], None),
                topics: comm.topics,
                operator: comm.operator,
            })
        })
        .transpose()?;

    let mut allowlists = BTreeMap::new();
    let mut allowlist_contents = BTreeMap::new();
    let mut allowlist_sources = BTreeMap::new();
    let dns = body
        .network
        .as_ref()
        .map(|network| network.dns)
        .unwrap_or_default();
    if let Some(network) = body.network {
        let NetworkPolicy::DenyByDefault = network.policy;
        for (name, allowlist) in network.allowlists.0 {
            id(&name)?;
            let mut source = None;
            let targets = match allowlist {
                Allowlist::Inline(targets) => targets,
                Allowlist::File(reference) => {
                    let file = resolve(root, &reference.source)?;
                    if let Some(&index) = allowlist_sources.get(&file) {
                        allowlists.insert(name, index);
                        continue;
                    }
                    let targets = read::<AllowlistFile>(&file, "NetworkAllowlist")?
                        .body
                        .targets;
                    source = Some(file);
                    targets
                }
            };
            let mut canonical = BTreeSet::new();
            for target in targets {
                let target = target
                    .canonical()
                    .with_context(|| format!("egress allowlist {name}"))?;
                if let Ok(ip) = target.host.parse() {
                    ensure!(
                        address_class(ip) != AddressClass::Blocked,
                        "egress allowlist {name}: protected address {}",
                        target.host
                    );
                }
                canonical.insert(target);
            }
            let next_index = allowlist_contents.len();
            let index = *allowlist_contents
                .entry(Arc::new(canonical))
                .or_insert(next_index);
            if let Some(file) = source {
                allowlist_sources.insert(file, index);
            }
            allowlists.insert(name, index);
        }
    }

    let mut projects = BTreeMap::new();
    let mut shared = BTreeMap::new();
    for (name, share) in body.shares.0 {
        id(&name)?;
        match (share.source, share.shared) {
            (Some(source), false) => {
                ensure!(
                    share.persistent.is_none(),
                    "set persistence per private workspace mount"
                );
                let path = resolve(root, &source)?;
                ensure!(path.is_dir(), "share {name} expects a project directory");
                projects.insert(name, Project::new(path, share.git)?);
            }
            (None, true) => {
                ensure!(
                    share.git.is_none(),
                    "shared volume {name} cannot have git options"
                );
                let key = resource_key("share", &file, &[&config.metadata.name, &name], None);
                shared.insert(
                    name.clone(),
                    SharedVolume {
                        name,
                        key,
                        persistent: share.persistent.unwrap_or(true),
                    },
                );
            }
            _ => bail!("share {name}: specify a project source or shared: true"),
        }
    }

    for (name, share) in &body.live_shares.0 {
        id(name)?;
        ensure!(
            !projects.contains_key(name) && !shared.contains_key(name),
            "share {name} also names a live share"
        );
        ensure!(
            body.agents.0.contains_key(&share.agent),
            "live share {name}: unknown source agent {}",
            share.agent
        );
        ensure!(
            !share.readers.is_empty(),
            "live share {name} requires at least one reader"
        );
        for reader in &share.readers {
            ensure!(
                reader != &share.agent && body.agents.0.contains_key(reader),
                "live share {name}: invalid reader {reader}"
            );
        }
        subpath(share.path.as_deref())?;
    }

    let mut unique_egress = BTreeSet::<Arc<BTreeSet<Target>>>::new();
    let mut effective_egress = BTreeMap::new();
    let empty = Arc::new(BTreeSet::new());
    let mut indexed = vec![empty; allowlist_contents.len()];
    for (targets, index) in allowlist_contents {
        indexed[index] = targets;
    }
    let mut agents = Vec::new();
    let mut roles = BTreeMap::new();
    let mut policies = BTreeMap::new();
    let mut toolsets = BTreeMap::new();
    let mut skill_paths = BTreeMap::new();
    let mut assigned_homes = BTreeMap::new();
    for (agent, spec) in body.agents.0 {
        id(&agent)?;
        let resources = body.resources.defaults.reduce(spec.resources, &agent)?;
        let home_name = match (spec.home.persistent, spec.home.name.as_deref()) {
            (true, Some(name)) => {
                id(name).with_context(|| format!("agent {agent}: invalid home.name"))?;
                if let Some(previous) = assigned_homes.insert(name.to_owned(), agent.clone()) {
                    bail!("home {name} is assigned to both agents {previous} and {agent}");
                }
                Some(name)
            }
            (true, None) => bail!("agent {agent}: persistent home requires home.name"),
            (false, Some(_)) => bail!("agent {agent}: home.name requires home.persistent: true"),
            (false, None) => None,
        };
        match (spec.runtime, spec.auth) {
            (
                AgentRuntime::Codex,
                Some(CodexAuth {
                    method: CodexAuthMethod::ChatgptDevice,
                    allow_agent_access,
                }),
            ) => ensure!(
                allow_agent_access,
                "agent {agent}: Codex requires auth.allowAgentAccess: true"
            ),
            (AgentRuntime::Codex, None) => {
                bail!("agent {agent}: Codex requires an auth configuration")
            }
            (AgentRuntime::Smoke, Some(_)) => bail!("agent {agent}: smoke does not use auth"),
            (AgentRuntime::Smoke, None) => (),
        }
        let role = cached(&mut roles, &spec.role, || {
            rules(&registry, "roles", "Role", &spec.role)
        })?;
        let policy = cached(&mut policies, &spec.policy, || {
            rules(&registry, "policies", "Policy", &spec.policy)
        })?;
        let mut packages = role.tools.packages;
        for name in &role.toolsets {
            packages.extend(
                cached(&mut toolsets, name, || toolset(&registry, name)).with_context(|| {
                    format!(
                        "agent {agent}: resolving toolset {name} for role {}",
                        spec.role
                    )
                })?,
            );
        }
        let missing: Vec<_> = packages.difference(&policy.tools.packages).collect();
        ensure!(
            missing.is_empty(),
            "agent {agent}: role {} packages {:?} are not allowed by policy {}",
            spec.role,
            missing,
            spec.policy
        );
        let missing_skills: Vec<_> = role.skills.difference(&policy.skills).collect();
        ensure!(
            missing_skills.is_empty(),
            "agent {agent}: role {} skills {:?} are not allowed by policy {}",
            spec.role,
            missing_skills,
            spec.policy
        );
        let skills = role
            .skills
            .into_iter()
            .map(|name| {
                let path = cached(&mut skill_paths, &name, || skill(&registry, &name))
                    .with_context(|| {
                        format!(
                            "agent {agent}: resolving skill {name} for role {}",
                            spec.role
                        )
                    })?;
                Ok((name, path))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let required = role.permissions;
        let limit = policy.permissions;
        let mut workspace = None;
        let mut shared_mount = None;
        let mut live = Vec::<LiveMount>::new();
        for mount in &spec.mounts {
            ensure!(
                !mount.git_repository || (mount.target == "/workspace" && mount.mode == Mode::Cow),
                "agent {agent}: gitRepository requires a cow mount at /workspace"
            );
            if !mount.target.starts_with("/live/") {
                ensure!(
                    mount.subpath.is_none(),
                    "agent {agent}: subpath is only supported for live mounts"
                );
            }
            match mount.target.as_str() {
                "/workspace" => {
                    ensure!(
                        workspace.is_none(),
                        "agent {agent}: duplicate /workspace mount"
                    );
                    ensure!(
                        mount.mode != Mode::Rw,
                        "agent {agent}: private workspace requires ro or cow"
                    );
                    let project = projects.get(&mount.share).with_context(|| {
                        format!("agent {agent}: unknown project share {}", mount.share)
                    })?;
                    let access = if mount.mode == Mode::Cow {
                        Access::Rw
                    } else {
                        Access::Ro
                    };
                    ensure!(
                        required.workspace <= access && access <= limit.workspace,
                        "agent {agent}: role {} requires {:?}, mount grants {access:?}, policy {} allows {:?}",
                        spec.role,
                        required.workspace,
                        spec.policy,
                        limit.workspace
                    );
                    workspace = Some((mount, project));
                }
                "/shared" => {
                    ensure!(
                        shared_mount.is_none(),
                        "agent {agent}: duplicate /shared mount"
                    );
                    ensure!(
                        mount.mode != Mode::Cow,
                        "agent {agent}: shared mount requires ro or rw"
                    );
                    ensure!(
                        mount.persistent.is_none(),
                        "agent {agent}: set shared persistence on the share"
                    );
                    let share = shared.get(&mount.share).with_context(|| {
                        format!("agent {agent}: unknown shared volume {}", mount.share)
                    })?;
                    let access = if mount.mode == Mode::Rw {
                        Access::Rw
                    } else {
                        Access::Ro
                    };
                    ensure!(
                        required.shared <= Some(access) && Some(access) <= limit.shared,
                        "agent {agent}: role {} requires shared {:?}, mount grants {access:?}, policy {} allows shared {:?}",
                        spec.role,
                        required.shared,
                        spec.policy,
                        limit.shared
                    );
                    shared_mount = Some(SharedMount {
                        name: share.name.clone(),
                        key: share.key.clone(),
                        mode: mount.mode,
                    });
                }
                target if target.starts_with("/live/") => {
                    id(&target["/live/".len()..])?;
                    ensure!(
                        live.iter().all(|item| item.target != target),
                        "agent {agent}: duplicate mount target {target}"
                    );
                    ensure!(
                        mount.mode == Mode::Ro && mount.persistent.is_none(),
                        "agent {agent}: live mounts are read-only and inherit source persistence"
                    );
                    ensure!(
                        limit.live == Some(Access::Ro),
                        "agent {agent}: policy {} must grant live: ro",
                        spec.policy
                    );
                    let share = body.live_shares.0.get(&mount.share).with_context(|| {
                        format!("agent {agent}: unknown live share {}", mount.share)
                    })?;
                    ensure!(
                        share.readers.contains(&agent),
                        "agent {agent}: no read grant for live share {}",
                        mount.share
                    );
                    let path = [
                        subpath(share.path.as_deref())?,
                        subpath(mount.subpath.as_deref())?,
                    ]
                    .into_iter()
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join("/");
                    live.push(LiveMount {
                        source: share.agent.clone(),
                        target: target.to_owned(),
                        path,
                        volume: String::new(),
                    });
                }
                target => bail!("agent {agent}: unsupported mount target {target}"),
            }
        }
        ensure!(
            required.shared.is_none() || shared_mount.is_some(),
            "agent {agent}: role {} requires a /shared mount",
            spec.role
        );
        ensure!(
            required.live != Some(Access::Rw),
            "agent {agent}: live mounts only support ro"
        );
        ensure!(
            required.live.is_none() || !live.is_empty(),
            "agent {agent}: role {} requires a live mount",
            spec.role
        );
        let (mount, project) =
            workspace.with_context(|| format!("agent {agent}: missing /workspace mount"))?;
        let instructions = resolve(root, &spec.instructions)?;
        validate_staging_input(&instructions)?;
        let key = resource_key(
            &config.metadata.name,
            &file,
            &[&agent, &mount.share],
            Some(&project.path),
        );
        let topics = spec
            .communication
            .map(|permissions| -> Result<_> {
                let broker = broker
                    .as_ref()
                    .with_context(|| format!("agent {agent}: communication needs mynofy"))?;
                permissions.required.check(&broker.topics, &agent)?;
                permissions.allow.check(&broker.topics, &agent)?;
                ensure!(
                    permissions.allow.covers(&permissions.required),
                    "agent {agent}: communication requirements {:?} exceed allowance {:?}",
                    permissions.required,
                    permissions.allow
                );
                Ok(permissions.allow)
            })
            .transpose()?;
        let mut names = BTreeSet::new();
        let mut capture = false;
        let mut allow_plain_http = false;
        if let Some(network) = spec.network {
            capture = matches!(network.capture, CaptureMode::Pcap);
            allow_plain_http = network.allow_plain_http;
            for name in network.allowlists {
                names.insert(
                    *allowlists.get(&name).with_context(|| {
                        format!("agent {agent}: unknown egress allowlist {name}")
                    })?,
                );
            }
        }
        let egress = if let Some(shared) = effective_egress.get(&names) {
            Arc::clone(shared)
        } else {
            let mut targets = BTreeSet::new();
            for &index in &names {
                targets.extend(indexed[index].iter().cloned());
            }
            let shared = if let Some(existing) = unique_egress.get(&targets) {
                Arc::clone(existing)
            } else {
                let shared = Arc::new(targets);
                unique_egress.insert(Arc::clone(&shared));
                shared
            };
            effective_egress.insert(names, Arc::clone(&shared));
            shared
        };
        if spec.runtime == AgentRuntime::Codex {
            for host in ["auth.openai.com", "chatgpt.com"] {
                ensure!(
                    egress.contains(&Target {
                        host: host.to_owned(),
                        port: 443
                    }),
                    "agent {agent}: Codex requires egress to {host} port 443"
                );
            }
        }
        let mut rules = spec.rules;
        if let Some(rules) = &mut rules {
            ensure!(
                spec.runtime == AgentRuntime::Codex,
                "agent {agent}: rules require the Codex runtime"
            );
            if let Some(source) = &mut rules.source {
                *source = resolve(root, source)
                    .with_context(|| format!("agent {agent}: resolving rules.source"))?;
                validate_staging_input(source)?;
            }
        }
        let home_volume = home_name.map(|name| {
            let auth = if spec.runtime == AgentRuntime::Codex {
                "chatgpt-device"
            } else {
                "none"
            };
            resource_key(
                "home",
                &file,
                &[&config.metadata.name, name, spec.runtime.name(), auth],
                None,
            )
        });
        agents.push(Plan {
            resources,
            agent,
            runtime: spec.runtime,
            home_volume,
            rules,
            project: project.clone(),
            instructions,
            mode: mount.mode,
            persistent: mount.persistent.unwrap_or(true),
            git_repository: mount.git_repository,
            key,
            shared: shared_mount,
            live,
            exported_paths: BTreeSet::new(),
            topics,
            egress,
            allow_plain_http,
            capture,
            packages,
            skills,
        });
    }
    let volumes: BTreeMap<_, _> = agents
        .iter()
        .map(|agent| (agent.agent.clone(), agent.key.clone()))
        .collect();
    let mut exported = BTreeMap::<String, BTreeSet<String>>::new();
    for agent in &mut agents {
        for mount in &mut agent.live {
            mount.volume = format!("{}-workspace", volumes[&mount.source]);
            if !mount.path.is_empty() {
                exported
                    .entry(mount.source.clone())
                    .or_default()
                    .insert(mount.path.clone());
            }
        }
    }
    for agent in &mut agents {
        if let Some(paths) = exported.remove(&agent.agent) {
            agent.exported_paths = paths;
        }
    }
    let shares = shared
        .into_values()
        .filter(|share| {
            agents.iter().any(|agent| {
                agent
                    .shared
                    .as_ref()
                    .is_some_and(|mount| mount.key == share.key)
            })
        })
        .collect();
    for source in agents
        .iter()
        .flat_map(|agent| agent.skills.values())
        .collect::<BTreeSet<_>>()
    {
        crate::workspace::verify_skill_tree(&registry_root.open_directory(source)?)
            .with_context(|| format!("validating skill tree {}", source.display()))?;
    }

    let online_agents = agents
        .iter()
        .filter(|agent| !agent.egress.is_empty())
        .count();
    ensure!(
        online_agents <= saac::egress_policy::GATEWAY_CONNECTIONS,
        "too many online agents for the gateway connection budget"
    );
    ensure!(
        agents
            .iter()
            .filter(|agent| agent.egress.iter().any(Target::needs_dns))
            .count()
            <= usize::from(dns.max_concurrent_total.get()),
        "DNS total connection budget must provide one slot per online agent"
    );
    ensure!(
        usize::from(dns.max_concurrent_total.get()) <= saac::egress_policy::DNS_BLOCKING_WORKERS,
        "DNS total budget exceeds the 96 blocking worker limit"
    );
    let gateway = if online_agents != 0 {
        Some(GatewayPlan {
            config: crate::gateway::Gateway::prepare_config(dns, &agents)?,
            resources: body
                .resources
                .gateway
                .context("Egress requires resources.gateway with explicit CPU and memory limits")?,
            key: resource_key("egress", &file, &[&config.metadata.name], None),
        })
    } else {
        None
    };
    // At most one setup or inspection helper runs at a time. Reserve it in
    // addition to all long-lived containers, including capture and broker.
    let helpers =
        1 + agents.iter().filter(|agent| agent.capture).count() + usize::from(broker.is_some());
    let (cpus, memory) = agents
        .iter()
        .map(|agent| agent.resources)
        .chain(gateway.iter().map(|gateway| gateway.resources))
        .chain(std::iter::repeat_n(HELPER_LIMITS, helpers))
        .fold((0_u64, 0_u64), |(cpu, ram), limit| {
            (
                cpu + u64::from(limit.cpus.get()),
                ram + u64::from(limit.memory_mib.get()),
            )
        });
    let total = body.resources.total;
    ensure!(
        cpus <= u64::from(total.cpus.get()) && memory <= u64::from(total.memory_mib.get()),
        "resources.total is too small: composition requires {cpus} CPU(s) and {memory} MiB memory"
    );
    let start_order = live_start_order(&agents)?;
    Ok(CompositionPlan {
        source_root,
        registry_root,
        total,
        agents,
        start_order,
        shares,
        broker,
        gateway,
    })
}

#[cfg(test)]
mod resource_tests {
    use super::*;

    #[test]
    fn defaults_must_be_explicit_and_agent_overrides_only_reduce_limits() {
        let limits: CompositionResources = yaml_serde::from_str(
            "defaults: {cpus: 2, memoryMiB: 2048}\ntotal: {cpus: 8, memoryMiB: 8192}",
        )
        .unwrap();
        let overridden = limits
            .defaults
            .reduce(yaml_serde::from_str("memoryMiB: 1024").unwrap(), "reviewer")
            .unwrap();
        assert_eq!(overridden.cpus.get(), 2);
        assert_eq!(overridden.memory_mib.get(), 1024);
        for input in ["cpus: 3", "memoryMiB: 4096"] {
            let overrides = yaml_serde::from_str(input).unwrap();
            assert!(limits.defaults.reduce(overrides, "reviewer").is_err());
        }
        for input in [
            "{}",
            "defaults: {cpus: 2}",
            "defaults: {cpus: 0, memoryMiB: 2048}",
            "defaults: {cpus: 2, memoryMiB: 0}",
            "defaults: {cpus: 2, memoryMiB: null}",
        ] {
            assert!(
                yaml_serde::from_str::<CompositionResources>(input).is_err(),
                "{input}"
            );
        }
    }
}
