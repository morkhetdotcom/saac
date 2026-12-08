mod capture;
mod codex;
mod communication;
mod config;
mod gateway;
mod inventory;
mod persistent_names;
mod runtime;
mod workspace;

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Backend {
    Docker,
    Podman,
}

#[derive(Clone, Copy, ValueEnum)]
enum ExportMode {
    Head,
    Worktree,
}

#[derive(Parser)]
#[command(version, about = "Run a local SAAC composition")]
struct Cli {
    #[arg(short, long, default_value = "saac.yaml", global = true)]
    file: PathBuf,
    #[arg(long, global = true)]
    backend: Option<Backend>,
    #[arg(long, global = true, conflicts_with = "docker_host")]
    docker_context: Option<String>,
    #[arg(long, global = true)]
    docker_host: Option<String>,
    #[arg(long, global = true, value_name = "CORES")]
    max_cpus: Option<std::num::NonZeroU32>,
    #[arg(long, global = true, value_name = "MIB")]
    max_memory_mib: Option<std::num::NonZeroU32>,
    #[arg(long, global = true)]
    capture_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    image_lock: Option<PathBuf>,
    #[arg(long, global = true)]
    require_image_lock: bool,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    #[command(hide = true)]
    ExportGit {
        #[arg(value_enum)]
        mode: ExportMode,
        #[arg(long)]
        respect_git_ignores: bool,
        paths: Vec<PathBuf>,
    },
    #[command(hide = true)]
    StageTree {
        source_fd: u32,
        #[arg(long)]
        skill: bool,
        target: PathBuf,
        #[arg(long)]
        git_metadata: Option<PathBuf>,
        #[arg(long)]
        parent_pid: u32,
    },
    Validate,
    /// Record the local image IDs for this composition.
    LockImages,
    /// List active and retained sessions.
    Sessions,
    Plan,
    #[command(
        visible_alias = "ps",
        about = "Show the current state of composition containers"
    )]
    Status,
    Build {
        /// Resolve role packages again without using cached build layers.
        #[arg(long)]
        refresh: bool,
        /// Confirm that any interrupted build has finished in the backend before cleanup.
        #[arg(long)]
        confirm_recovery: bool,
    },
    /// List declared shared volumes, list files in a share, or export one file.
    Artifacts {
        #[arg(long, conflicts_with = "file")]
        session: Option<String>,
        share: Option<String>,
        #[arg(long, value_name = "SHARE_PATH", requires_all = ["share", "output"])]
        export: Option<PathBuf>,
        #[arg(long, value_name = "HOST_FILE", requires = "export")]
        output: Option<PathBuf>,
        /// Explicit byte limit for this export (default 24 MiB).
        #[arg(long, value_name = "BYTES", requires = "export")]
        max_bytes: Option<std::num::NonZeroU64>,
    },
    /// Show workspace changes against the baseline created by up.
    Diff {
        #[arg(long, conflicts_with = "file")]
        session: Option<String>,
        agent: String,
    },
    Up,
    Attach {
        agent: String,
    },
    #[command(group(clap::ArgGroup::new("log_target").required(true).args(["agent", "gateway", "broker", "capture"])))]
    Logs {
        agent: Option<String>,
        #[arg(long)]
        gateway: bool,
        #[arg(long)]
        broker: bool,
        #[arg(long, value_name = "AGENT")]
        capture: Option<String>,
    },
    Down {
        /// Finalize recovery once the runtime has finished all outstanding operations.
        #[arg(long)]
        confirm_recovery: bool,
        #[arg(long)]
        remove_home: bool,
        /// Delete the workspaces and writable shares in this session.
        #[arg(long)]
        remove_workspaces: bool,
        /// Look up a session by ID, even if the project directory is gone.
        #[arg(long, conflicts_with = "file")]
        session: Option<String>,
    },
}

fn run(cli: Cli) -> Result<()> {
    if let Action::StageTree {
        source_fd,
        skill,
        target,
        git_metadata,
        parent_pid,
    } = &cli.command
    {
        #[cfg(target_os = "linux")]
        rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
        ensure!(
            rustix::process::getppid().is_some_and(|pid| pid.as_raw_pid() as u32 == *parent_pid),
            "SAAC staging supervisor exited"
        );
        #[cfg(target_os = "linux")]
        let fd_directory = "/proc/self/fd";
        #[cfg(target_os = "macos")]
        let fd_directory = "/dev/fd";
        #[cfg(target_os = "macos")]
        {
            let supervisor = *parent_pid;
            let group = rustix::process::getpgrp();
            ensure!(
                group == rustix::process::getpid(),
                "staging helper requires its own process group"
            );
            std::thread::spawn(move || {
                let end = std::time::Instant::now() + std::time::Duration::from_secs(600);
                while std::time::Instant::now() < end
                    && rustix::process::getppid()
                        .is_some_and(|pid| pid.as_raw_pid() as u32 == supervisor)
                {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
                std::process::exit(1);
            });
        }
        let source = std::fs::File::open(format!("{fd_directory}/{source_fd}"))?;
        workspace::copy_project_descriptor(&source, target, *skill)?;
        if let Some(metadata) = git_metadata {
            workspace::init_repository(target, metadata)?;
        }
        return Ok(());
    }
    if let Action::ExportGit {
        mode,
        paths,
        respect_git_ignores,
    } = cli.command
    {
        ensure!(
            paths.is_empty() || respect_git_ignores,
            "untracked imports require the Git-ignore policy"
        );
        let mode = match mode {
            ExportMode::Head => workspace::GitMode::Head,
            ExportMode::Worktree => workspace::GitMode::Worktree,
        };
        return workspace::Project::new(
            PathBuf::from("/repo"),
            Some(workspace::GitOptions {
                mode,
                include_untracked: paths,
            }),
        )?
        .seed(std::path::Path::new("/seed/tree"));
    }
    if matches!(cli.command, Action::Sessions) {
        return inventory::list_sessions();
    }
    let status_deadline = matches!(cli.command, Action::Status)
        .then(|| std::time::Instant::now() + std::time::Duration::from_secs(5));
    let label = match &cli.command {
        Action::Down { session, .. }
        | Action::Diff { session, .. }
        | Action::Artifacts { session, .. } => session.as_deref(),
        _ => None,
    };
    let session = match cli.command {
        Action::Up | Action::Down { .. } => Some(inventory::Session::open(&cli.file, label, true)?),
        Action::Artifacts { .. } | Action::Diff { .. } => {
            Some(inventory::Session::open(&cli.file, label, true)?)
        }
        Action::Status => Some(inventory::Session::open_with_wait(
            &cli.file, None, false, false,
        )?),
        Action::Attach { .. } | Action::Logs { .. } => {
            Some(inventory::Session::open(&cli.file, None, false)?)
        }
        _ => None,
    };
    if let Action::Down {
        confirm_recovery,
        remove_home,
        remove_workspaces,
        ..
    } = &cli.command
    {
        let session = session.as_ref().context("missing session lock")?;
        if let Some(inventory) = session.read()? {
            let backend = match inventory.backend.as_str() {
                "docker" => Backend::Docker,
                "podman" => Backend::Podman,
                _ => anyhow::bail!("unknown backend in SAAC inventory"),
            };
            if let Some(selected) = cli.backend {
                ensure!(
                    selected == backend,
                    "selected backend does not match the session"
                );
            }
            return selected_runtime(&cli, backend, status_deadline)?.down_session(
                session,
                &inventory,
                *remove_home,
                *remove_workspaces,
                *confirm_recovery,
            );
        }
        if let Some(backend) = session.completed_down()? {
            if let Some(selected) = cli.backend {
                ensure!(
                    matches!(
                        (selected, backend.as_str()),
                        (Backend::Docker, "docker") | (Backend::Podman, "podman")
                    ),
                    "selected backend does not match the completed session"
                );
            }
            return Ok(());
        }
        anyhow::bail!(
            "no resource inventory for session {}; use the original state directory",
            session.id
        );
    }
    if matches!(
        cli.command,
        Action::Status | Action::Attach { .. } | Action::Logs { .. }
    ) && let Some(inventory) = session.as_ref().context("missing session lock")?.read()?
        && (matches!(cli.command, Action::Status)
            || inventory.resources.iter().any(|item| item.access.is_some()))
    {
        let backend = match inventory.backend.as_str() {
            "docker" => Backend::Docker,
            "podman" => Backend::Podman,
            _ => anyhow::bail!("unknown backend in SAAC inventory"),
        };
        ensure!(
            cli.backend.is_none_or(|choice| choice == backend),
            "selected backend does not match the session"
        );
        let runtime = selected_runtime(&cli, backend, status_deadline)?;
        let current = session.as_ref().context("missing session lock")?;
        let backend_lock = runtime.resource_locks(current, std::iter::empty())?;
        runtime.check_session_backend(&inventory)?;
        ensure!(!inventory.finalizing, "session is finalizing; run down");
        runtime.generation_matches(current, Some(&inventory))?;
        let get = |kind, name| {
            inventory
                .resources
                .iter()
                .find(|item| {
                    item.access
                        .as_ref()
                        .is_some_and(|target| target.kind == kind && target.name == name)
                })
                .with_context(|| format!("unknown session target {kind} {name}"))
        };
        return match &cli.command {
            Action::Status => {
                let output = runtime.session_status(&inventory)?;
                drop(backend_lock);
                drop(session);
                print!("{output}");
                Ok(())
            }
            Action::Attach { agent } => {
                let item = get("agent", agent.as_str())?;
                let id = runtime.container_id(&item.name, &item.owner)?;
                drop(backend_lock);
                drop(session);
                runtime.attach_id(&id)
            }
            Action::Logs {
                agent,
                gateway,
                broker,
                capture,
            } => {
                let (kind, name) = if *gateway {
                    ("gateway", "egress")
                } else if *broker {
                    ("broker", "mynofy")
                } else if let Some(name) = capture {
                    ("capture", name.as_str())
                } else {
                    ("agent", agent.as_deref().context("missing log target")?)
                };
                let item = get(kind, name)?;
                let id = runtime.container_id(&item.name, &item.owner)?;
                drop(backend_lock);
                drop(session);
                runtime.logs_id(&id)
            }
            _ => unreachable!(),
        };
    }
    if matches!(cli.command, Action::Attach { .. } | Action::Logs { .. }) {
        anyhow::bail!("no session inventory; use the original state directory");
    }
    if matches!(
        cli.command,
        Action::Validate
            | Action::Plan
            | Action::Up
            | Action::Diff { .. }
            | Action::Artifacts { share: Some(_), .. }
    ) {
        let helper = config::HELPER_LIMITS;
        ensure!(
            cli.max_cpus.is_none_or(|max| helper.cpus <= max),
            "helper CPU profile exceeds engine limit --max-cpus"
        );
        ensure!(
            cli.max_memory_mib
                .is_none_or(|max| helper.memory_mib <= max),
            "helper memory profile (512 MiB) exceeds engine limit --max-memory-mib"
        );
    }
    if matches!(cli.command, Action::Diff { .. } | Action::Artifacts { .. }) {
        let session_holder = session;
        let session = session_holder.as_ref().context("missing inspection lock")?;
        if let Some(inventory) = session.read()? {
            ensure!(
                !inventory.starting && !inventory.finalizing,
                "session {} has an incomplete startup; run down first",
                session.id
            );
            let backend = match inventory.backend.as_str() {
                "docker" => Backend::Docker,
                "podman" => Backend::Podman,
                _ => anyhow::bail!("unknown backend in SAAC inventory"),
            };
            ensure!(
                cli.backend.is_none_or(|choice| choice == backend),
                "selected backend does not match the session"
            );
            let mut runtime = selected_runtime(&cli, backend, status_deadline)?;
            let _locks = runtime.resource_locks(session, std::iter::empty())?;
            runtime.check_session_backend(&inventory)?;
            runtime.generation_matches(session, Some(&inventory))?;
            if label.is_some()
                && cli.require_image_lock
                && cli.image_lock.is_none()
                && inventory.inspection_image.is_none()
            {
                anyhow::bail!("--require-image-lock with --session requires --image-lock FILE");
            }
            if cli.image_lock.is_some() || (label.is_none() && inventory.inspection_image.is_none())
            {
                let lock = match &cli.image_lock {
                    Some(lock) => lock.clone(),
                    None => default_image_lock(&cli.file)?,
                };
                runtime = runtime
                    .with_image_lock(&lock, cli.require_image_lock || cli.image_lock.is_some())?;
            }
            runtime = runtime.with_inspection_pin(&inventory)?;
            let find = |kind, name| {
                inventory
                    .resources
                    .iter()
                    .find(|item| {
                        item.access
                            .as_ref()
                            .is_some_and(|target| target.kind == kind && target.name == name)
                    })
                    .with_context(|| format!("unknown session {kind} {name}"))
            };
            let bytes = match &cli.command {
                Action::Diff { agent, .. } => {
                    let item = find("workspace", agent.as_str())?;
                    let workspace = item
                        .workspace
                        .as_ref()
                        .context("missing workspace metadata")?;
                    runtime.diff_workspace(
                        session,
                        &item.name,
                        &item.owner,
                        workspace.read_only,
                        workspace.baseline.as_deref(),
                    )
                }
                Action::Artifacts {
                    share: Some(name),
                    export,
                    output,
                    max_bytes,
                    ..
                } => {
                    let item = find("share", name.as_str())?;
                    runtime.artifacts(
                        &config::SharedVolume {
                            name: name.clone(),
                            key: item.name.clone(),
                            persistent: true,
                        },
                        export.as_deref().zip(output.as_deref()),
                        max_bytes.map_or(24 * 1024 * 1024, std::num::NonZeroU64::get),
                        session,
                    )
                }
                Action::Artifacts { share: None, .. } => {
                    let mut bytes = Vec::new();
                    use std::io::Write;
                    for item in &inventory.resources {
                        if let Some(target) =
                            item.access.as_ref().filter(|target| target.kind == "share")
                        {
                            writeln!(bytes, "{}", target.name)?;
                        }
                    }
                    Ok(bytes)
                }
                _ => unreachable!(),
            }?;
            drop(_locks);
            drop(session_holder);
            use std::io::Write;
            return Ok(std::io::stdout().write_all(&bytes)?);
        }
        anyhow::bail!(
            "no inspection inventory for session {}; use the original state directory",
            session.id
        );
    }
    if matches!(cli.command, Action::Build { .. }) {
        ensure!(
            !cli.require_image_lock && cli.image_lock.is_none(),
            "build does not accept --image-lock or --require-image-lock; generate the lock after building"
        );
    }
    let plan = config::load(&cli.file)?;
    #[cfg(target_os = "macos")]
    ensure!(
        plan.agents
            .iter()
            .flat_map(|agent| agent.egress.iter())
            .all(|target| {
                target
                    .host
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .is_none_or(|address| {
                        saac::egress_policy::address_class(address)
                            != saac::egress_policy::AddressClass::Private
                    })
            }),
        "private IP egress targets are unavailable on macOS because VM infrastructure addresses cannot be verified"
    );

    if matches!(cli.command, Action::Validate | Action::Plan | Action::Up) {
        for agent in &plan.agents {
            ensure!(
                cli.max_cpus.is_none_or(|max| agent.resources.cpus <= max),
                "agent {}: resources.cpus exceeds engine limit --max-cpus",
                agent.agent
            );
            ensure!(
                cli.max_memory_mib
                    .is_none_or(|max| agent.resources.memory_mib <= max),
                "agent {}: resources.memoryMiB exceeds engine limit --max-memory-mib",
                agent.agent
            );
        }
    }
    if matches!(cli.command, Action::Validate | Action::Plan | Action::Up)
        && let Some(gateway) = &plan.gateway
    {
        ensure!(
            cli.max_cpus.is_none_or(|max| gateway.resources.cpus <= max),
            "gateway: resources.cpus exceeds engine limit --max-cpus"
        );
        ensure!(
            cli.max_memory_mib
                .is_none_or(|max| gateway.resources.memory_mib <= max),
            "gateway: resources.memoryMiB exceeds engine limit --max-memory-mib"
        );
    }
    if matches!(cli.command, Action::Validate) {
        println!("Valid composition");
        return Ok(());
    }
    let backend = cli
        .backend
        .context("select a backend with --backend docker or --backend podman")?;
    let context = cli
        .docker_context
        .as_deref()
        .unwrap_or(default_docker_context());
    if matches!(backend, Backend::Podman) {
        ensure!(
            cli.docker_context.is_none() && cli.docker_host.is_none(),
            "Docker connection options cannot be used with Podman"
        );
    }
    if matches!(cli.command, Action::Plan) {
        let backend = match backend {
            Backend::Docker => cli.docker_host.as_ref().map_or_else(
                || format!("Docker (context {context})"),
                |host| format!("Docker (host {host})"),
            ),
            Backend::Podman if cfg!(target_os = "macos") => "Podman Machine (local VM)".to_owned(),
            Backend::Podman => "Podman (local)".to_owned(),
        };
        println!("Backend: {backend}");
        if let Some(broker) = &plan.broker {
            println!("Broker: {} (mynofy Unix socket)", broker.key);
            for topic in &broker.topics {
                println!("Topic: {topic}");
            }
        }
        if let Some(gateway) = &plan.gateway {
            println!("Gateway: {} (per-agent Unix sockets)", gateway.key);
            println!(
                "Gateway resources: {} CPU(s), {} MiB memory, swap disabled",
                gateway.resources.cpus, gateway.resources.memory_mib
            );
        }
        println!(
            "Composition budget: {} CPU(s), {} MiB memory",
            plan.total.cpus, plan.total.memory_mib
        );
        for agent in &plan.agents {
            let access = if agent.mode == config::Mode::Cow {
                "private rw"
            } else {
                "ro"
            };
            println!(
                "Container: {}\nAgent: {} ({})\nNetwork: none\nWorkspace: {} -> /workspace ({access}, persistent={})\nInstructions: {} -> /instructions/AGENTS.md (ro)",
                agent.key,
                agent.agent,
                agent.runtime.name(),
                agent.project.path.display(),
                agent.persistent,
                agent.instructions.display()
            );
            println!(
                "Resources: {} CPU(s), {} MiB memory, swap disabled",
                agent.resources.cpus, agent.resources.memory_mib
            );
            println!(
                "Workspace source: {} (for new workspaces)",
                agent.project.source_mode()
            );
            if agent.git_repository {
                println!("Git repository: private");
            }
            if let Some(rules) = &agent.rules {
                println!("Rules: {}", rules.mode.name());
                if let Some(source) = &rules.source {
                    println!("Rules source: {}", source.display());
                }
            }
            if let Some(home) = &agent.home_volume {
                println!("Home: {home} -> /home/saac-agent (private rw, persistent)");
            } else {
                println!("Home: ephemeral");
            }
            if agent.runtime == config::AgentRuntime::Codex {
                println!("Authentication: ChatGPT device code");
            }
            if let Some(mount) = &agent.shared {
                let access = if mount.mode == config::Mode::Rw {
                    "rw"
                } else {
                    "ro"
                };
                let persistent = plan
                    .shares
                    .iter()
                    .any(|share| share.key == mount.key && share.persistent);
                println!(
                    "Shared: {} -> /shared ({access}, persistent={persistent})",
                    mount.name
                );
            }
            if agent.capture {
                println!("Capture: pcap (loopback)");
            }
            for name in agent.skills.keys() {
                println!("Skill: {name} -> /instructions/skills/{name} (ro)");
            }
            for package in &agent.packages {
                println!("Tool package: {package}");
            }
            if !agent.egress.is_empty() {
                println!("Plain HTTP: {}", agent.allow_plain_http);
            }
            for target in agent.egress.iter() {
                println!("Egress: {} port {}", target.host, target.port);
            }
            if let Some(rights) = &agent.topics {
                println!("Publish: {:?}\nPoll: {:?}", rights.publish, rights.poll);
            }
            for mount in &agent.live {
                let path = if mount.path.is_empty() {
                    "/"
                } else {
                    &mount.path
                };
                println!("Live: {}:{path} -> {} (ro)", mount.source, mount.target);
            }
        }
        return Ok(());
    }
    let image_lock = match &cli.image_lock {
        Some(lock) => lock.clone(),
        None => default_image_lock(&cli.file)?,
    };
    let mut runtime = selected_runtime(&cli, backend, status_deadline)?;
    if matches!(cli.command, Action::Up) {
        runtime = runtime.with_image_lock(
            &image_lock,
            cli.require_image_lock || cli.image_lock.is_some(),
        )?;
    }
    match cli.command {
        Action::LockImages => runtime.lock_images(&plan, &image_lock),
        Action::Build {
            refresh,
            confirm_recovery,
        } => runtime.build_tools(&plan, refresh, confirm_recovery),
        Action::Status => {
            let current = session.as_ref().context("missing session lock")?;
            let backend_lock = runtime.resource_locks(current, std::iter::empty())?;
            runtime.generation_matches(current, None)?;
            let output = runtime.status(&plan)?;
            drop(backend_lock);
            drop(session);
            print!("{output}");
            Ok(())
        }
        Action::Up => runtime.up(
            &plan,
            cli.capture_dir.as_deref(),
            session.as_ref().context("missing session lock")?,
            cli.image_lock.is_some(),
        ),

        _ => unreachable!(),
    }
}

fn default_image_lock(file: &std::path::Path) -> Result<PathBuf> {
    let canonical = match file.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !file.is_symlink() => {
            let parent = file
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            parent
                .canonicalize()?
                .join(file.file_name().context("missing composition filename")?)
        }
        Err(error) => return Err(error).context("resolving composition image lock path"),
    };
    let file_name = canonical
        .file_name()
        .context("missing composition filename")?;
    if file_name == "saac.yaml" {
        return Ok(canonical.with_file_name("saac.images.lock"));
    }
    let mut name = file_name.to_os_string();
    name.push(".images.lock");
    Ok(canonical.with_file_name(name))
}

fn default_docker_context() -> &'static str {
    if cfg!(target_os = "macos") {
        "desktop-linux"
    } else {
        "rootless"
    }
}

fn selected_runtime(
    cli: &Cli,
    backend: Backend,
    status_deadline: Option<std::time::Instant>,
) -> Result<runtime::Runtime> {
    match backend {
        Backend::Docker => runtime::Runtime::docker(
            cli.docker_context
                .as_deref()
                .unwrap_or(default_docker_context()),
            cli.docker_host.as_deref(),
            status_deadline,
        ),
        Backend::Podman => {
            ensure!(
                cli.docker_context.is_none() && cli.docker_host.is_none(),
                "Docker connection options cannot be used with Podman"
            );
            runtime::Runtime::podman(
                status_deadline,
                matches!(
                    cli.command,
                    Action::Up
                        | Action::Build { .. }
                        | Action::Artifacts { .. }
                        | Action::Diff { .. }
                ),
            )
        }
    }
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("saac: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
