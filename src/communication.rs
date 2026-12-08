use crate::{
    config::{BrokerPlan, Plan, TopicRights},
    runtime::{LABEL, Runtime},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    thread,
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const IMAGE: &str = "localhost/saac-mynofy:0.2.1";
pub const SOCKET_DIR: &str = "/run/mynofy";
const SOCKET: &str = "/run/mynofy/data.sock";

pub struct Broker<'a> {
    plan: &'a BrokerPlan,
    socket: String,
    data: String,
    keys: BTreeMap<String, Credential>,
}

struct Credential {
    public: PublicKey,
    private: Vec<u8>,
}

#[derive(Deserialize)]
struct PublicKey {
    client_id: String,
    public_key: String,
}

impl Broker<'_> {
    pub fn socket_volume(plan: &BrokerPlan) -> String {
        format!("{}-socket", plan.key)
    }

    pub fn client_volume(agent: &Plan) -> String {
        format!("{}-mynofy", agent.key)
    }

    pub fn write_agent_key(&self, agent: &Plan, path: &Path) -> Result<()> {
        let credential = self
            .keys
            .get(&agent.agent)
            .context("missing agent credential")?;
        write_key(path, &credential.private).context("staging agent credential")
    }

    pub fn agent_socket_mount(&self, runtime: &Runtime) -> String {
        runtime.volume_mount(&self.socket, SOCKET_DIR, true)
    }

    pub fn stop(runtime: &Runtime, plan: &BrokerPlan) -> Result<()> {
        runtime.remove("container", &plan.key, &plan.key)?;
        for name in [Self::socket_volume(plan), format!("{}-data", plan.key)] {
            runtime.remove("volume", &name, &plan.key)?;
        }
        Ok(())
    }
}

impl<'a> Broker<'a> {
    pub fn start(
        runtime: &Runtime,
        plan: &'a BrokerPlan,
        agents: &[Plan],
        image: &str,
        session: &crate::inventory::Session,
        staging: &Path,
    ) -> Result<Self> {
        let socket = Self::socket_volume(plan);
        let data = format!("{}-data", plan.key);
        ensure!(
            !runtime.exists("container", &plan.key, &plan.key)?
                && !runtime.exists("volume", &socket, &plan.key)?
                && !runtime.exists("volume", &data, &plan.key)?,
            "mynofy resources already exist; run down first"
        );
        let mut broker = Self {
            plan,
            socket,
            data,
            keys: BTreeMap::new(),
        };
        if let Err(error) = broker.provision(runtime, agents, image, session, staging) {
            if let Err(cleanup) = runtime.cleanup_setup(session) {
                eprintln!("cleanup: {cleanup:#}");
            }
            if let Err(cleanup) = Self::stop(runtime, plan) {
                eprintln!("cleanup: {cleanup:#}");
            }
            return Err(error);
        }
        Ok(broker)
    }

    fn provision(
        &mut self,
        runtime: &Runtime,
        agents: &[Plan],
        image: &str,
        session: &crate::inventory::Session,
        staging: &Path,
    ) -> Result<()> {
        for agent in agents.iter().filter(|agent| agent.topics.is_some()) {
            self.keys
                .insert(agent.agent.clone(), keygen(runtime, image, session)?);
        }
        let mut participants = Vec::new();
        for agent in agents {
            if let Some(rights) = &agent.topics {
                participants.push((
                    agent.agent.as_str(),
                    &self.keys[&agent.agent].public,
                    rights,
                ));
            }
        }
        let operator = self
            .plan
            .operator
            .as_ref()
            .map(|_| keygen(runtime, image, session))
            .transpose()?;
        if let (Some(credential), Some(rights)) = (&operator, &self.plan.operator) {
            participants.push(("operator", &credential.public, rights));
        }

        let staged = tempfile::tempdir_in(staging)?.keep();
        let config = config(self.plan, &participants)?;
        fs::write(
            staged.join("config.json"),
            serde_json::to_vec_pretty(&config)?,
        )?;
        if let Some(operator) = &operator {
            write_key(&staged.join("operator.pk8"), &operator.private)?;
        }

        let label = format!("{LABEL}={}", self.plan.key);
        for name in [&self.socket, &self.data] {
            runtime.output(&["volume", "create", "--label", &label, name])?;
        }
        let socket = runtime.volume_mount(&self.socket, SOCKET_DIR, false);
        let data = runtime.volume_mount(&self.data, "/broker", false);
        let seed = runtime.staging_mount(staged.as_path());
        let mut args = runtime.create_helper();
        args[0] = "run";
        let setup = Runtime::setup_name(session);
        let setup_owner = format!("{LABEL}={}", session.id);
        args.extend([
            "--rm", "--name", &setup, "--label", &setup_owner, "--user", "0:0", "--cap-add=CHOWN",
            "--mount", &socket, "--mount", &data, "--mount", &seed,
            "--entrypoint", "/bin/sh", image, "-ec",
            "install -m 0400 /seed/config.json /broker/config.json; if [ -f /seed/operator.pk8 ]; then install -m 0400 /seed/operator.pk8 /broker/operator.pk8; fi; chmod 0700 /broker /run/mynofy; chown -R 1000:1000 /broker /run/mynofy",
            "saac-broker-setup",
        ]);
        runtime.output(&args)?;
        fs::remove_dir_all(&staged)?;

        let mut args =
            runtime.create_helper_profile("--network=none", crate::runtime::SERVICE_PIDS_FLAG);
        runtime.log_options(&mut args);
        args.extend([
            "--name",
            &self.plan.key,
            "--label",
            &label,
            "--user",
            "1000:1000",
            "--mount",
            &socket,
            "--mount",
            &data,
            "--entrypoint",
            "/usr/local/bin/mynofy",
            image,
            "serve",
            "--config",
            "/broker/config.json",
        ]);
        runtime.output(&args)?;
        runtime.output(&["start", &self.plan.key])?;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(running) = runtime.output_until(
                &[
                    "container",
                    "inspect",
                    "--format",
                    "{{.State.Running}}",
                    &self.plan.key,
                ],
                deadline,
            ) && running != "true"
            {
                break;
            }
            if runtime
                .output_until(&["exec", &self.plan.key, "test", "-S", SOCKET], deadline)
                .is_ok()
            {
                println!("Broker started: {}", self.plan.key);
                return Ok(());
            }
            thread::sleep(
                Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        bail!("mynofy socket did not become ready within five seconds");
    }
}

fn write_key(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)?;
    Ok(())
}

fn keygen(
    runtime: &Runtime,
    image: &str,
    session: &crate::inventory::Session,
) -> Result<Credential> {
    let name = Runtime::setup_name(session);
    let owner = format!("{LABEL}={}", session.id);
    let mut args = runtime.create_helper();
    args[0] = "run";
    args.extend([
        "--rm",
        "--name",
        &name,
        "--label",
        &owner,
        "--log-driver=none",
        "--user",
        "1000:1000",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=1m",
        "--entrypoint",
        "/bin/sh",
        image,
        "-ec",
        "/usr/local/bin/mynofy keygen --out /tmp/key.pk8; cat /tmp/key.pk8",
    ]);
    let output = saac::process_output::read_command_output_filtered(
        runtime.command().args(args),
        Duration::from_secs(10),
        Some(4096),
        Some(4096),
        None,
    )
    .context("running bounded mynofy keygen")?;
    ensure!(
        output.status.success(),
        "mynofy keygen failed with {}",
        output.status
    );
    let mut parts = output.stdout.splitn(2, |byte| *byte == b'\n');
    let public = serde_json::from_slice(parts.next().context("missing mynofy public key")?)
        .map_err(|_| anyhow::anyhow!("mynofy keygen returned invalid public data"))?;
    let private = parts
        .next()
        .filter(|key| !key.is_empty())
        .context("missing mynofy private key")?
        .to_vec();
    Ok(Credential { public, private })
}

fn config(plan: &BrokerPlan, participants: &[(&str, &PublicKey, &TopicRights)]) -> Result<Value> {
    let expiry = (OffsetDateTime::now_utc() + time::Duration::days(30)).format(&Rfc3339)?;
    let clients: Vec<_> = participants.iter().map(|(name, public, _)| json!({
        "client_id": public.client_id,
        "display_name": name,
        "keys": [{ "algorithm": "ed25519", "public_key": public.public_key, "valid_until": expiry }],
    })).collect();
    let topics: Vec<_> = plan
        .topics
        .iter()
        .map(|topic| {
            let acl: Vec<_> = participants
                .iter()
                .filter_map(|(_, public, rights)| {
                    let mut allow = Vec::new();
                    if rights.publish.contains(topic) {
                        allow.push("publish");
                    }
                    if rights.poll.contains(topic) {
                        allow.push("subscribe");
                    }
                    (!allow.is_empty())
                        .then(|| json!({"client_id": public.client_id, "allow": allow}))
                })
                .collect();
            json!({
                "name": topic,
                "owner_id": "local",
                "policy": {"default_ttl_seconds": 300, "max_ttl_seconds": 3600},
                "acl": acl,
            })
        })
        .collect();
    Ok(json!({
        "schema_version": 1,
        "service": { "id": "local", "unix_socket": SOCKET },
        "security_storage": { "directory": "/broker/security" },
        "clients": clients,
        "rotation": { "timeout_seconds": 30, "attempts_per_client": 3, "window_seconds": 300, "key_validity_seconds": 2592000 },
        "routing": { "hop_limit": 8, "learned_route_ttl_seconds": 30 },
        "topics": topics,
    }))
}
