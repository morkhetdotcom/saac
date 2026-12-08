use crate::{
    config::{GatewayPlan, Plan},
    runtime::{LABEL, Runtime, resource_flags},
};
use anyhow::{Result, bail, ensure};
use saac::egress_policy::{DnsLimits, Endpoint, MAX_GATEWAY_CONFIG};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub const IMAGE: &str = "localhost/saac-egress:0.1.18";
pub const WITH_MYNOFY_IMAGE: &str = "localhost/saac-egress-mynofy:0.1.18";
pub const PROXY_URL: &str = "http://127.0.0.1:3128";
pub const AGENT_SOCKET_DIR: &str = "/run/saac-proxy";
pub const AGENT_SOCKET: &str = "/run/saac-proxy/http.sock";
const GATEWAY_CONFIG: &str = "/gateway/config.json";

pub struct Gateway;

pub struct GatewayConfigBytes(Vec<u8>);

impl GatewayConfigBytes {
    pub fn with_addresses(&self, addresses: &BTreeSet<IpAddr>) -> Result<Vec<u8>> {
        let mut bytes = Self(self.0.clone());
        serde_json::to_writer(&mut bytes, addresses)?;
        bytes.write_all(b"}")?;
        Ok(bytes.0)
    }
}

impl Write for GatewayConfigBytes {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.len() as u64 > MAX_GATEWAY_CONFIG - self.0.len() as u64 {
            return Err(io::Error::other("gateway configuration exceeds 8 MiB"));
        }
        self.0.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Gateway {
    pub(crate) fn config_volume(plan: &GatewayPlan) -> String {
        format!("{}-config", plan.key)
    }

    pub(crate) fn socket_volume(agent: &Plan) -> String {
        Self::socket_volume_name(&agent.key)
    }

    pub(crate) fn socket_volume_name(agent_key: &str) -> String {
        format!("{agent_key}-egress")
    }

    fn online(agents: &[Plan]) -> impl Iterator<Item = &Plan> {
        agents.iter().filter(|agent| !agent.egress.is_empty())
    }

    pub fn agent_mount(runtime: &Runtime, agent: &Plan) -> String {
        runtime.volume_mount(&Self::socket_volume(agent), AGENT_SOCKET_DIR, true)
    }

    pub fn prepare_config(dns: DnsLimits, agents: &[Plan]) -> Result<GatewayConfigBytes> {
        let mut target_sets = Vec::new();
        let mut indexes = BTreeMap::new();
        let endpoints: BTreeMap<_, _> = Self::online(agents)
            .map(|agent| {
                let key = std::sync::Arc::as_ptr(&agent.egress);
                let index = *indexes.entry(key).or_insert_with(|| {
                    let index = target_sets.len();
                    target_sets.push(agent.egress.as_ref());
                    index
                });
                (
                    agent.agent.clone(),
                    Endpoint {
                        socket: PathBuf::from(format!("/run/saac-proxy/{}/http.sock", agent.agent)),
                        allow: Default::default(),
                        target_set: Some(index),
                        allow_plain_http: agent.allow_plain_http,
                    },
                )
            })
            .collect();
        #[derive(serde::Serialize)]
        struct Policy<'a> {
            dns: DnsLimits,
            endpoints: BTreeMap<String, Endpoint>,
            target_sets: Vec<&'a BTreeSet<saac::egress_policy::Target>>,
        }
        let mut bytes = GatewayConfigBytes(Vec::new());
        serde_json::to_writer(
            &mut bytes,
            &Policy {
                dns,
                endpoints,
                target_sets,
            },
        )?;
        ensure!(
            bytes.0.pop() == Some(b'}'),
            "invalid gateway policy encoding"
        );
        bytes.write_all(b",\"blocked_addresses\":")?;
        ensure!(
            bytes.0.len() as u64 + 3 <= MAX_GATEWAY_CONFIG,
            "gateway configuration exceeds 8 MiB"
        );
        Ok(bytes)
    }

    pub fn start(
        runtime: &Runtime,
        plan: &GatewayPlan,
        agents: &[Plan],
        image: &str,
        session: &crate::inventory::Session,
        staging: &Path,
        config_bytes: &[u8],
    ) -> Result<()> {
        ensure!(
            !runtime.exists("container", &plan.key, &plan.key)?,
            "egress gateway already exists; run down first"
        );
        let config_volume = Self::config_volume(plan);
        let volumes: Vec<_> = std::iter::once(config_volume.clone())
            .chain(Self::online(agents).map(Self::socket_volume))
            .collect();
        for volume in &volumes {
            ensure!(
                !runtime.exists("volume", volume, &plan.key)?,
                "egress volumes already exist; run down first"
            );
        }
        let staged = tempfile::tempdir_in(staging)?.keep();
        ensure!(
            config_bytes.len() as u64 <= MAX_GATEWAY_CONFIG,
            "gateway configuration exceeds 8 MiB"
        );
        fs::write(staged.join("config.json"), config_bytes)?;

        let label = format!("{LABEL}={}", plan.key);
        let mut created = Vec::new();
        let result = (|| {
            for volume in &volumes {
                created.push(volume);
                runtime.output(&["volume", "create", "--label", &label, volume])?;
            }
            let config_rw = runtime.volume_mount(&config_volume, "/gateway", false);
            let config_ro = runtime.volume_mount(&config_volume, "/gateway", true);
            let seed = runtime.staging_mount(staged.as_path());
            let mounts: Vec<_> = Self::online(agents)
                .map(|agent| {
                    runtime.volume_mount(
                        &Self::socket_volume(agent),
                        &format!("/run/saac-proxy/{}", agent.agent),
                        false,
                    )
                })
                .collect();
            let setup = Runtime::setup_name(session);
            let setup_owner = format!("{LABEL}={}", session.id);
            let mut args = runtime.create_helper();
            args[0] = "run";
            args.extend([
                "--rm",
                "--name",
                &setup,
                "--label",
                &setup_owner,
                "--user",
                "0:0",
                "--cap-add=CHOWN",
                "--mount",
                &config_rw,
                "--mount",
                &seed,
            ]);
            for mount in &mounts {
                args.extend(["--mount", mount]);
            }
            args.extend([
                "--entrypoint", "/bin/sh", image, "-ec",
                "install -m 0444 /seed/config.json /gateway/config.json; for directory in /run/saac-proxy/*; do chmod 0750 \"$directory\"; chown 1000:1000 \"$directory\"; done",
            ]);
            args.push("saac-gateway-setup");
            runtime.output(&args)?;
            fs::remove_dir_all(&staged)?;

            let flags = resource_flags(plan.resources);
            let mut args = runtime.create_in_network("--network=bridge");
            args.extend(flags.iter().map(String::as_str));
            runtime.log_options(&mut args);
            args.extend([
                "--name",
                &plan.key,
                "--label",
                &label,
                "--user",
                "1000:1000",
                crate::runtime::SERVICE_PIDS_FLAG,
                "--mount",
                &config_ro,
            ]);
            for mount in &mounts {
                args.extend(["--mount", mount]);
            }
            args.extend([
                "--entrypoint",
                "/usr/local/bin/saac-egress",
                image,
                "gateway",
                GATEWAY_CONFIG,
            ]);
            runtime.output(&args)?;
            runtime.output(&["start", &plan.key])?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let sockets: Vec<_> = Self::online(agents)
                .map(|agent| format!("/run/saac-proxy/{}/http.sock", agent.agent))
                .collect();
            while Instant::now() < deadline {
                if runtime.output_until(
                    &[
                        "container",
                        "inspect",
                        "--format",
                        "{{.State.Running}}",
                        &plan.key,
                    ],
                    deadline,
                )? != "true"
                {
                    break;
                }
                let mut check = vec![
                    "exec",
                    &plan.key,
                    "/bin/sh",
                    "-ec",
                    "for socket do test -S \"$socket\"; done",
                    "check",
                ];
                check.extend(sockets.iter().map(String::as_str));
                if runtime.output_until(&check, deadline).is_ok() {
                    println!("Gateway started: {}", plan.key);
                    return Ok(());
                }
                thread::sleep(
                    Duration::from_millis(100)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            let logs = runtime
                .output_until(
                    &["logs", &plan.key],
                    Instant::now() + Duration::from_secs(1),
                )
                .unwrap_or_default();
            bail!("egress gateway did not become ready: {logs}");
        })();
        if result.is_err() {
            if let Err(error) = runtime.cleanup_setup(session) {
                eprintln!("cleanup: {error:#}");
            }
            if let Err(error) = runtime.remove("container", &plan.key, &plan.key) {
                eprintln!("cleanup: {error:#}");
            }
            for volume in created {
                if let Err(error) = runtime.remove("volume", volume, &plan.key) {
                    eprintln!("cleanup: {error:#}");
                }
            }
        }
        result
    }

    pub fn wait_for_forwarder(runtime: &Runtime, agent: &Plan, container: &str) -> Result<()> {
        Self::wait_for_forwarder_until(
            runtime,
            agent,
            container,
            Instant::now() + Duration::from_secs(5),
        )
    }

    pub fn wait_for_forwarder_until(
        runtime: &Runtime,
        agent: &Plan,
        container: &str,
        deadline: Instant,
    ) -> Result<()> {
        while Instant::now() < deadline {
            if runtime
                .output_until(
                    &["exec", container, "/usr/local/bin/saac-egress", "probe"],
                    deadline,
                )
                .is_ok()
            {
                return Ok(());
            }
            thread::sleep(
                Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        let logs = runtime
            .output_until(
                &["logs", container],
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap_or_default();
        bail!(
            "egress forwarder for {} did not become ready: {logs}",
            agent.agent
        )
    }

    pub fn stop(runtime: &Runtime, plan: &GatewayPlan, agents: &[Plan]) -> Result<()> {
        runtime.remove("container", &plan.key, &plan.key)?;
        runtime.remove("volume", &Self::config_volume(plan), &plan.key)?;
        for agent in Self::online(agents) {
            runtime.remove("volume", &Self::socket_volume(agent), &plan.key)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_config_writer_rejects_bytes_past_limit() -> io::Result<()> {
        let payload = vec![0; MAX_GATEWAY_CONFIG as usize];
        let mut bytes = GatewayConfigBytes(Vec::new());
        bytes.write_all(&payload)?;
        let error = bytes.write_all(b"x").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("gateway configuration exceeds 8 MiB")
        );
        assert_eq!(bytes.0.len(), payload.len());
        Ok(())
    }
}
