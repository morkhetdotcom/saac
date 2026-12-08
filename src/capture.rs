use crate::{
    config::Plan,
    gateway::{AGENT_SOCKET, Gateway},
    runtime::{LABEL, Runtime},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    env, fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub const IMAGE: &str = "localhost/saac-capture:0.1.11";

pub struct Capture {
    session: tempfile::TempDir,
    image: String,
}

#[derive(Clone, Copy)]
pub struct CaptureRun<'a> {
    pub path: &'a Path,
    pub session: &'a str,
    pub generation: &'a str,
}

impl Capture {
    pub fn validate_root(root: Option<&Path>, sources: &[&Path]) -> Result<PathBuf> {
        let root = match root {
            Some(root) => root.to_path_buf(),
            None => default_root()?,
        };
        Self::mount_path(&root)?;
        let absolute = std::path::absolute(&root)?;
        let mut suffix = Vec::new();
        let mut ancestor = absolute.as_path();
        let mut resolved = loop {
            match ancestor.canonicalize() {
                Ok(path) => break path,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    suffix.push(ancestor.file_name().context("invalid capture path")?);
                    ancestor = ancestor.parent().context("missing capture ancestor")?;
                }
                Err(error) => return Err(error.into()),
            }
        };
        for name in suffix.into_iter().rev() {
            resolved.push(name);
        }
        let check = |candidate: &Path| -> Result<()> {
            for source in sources {
                ensure!(
                    !candidate.starts_with(source) && !source.starts_with(candidate),
                    "capture output overlaps staging source {}",
                    source.display()
                );
            }
            Ok(())
        };
        check(&resolved)?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .with_context(|| format!("creating capture directory {}", root.display()))?;
        let root = root.canonicalize()?;
        check(&root)?;
        ensure!(
            fs::metadata(&root)?.permissions().mode() & 0o022 == 0,
            "capture directory cannot be group- or world-writable: {}",
            root.display()
        );
        Self::mount_path(&root)?;
        Ok(root)
    }

    fn mount_path(path: &Path) -> Result<&str> {
        let path = path.to_str().context("capture path must be UTF-8")?;
        ensure!(
            !path.contains([',', '"', '\n', '\r']),
            "unsupported character in capture path"
        );
        Ok(path)
    }

    pub fn prepare(image: &str, root: &Path) -> Result<Self> {
        let session = tempfile::Builder::new().prefix("run-").tempdir_in(root)?;
        Ok(Self {
            session,
            image: image.to_owned(),
        })
    }

    pub fn record(&mut self, session: &str, generation: &str) -> Result<()> {
        let directory = self.session.path();
        let manifest = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(
            manifest.as_file(),
            &serde_json::json!({
                "session": session, "generation": generation, "agents": {},
            }),
        )?;
        manifest.as_file().sync_all()?;
        manifest.persist_noclobber(directory.join("capture.json"))?;
        fs::File::open(directory)?.sync_all()?;
        fs::File::open(directory.parent().context("missing capture root")?)?.sync_all()?;
        self.session.disable_cleanup(true);
        Ok(())
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.session.path().join("capture.json")
    }

    fn write_agent_state(
        run: CaptureRun<'_>,
        agent: &str,
        state: &str,
        error: Option<&anyhow::Error>,
    ) -> Result<()> {
        use std::{io::Read, os::unix::fs::OpenOptionsExt};

        const LIMIT: u64 = 128 * 1024;
        let path = run.path;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.permissions().mode() & 0o077 == 0
                && metadata.len() <= LIMIT,
            "invalid private capture manifest"
        );
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= LIMIT,
            "capture manifest exceeds 128 KiB"
        );
        let mut manifest: serde_json::Value = serde_json::from_slice(&bytes)?;
        ensure!(
            manifest["session"].as_str() == Some(run.session)
                && manifest["generation"].as_str() == Some(run.generation),
            "capture manifest belongs to a different session or generation"
        );
        if matches!(
            manifest["agents"][agent]["state"].as_str(),
            Some("complete" | "failed")
        ) {
            fs::File::open(path.parent().context("missing capture manifest parent")?)?
                .sync_all()?;
            return Ok(());
        }
        let state = if state == "complete" && manifest["agents"][agent]["state"] != "recording" {
            "unknown"
        } else {
            state
        };
        let mut entry = serde_json::json!({"state": state});
        if let Some(error) = error {
            entry["error"] = error
                .to_string()
                .chars()
                .take(240)
                .collect::<String>()
                .into();
        }
        let root = manifest
            .as_object_mut()
            .context("invalid capture manifest")?;
        let agents = root
            .entry("agents")
            .or_insert_with(|| serde_json::json!({}))
            .as_object_mut()
            .context("invalid capture agents")?;
        agents.insert(agent.to_owned(), entry);
        let parent = path.parent().context("missing capture manifest parent")?;
        let staged = tempfile::NamedTempFile::new_in(parent)?;
        let encoded = serde_json::to_vec(&manifest)?;
        ensure!(
            encoded.len() as u64 <= LIMIT,
            "updated capture manifest exceeds 128 KiB"
        );
        use std::io::Write;
        staged.as_file().write_all(&encoded)?;
        staged.as_file().sync_all()?;
        staged.persist(path)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    }

    pub fn container_name(agent: &Plan) -> String {
        format!("{}-capture", agent.key)
    }

    pub fn start(
        &self,
        runtime: &Runtime,
        agent: &Plan,
        session: &str,
        generation: &str,
    ) -> Result<()> {
        let image = self.image.clone();
        let name = Self::container_name(agent);
        let label = format!("{LABEL}={}", agent.key);
        let dir = self.session.path().join(&agent.agent);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let path = Self::mount_path(&dir)?;
        let mut mount = format!("type=bind,source={path},target=/capture");
        if runtime.relabel_host_mounts() {
            mount.push_str(",relabel=private");
        }

        let network = format!("--network=container:{}", agent.key);
        let mut args = runtime.create_helper_in_network(&network);
        runtime.log_options(&mut args);
        let proxy_mount = (!agent.egress.is_empty()).then(|| Gateway::agent_mount(runtime, agent));
        args.extend([
            "--name",
            &name,
            "--label",
            &label,
            "--user",
            "0:1000",
            "--cap-add=NET_RAW",
            "--mount",
            &mount,
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=1m",
        ]);
        if let Some(mount) = &proxy_mount {
            args.extend(["--mount", mount]);
        }
        args.extend([
            "--entrypoint",
            "/bin/bash",
            &image,
            "-c",
            CAPTURE_SCRIPT,
            "saac-capture",
        ]);
        if proxy_mount.is_some() {
            args.push(AGENT_SOCKET);
        }
        let manifest = self.manifest_path();
        let run = CaptureRun {
            path: &manifest,
            session,
            generation,
        };
        Self::write_agent_state(run, &agent.agent, "unknown", None)?;
        runtime.output(&args)?;
        runtime.output(&["start", &name])?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let logs = runtime.output_until(&["logs", &name], deadline)?;
            if runtime.output_until(
                &[
                    "container",
                    "inspect",
                    "--format",
                    "{{.State.Running}}",
                    &name,
                ],
                deadline,
            )? == "true"
            {
                if logs.contains("listening on lo,") {
                    if proxy_mount.is_some() {
                        Gateway::wait_for_forwarder_until(runtime, agent, &name, deadline)?;
                    }
                    Self::write_agent_state(run, &agent.agent, "recording", None)?;
                    return Ok(());
                }
                if Instant::now() < deadline {
                    thread::sleep(
                        Duration::from_millis(100)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                    continue;
                }
            }
            bail!("capture for {} failed to start: {logs}", agent.agent);
        }
    }

    pub fn keep(self) {
        println!("Captures: {}", self.session.keep().display());
    }

    pub fn stop(runtime: &Runtime, agent: &Plan, manifest: Option<CaptureRun<'_>>) -> Result<()> {
        Self::stop_named(
            runtime,
            &Self::container_name(agent),
            &agent.key,
            manifest.map(|path| (path, agent.agent.as_str())),
            false,
        )
    }

    pub fn stop_named(
        runtime: &Runtime,
        name: &str,
        owner: &str,
        metadata: Option<(CaptureRun<'_>, &str)>,
        confirm_incomplete_start: bool,
    ) -> Result<()> {
        if !runtime.exists("container", name, owner)? {
            if let Some((run, agent)) = metadata {
                if confirm_incomplete_start
                    && fs::symlink_metadata(run.path)
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                {
                    eprintln!(
                        "capture manifest missing after interrupted start for {agent}; completion is unknown"
                    );
                    return Ok(());
                }
                let reason = anyhow::anyhow!(
                    "capture sidecar is missing and its exit could not be verified"
                );
                Self::write_agent_state(run, agent, "unknown", Some(&reason))?;
            }
            return Ok(());
        }
        let flush = (|| -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(3);
            let running = || {
                runtime
                    .output_until(
                        &[
                            "container",
                            "inspect",
                            "--format",
                            "{{.State.Running}}",
                            name,
                        ],
                        deadline,
                    )
                    .map(|state| state == "true")
            };
            if running()? {
                runtime.output_until(&["kill", "--signal=INT", name], deadline)?;
                while running()? {
                    thread::sleep(
                        Duration::from_millis(50)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
            }
            let status = runtime.output_until(
                &[
                    "container",
                    "inspect",
                    "--format",
                    "{{.State.ExitCode}}",
                    name,
                ],
                deadline,
            )?;
            ensure!(status == "0", "tcpdump exited with status {status}");
            Ok(())
        })();
        let recorded = metadata
            .map(|(run, agent)| {
                let state = if flush.is_ok() { "complete" } else { "failed" };
                Self::write_agent_state(run, agent, state, flush.as_ref().err())
                    .with_context(|| format!("recording capture completion for {agent}"))
            })
            .transpose();
        recorded?;
        runtime.remove("container", name, owner)?;
        flush
    }
}

// Keep the proxy socket in trusted infrastructure. Exiting the capture also ends forwarding.
const CAPTURE_SCRIPT: &str = r#"
umask 077
tcpdump --immediate-mode -i lo -p -n -s 0 -U -C 8 -W 4 -w /capture/traffic.pcap >/tmp/capture-status 2>&1 &
capture=$!
forwarder=
stop_forwarder() {
    if [[ -n $forwarder ]]; then
        kill -TERM "$forwarder" 2>/dev/null || :
        wait "$forwarder" 2>/dev/null || :
    fi
}
stop() {
    trap - TERM INT
    stop_forwarder
    kill -INT "$capture" 2>/dev/null || :
    wait "$capture"
    status=$?
    cat /tmp/capture-status
    exit "$status"
}
trap stop TERM INT
for ((attempt = 0; attempt < 100; attempt++)); do
    if grep -q 'listening on lo,' /tmp/capture-status; then break; fi
    kill -0 "$capture" 2>/dev/null || break
    sleep 0.025
done
cat /tmp/capture-status
grep -q 'listening on lo,' /tmp/capture-status || { kill -INT "$capture" 2>/dev/null || :; wait "$capture"; exit 1; }
if [[ $# -gt 0 ]]; then
    /usr/local/bin/saac-egress forward "$1" &
    forwarder=$!
fi
wait -n
stop_forwarder
kill -INT "$capture" 2>/dev/null || :
wait "$capture" 2>/dev/null || :
cat /tmp/capture-status
exit 1
"#;

fn default_root() -> Result<PathBuf> {
    if let Some(state) = env::var_os("XDG_STATE_HOME").filter(|path| Path::new(path).is_absolute())
    {
        return Ok(PathBuf::from(state).join("saac/captures"));
    }
    let home = env::var_os("HOME").context("set HOME or pass --capture-dir")?;
    Ok(PathBuf::from(home).join(".local/state/saac/captures"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_manifest_survives_dropping_the_start_context() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut capture = Capture {
            session: tempfile::tempdir_in(root.path())?,
            image: "test".into(),
        };
        let manifest = capture.session.path().join("capture.json");
        capture.record("session-test", "generation-test")?;
        drop(capture);
        let saved: serde_json::Value = serde_json::from_reader(fs::File::open(&manifest)?)?;
        assert_eq!(saved["session"], "session-test");
        assert_eq!(saved["generation"], "generation-test");
        assert_eq!(fs::metadata(manifest)?.permissions().mode() & 0o777, 0o600);
        Ok(())
    }

    #[test]
    fn oversized_capture_update_keeps_previous_manifest() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let run = CaptureRun {
            path: file.path(),
            session: "session",
            generation: "generation",
        };
        let mut manifest = serde_json::json!({
            "session": run.session,
            "generation": run.generation,
            "agents": {},
            "padding": "",
        });
        let overhead = serde_json::to_vec(&manifest)?.len();
        manifest["padding"] = "a".repeat(128 * 1024 - overhead).into();
        let original = serde_json::to_vec(&manifest)?;
        fs::write(run.path, &original)?;
        let error = Capture::write_agent_state(run, "developer", "recording", None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("updated capture manifest exceeds")
        );
        assert_eq!(fs::read(run.path)?, original);
        Ok(())
    }
}
