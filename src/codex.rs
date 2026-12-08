use crate::{config::Plan, runtime::Runtime};
use anyhow::{Result, bail};
use std::{
    thread,
    time::{Duration, Instant},
};

pub const IMAGE: &str = "localhost/saac-codex:0.172.0-r19";
pub const TEAM_IMAGE: &str = "localhost/saac-codex-team:0.172.0-r21";
pub const START: &str = "/usr/local/bin/saac-start-codex";

pub fn wait_ready(runtime: &Runtime, agent: &Plan) -> Result<()> {
    let readiness = wait_for_file(runtime, agent, "/tmp/saac-codex-ready");
    if readiness.is_err()
        && let Ok(output) = saac::process_output::read_command_output_filtered(
            runtime.command().args(["logs", &agent.key]),
            Duration::from_secs(2),
            Some(8192),
            Some(8192),
            None,
        )
        && output.status.success()
        && [&output.stdout, &output.stderr].iter().any(|stream| {
            String::from_utf8_lossy(stream)
                .lines()
                .any(|line| line.starts_with("SAAC cannot enable registry skills:"))
        })
    {
        bail!(
            "Codex initialization failed for {}: registry skills need an unused $HOME/.agents/skills path or the existing SAAC registry link; use another home or move your local skills",
            agent.agent
        );
    }
    readiness
}

fn wait_for_file(runtime: &Runtime, agent: &Plan, path: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if runtime
            .output_until(&["exec", &agent.key, "test", "-f", path], deadline)
            .is_ok()
        {
            return Ok(());
        }
        if runtime.output_until(
            &[
                "container",
                "inspect",
                "--format",
                "{{.State.Running}}",
                &agent.key,
            ],
            deadline,
        )? != "true"
        {
            break;
        }
        thread::sleep(
            Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    bail!(
        "Codex initialization failed for {}; inspect the container diagnostics",
        agent.agent
    )
}
