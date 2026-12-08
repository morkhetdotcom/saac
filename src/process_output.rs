use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    io::Read,
    os::unix::process::CommandExt,
    process::{Command, Stdio},
};

pub fn read_command_output_filtered(
    command: &mut Command,
    limit: std::time::Duration,
    max_stdout: Option<u64>,
    max_stderr: Option<u64>,
    names: Option<BTreeSet<String>>,
) -> Result<std::process::Output> {
    use std::io::BufRead;
    use std::{
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };
    fn drain(
        mut pipe: impl Read + Send + 'static,
        maximum: Option<u64>,
        stream: &'static str,
        names: Option<BTreeSet<String>>,
    ) -> mpsc::Receiver<Result<Vec<u8>>> {
        let (send, receive) = mpsc::channel();
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = (|| {
                if let Some(mut names) = names {
                    let maximum = maximum.context("missing runtime listing limit")?;
                    let mut reader = std::io::BufReader::new(pipe.take(maximum + 1));
                    let mut consumed = 0;
                    let mut line = Vec::new();
                    while reader.read_until(b'\n', &mut line)? != 0 {
                        consumed += line.len() as u64;
                        ensure!(
                            consumed <= maximum,
                            "runtime {stream} exceeds {maximum} bytes"
                        );
                        let name = std::str::from_utf8(&line)?.trim_end_matches(['\r', '\n']);
                        if names.remove(name) {
                            bytes.extend_from_slice(name.as_bytes());
                            bytes.push(b'\n');
                        }
                        line.clear();
                    }
                } else if let Some(maximum) = maximum {
                    pipe.take(maximum + 1).read_to_end(&mut bytes)?;
                    ensure!(
                        bytes.len() as u64 <= maximum,
                        "inspection {stream} exceeds {maximum} bytes"
                    );
                } else {
                    pipe.read_to_end(&mut bytes)?;
                }
                Ok(bytes)
            })();
            let _ = send.send(result);
        });
        receive
    }
    let deadline = Instant::now() + limit;
    let mut child = command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = drain(
        child.stdout.take().context("missing runtime stdout")?,
        max_stdout,
        "stdout",
        names,
    );
    let stderr = drain(
        child.stderr.take().context("missing runtime stderr")?,
        max_stderr,
        "stderr",
        None,
    );
    let group = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw);
    let kill_group = || {
        if let Some(group) = group {
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
    };
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            kill_group();
            let _ = child.kill();
            thread::spawn(move || {
                let _ = child.wait();
            });
            anyhow::bail!("runtime control command exceeded its deadline");
        }
        thread::sleep(Duration::from_millis(2));
    };
    let receive = |stream: mpsc::Receiver<Result<Vec<u8>>>| -> Result<Vec<u8>> {
        stream
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|error| {
                if error == mpsc::RecvTimeoutError::Timeout {
                    kill_group();
                }
                anyhow::Error::new(error).context("runtime command output exceeded its deadline")
            })?
    };
    Ok(std::process::Output {
        status,
        stdout: receive(stdout)?,
        stderr: receive(stderr)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_deadline_stops_descendants_after_direct_child_exits() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let late = directory.path().join("late");
        let spawned = directory.path().join("spawned");
        let error = read_command_output_filtered(
            Command::new("/bin/sh")
                .args([
                    "-c",
                    "(touch \"$1\"; sleep .6; touch \"$2\") & exit 0",
                    "probe",
                ])
                .arg(&spawned)
                .arg(&late),
            std::time::Duration::from_millis(200),
            Some(4096),
            Some(4096),
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("output exceeded its deadline"));
        assert!(spawned.is_file());
        std::thread::sleep(std::time::Duration::from_millis(700));
        assert!(!late.exists());
        Ok(())
    }
}
