# SAAC

**Compose agents, not prompts.**

SAAC runs AI agents in isolated containers using a declarative YAML composition. It manages agent workspaces, explicit shares, network policy, and optional communication through mynofy. The engine makes no LLM calls.

## Get started

Install Rust and either Docker or Podman. On Linux, use a rootless backend. On macOS, start Docker Desktop or a rootless Podman Machine and keep your project inside a directory shared with the backend VM.

Build the CLI and run the offline example with Podman:

```sh
cargo build --locked --release
podman pull docker.io/library/busybox:1.37.0
target/release/saac --backend podman -f examples/offline/saac.yaml validate
target/release/saac --backend podman -f examples/offline/saac.yaml up
target/release/saac --backend podman -f examples/offline/saac.yaml attach reviewer
target/release/saac --backend podman -f examples/offline/saac.yaml down
```

For Docker, pull the same image with `docker pull` and use `--backend docker`. Detach from the reviewer with Ctrl-P followed by Ctrl-Q.

The [collaboration example](examples/collaboration/saac.yaml) gives two containers separate workspaces and a shared artifact directory. Run `target/release/saac --help` for the CLI reference.

## Run Codex

Build the gateway and Codex images from the repository root. On Linux, install `iproute2` for the gateway's host network checks.

```sh
podman build -t localhost/saac-egress:0.1.18 -f images/egress/Containerfile .
podman build --target codex -t localhost/saac-codex:0.172.0-r19 -f images/egress/Containerfile .
target/release/saac --backend podman -f examples/codex/chatgpt.yaml up
target/release/saac --backend podman -f examples/codex/chatgpt.yaml attach developer
```

Use the [device-code composition](examples/codex/chatgpt.yaml) with device-code sign-in enabled in your ChatGPT account. Follow the login prompt after attaching. Run `down` with the same backend and composition file when finished.

See [LICENSE](LICENSE) for the distribution terms.
