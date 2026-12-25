# vpnproxy Engineering & Architecture Guide

`vpnproxy` is an unprivileged local micro-SD-WAN and unified VPN-to-proxy orchestrator wrapping WireGuard, NetBird, OpenVPN, and Fortinet (`openfortivpn`) behind a single local control plane without mutating host routing tables.

## Architecture Boundaries

The system is strictly decoupled into three layers across four workspace crates (plus the Tauri v2 desktop client in `apps/gui`):

1. **`crates/vpnproxy-core`** — Pure domain contracts, `config.toml` parser & validator, `SecretValue`, `LogRedactor`, `TunnelAdapter` trait, `MockAdapter`, `PolicyEngine`, SQLite `StateStore`, and IPC JSON-RPC protocol types.
   - MUST NOT spawn external VPN binaries or perform network I/O.
   - MUST remain 100% testable offline and rootless.
2. **`crates/vpnproxy-adapters`** — Concrete `TunnelAdapter` backends (`wireproxy`, and in later slices containerized `openvpn`/`openfortivpn` and `netbird` netstack) plus Linux process supervision helpers (`setpgid`, `PR_SET_PDEATHSIG`, `/proc/<pid>/stat` start ticks, ephemeral `0600` runtime files).
3. **`crates/vpnproxy-daemon`** — 100% unprivileged control-plane daemon owning the `0600` Unix domain socket IPC server, tunnel supervisor, healthcheck loop, startup orphan reaper, and ephemeral-rule TTL sweeper.
4. **`crates/vpnproxy-cli`** — Single `vpnproxy` binary (`init`, `doctor`, `validate`, `daemon`, `status`, `up`, `down`, `restart`, `env`, `logs`, `exec`/`run`, and later `nc`, `mcp serve`, `tui`).
5. **`apps/gui`** — Tauri v2 desktop & system-tray thin client sharing `vpnproxy-core` IPC types over the `0600` Unix socket. Excluded from root Cargo workspace so headless `cargo test --workspace` never triggers WebKit builds; verify with `make gui-check`.

## Contract-First Rules

- Do not break `config.toml` (`schema_version = 1`), `TunnelAdapter`, IPC JSON-RPC schemas, or SQLite table schemas (`tunnel_sessions`, `ephemeral_rules`, `audit_log`) without updating unit tests in the same commit.
- Accept `fortinet` as a config alias for `openfortivpn` while keeping `openfortivpn` canonical on serialization.

## Non-Negotiable Security Invariants

1. **Strict Localhost Binding**: Refuse to accept or bind any proxy, PAC server, or HTTP control API outside `security.allowed_bind_cidrs` (default `127.0.0.1/32`, `::1/128`). Protect any localhost HTTP control API with a per-boot CSPRNG Bearer token.
2. **Least Privilege**: Daemon, CLI, TUI, MCP server, and Tauri GUI MUST run unprivileged. Confine `CAP_NET_ADMIN` and `/dev/net/tun` strictly to minimal rootless containers (prefer rootless Podman, fallback to Docker). Unix domain sockets MUST be `0600`.
3. **Zero Secret Leakage**:
   - NEVER pass passwords, OTPs, cookies, or private keys via CLI flags/argv.
   - Pass secrets exclusively via stdin pipes or `0600` tmpfs/`memfd` files unlinked immediately after read.
   - Store passwords only as secret references (`keyring://`, `pass://`, `env://`) in `config.toml`; reject inline plaintext values.
   - Wrap runtime secrets in `SecretValue` (`ZeroizeOnDrop`, redacted `Debug`/`Display`) and scrub all adapter stdout/stderr through `LogRedactor` before storing in memory, writing to disk, or returning over IPC/MCP.
4. **DNS Leak Prevention**: All proxy helper commands (`exec`, `run`, `env`, `nc`) MUST emit `socks5h://` (remote DNS resolution), never `socks5://`.
5. **Orphan Cleanup ("Ghost VPNs")**: Spawn child processes with `setpgid(0, 0)` and `PR_SET_PDEATHSIG(SIGTERM)` on Linux, tag containers with `vpnproxy.managed=true`, persist PIDs/start-ticks in SQLite `tunnel_sessions`, and reap verified orphans on daemon startup.
6. **Protocol Quirks**:
   - **NetBird netstack**: Always use `RestartPolicy::FullProcessRestart` (kill and respawn child process on recovery; never in-process down/up). Bind SOCKS5 strictly to `127.0.0.1`.
   - **FortiVPN (`openfortivpn`)**: Support interactive OTP/TOTP/SAML auth callbacks before transitioning a tunnel to `Healthy`.
7. **MCP Prompt-Injection Defenses**:
   - Never expose raw `.conf` files, private keys, or credentials via MCP.
   - Never allow agents to register arbitrary proxy hosts; only allow routing to pre-configured `profile_id`s.
   - Cap all agent-created ephemeral routing rules to `1..=60` minutes (`EphemeralTtl`).
   - Enforce `PolicyEngine` (`allow_auto_connect` vs `require_approval_for`) and log every decision to `audit_log`.

## UX, Copy & Commit Standards

- **Plain-language copy**: Use concise B2 English, 2–4 word action-object labels (`Connect tunnel`, `Copy proxy command`), state what changed, and give the smallest concrete fix on errors.
- **Frontend discipline**: Start directly inside the task (tunnels, endpoints, routes), pair controls with live state, avoid decorative clutter, neon/purple glow, or invented badges, and verify locally rendered views visually.
- **Git hygiene**: Make small, atomic Conventional Commits where every commit compiles and passes tests. Never include AI attribution or tool credits in commit messages, code comments, or documentation.

## Testing Rules

- `make fmt-check && make lint && make test` MUST pass offline and rootless using `MockAdapter` and temporary/in-memory SQLite.
- Gate live VPN, container, or network tests with `#[ignore]` so they run only via `make test-integration` and never alter host networking during normal test runs.
