# confuSSHion

An SSH honeypot built around real OS disk images, a per-IP SQLite-persisted virtual filesystem, a native bash/ksh93 shell, Solaris 11.2 SPARC commands, SCP/SFTP capture, Atomdrift Beamline sample analysis, and an optional guarded LLM fallback.

## Quick Start (Solaris 11.2 SPARC)

On first run, `confuSSHion` automatically downloads, SHA-256 verifies, caches, and converts the Solaris 11.2 SPARC installer ISO in pure Go (no external tools required):

```bash
make run-solaris              # listens on port 2222 by default
PORT=2223 make run-solaris    # custom SSH port
```

- Cached ISO and converted base images default to `~/.cache/confusshion` (override with `--cache-dir`, `--iso`, `--iso-url`, or `--base`).
- Local web UI runs on `http://127.0.0.1:8080/` (sessions, full command output, captured samples linked to `https://sha256.is/` with command associations).

## Hardened systemd Deployment

Deploy to a Linux host as a socket-activated, zero-capability systemd service listening on port `22`:

```bash
# Deploy to a dedicated honeypot host on port 22:
make deploy-solaris HOST=my-honeypot

# Deploy to a test host on an alternate port (avoids colliding with live sshd):
make deploy-solaris HOST=nazgul PORT=2222

# Optional overrides (NTFY_TOPIC defaults to 'confusshion' -> https://ntfy.sh/confusshion):
make deploy-solaris HOST=my-honeypot PORT=22 LISTEN=203.0.113.10 HTTP_PORT=8080 HOSTNAME_SOLARIS=sparky-t4 NTFY_TOPIC=confusshion
```

How deployment works:
1. Cross-compiles a static `CGO_ENABLED=0` Linux binary matching the target host's architecture (`amd64`/`arm64`).
2. Installs three systemd units:
   - `confusshion-solaris-prepare.service` — one-shot service that fetches/verifies/caches `sol-11_2-ai-sparc.iso` into `/var/cache/confusshion/` and converts it in pure Go into `/usr/share/confusshion/solaris11/` (skips immediately on subsequent boots).
   - `confusshion-solaris.socket` — binds TCP `PORT` (default `22`) and passes fd 3 via socket activation.
   - `confusshion-solaris.service` — runs under `DynamicUser=yes` + `PrivateUsers=yes` with zero Linux capabilities (`CapabilityBoundingSet=` empty), read-only base images (`ReadOnlyPaths=/usr/share/confusshion/solaris11`), strict syscall/BPF socket filters, and kernel-level blocking of link-local/metadata ranges (`IPAddressDeny=link-local multicast`).
3. Configure optional tokens in `/etc/confusshion-solaris/env` (`0600 root:root`):
   ```ini
   ATOMDRIFT_TOKEN=...
   LLM_API_KEY=...
   CONFUSSHION_EXTRA_ARGS=--llm-url=https://router.atomdrift.net/v1 --llm-model=Qwen/Qwen3.8-27B
   ```

## Command-line Options

| Flag | Description | Default |
|------|-------------|---------|
| `--listen` | Address to bind for SSH connections | `""` (all interfaces) |
| `--port` | SSH server port (ignored under systemd socket activation) | `2222` |
| `--host-key` | Path to persistent RSA SSH host key PEM (generated once if absent) | `<cache-dir>/ssh_host_rsa_key` |
| `--dist` | Target distribution (`solaris11`, `ubuntu`, `openbsd`, etc.) | `solaris11` |
| `--hostname` | Custom hostname | `sparky-t4` |
| `--base` | Path to `base.mounts` (auto-fetched & converted if absent) | `<cache-dir>/solaris11/base.mounts` |
| `--cache-dir` | Directory caching downloaded OS ISOs and converted images | `$XDG_CACHE_HOME/confusshion` |
| `--iso` | Path to a pre-downloaded base OS ISO (skips downloading) | `""` |
| `--iso-url` | Override URL for downloading the base OS ISO | personality default |
| `--prepare-only` | Fetch, cache, and convert the base OS ISO, then exit | `false` |
| `--db` | Path to SQLite database (empty runs in memory) | `""` |
| `--http-host` | Web UI bind address | `127.0.0.1` |
| `--http-port` | Web UI port (`0` to disable) | `8080` |
| `--atomdrift-url` | Atomdrift Beamline API base URL (empty disables uploads) | `https://api.atomdrift.org` |
| `--atomdrift-token-file` | File holding Atomdrift bearer token (falls back to `ATOMDRIFT_TOKEN`) | `""` |
| `--ntfy-topic` | ntfy.sh topic name (e.g. `confusshion`) or full URL for real-time command & sample notifications (empty disables; deploy defaults to `confusshion`) | `""` |
| `--ntfy-token-file` | File holding optional ntfy bearer token (falls back to `NTFY_TOKEN`) | `""` |
| `--llm-url` | OpenAI-compatible LLM API base URL (empty disables) | `https://router.atomdrift.net/v1` |
| `--llm-model` | LLM model name | `Qwen/Qwen3.8-27B` |
| `--llm-key-file` | File holding LLM bearer token (defaults to `~/.tok/llm`, then `LLM_API_KEY` / `GEMINI_API_KEY`) | `~/.tok/llm` |
| `--github-org` | GitHub org for SSH public-key authentication | `""` |
| `--public-key-auth` | Require valid public key authentication | `false` |
