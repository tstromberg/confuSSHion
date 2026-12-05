# confuSSHion

An SSH honeypot built around real OS disk images, a per-IP SQLite-persisted virtual filesystem, a native bash/ksh93 shell, Solaris 11.2 SPARC commands, SCP/SFTP capture, Atomdrift Beamline sample analysis, and an optional guarded LLM fallback.

## Quick Start (VFS-Backed Personas)

On first run, `confuSSHion` automatically downloads, SHA-256 verifies, caches, and converts the official base OS image in pure Go (no external tools required):

```bash
make run-solaris                 # Oracle Solaris 11.2 SPARC (sparky-t4) on port 2222
make run-debian-riscv            # Debian GNU/Linux 13 trixie riscv64 (rv64-01) on port 2222
make run-haiku                   # Haiku OS R1/beta5 x86_64 (shredder) on port 2222
make run-openbsd-arm64           # OpenBSD 8.0 arm64 (puffy-arm64) on port 2222
make run-freebsd-amd64           # FreeBSD 15.1-RELEASE amd64 (beastie-01) on port 2222
make run-ubuntu-amd64            # Ubuntu 24.04.5 LTS x86_64 + NVIDIA RTX 4090 (ml-node-01) on port 2222
make run-openwrt                 # OpenWrt 24.10.1 mipsel Dropbear + BusyBox (OpenWrt) on port 2222
make run-windows11               # Windows 11 Pro x64 OpenSSH + cmd.exe/PowerShell (WORKSTATION-01) on port 2222
make run-fedora                  # Fedora Linux 42 Server x86_64 (fedora-srv-01) on port 2222
make run-netbsd-vax              # NetBSD 10.1/vax VAXstation 4000/90 (vaxstation-01) on port 2222
make run-aix                     # IBM AIX 7.3 POWER9 LPAR (p9-lpar01) on port 2222
make run-plan9                   # Plan 9 from Bell Labs 9front amd64 rc shell (glenda) on port 2222
make run-openvms                 # VSI OpenVMS V9.2-3 x86_64 DCL shell (VMSNODE) on port 2222
make run-ultrix                  # DEC ULTRIX V4.5 RISC DECstation 5000/240 (ds5000-01) on port 2222
PORT=2223 make run-haiku         # custom SSH port
```

- Cached ISO and converted base images default to `~/.cache/confusshion` (override with `--cache-dir`, `--iso`, `--iso-url`, or `--base`).
- Local web UI runs on `http://127.0.0.1:8080/` (sessions, full command output, captured samples linked to `https://sha256.is/` with command associations).
- The dashboard displays authentication attempts (including rejected passwords and public keys), client versions, negotiated SSH algorithms, and SSH channel requests such as client-sent environment variables, terminal settings and commands. Raw request payloads are retained in hexadecimal. These records may contain plaintext credentials and other secrets; the dashboard has no built-in authentication, so keep it on a trusted interface or protect it with an authenticated proxy. A persistent `--db` stores this data on disk.
- SSH only reveals information the client sends to the server; local SSH configuration, unforwarded environment variables, and private keys are not available. Previously recorded sessions do not have the new request trail or connection links.
- The systemd journal also records connection endpoints, login attempts (including plaintext passwords and public keys), negotiated algorithms and session requests. Inspect it with `journalctl -u confusshion-solaris.service`; restrict access to the journal and any log exports because they contain credentials.

## Hardened systemd Deployment

Deploy to a Linux host as a socket-activated, zero-capability systemd service listening on port `22`:

```bash
# Deploy a sticky random persona (remembers the host's persona in /etc/confusshion/persona):
make deploy HOST=my-honeypot

# Re-roll and switch the host to a different random persona:
make deploy-random HOST=my-honeypot

# Or deploy a specific persona on port 22:
make deploy-solaris HOST=my-honeypot
make deploy-debian-riscv HOST=my-honeypot
make deploy-haiku HOST=my-honeypot
make deploy-openbsd-arm64 HOST=my-honeypot
make deploy-freebsd-amd64 HOST=my-honeypot
make deploy-ubuntu-amd64 HOST=my-honeypot
make deploy-openwrt HOST=my-honeypot
make deploy-windows11 HOST=my-honeypot
make deploy-fedora HOST=my-honeypot
make deploy-netbsd-vax HOST=my-honeypot
make deploy-aix HOST=my-honeypot
make deploy-plan9 HOST=my-honeypot
make deploy-openvms HOST=my-honeypot
make deploy-ultrix HOST=my-honeypot

# Deploy to a test host on an alternate port (avoids colliding with live sshd):
make deploy-solaris HOST=nazgul PORT=2222
make deploy-debian-riscv HOST=nazgul PORT=2222
make deploy-haiku HOST=nazgul PORT=2222
make deploy-openbsd-arm64 HOST=nazgul PORT=2222
make deploy-freebsd-amd64 HOST=nazgul PORT=2222

# Optional overrides (NTFY_TOPIC defaults to 'confusshion' -> https://ntfy.sh/confusshion):
make deploy-solaris HOST=my-honeypot PORT=22 LISTEN=203.0.113.10 HTTP_PORT=8080 HOSTNAME_SOLARIS=sparky-t4 NTFY_TOPIC=confusshion
make deploy-debian-riscv HOST=my-honeypot PORT=22 HOSTNAME_DEBIAN_RISCV=rv64-01 NTFY_TOPIC=confusshion
make deploy-haiku HOST=my-honeypot PORT=22 HOSTNAME_HAIKU=shredder NTFY_TOPIC=confusshion
make deploy-openbsd-arm64 HOST=my-honeypot PORT=22 HOSTNAME_OPENBSD_ARM64=puffy-arm64 NTFY_TOPIC=confusshion
make deploy-freebsd-amd64 HOST=my-honeypot
make deploy-ubuntu-amd64 HOST=my-honeypot
make deploy-openwrt HOST=my-honeypot
make deploy-windows11 HOST=my-honeypot
make deploy-fedora HOST=my-honeypot
make deploy-netbsd-vax HOST=my-honeypot
make deploy-aix HOST=my-honeypot
make deploy-plan9 HOST=my-honeypot
make deploy-openvms HOST=my-honeypot
make deploy-ultrix HOST=my-honeypot PORT=22 HOSTNAME_FREEBSD_AMD64=beastie-01 NTFY_TOPIC=confusshion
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
| `--dist` | Target distribution (`solaris11`, `debian-riscv`, `ubuntu-amd64`, `fedora`, `openwrt`, `windows11`, `freebsd-amd64`, `openbsd-arm64`, `netbsd-vax`, `haiku`, `aix`, `plan9`, `openvms`, `ultrix`) | `solaris11` |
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
| `--auth` | SSH auth behavior (`auto`, `first`, `second`, `third`, `canary`, `pubkey`); `auto` picks randomly at startup | `auto` |
