# Changelog

## v0.6.0 (unreleased)

A ground-up rewrite: real OS images and a native shell replace pure LLM improvisation.
Breaking: `--history` and `--prompt` are gone, Gemini is gone, and the default persona is now `solaris11`.

### Security

- The web UI now binds `127.0.0.1` by default instead of serving captured sessions to the whole internet.
- GitHub org auth now evicts keys of departed members rather than honoring them until the next restart.
- Bumped `golang.org/x/crypto` to v0.59.0, picking up upstream SSH server denial-of-service fixes.
- SSH sessions now carry idle and hard timeouts, so scanners can no longer pin connections open forever.

### Features

- GeoServer CVE-2024-36401 emulation across all 15 JVM personalities, sharing default port 8080 with Kestra by request path.
- Hostile payload URLs that meet the URLhaus policy are re-verified live and logged; nothing is submitted.

- Commands now run in a native bash/ksh93 interpreter; the LLM only guesses at programs nobody implemented.
- Five personas built from real OS images: Solaris 11.2 SPARC, Debian riscv64, Haiku, OpenBSD arm64, FreeBSD amd64.
- Base ISOs are fetched, SHA-256 verified, and unpacked in pure Go with no external tools.
- Every attacker IP gets a persistent copy-on-write filesystem in SQLite that survives reconnects.
- SCP and SFTP work in both directions, and every uploaded sample is captured for analysis.
- Captured samples are submitted to Atomdrift, and its verdicts feed back into what the fake binary pretends to do.
- Attacker downloads via `wget` or curl actually happen, through a client that refuses private and metadata addresses.
- The dashboard now records passwords, public keys, client versions, negotiated algorithms, and every channel request.
- Optional ntfy.sh notifications report commands and samples as intruders type them.
- Hardened systemd deployment: socket-activated, zero capabilities, `DynamicUser`, read-only images, metadata ranges blocked.

### Fixes

- A panicking session or SFTP handler no longer drags the entire honeypot down with it.
- One oversized session no longer blocks every later upload to the master: bundles are trimmed from the middle to fit, and refused ones wait their turn.
- A long upload backlog no longer silences a sensor: sessions, requests, logins and check-ins now take turns.
- Deployment now works on Fedora and other SELinux hosts, with `doas` accepted alongside sudo.
- SSH host keys now persist across restarts instead of changing and tipping off every returning client.

### Optimizations

- Dropped the Gemini SDK and Badger, halving the dependency list and yielding a static `CGO_ENABLED=0` binary.
- LLM calls use any OpenAI-compatible endpoint and hedge to a fallback when the primary dawdles.
- In-memory session, auth, and overlay maps are now bounded, so a scanning swarm cannot exhaust RAM.
