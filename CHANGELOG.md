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
- Mainstream Linux personas, RISC-V and LoongArch included, run a Kubernetes (k3s 1.34) node that lets anyone in: API server, kubelet, `kubectl` and `crictl`. Wolfi is a pod of an EKS cluster whose service account is cluster-admin. A downloaded `kubectl` works. Pods run their commands, and the images and files deployed go to Atomdrift.
- Hostile payload URLs that meet the URLhaus policy are re-verified live and logged; nothing is submitted.

- Commands now run in a native bash/ksh93 interpreter; the LLM only guesses at programs nobody implemented.
- Five personas built from real OS images: Solaris 11.2 SPARC, Debian riscv64, Haiku, OpenBSD arm64, FreeBSD amd64.
- Base ISOs are fetched, SHA-256 verified, and unpacked in pure Go with no external tools.
- Every attacker IP gets a persistent copy-on-write filesystem in SQLite that survives reconnects.
- SCP and SFTP work in both directions, and every uploaded sample is captured for analysis.
- Captured samples are submitted to Atomdrift, and its verdicts feed back into what the fake binary pretends to do.
- BusyBox `tftp` and `ftpget` really download, and files that literal `tftp` and `ftpget` commands name are fetched even when the persona lacks those programs.
- Attacker downloads via `wget` or curl actually happen, through a client that refuses private and metadata addresses.
- The dashboard now records passwords, public keys, client versions, negotiated algorithms, and every channel request.
- Optional ntfy.sh notifications report commands and samples as intruders type them.
- Hardened systemd deployment: socket-activated, zero capabilities, `DynamicUser`, read-only images, metadata ranges blocked.

### Fixes

- A panicking session or SFTP handler no longer drags the entire honeypot down with it.
- A connection with a hundred megabytes of exec requests is no longer loaded whole for each of its sessions, which had pinned a sensor at its memory limit and stalled it.
- Large SFTP uploads no longer copy the whole file again for every 32 KB block, and ones cut off by a lost connection are recorded as `partial`.
- `nc` now sends the input piped or redirected into it, so servers that wait for a request hand over their payload.
- Payloads cut off by a lost connection or a limit are recorded as `partial` for `nc`, `/dev/tcp` and URL downloads too; partial URL downloads used to be dropped.
- Payloads named by literal `nc` commands are now fetched in SSH, telnet and web terminal sessions even when the persona has no `nc`.
- `curl` and `wget` honor the options droppers use, including `-H`, `--header`, `--user-agent=`, `-w`, `-G`, `-i`, `--spider` and several `-o`; curl follows redirects only with `-L`. POST data is still never sent.
- `curl` and `wget` fetch `ftp://` URLs, and curl `tftp://` ones.
- `curl` and `wget` keep what arrived of a broken download and report it as the real programs do, rather than claim they could not connect.
- HTTP requests carry the headers the real curl and wget send, and no longer ask for gzip.
- A URL a simulated program already asked for is no longer fetched again seconds later with a different User-Agent.
- URL downloads get a minute instead of 15 or 30 seconds, which had cut off payloads from slow servers.
- A file is attributed to a URL in its command only when it is named like it, so files a script unpacks are no longer reported as served there.
- `nohup`, `env`, `setsid`, `timeout`, `nice`, `ionice`, `stdbuf`, `xargs`, `chroot`, `su` and psql programs keep the session's network access, so bots that run `nohup bash -c "exec 6<>/dev/tcp/…"` connect; each fails in its own system's words.
- `nohup` moves only the streams that lead to a terminal, and writes `nohup.out`.
- `exec >file` and `exec 2>&1` now redirect the rest of a script.
- A full disk, or `/dev/full`, is reported by the program writing rather than the shell, and a failed `/dev/tcp` connection as bash words it. Connections to the machine itself are refused instead of timing out.
- `base64 -d` prints what it decoded before a mistake, as GNU and BusyBox do, so a token without padding can be read.
- `export $(…)` and `export $VAR` split what they are given into assignments, as real shells do.
- `env test`, `env [`, `env printf` and the like find those programs on every persona.
- GNU `date` uses the locale's format, such as a 12-hour clock for `en_US.UTF-8`.
- The Vite and Metabase decoys answer as Vite 6.2.2 and Metabase 0.58.23 do, checked against the real servers.
- The Vite glob-injection decoy now decodes `Buffer.from(…,'base64'|'hex').toString()`, `atob(…)` and string concatenation in an `execSync` argument, as node does, so the common encoded scanner payloads run and their commands are captured instead of being dropped as unparseable.
- openEuler's greeting follows the order and live figures of its `system-info.sh`, and its Redis the packaged paths and compiler.
- OpenVMS and openEuler greet a visitor with their actual previous login, and OpenVMS pads the day of the month.
- Inferno's `sh` reports parse errors, and stops scripts at them, as its grammar does.
- csh runs `nice` and `nohup` itself and takes a lone `[` as a command.
- `blocked outbound` is logged only for connections that are blocked.
- SSH disconnects are logged with their reason: closed by the client, closed or timed out by the server, or the network error.
- One oversized session no longer blocks every later upload to the master: bundles are trimmed from the middle to fit, and refused ones wait their turn.
- A long upload backlog no longer silences a sensor: sessions, requests, logins and check-ins now take turns.
- Deployment now works on Fedora and other SELinux hosts, with `doas` accepted alongside sudo.
- SSH host keys now persist across restarts instead of changing and tipping off every returning client.

### Optimizations

- Dropped the Gemini SDK and Badger, halving the dependency list and yielding a static `CGO_ENABLED=0` binary.
- LLM calls use any OpenAI-compatible endpoint and hedge to a fallback when the primary dawdles.
- In-memory session, auth, and overlay maps are now bounded, so a scanning swarm cannot exhaust RAM.
