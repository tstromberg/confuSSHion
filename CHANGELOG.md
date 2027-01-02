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

- `grep`, `sed` and `expr` read basic regular expressions as such, so `\(…\)` groups and a literal `+` or `|` work; faulty patterns get the errors of GNU, BSD or BusyBox.
- A shell without a terminal, as `ssh -T` starts, no longer prompts, echoes, or announces jobs; `$-`, `$0` and the line numbers of errors are those of bash, dash and FreeBSD sh.
- Shells behave as the one each system ships, down to syntax errors, traces, traps, arrays and arithmetic: bash 5.3, dash, ksh93, FreeBSD and NetBSD `sh`, and the Bourne shells of 4.3BSD and System V, which have a parser of their own. Recordings of the real bash, dash, ksh93 and FreeBSD `sh` are part of the tests.
- Descriptors that `exec` opens within `if` or braces stay open afterwards.
- Telnet logins word the previous login as `login` does on each system, or say nothing, as current Linux does. `tty`, `who`, `ps` and `SSH_TTY` name the same terminal, `ssh -t host command` has one, and its errors arrive on it.
- `ps` on the BSDs and macOS leaves out background work that has no terminal unless asked for it.
- Requests of up to 8 MB reach the web applications, which answer longer ones too, rather than a 413 of our own; nginx keeps its 1 MB limit. Programs and scripts sent as base64 in forms and JSON are captured.
- The ScreenConnect and MCP decoys carry the `Server` header of the host they are on. Servers that advertise byte ranges honor them.
- A request with a large body no longer blocks the upload of every later one to the master.
- `sleep` sleeps for exactly as long as it is told, over SSH, telnet, HTTP, PostgreSQL and Docker, until Ctrl-C or `timeout` ends it, and words its errors as each system does; it used to return at once. `Start-Sleep`, OpenVMS `WAIT` and `pg_sleep` do too. Once the client has left, what follows a sleep runs without delay, so payloads are still captured.
- Windows `ping -n` and `timeout` take their time and print what the real ones do, statistics, countdown and errors included; `timeout` refuses to run without a terminal, and a key or Ctrl-C ends it. `cmd.exe` reads `<` and `^`, so `echo ^<?php … ^>>x.php` writes what it should.
- `ping` sends an echo a second for as long as it is told to, or until Ctrl-C, and waits for hosts that do not answer; it used to stop after five at once. Options, output, errors and exit codes are those of each system's own program, from iputils 2007 to 2025 and the BSDs to Solaris, AIX and BusyBox. macOS, IRIX, Rhapsody and NeXTSTEP have one now, and the router answers. Ctrl-C also works in `ssh -t host command` and on ArcaOS.
- Ctrl-C and other keys are no longer lost when typed just as one waiting program follows another.
- Windows has `choice` and `pause`, so `choice /C Y /N /D Y /T 3 & del …`, with which malware removes itself, waits and goes on. `echo.` and its like work without a space.
- Background jobs print and end when they would have: `wait`, `jobs`, `kill %1`, `ps` and the messages before a prompt agree with bash, dash, FreeBSD sh and BusyBox.
- Docker containers stay up for as long as their command sleeps.
- `df`, `lscpu` and `stat` take the options of the real programs and print what the version that each system ships would; `stat` used to ignore most of its directives.
- Programs carry the sizes, modes and dates of the packages they come from, not the time of the last boot.
- Windows 3.11 and the other DOS-based versions answer with the messages of DOS, not of NT.
- OpenVMS knows `START`, `ENABLE` and `DISABLE`, and asks for a missing parameter (`_What:`).
- `docker inspect` and the container itself agree on its MAC address, which is random since Docker 28, where endpoints also have a `GwPriority`.
- openSUSE prints its messages at login in the right order.
- What a command prints after the client has closed its session is recorded.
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
