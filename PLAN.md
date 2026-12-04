# confuSSHion modernization plan

Status as of 2026-12-04: **the Solaris 11.2 SSH honeypot builds, passes `-race`
tests, and lints with 0 issues across the entire repository.** The old Google
SDK, BadgerDB, and hand-written `pkg/solaris` tree have been removed, and
`pkg/llm`, `pkg/store` (SQLite), `pkg/env/solaris11`, `pkg/shell`, and `pkg/ui`
are all wired into `main.go` and `pkg/holodeck`.

Legend: `[x]` done, `[~]` partly done, `[ ]` not started.

## Resume here

1. [x] Clear the last 3 lint findings in the new packages (`pkg/diskimage/diskimage.go`, `pkg/shell/redirect.go`).
2. [x] Add `/base/` to `.gitignore` and import the Solaris 11.2 SPARC images there.
3. [x] Solaris 11 persona layer (phase 3, `pkg/env/solaris11`).
4. [x] Rework the shell for bash and ksh93 (phase 4, `pkg/shell`).
5. [x] Native commands for Solaris 11.2 (phase 5, `pkg/env/solaris11`).
6. [x] SQLite store (`pkg/store`), overlay persistence, remove old Google SDK/BadgerDB, and wire `pkg/llm`, `pkg/env/solaris11`, `pkg/shell`, and `pkg/ui` into `holodeck` / `main.go` (phase 1).
7. [x] Transfers (`pkg/xfer`: legacy `scp -t`/`-f` over exec, SFTP subsystem, guarded public-IP-only outbound `scp`, TCP forwarding refusal, and `FuzzSCP`, phase 6).
8. [ ] Atomdrift uploads (`pkg/atomdrift`, phase 7) and ntfy disconnect notifications (`pkg/notify`, phase 9).
9. [ ] Ground truth verification against `sol-11_2-live-x86.iso` under QEMU (phase 10).

Rebuild and check the base images (needs `bsdtar`; the output directory must
not exist):

```sh
python3 -I hacks/import-solaris11.py ~/Downloads/sol-11_2-ai-sparc.iso base
CONFUSSHION_BASE="$PWD/base/base.mounts" go test -run Solaris -v ./pkg/mount ./pkg/env/solaris11
```

Build, test, and lint the whole project:

```sh
go build ./...
CONFUSSHION_BASE="$PWD/base/base.mounts" go test -race ./...
./out/linters/golangci-lint-v2.15.0-x86_64 run -c .golangci.yml ./...
```

## Goal

Make confuSSHion a convincing interactive SSH honeypot that captures what
attackers drop and uploads it to Atomdrift. An attacker should believe they are
on a real machine for at least their first dozen commands.

Today every command line is sent to Gemini and there is no filesystem, so
nothing an attacker writes is captured. This plan inverts that: a deterministic
shell over a virtual filesystem (VFS), with the LLM as a fallback for what is
not implemented natively.

The first environment is **Oracle Solaris 11.2 on a SPARC T-series server**.
It replaces the original Solaris 2.5.1 / Ultra 1 target: there is no 2.5.1
media, and 11.2 media is in hand.

## Decisions

| Question | Decision |
| --- | --- |
| LLM providers | One OpenAI-compatible client. Gemini is reached through its OpenAI-compatible endpoint, so `generative-ai-go` is removed. |
| Persona | Solaris 11.2 SPARC T-series. |
| Base filesystem | Read from real disk images through a mount table that maps an image directory to a mount point. No tar: lookups must be indexed. |
| Root image format | The installer's `boot_archive` is UFS, so `pkg/diskimage` reads UFS directly. Converting it to ISO failed: `libarchive` crashes on its deep same-named directories. |
| What gets uploaded | Every file written that is larger than 32 bytes, deduplicated by SHA-256. |
| Login policy | Accept any credential. Every attempt is logged. |
| Filesystem scope | Files persist per source IP. Working directory, environment, and processes are per session. |
| Shell | `mvdan.cc/sh/v3/syntax` for parsing only; our own evaluator. |
| Storage | SQLite replaces BadgerDB. With no database flag it runs in memory. |
| Go version | Go 1.27 and its features are allowed. |

## Principles

- **The VFS is the source of truth.** `ls`, `cat`, `rm`, `scp`, `wget`, and the
  LLM prompt all see the same tree.
- **PATH lookup decides who answers.** A command is looked up on `PATH` in the
  VFS: not present means a native "not found" with no LLM call; present with a
  native implementation runs it; present without one asks the LLM.
- **No code path to the host.** The shell and every command take a `vfs.FS`,
  never `os`.
- **Never attack a third party.** The only outbound traffic is the LLM,
  Atomdrift, ntfy, and HTTP(S)/FTP downloads the attacker requests.
- **Degrade natively.** If the LLM, Atomdrift, or ntfy is down, the session
  continues and the failure is logged.
- **No Oracle software in the repository.** Images are built locally by the
  importer from media the operator supplies.
- **UTC only** for every stored timestamp.

## Packages

| Package | Role | State |
| --- | --- | --- |
| `pkg/llm` | OpenAI-compatible chat client over `net/http`. | [x] |
| `pkg/fetch` | Guarded outbound HTTP downloader (public addresses only, size cap). | [x] HTTP(S); [ ] FTP |
| `pkg/diskimage` | Reads ISO 9660 (Rock Ridge) and big-endian UFS. | [x] |
| `pkg/mount` | Mount table to base tree, with `hide` lines. | [x] |
| `pkg/vfs` | Read-only base plus per-IP overlay with quotas. | [x] persisted to SQLite via hooks |
| `pkg/shell` | Shell evaluator over the parsed AST. | [x] bash and ksh93 dialects, fuzzed |
| `pkg/store` | SQLite: sessions, events, auth, overlay, blobs, LLM cache. | [x] |
| `pkg/env/solaris11` | Persona layer and native commands. | [x] persona layer + 65+ native commands |
| `pkg/xfer` | scp (`-t`/`-f` + guarded outbound) and SFTP over `vfs.FS`. | [x] fuzzed |
| `pkg/atomdrift` | Beamline client and upload queue. | [ ] |
| `pkg/notify` | ntfy on disconnect. | [ ] |
| `pkg/holodeck`, `main.go` | Session orchestration (reworked). | [x] wired with Solaris 11, shell, SQLite, LLM |
| `pkg/ui`, `pkg/auth` | SQLite UI with `/samples` on localhost; auth handlers wired. | [x] |

`pkg/solaris/` and `pkg/history/` have been deleted (superseded by
`pkg/env/solaris11` and `pkg/store`).

Dependencies: `mvdan.cc/sh/v3`, `modernc.org/sqlite`, and `github.com/pkg/sftp`
(all added). Removed: `dgraph-io/badger`, `google/generative-ai-go`,
`google.golang.org/api`.

## Flags (none implemented yet)

| Flag | Meaning | Default |
| --- | --- | --- |
| `--llm-url` | Base URL of an OpenAI-compatible API; `/chat/completions` is appended. | Gemini's OpenAI-compatible endpoint when `GEMINI_API_KEY` is set |
| `--llm-model` | Model name. | provider-specific |
| `--llm-key-file` | File holding the bearer token, e.g. `~/.tok/llm`. | `GEMINI_API_KEY` from the environment |
| `--db` | SQLite path. Replaces `--history`. | in memory |
| `--base` | Mount table for the base filesystem. | none |
| `--atomdrift-url` | Beamline base URL. | `https://api.atomdrift.org` |
| `--atomdrift-token-file` | Bearer token file, e.g. `~/.tok/beamline`. | none (1,024 requests/day) |
| `--ntfy-url` | Full topic URL. Empty disables notifications. | empty |
| `--dist` | Adds `solaris11`. | unchanged |

Token files are read once at startup and never logged.

## Phases

Each phase ends with tests passing and `make lint` clean.

### 1. Foundations

- [x] `pkg/llm`: `Generate(ctx, system, user)`.
- [ ] Confirm the path llm.atomdrift.org serves before settling the default.
- [x] Wire `pkg/llm` into `holodeck` and `main.go`; remove the Google SDK
  (`go build ./...` now succeeds cleanly).
- [x] `pkg/store`: SQLite schema; moved session history out of BadgerDB.
- [x] Password and keyboard-interactive handlers that accept everything and
  record user, password, and client version.
- [x] Pass the session's context down from `main`; removed the context stored in
  `Holodeck`.
- [x] Fix: `globalCache` and `authRecords` synchronized with `sync.Mutex`;
  `main.go` only logs "handler error" when `err != nil`; IP extraction uses
  `net.SplitHostPort` (IPv6-safe).
- [x] Set `go 1.27` in `go.mod`.

### 2. Virtual filesystem and base images

- [x] Read-only base plus overlay: whiteouts, rename, permissions, 64 MiB and
  1,000-entry limits.
- [x] ISO 9660 and UFS readers, fuzzed. The UFS reader matched an independent
  Python reader on all 10,414 entries of the real root image.
- [x] Mount table loader. On the real media: 52,804 entries load in about
  125 ms and file reads take microseconds.
- [x] `hacks/import-solaris11.py`: builds `root.ufs`, `usr.iso`, `misc.iso`,
  and `base.mounts` from the SPARC installer ISO in about 17 s.
- [x] `.gitignore` entry for the image directory.
- [x] SQLite persistence for the overlay (schema below).
- [x] Expire overlays 30 days after last use (`ExpireOverlays` called on startup).

```sql
CREATE TABLE blobs (
  sha256   BLOB PRIMARY KEY,
  size     INTEGER NOT NULL,
  data     BLOB NOT NULL,
  seen_at  INTEGER NOT NULL,   -- UTC seconds
  verdict  TEXT                -- Beamline answer, JSON
) WITHOUT ROWID;

CREATE TABLE nodes (
  env    TEXT NOT NULL,
  ip     TEXT NOT NULL,
  path   TEXT NOT NULL,
  kind   INTEGER NOT NULL,     -- file, dir, symlink, whiteout
  mode   INTEGER NOT NULL,
  uid    INTEGER NOT NULL,
  gid    INTEGER NOT NULL,
  mtime  INTEGER NOT NULL,     -- UTC seconds
  target TEXT,
  sha256 BLOB REFERENCES blobs,
  PRIMARY KEY (env, ip, path)
) WITHOUT ROWID;
```

### 3. Persona layer

The images are the installer environment, so they need to become a server.

- [x] Hide installer leftovers (mount table hides `/.autoinstall`,
  `/.cdrom`, `/.install_env`, `/.volsetid`, `/jack`, `/mnt/misc`; persona also
  removes `/reconfigure` and `/etc/user_attr.d/system%2Finstall%2Fauto-install`).
- [x] Remove the `jack` and `aiuser` accounts from `passwd`, `shadow`, `group`,
  and `/etc/ftpd/ftpusers`.
- [x] Add `/devices` nodes: materializes character devices for all 100 `/dev`
  symlinks into `/devices/`, plus `/dev/pts/0..2`, `/dev/fd/0..2`, and SAS disk
  slices in `/dev/dsk` and `/dev/rdsk`.
- [x] Host identity: hostname, addresses, `/etc/hosts`, `/etc/nodename`,
  `/etc/resolv.conf`, `/etc/mnttab`, motd, `SSH-2.0-Sun_SSH_2.2` banner, and
  SSH host keys.
- [x] Signs of use: `/root`, `/export/home/jwalsh`, `/export/home/ops`, bash
  history, `/var/adm/messages`, `/var/log/authlog`, `/var/log/syslog`, cron
  entries, and `/proc/<pid>`.
- [x] Fixed boot time, process table, ZFS pools and datasets, zones, SMF
  services, and SPARC T4-1 hardware metadata.

### 4. Shell

Solaris 11.2 target: root's shell is `/usr/bin/bash` and `/usr/bin/sh` is
ksh93.

- [x] Parse as bash (`syntax.LangBash`); removed Bourne restrictions on `$(...)`
  and `$((...))`.
- [x] `!`, `test -e` (and `-L`/`-S`/`-O`/`-G`/`==`/`-nt`/`-ot`/`-ef`), integer
  arithmetic (`$((...))`, `((...))`, C-style `for`), `[[ ]]`, bash parameter
  expansions, tilde, `export`/`local`/`typeset`, bash error wording and prompts.
- [x] `echo` and builtins as bash behaves (`DialectBash`), and as ksh93 under
  `sh` (`DialectKsh`).
- [x] Line editing and history for interactive sessions (`RunInteractive` over
  `x/term`, loading `$HOME/.bash_history`).
- [x] `ssh host 'cmd'` (`RunCommand`) and interactive sessions (`RunInteractive`)
  both run through the shell and return the exact exit status via `session.Exit`.
- [x] Log every unsupported construct (`OnUnsupported` / `slog.Info`) so gaps
  can be ranked.
- [x] Fuzz the evaluator (`FuzzShell`).

### 5. Native commands

| Done | Group | Commands |
| --- | --- | --- |
| [x] | Shell builtins | `cd pwd echo set unset export exit test [ eval read shift type command builtin source printf history jobs kill wait true false umask ulimit shopt sleep nohup` |
| [x] | Files | `ls cat rm mkdir rmdir cp mv touch chmod chown ln find file strings dd tar gzip gunzip` |
| [x] | Text | `head tail grep egrep fgrep wc sort uniq cut tr sed awk nawk` (common forms native; complex `sed`/`awk` delegate to LLM) |
| [x] | Recon | `uname arch hostid id whoami who w ps uptime date hostname df mount ifconfig dladm ipadm netstat last dmesg env psrinfo prtconf prtdiag isainfo zonename zoneadm zfs zpool beadm svcs pkg crontab passwd su which basename dirname` |
| [x] | Transfer | `wget curl ftp scp ssh telnet` (`wget`/`curl` use guarded `pkg/fetch`; `scp` uses guarded public-IP-only `pkg/xfer.Client`; `ftp`/`ssh`/`telnet` record attempts and time out natively) |

- [x] Commands absent from the images stay absent (`finger`, `top`, `gawk` verified absent and return native 127 without LLM fallback).
- [~] Error text matches Solaris and its GNU tools (verified on Solaris 11.2 media paths; final diff against QEMU live ISO in phase 10).
- [x] Native commands answer immediately; no fixed sleeps.

### 6. Transfers

Everything reads and writes the same per-IP VFS.

- [x] Guarded HTTP(S) fetcher: refuses non-public addresses on every
  connection, including after redirects; caps size and time.
- [~] `wget` and `curl` use it (`ftp` logs & times out; FTP downloads not yet implemented).
- [x] To the honeypot: legacy `scp -t` over exec, and an SFTP subsystem
  (`github.com/pkg/sftp` over `vfs.FS`, supporting OpenSSH 9+ `scp` and `sftp`).
- [x] From the honeypot: `scp -f` and SFTP reads serve the same per-IP VFS view.
- [x] Outbound `scp` from inside the shell: guarded to public IP addresses only
  (via `fetch.Public`), size/time capped, prompts/records credentials, reads
  `-i` keys only from the VFS, writes downloaded files into the VFS (capturing
  samples). `ssh` and `telnet` never connect; record attempts and time out.
- [x] Log and refuse local and reverse SSH TCP forwarding.
- [x] Fuzz the scp parser (`FuzzSCP`).

Done when `scp -O`, `scp`, and `sftp` from a current OpenSSH client round-trip
a file that `ls` and `cat` see from the same IP.

### 7. Atomdrift uploads

- [x] Triggered when a file is closed, from any source; skipped at 32 bytes or
  fewer.
- [x] Hash, `GET /v1/lookup?sha256=`, and only if unanalyzed
  `POST /v1/analyze` with `Content-Length`; read NDJSON until a line has
  `status`; retry a stream that ends without one.
- [x] Bounded queue and worker pool with backoff. Retry `unavailable` with
  cause `saturated` or `mixed`, not `unreachable`; honour `Retry-After` on 429.
- [x] Send `Atomdrift-Origin: confusshion`; store the verdict on the blob.
- [x] Test the known, unanalyzed, cut-short, saturated, and over-quota cases.

### 8. Running uploaded files

| Done | File | Behaviour |
| --- | --- | --- |
| [x] | Shell script | Interpreted by our shell with a step cap; second-stage downloads are captured like any write. |
| [x] | SPARC ELF | A `strings`-style extract (4 KB cap), arguments, and context go to the LLM. On failure or exhausted budget, exit silently. |
| [x] | Other ELF | Fail natively (`cannot execute binary file`, exit 126), as Solaris does for the wrong architecture. |
| [x] | Perl, Python | Truncated source (4 KB cap) goes to the LLM. |

- [~] LLM guardrails: no tools; no secrets in the prompt; attacker text
  delimited in `<untrusted_input>`; strip markdown; 16 KB output cap;
  per-session budget (30 calls); 8 s timeout; SQLite cache for stateless answers
  (per-IP/global budgets still to add).

### 9. ntfy and UI

- [ ] One POST on disconnect: source IP, credentials, client version,
  duration, commands (within ntfy's 4 KB), files with SHA-256 and verdict, LLM
  call count. Higher priority when a sample was captured.
- [ ] Follow-up message when a verdict arrives late.
- [ ] Attacker text only in the body, never in headers.
- [x] UI reads SQLite, gains a `/samples` view (with `https://sha256.is/` links
  and sample-to-command associations), includes interactive command output in
  session events, and binds to `127.0.0.1` by default.
- [ ] README; remove or replace `hacks/deploy-cloud-run.sh`, which deploys a
  different project.

### 10. Ground truth

- [~] Filesystem, ownership, modes, and config files come from the real SPARC
  image.
- [ ] Boot the x86 live ISO (`~/Downloads/sol-11_2-live-x86.iso`; check it
  downloaded completely) under `qemu-system-x86_64` and record transcripts for
  each native command, including errors.
- [ ] SPARC-specific output (`uname -a`, `isainfo`, `prtconf`, `prtdiag`,
  `psrinfo -v`, `dmesg`, interface names) comes from published T-series
  captures and is marked unverified until checked on real hardware.

## Known limits

- Go's SSH key-exchange offer will not look like SunSSH to a careful scanner,
  whatever the banner says.
- The image is not checked against an Oracle-published digest. Its SHA-256 is
  `f283419ad2e804be95a24242422bfde5926a1ea1e910d7eae0826a36e9b0e829`.
- Reference behaviour comes from x86, so architecture-dependent output is the
  weakest part of the persona.
- Other personalities stay on the LLM-only path until each gets a base tree.

## References

- Beamline API: `~/dev/atomdrift/beamline/API.md`
- ntfy publishing: https://docs.ntfy.sh/publish/
- Gemini OpenAI compatibility: https://ai.google.dev/gemini-api/docs/openai
