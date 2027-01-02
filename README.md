# confuSSHion

An SSH honeypot having an identity crisis. Watch live bots at **[bots.atomdrift.org](https://bots.atomdrift.org)**.

One Go binary simulates the operating systems below. Attacker commands never touch the host: they run in an emulated shell over a per-IP copy-on-write filesystem.

**The odd design choice:** where possible, filesystems come from the vendor's real install media. confuSSHion downloads and verifies the ISO, rootfs, or install sets, then parses them in pure Go (ISO 9660, Solaris UFS, tar, RPM, Haiku packages). Binaries, man pages, and package databases are genuine, so poking around looks like the real OS.

## Operating Systems

💿 = real install media

| | |
|---|---|
| 🐦 AIX 7.3 (POWER9) | 🧿 ArcaOS 5.1.2 (i386) |
| 🇺🇦 AlmaLinux 9.9 (amd64) 💿 | 🛡️ Astra Linux SE 1.7.5 (amd64) |
| 🌀 Debian 13 (riscv64) 💿 | 🌀 Debian forky/sid (amd64) |
| 🐃 Debian GNU/Hurd 0.9 (i686) | 🪰 DragonFly BSD 6.4 (amd64) |
| 🚀 EndeavourOS (amd64) | 🦊 Fedora 42 (amd64) 💿 |
| 😈 FreeBSD 15.1 (amd64, arm64) 💿 | 🍃 Haiku R1/beta5 (amd64) 💿 |
| 📹 HiSilicon Hi3520D DVR (ARMv7) | 🔥 Inferno Fourth Edition (hosted) 💿 |
| 🟣 IRIX 6.5.30f (MIPS R5000) | 🍏 macOS Monterey 12.7.6 (x86_64) |
| 🔷 NetBSD 10.1 (VAX) 💿 | 📶 Netlink GPON router (MIPS) |
| ⬛ NeXTSTEP 3.3 (m68k) | ❄️ NixOS 26.05 (amd64) |
| 🐡 OpenBSD 8.0 (arm64) 💿 | 🐉 openEuler 24.03 LTS (loongarch64) 💿 |
| 🦎 openSUSE Leap 15.6 (amd64) 💿 | 🖥️ OpenVMS V9.2-3 (x86_64) |
| 📡 OpenWrt 24.10 (mipsel) 💿 | 🐰 Plan 9 / 9front (amd64) 💿 |
| 🍓 Raspberry Pi OS 12 (aarch64) | ⭐ Red Star OS 3.0 Server (i686) 💿 |
| 🟡 Rhapsody DR2 (i386) | ☀️ Solaris 11.2 (SPARC) 💿 |
| 🐧 Ubuntu 24.04 (amd64) 💿 | 🌐 ULTRIX V4.5 (MIPS) |
| 🏢 UnixWare 7.1.4 (i386) | 🪟 Windows 3.11 (i486) |
| 🪟 Windows 95 OSR2 (i586) | 🪟 Windows NT 3.51 SP5 (i686) |
| 🪟 Windows NT 4.0 SP6a (i686) | 🪟 Windows XP SP3 (i386) |
| 🪟 Windows 11 Pro (amd64) | 🪟 Windows Server 2022 (amd64) |
| 🪟 Windows Server 2025 (amd64) | 🐺 Wolfi (amd64) |
| Cray UNICOS 10.0.0.5 | IBM i 7.5 (Power10) |
| IBM z/OS 3.1 (z16 LPAR) | Multics (DPS8M) |

Random rollout and automatic rotation both use the [persona catalog](personas.txt).

## Simulated Services

Each persona runs only services it plausibly would. Injected commands land in the same emulated shell and session log.

| Service | Emulated version | Bait |
|---|---|---|
| SSH / Telnet | per-OS banner | weak passwords, scp/sftp drops |
| PostgreSQL | 8.4 to 18.7, per persona | `COPY ... FROM PROGRAM`, lo_export, UDFs (PGMiner) |
| Docker Engine API (2375) | 24.0.9 to 28.3.3 | unauthenticated container create/exec |
| Kubernetes API (6443), kubelet (10250) | k3s 1.34 | anonymous cluster-admin, pod deploy/exec, privileged host escapes; on Wolfi, a pod of an EKS cluster with a cluster-admin token, reachable only from inside |
| Metabase | 0.58.23 | CVE-2026-72898 reset-password SQL injection; legacy GeoJSON API |
| IIS / ASP.NET (Windows 11 / Server) | 10.0 / .NET 4.0 | CVE-2026-142748 (NemesIIS) |
| Apache / PHP (Windows XP) | 2.2.25 / PHP 5.3.28 | CVE-2012-1823 (PHP-CGI), PHP webshells |
| WinHTTPD / PWS / IIS 1.0 & 4.0 (Win 3.11–NT 4.0) | 1.4 / 4.0 / 1.0 / 4.0 | IIS 4.0 Unicode traversal, CGI/ASP shells |
| Next.js / React | 15.2.2 / 19.0.0 | React2Shell (Next-Action) |
| GeoServer | 2.25.1 | CVE-2024-36401 |
| Kestra | 1.3.18 | CVE-2026-49869 |
| Movable Type | 8.4.1 | CVE-2021-20837, setup wizard |
| Boa (GPON router) | 0.94.14rc21 | CVE-2020-8958 |
| uc-httpd (DVR) | 1.0.0 | NETSurveillance web UI |
| PHP leftovers | n/a | PHPUnit CVE-2017-9841, WordPress login |
| Styx / 9P2000 (Inferno) | Fourth Edition | unauthenticated read-only export |

## What It Captures

- **Credentials:** every password and public key tried, per IP
- **Sessions:** commands and terminal output, stored in SQLite
- **Malware:** files fetched or uploaded via scp, sftp, curl, and wget, deduplicated by SHA-256; optionally sent to Atomdrift for analysis
- **Payload URLs:** live, hostile ones that qualify for [URLhaus](https://urlhaus.abuse.ch/) are logged when Atomdrift is enabled, but not submitted

## Evasion Resistance and Containment

- `--rotate=80h` swaps persona, host keys, and overlays, so fingerprints go stale
- `--auth` picks which login attempt succeeds, defeating accept-anything checks
- Canary tokens and signs of prior use are seeded per host and IP
- An optional LLM improvises output for unknown commands
- Outbound fetches reach only public IPs, checked after DNS and on every redirect
- Exploit payloads are parsed, never evaluated

## Running

```bash
go run . --dist=random --rotate=12h --port=2222 --db=honeypot.db
make deploy HOST=my-box    # systemd or rc.d service on port 22
```

Needs Go 1.27+. Decoys are off until enabled with `--pg-port`, `--web-ports`, `--telnet-port`, or `--styx-port`; `go run . -h` lists all flags.

Netlink GPON, HiSilicon DVR, and Wolfi can use a matching filesystem archive supplied through `--base=/path/to/base.mounts`. For a tar archive named `rootfs.tar` next to the mount table, use the entry `rootfs.tar / /`. The supplied executables provide the bytes for file reads, while command execution stays simulated.
