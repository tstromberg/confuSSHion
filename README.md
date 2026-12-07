# confuSSHion

An SSH honeypot having an identity crisis.

Watch live bots get lost in the sauce at **[bots.atomdrift.org](https://bots.atomdrift.org)**.

## 34+ Personalities, One Binary

Many are parsed straight out of real upstream OS disk images in pure Go; the rest are lovingly hand-crafted fabrications (patches welcome!):

- ☀️ **Solaris 11.2** (`solaris11`) — real SPARC ISO, `ksh93`
- 🌀 **Debian forky/sid** (`debian-amd64`, `gandalf`) — x86_64 Threadripper 1950X, 125 GiB RAM, GeForce GTX 970 (`nouveau`), 25.5 TB OpenZFS `backup` pool, `zrepl`, `apt`/`dpkg`, `sudo`/`doas`
- 🌀 **Debian 13** (`debian-riscv`) — real RISC-V rootfs, `bash`
- 🐧 **Ubuntu 24.04** (`ubuntu-amd64`) — real rootfs + fake RTX 4090 bait
- 🚀 **EndeavourOS** (`endeavouros`, `galadriel`) — Arch rolling x86_64 Threadripper 9980X (64C/128T), 251 GiB RAM, RTX PRO 6000 Blackwell (96 GiB) + vLLM, OpenZFS, PostgreSQL 18.7, `pacman`/`yay`, `opendoas`
- ❄️ **NixOS 26.05 (Yarara)** (`nixos`, `minas-tirith`) — x86_64 Ryzen 9 9950X3D2 (16C/32T, 192 MiB L3), 249 GiB RAM, OpenZFS 14 TB KIOXIA NVMe + Optane pool, PostgreSQL 18.7, `nix`/`nixos-rebuild`, `zrepl`, `sudo`/`doas`
- 🦊 **Fedora 42** (`fedora`) — real rootfs, `dnf`
- 🐉 **openEuler 24.03 LTS** (`openeuler-loongarch`) — real LoongArch64 rootfs (Loongson-3C5000), `dnf`, `isula`
- 🦎 **openSUSE Leap 15.6** (`opensuse-leap`) — real x86_64 rootfs (Nuremberg RZ2), `zypper`, `snapper`, Btrfs, AppArmor
- 🇺🇦 **AlmaLinux 9.9** (`almalinux-ua`) — real x86_64 rootfs (Kyiv DC / UA-IX), `dnf`, SELinux, NUT UPS (`upsc`)
- 🛡️ **Astra Linux SE 1.7.5** (`astra-linux`) — Moscow M9 Smolensk edition, `apt`, PARSEC MAC/MIC (`pdp-id`, `astra-modeswitch`)
- ⭐ **Red Star OS 3.0 Server** (`redstar`) — Kaesong KCC, Linux 2.6.32 i686, Juche calendar, `rtscan`/`opprc`/`rsbav`, Kwangmyong intranet
- 📡 **OpenWrt 24.10** (`openwrt`) — real mipsel squashfs, `ash`
- 🐺 **Wolfi** (`wolfi`) — Chainguard glibc + BusyBox container runner (`apk`)
- 📶 **Netlink GPON Router** (`netlink-gpon`) — Realtek MIPS Linux 3.18 ONU appliance
- 📹 **HiSilicon Hi3520D DVR** (`hisilicon-dvr`) — HiLinux ARMv7 Linux 3.0.8 BusyBox + `uc-httpd` DVR appliance
- 😈 **FreeBSD 15.1** (`freebsd-amd64`, `freebsd-arm64`) — AMD64 and ARM64 profiles based on bilbo and smaug, with simulated HTTP and PostgreSQL services
- 🐡 **OpenBSD 8.0** (`openbsd-arm64`) — real sets, `ksh`, `doas`
- 🔷 **NetBSD 10.1/vax** (`netbsd-vax`) — real VAX sets, `/netbsd`
- 🍃 **Haiku R1/beta5** (`haiku`) — real BFS disk image, `bash`
- 🐰 **Plan 9 / 9front** (`plan9`) — real ISO, `rc`, Glenda's house
- 🔥 **Inferno Fourth Edition** (`inferno`) — Lucent's other OS, hosted `emu` on Debian 13: real inferno-os tree, Inferno `sh` at `; `, a read-only Styx export on 6666
- 🪟 **Windows 11 Pro** (`windows11`) — `cmd.exe` & PowerShell
- 🐦 **IBM AIX 7.3** (`aix`) — POWER9 LPAR, `ksh93`
- 🖥️ **OpenVMS V9.2-3** (`openvms`) — `DCL`, `SHOW SYSTEM`
- 🌐 **DEC ULTRIX V4.5** (`ultrix`) — vintage MIPS RISC
- 🧿 **ArcaOS 5.1.2** (`arcaos`) — OS/2 lives on: `CMD.EXE` at `[C:\]`, IBM TCP/IP telnetd, kLIBC `bash`
- 🏢 **SCO UnixWare 7.1.4** (`unixware`) — SVR5 i386 on Compaq ProLiant DL360 G3, `ksh`, `uname -X`, `pkginfo`, `psrinfo`, `memsize`, Veritas VxFS
- 🍓 **Raspberry Pi OS 12** (`raspios`) — 64-bit Bookworm on Raspberry Pi 5 (`aarch64`), `vcgencmd`, `raspi-config`, `pinctrl`, `i2cdetect`, Pi-hole Docker decoy
- 🪰 **DragonFly BSD 6.4** (`dragonflybsd`) — `x86_64`, HAMMER2 (`hammer2 pfs-list`), DPorts `pkg`, `disklabel64`, `pf`
- 🐃 **Debian GNU/Hurd 0.9** (`hurd`) — GNU Mach 1.8 microkernel (`i686-AT386`), Hurd translators (`showtrans`, `settrans`, `fsysopts`, `/servers/*`, `/hurd/*`), SysV init
- 🍏 **macOS Monterey 12.7.6** (`macos`) — Intel Mac mini, `zsh`, `sw_vers`, `launchctl`, `diskutil`
- 🟡 **Apple Rhapsody DR2** (`rhapsody`) — Yellow Box Intel workstation, `nidump`, `mach_init`
- ⬛ **NeXTSTEP 3.3** (`nextstep`) — NeXTstation Turbo (MC68040), `hostinfo`, NetInfo
- 🟣 **SGI IRIX 6.5.30f** (`irix`) — O2 R5000SC (IP32), `hinv`, `versions`, XFS

## Shenanigans

- 🎲 **OS roulette** (`--dist=random --rotate=80h`) — swaps host keys, kicks active bots, wipes overlays, wakes up as a brand-new OS on Linux, FreeBSD, or macOS
- 🐚 **Real-ish shells** — native `sh`/`bash`/`ksh`/`ash`/`rc`/`cmd`/DCL with per-IP SQLite overlays, plus optional LLM improv when attackers get weird
- 🎣 **Malware vacuum** — captures `scp`/`sftp` drops and `curl`/`wget` payloads
- 🔍 **Live web UI** — spy on sessions at `http://127.0.0.1:18080/`

## Quick Start

Needs Go 1.27+.

```bash
# Random OS, rotates every 80h, listens on :2222
make run

# Pick your chaos
make run-plan9
make run-netbsd-vax
make run-openvms

# Or drive it raw
go run . --dist=random --rotate=12h --port=2222
```

Drop an OpenAI-compatible key in `~/.tok/llm` (or `LLM_API_KEY` / `GEMINI_API_KEY`) to enable LLM fallback.

## Deploy

Ships a single `confusshion` service on port 22 to Linux (`systemd`) or FreeBSD (`rc.d`). Fails fast unless `~/.tok/bots` and `~/.tok/llm` (or `MASTER_TOKEN` / `LLM_API_KEY`) exist.

```bash
# Random OS, rotates every 80h (survives reboots)
make deploy HOST=my-box

# Rotate faster, or disable rotation
make deploy HOST=my-box ROTATE=24h
make deploy-plan9 HOST=my-box ROTATE=0

# Re-roll immediately
make deploy-random HOST=my-box

# Re-roll one host, or the honeypot fleet, onto a Linux distro
# (later rotation stays on Linux)
make deploy-linux HOST=my-box
make rollout-linux
```

## Flags

| Flag | What it does | Default |
|---|---|---|
| `--dist` | OS personality or `random` | `solaris11` |
| `--rotate` | Auto-swap to a random OS (e.g. `80h`, `0` disables) | `0` |
| `--port` | SSH port | `2222` |
| `--hostname` | Fake hostname | per-OS |
| `--db` | SQLite path (empty = in-memory) | `""` |
| `--cache-dir` | Cached OS ISOs & converted base images | OS cache dir |
| `--http-port` | Local web UI port (`0` disables) | `18080` |
| `--web-ports` | Extra decoy listeners as `PORT` or `LISTEN:PERSONA` | none |
| `--web-device-fixtures` | Add opt-in PTZ and GPON response fixtures on shared decoy listeners | off |
| `--pg-port` | PostgreSQL decoy port (`0` disables) | `0` |
| `--styx-port` | Styx (9P2000) export decoy port, answered by the `inferno` persona (`0` disables) | `0` |
| `--auth` | Auth mode (`auto`, `first`, `second`, `third`, `canary`, `pubkey`) | `auto` |
| `--llm-url` | OpenAI-compatible endpoint (empty disables) | Gemini |
| `--master-url` | Showcase ingest URL (empty disables) | `bots.atomdrift.org` |

The Next.js decoy advertises 15.2.2 with React 19.0.0 on persona port 3000.
Monterey macOS includes that profile with Node 20, and Windows uses the
same limited virtual Node operations. Only the Debian RISC-V and Ubuntu
deployments model a cloud metadata service.

Metabase emulates only 0.40.4, including the GeoJSON response fixture.
Existing deployments serve it on persona ports 80/443. The macOS
workstation serves the same release on its unprivileged persona port 3001.
Use `--web-ports 3000,3001` on macOS to expose both web applications.

The PTZ and legacy DZS GPON fixtures are available with
`--web-device-fixtures` on eligible shared listeners. The PTZ fixture models
the observed protocol without asserting an affected camera firmware version.
All release banners, files, and process records described here are simulated.

GeoServer 2.25.1 emulation (CVE-2024-36401) is available on all 15 JVM
personalities: Solaris, Debian, Ubuntu, Fedora, AlmaLinux, Astra Linux,
openEuler, openSUSE, Red Star, FreeBSD, OpenBSD, AIX, Haiku, Windows, and
OpenVMS. Enable its default port with `--web-ports 8080`. Requests under
`/geoserver` go to GeoServer; on personalities running Kestra, the same
listener continues serving Kestra at its other paths. No alternate port is
needed for either application. The `/geoserver` context is also available on
configured port 80/443 listeners, alongside their existing root applications.

The emulation provides WFS capabilities, a map-preview discovery page, and
OGC exception responses for common Runtime.exec and ProcessBuilder injection
attempts in WFS, WMS, and WPS requests, including workspace endpoints such as
`/geoserver/topp/wfs`. Extracted commands run as the installed JVM service
account in the simulated shell and create `http/geoserver-exploit` sessions.
Java/XPath expressions are never evaluated on the host. This is a focused
honeypot model, not a complete GeoServer implementation: arbitrary Java or
JavaScript expressions and geospatial rendering are not implemented.

## Apple, NeXT, and SGI workstations

Select these VFS-backed personalities with `--dist=macos`, `rhapsody`,
`nextstep`, or `irix`; all four also participate in random rotation.
No OS installation media is required.

| Personality | Installed release and hardware | Workload | Telnet |
| --- | --- | --- | --- |
| `macos` | Monterey 12.7.6 / 21H1320, Intel Mac mini (Late 2012) | Epson scan archiving, launchd jobs, NAS transfers | Disabled |
| `rhapsody` | Developer Release 2 / 5.1, Intel | Yellow Box application port and NetInfo administration | Enabled |
| `nextstep` | 3.3, 33 MHz MC68040 NeXTstation Turbo | Objective-C typesetting project and NeXT laser printer proofs | Enabled |
| `irix` | 6.5.30f, 200 MHz R5000SC O2 / IP32 | SGI RGB frame recovery and 4Dwm workstation | Enabled |

The simulations share VFS mechanics, with release-specific identity, native
inspection commands, executable headers, users, network interfaces, process
lists, disk layouts, project files, preferences, histories, and dated logs.
Apple/NeXT private-directory links resolve to the same files in each session.
IRIX `chkconfig` changes persist in the session's overlay. Remote maintenance
accounts explicitly use Bash on the Mac and Bourne shell on the older systems;
this does not claim full zsh/csh or graphical application emulation. OpenSSH
and wget on the historical systems are documented local maintenance ports.

Release evidence and scope are recorded in
[`pkg/env/workstation/doc.go`](pkg/env/workstation/doc.go). Hostnames, people,
serial numbers, project contents, and local operational history are fictional.
These are honeypot simulations, not full operating-system virtual machines.

## Contributing

PRs welcome! Weird old operating systems doubly so.
