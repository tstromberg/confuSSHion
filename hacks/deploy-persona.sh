#!/bin/sh
# Hardened deployment script for confuSSHion supporting both:
#   - Linux (socket-activated systemd unit)
#   - FreeBSD (locked-down rc.d service with dedicated user, limits(1),
#     read-only base images, 0600 root-owned env, and mac_portacl for port < 1024)
#
# Written in pure POSIX sh so it runs natively on FreeBSD, macOS, and Linux.
set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/.." && pwd)"

PERSONA="${PERSONA:-}"
SERVICE_NAME="${SERVICE_NAME:-confusshion}"
BASE_SUBDIR="${BASE_SUBDIR:-}"
PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-}"
PERSONA_DESC=""
HAS_BASE_IMAGE=0
SUPPORTS_TELNET=1
HOST="${HOST:-}"
PORT="${PORT:-22}"
TELNET_PORT="${TELNET_PORT:-}"
WEB_PORT="${WEB_PORT:-}"
WEB_TLS_PORT="${WEB_TLS_PORT:-}"
WEB_EXTRA_PORTS="${WEB_EXTRA_PORTS-unset}"
PG_PORT="${PG_PORT:-}"
REDIS_PORT="${REDIS_PORT:-}"
STYX_PORT="${STYX_PORT:-}"
LISTEN="${LISTEN:-}"
HTTP_HOST="${HTTP_HOST:-127.0.0.1}"
HTTP_PORT="${HTTP_PORT:-18080}"
ISO_URL="${ISO_URL:-}"
NTFY_TOPIC="${NTFY_TOPIC:-}"
SUDO="${SUDO:-}"
ROTATE="${ROTATE:-0}"
PERSONA_POOL="${PERSONA_POOL:-}"

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

sh_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

case "${PERSONA}" in
    haiku)
        BASE_SUBDIR="${BASE_SUBDIR:-haiku}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-shredder}"
        PERSONA_DESC="Haiku R1/beta5 x86_64"
        HAS_BASE_IMAGE=1
        ;;
    freebsd-amd64)
        BASE_SUBDIR="${BASE_SUBDIR:-freebsd-amd64}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-bilbo}"
        PERSONA_DESC="FreeBSD 15.1 amd64"
        HAS_BASE_IMAGE=1
        ;;
    freebsd-arm64)
        BASE_SUBDIR="${BASE_SUBDIR:-freebsd-arm64}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-smaug}"
        PERSONA_DESC="FreeBSD 15.1 arm64"
        HAS_BASE_IMAGE=1
        ;;
    openbsd-arm64)
        BASE_SUBDIR="${BASE_SUBDIR:-openbsd-arm64}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-puffy-arm64}"
        PERSONA_DESC="OpenBSD 8.0 arm64"
        HAS_BASE_IMAGE=1
        SUPPORTS_TELNET=1
        ;;
    debian-amd64)
        BASE_SUBDIR="${BASE_SUBDIR:-debian-amd64}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-gandalf}"
        PERSONA_DESC="Debian GNU/Linux forky/sid x86_64"
        HAS_BASE_IMAGE=1
        ;;
    debian-riscv)
        BASE_SUBDIR="${BASE_SUBDIR:-debian-riscv}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-rv64-01}"
        PERSONA_DESC="Debian 13 riscv64"
        HAS_BASE_IMAGE=1
        ;;
    solaris11)
        BASE_SUBDIR="${BASE_SUBDIR:-solaris11}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-sparky-t4}"
        PERSONA_DESC="Solaris 11.2 SPARC"
        HAS_BASE_IMAGE=1
        ;;
    ubuntu-amd64)
        BASE_SUBDIR="${BASE_SUBDIR:-ubuntu-amd64}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-ml-node-01}"
        PERSONA_DESC="Ubuntu 24.04.5 LTS amd64"
        HAS_BASE_IMAGE=1
        ;;
    endeavouros)
        BASE_SUBDIR="${BASE_SUBDIR:-endeavouros}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-galadriel}"
        PERSONA_DESC="EndeavourOS Linux x86_64 (RTX PRO 6000)"
        HAS_BASE_IMAGE=0
        ;;
    openwrt)
        BASE_SUBDIR="${BASE_SUBDIR:-openwrt}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-OpenWrt}"
        PERSONA_DESC="OpenWrt 24.10.1 mipsel"
        HAS_BASE_IMAGE=1
        ;;
    fedora)
        BASE_SUBDIR="${BASE_SUBDIR:-fedora}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-fedora-srv-01}"
        PERSONA_DESC="Fedora Linux 42 x86_64"
        HAS_BASE_IMAGE=1
        ;;
    openeuler-loongarch)
        BASE_SUBDIR="${BASE_SUBDIR:-openeuler-loongarch}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-loong-srv-01}"
        PERSONA_DESC="openEuler 24.03 LTS loongarch64"
        HAS_BASE_IMAGE=1
        ;;
    opensuse-leap)
        BASE_SUBDIR="${BASE_SUBDIR:-opensuse-leap}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-nbg-suse-01}"
        PERSONA_DESC="openSUSE Leap 15.6 x86_64"
        HAS_BASE_IMAGE=1
        ;;
    almalinux-ua)
        BASE_SUBDIR="${BASE_SUBDIR:-almalinux-ua}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-kyiv-alma-01}"
        PERSONA_DESC="AlmaLinux 9.9 x86_64 (Kyiv)"
        HAS_BASE_IMAGE=1
        ;;
    astra-linux)
        BASE_SUBDIR="${BASE_SUBDIR:-astra-linux}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-msk-astra-01}"
        PERSONA_DESC="Astra Linux SE 1.7.5 x86_64"
        HAS_BASE_IMAGE=0
        ;;
    redstar)
        BASE_SUBDIR="${BASE_SUBDIR:-redstar}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-kaesong-srv01}"
        PERSONA_DESC="Red Star OS 3.0 Server i686"
        HAS_BASE_IMAGE=1
        ;;
    netbsd-vax)
        BASE_SUBDIR="${BASE_SUBDIR:-netbsd-vax}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-vaxstation-01}"
        PERSONA_DESC="NetBSD 10.1/vax"
        HAS_BASE_IMAGE=1
        ;;
    windows11)
        BASE_SUBDIR="${BASE_SUBDIR:-windows11}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-WORKSTATION-01}"
        PERSONA_DESC="Windows 11 Pro"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    windows-xp)
        BASE_SUBDIR="${BASE_SUBDIR:-windows-xp}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-OFFICE-XP01}"
        PERSONA_DESC="Windows XP Professional SP3 (Apache 2.2)"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    windows-server-2022)
        BASE_SUBDIR="${BASE_SUBDIR:-windows-server-2022}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-APP-SRV01}"
        PERSONA_DESC="Windows Server 2022 Standard (IIS 10.0)"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    windows-server-2025)
        BASE_SUBDIR="${BASE_SUBDIR:-windows-server-2025}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-WEB-DC02}"
        PERSONA_DESC="Windows Server 2025 Datacenter (IIS 10.0)"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    windows-311)
        BASE_SUBDIR="${BASE_SUBDIR:-windows-311}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-WORKGRP-486}"
        PERSONA_DESC="Windows for Workgroups 3.11 (WinHTTPD 1.4)"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    windows-95)
        BASE_SUBDIR="${BASE_SUBDIR:-windows-95}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-DESKTOP-95}"
        PERSONA_DESC="Windows 95 OSR2 (PWS 4.0)"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    windows-nt-351)
        BASE_SUBDIR="${BASE_SUBDIR:-windows-nt-351}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-NT351-SRV01}"
        PERSONA_DESC="Windows NT Server 3.51 SP5 (IIS 1.0)"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    windows-nt-40)
        BASE_SUBDIR="${BASE_SUBDIR:-windows-nt-40}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-NT4-PDC01}"
        PERSONA_DESC="Windows NT Server 4.0 SP6a (IIS 4.0)"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    aix)
        BASE_SUBDIR="${BASE_SUBDIR:-aix}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-p9-lpar01}"
        PERSONA_DESC="IBM AIX 7.3 POWER9"
        HAS_BASE_IMAGE=0
        ;;
    plan9)
        BASE_SUBDIR="${BASE_SUBDIR:-plan9}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-glenda}"
        PERSONA_DESC="Plan 9 (9front amd64)"
        HAS_BASE_IMAGE=1
        SUPPORTS_TELNET=1
        ;;
    inferno)
        BASE_SUBDIR="${BASE_SUBDIR:-inferno}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-virgil}"
        PERSONA_DESC="Inferno Fourth Edition (hosted emu on Debian 13)"
        HAS_BASE_IMAGE=1
        SUPPORTS_TELNET=1
        ;;
    openvms)
        BASE_SUBDIR="${BASE_SUBDIR:-openvms}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-VMSNODE}"
        PERSONA_DESC="VSI OpenVMS V9.2-3"
        HAS_BASE_IMAGE=0
        ;;
    macos)
        BASE_SUBDIR="${BASE_SUBDIR:-macos}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-studio-mini}"
        PERSONA_DESC="macOS Monterey 12.7.6 Intel Mac mini"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    rhapsody)
        BASE_SUBDIR="${BASE_SUBDIR:-rhapsody}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-yellowbox}"
        PERSONA_DESC="Rhapsody Developer Release 2 Intel"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    nextstep)
        BASE_SUBDIR="${BASE_SUBDIR:-nextstep}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-slab}"
        PERSONA_DESC="NeXTSTEP 3.3 NeXTstation Turbo"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    irix)
        BASE_SUBDIR="${BASE_SUBDIR:-irix}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-o2-edit}"
        PERSONA_DESC="IRIX 6.5.30f SGI O2"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    ultrix)
        BASE_SUBDIR="${BASE_SUBDIR:-ultrix}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-ds5000-01}"
        PERSONA_DESC="DEC ULTRIX V4.5 RISC"
        HAS_BASE_IMAGE=0
        ;;
    unixware)
        BASE_SUBDIR="${BASE_SUBDIR:-unixware}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-uw7-srv01}"
        PERSONA_DESC="SCO UnixWare 7.1.4 i386"
        HAS_BASE_IMAGE=0
        ;;
    raspios)
        BASE_SUBDIR="${BASE_SUBDIR:-raspios}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-raspberrypi}"
        PERSONA_DESC="Raspberry Pi OS 13 (Trixie) aarch64"
        HAS_BASE_IMAGE=1
        ;;
    dragonflybsd)
        BASE_SUBDIR="${BASE_SUBDIR:-dragonflybsd}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-dfly-01}"
        PERSONA_DESC="DragonFly BSD 6.4.0-RELEASE x86_64"
        HAS_BASE_IMAGE=0
        ;;
    hurd)
        BASE_SUBDIR="${BASE_SUBDIR:-hurd}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-wildebeest}"
        PERSONA_DESC="Debian GNU/Hurd 0.9 i686-AT386"
        HAS_BASE_IMAGE=0
        ;;
    arcaos)
        BASE_SUBDIR="${BASE_SUBDIR:-arcaos}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-warpgw01}"
        PERSONA_DESC="ArcaOS 5.1.2 (OS/2)"
        HAS_BASE_IMAGE=0
        ;;
    netlink-gpon)
        BASE_SUBDIR="${BASE_SUBDIR:-netlink-gpon}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-GPON-ONU}"
        PERSONA_DESC="Netlink GPON Router"
        HAS_BASE_IMAGE=0
        ;;
    hisilicon-dvr)
        BASE_SUBDIR="${BASE_SUBDIR:-hisilicon-dvr}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-hi3520d}"
        PERSONA_DESC="HiLinux (HiSilicon Hi3520D ARMv7 DVR)"
        HAS_BASE_IMAGE=0
        ;;
    wolfi)
        BASE_SUBDIR="${BASE_SUBDIR:-wolfi}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-runner}"
        PERSONA_DESC="Wolfi x86_64"
        HAS_BASE_IMAGE=0
        SUPPORTS_TELNET=1
        ;;
    random)
        BASE_SUBDIR="${BASE_SUBDIR:-random}"
        PERSONA_HOSTNAME=""
        PERSONA_DESC="Random Rotating OS"
        HAS_BASE_IMAGE=0
        ;;
    *)
        die "PERSONA must be one of solaris11, debian-amd64, debian-riscv, ubuntu-amd64, endeavouros, raspios, fedora, openeuler-loongarch, opensuse-leap, almalinux-ua, astra-linux, redstar, openwrt, wolfi, hisilicon-dvr, windows11, windows-xp, windows-server-2022, windows-server-2025, windows-311, windows-95, windows-nt-351, windows-nt-40, freebsd-amd64, freebsd-arm64, openbsd-arm64, netbsd-vax, dragonflybsd, haiku, aix, unixware, hurd, plan9, inferno, openvms, ultrix, netlink-gpon, arcaos, macos, rhapsody, nextstep, irix, random (got '${PERSONA}')"
        ;;
esac
PREPARE_NAME="${SERVICE_NAME}-prepare"

case "${SERVICE_NAME}" in
    ""|[!a-z0-9]*|*[!a-z0-9_-]*)
        die "SERVICE_NAME must match ^[a-z0-9][a-z0-9_-]{0,63}$, got '${SERVICE_NAME}'"
        ;;
esac
if [ "${#SERVICE_NAME}" -gt 64 ]; then
    die "SERVICE_NAME too long (max 64 chars): '${SERVICE_NAME}'"
fi

validate_port() {
    val="$1"
    label="$2"
    allow_zero="$3"
    case "${val}" in
        ""|*[!0-9]*)
            die "${label} must be a numeric port, got '${val}'"
            ;;
    esac
    if [ "${allow_zero}" = "1" ] && [ "${val}" -eq 0 ]; then
        return 0
    fi
    if [ "${val}" -lt 1 ] || [ "${val}" -gt 65535 ]; then
        die "${label} must be between 1 and 65535, got '${val}'"
    fi
}

validate_port "${PORT}" "PORT" 0
validate_port "${HTTP_PORT}" "HTTP_PORT" 1

if [ -n "${ISO_URL}" ]; then
    case "${ISO_URL}" in
        http://*|https://*) ;;
        *) die "ISO_URL must start with http:// or https://" ;;
    esac
    if printf '%s' "${ISO_URL}" | grep -Eq "[[:space:]'\"\`\$;\\\\]"; then
        die "ISO_URL must not contain whitespace or shell metacharacters"
    fi
fi

if [ -n "${NTFY_TOPIC}" ]; then
    if ! printf '%s\n' "${NTFY_TOPIC}" | grep -Eq '^[A-Za-z0-9_-]{1,128}$' \
        && ! printf '%s\n' "${NTFY_TOPIC}" | grep -Eq "^https?://[^[:space:]'\"\`\$;\\\\|]+$"; then
        die "NTFY_TOPIC must be an alphanumeric/dash/underscore topic name or http(s) URL"
    fi
fi

if [ -n "${SUDO}" ] && [ "${SUDO}" != "sudo" ] && [ "${SUDO}" != "doas" ]; then
    die "SUDO must be 'sudo', 'doas', or empty (auto-detect), got '${SUDO}'"
fi

if ! printf '%s\n' "${ROTATE}" | grep -Eq '^(0|([0-9]+(ns|us|ms|s|m|h))+)$'; then
    die "ROTATE must be 0 or a Go duration like 80h, 24h, 30m (got '${ROTATE}')"
fi
case "${PERSONA_POOL}" in
    ""|all) PERSONA_POOL="" ;;
    linux|windows) ;;
    *) die "PERSONA_POOL must be empty, all, linux, or windows (got '${PERSONA_POOL}')" ;;
esac
ROTATE_ENABLED=0
if [ "${ROTATE}" != "0" ] && [ "${ROTATE}" != "0s" ] && [ "${ROTATE}" != "0m" ] && [ "${ROTATE}" != "0h" ]; then
    ROTATE_ENABLED=1
    SUPPORTS_TELNET=1
    # Let each rotated persona use its authentic OS default hostname unless overridden.
    PERSONA_HOSTNAME=""
fi
ROTATE_SCOPE=""
if [ "${PERSONA_POOL}" = "linux" ]; then
    ROTATE_SCOPE=" (Linux distros only)"
elif [ "${PERSONA_POOL}" = "windows" ]; then
    ROTATE_SCOPE=" (Windows flavors only)"
fi

# Declarative honeypot service-port registry.
# Adding a new honeypot service port (e.g. FTP 21, SMTP 25, MySQL 3306) only
# requires registering one line below (plus the matching flag & systemdListeners
# role in main.go): systemd socket activation, service ExecStart flags, FreeBSD
# rc.d flags, ss/sockstat conflict checks, and FreeBSD mac_portacl rules all
# flow automatically from ACTIVE_PORTS and SERVICE_PORT_FLAGS.
ACTIVE_PORTS=""
ACTIVE_PORT_SPECS=""
SERVICE_PORT_FLAGS=""

register_service_port() {
    svc_name="$1"
    cli_flag="$2"
    env_label="$3"
    raw_val="$4"
    default_on_22="$5"
    required="$6"

    if [ -z "${raw_val}" ]; then
        if [ "${PORT}" -eq 22 ]; then
            raw_val="${default_on_22}"
        else
            raw_val=0
        fi
    fi

    if [ "${required}" = "1" ]; then
        validate_port "${raw_val}" "${env_label}" 0
    else
        validate_port "${raw_val}" "${env_label}" 1
    fi

    if [ "${raw_val}" -gt 0 ]; then
        case " ${ACTIVE_PORTS} " in
            *" ${raw_val} "*)
                die "${env_label} (${raw_val}) conflicts with another enabled service port (${ACTIVE_PORT_SPECS})"
                ;;
        esac
        ACTIVE_PORTS="${ACTIVE_PORTS:+${ACTIVE_PORTS} }${raw_val}"
        ACTIVE_PORT_SPECS="${ACTIVE_PORT_SPECS:+${ACTIVE_PORT_SPECS} }${svc_name}:${raw_val}"
    fi
    SERVICE_PORT_FLAGS="${SERVICE_PORT_FLAGS:+${SERVICE_PORT_FLAGS} }${cli_flag}=${raw_val}"
    LAST_REGISTERED_PORT="${raw_val}"
}

DEFAULT_TELNET_PORT=0
if [ "${SUPPORTS_TELNET}" = "1" ]; then
    DEFAULT_TELNET_PORT=23
fi

register_service_port ssh    --port         PORT         "${PORT}"         22                    1
register_service_port telnet --telnet-port  TELNET_PORT  "${TELNET_PORT}"  "${DEFAULT_TELNET_PORT}" 0
RESOLVED_TELNET_PORT="${LAST_REGISTERED_PORT}"
register_service_port http   --web-port     WEB_PORT     "${WEB_PORT}"     80                    0
RESOLVED_WEB_PORT="${LAST_REGISTERED_PORT}"
register_service_port https  --web-tls-port WEB_TLS_PORT "${WEB_TLS_PORT}" 443                   0
RESOLVED_WEB_TLS_PORT="${LAST_REGISTERED_PORT}"

# PostgreSQL (5432) answers botnets such as PGMiner on the personas that run
# it, or on all of them when rotation is enabled. PG_PORT overrides (0 disables).
DEFAULT_PG_PORT=0
case "${PERSONA}" in
    ubuntu-amd64|endeavouros|debian-riscv|raspios|fedora|openeuler-loongarch|opensuse-leap|almalinux-ua|astra-linux|redstar|freebsd-amd64|freebsd-arm64|openbsd-arm64|dragonflybsd|aix|solaris11|haiku|windows11|windows-server-2022|windows-server-2025|random)
        DEFAULT_PG_PORT=5432 ;;
    *) ;;
esac
if [ "${ROTATE_ENABLED}" = "1" ]; then
    DEFAULT_PG_PORT=5432
fi
register_service_port pgsql  --pg-port      PG_PORT      "${PG_PORT}"      "${DEFAULT_PG_PORT}"  0
RESOLVED_PG_PORT="${LAST_REGISTERED_PORT}"

# Redis (6379) answers cron-planting and replication botnets on the personas
# that run it, or on all of them when rotation is enabled. REDIS_PORT
# overrides (0 disables).
DEFAULT_REDIS_PORT=0
case "${PERSONA}" in
    ubuntu-amd64|debian-amd64|debian-riscv|endeavouros|raspios|fedora|openeuler-loongarch|opensuse-leap|almalinux-ua|astra-linux|redstar|nixos|freebsd-amd64|freebsd-arm64|openbsd-arm64|dragonflybsd|aix|solaris11|haiku|macos|windows11|windows-server-2022|windows-server-2025|random)
        DEFAULT_REDIS_PORT=6379 ;;
    *) ;;
esac
if [ "${ROTATE_ENABLED}" = "1" ]; then
    DEFAULT_REDIS_PORT=6379
fi
register_service_port redis  --redis-port   REDIS_PORT   "${REDIS_PORT}"   "${DEFAULT_REDIS_PORT}"  0
RESOLVED_REDIS_PORT="${LAST_REGISTERED_PORT}"

# Styx (6666) serves the Inferno persona's read-only export to whoever mounts
# it, and is open on every persona when rotation is enabled. STYX_PORT
# overrides (0 disables).
DEFAULT_STYX_PORT=0
# Inferno is the only Styx persona. Linux-only and Windows-only pools never reach it.
if [ "${PERSONA}" = "inferno" ] || [ "${PERSONA}" = "random" ]; then
    DEFAULT_STYX_PORT=6666
elif [ "${ROTATE_ENABLED}" = "1" ] && [ "${PERSONA_POOL}" != "linux" ] && [ "${PERSONA_POOL}" != "windows" ]; then
    DEFAULT_STYX_PORT=6666
fi
register_service_port styx   --styx-port    STYX_PORT    "${STYX_PORT}"    "${DEFAULT_STYX_PORT}" 0
RESOLVED_STYX_PORT="${LAST_REGISTERED_PORT}"

# The persona's other web applications listen on their own ports: Next.js on
# 3000, Apache with Movable Type on 8000, GeoServer and Kestra sharing 8080 by path,
# the Docker Engine API on 2375 (feasible Linux and modern Windows personas), and the
# Ubuntu and Raspberry Pi personas' Vite dev server on 5173 (all plain HTTP). By default
# (on port 22) open the ones this persona runs — or all of them when rotation
# is enabled so any rotated persona's web apps are reachable.
# WEB_EXTRA_PORTS overrides the list (space-separated; empty disables).
# The local web UI's HTTP_PORT (default 18080) always wins if it collides.
if [ "${WEB_EXTRA_PORTS}" = "unset" ]; then
    WEB_EXTRA_PORTS=""
    if [ "${PORT}" -eq 22 ]; then
        if [ "${ROTATE_ENABLED}" = "1" ]; then
            if [ "${PERSONA_POOL}" = "windows" ]; then
                WEB_EXTRA_PORTS="2375 3000 8000 8080"
            else
                WEB_EXTRA_PORTS="2375 3000 5173 8000 8080"
            fi
        else
            case "${PERSONA}" in
                ubuntu-amd64|raspios|random)
                    WEB_EXTRA_PORTS="2375 3000 5173 8000 8080" ;;
                debian-riscv|fedora|openeuler-loongarch|opensuse-leap|almalinux-ua|astra-linux|windows11|windows-server-2022|windows-server-2025)
                    WEB_EXTRA_PORTS="2375 3000 8000 8080" ;;
                debian-amd64|endeavouros|nixos|wolfi|openwrt)
                    WEB_EXTRA_PORTS="2375" ;;
                redstar)
                    WEB_EXTRA_PORTS="2375 8000 8080" ;;
                freebsd-amd64|freebsd-arm64|openbsd-arm64|dragonflybsd|aix)
                    WEB_EXTRA_PORTS="3000 8000 8080" ;;
                haiku) WEB_EXTRA_PORTS="3000 8000 8080" ;;
                solaris11|openvms) WEB_EXTRA_PORTS="8000 8080" ;;
                *) ;;
            esac
        fi
    fi
fi
WEB_PORTS_LIST=""
RESOLVED_WEB_EXTRA_PORTS=""
for extra_port in ${WEB_EXTRA_PORTS}; do
    validate_port "${extra_port}" "WEB_EXTRA_PORTS" 0
    if [ "${extra_port}" -eq "${HTTP_PORT}" ]; then
        printf 'note: skipping web decoy port %s, which the web UI uses (set HTTP_PORT to another port to open it).\n' "${extra_port}" >&2
        continue
    fi
    case " ${ACTIVE_PORTS} " in
        *" ${extra_port} "*)
            die "WEB_EXTRA_PORTS (${extra_port}) conflicts with another enabled service port (${ACTIVE_PORT_SPECS})"
            ;;
    esac
    ACTIVE_PORTS="${ACTIVE_PORTS:+${ACTIVE_PORTS} }${extra_port}"
    ACTIVE_PORT_SPECS="${ACTIVE_PORT_SPECS:+${ACTIVE_PORT_SPECS} }web:${extra_port}"
    WEB_PORTS_LIST="${WEB_PORTS_LIST:+${WEB_PORTS_LIST},}${extra_port}"
    RESOLVED_WEB_EXTRA_PORTS="${RESOLVED_WEB_EXTRA_PORTS:+${RESOLVED_WEB_EXTRA_PORTS} }${extra_port}"
done
SERVICE_PORT_FLAGS="${SERVICE_PORT_FLAGS:+${SERVICE_PORT_FLAGS} }--web-ports=${WEB_PORTS_LIST}"

# Fail fast before SSH or go build if either required token (bots or llm) is missing.
read_token_file() {
    if [ -s "$1" ]; then
        awk '!/^[[:space:]]*#/ && NF {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "")
            if ($0 ~ /^[^=]+=.+$/ && $0 !~ /^[^=]+==+$/) {
                sub(/^[^=]*=/, "")
                gsub(/^[[:space:]]+|[[:space:]]+$/, "")
            }
            print
            exit
        }' "$1"
    fi
}

BOTS_TOKEN_FILE="${BOTS_TOKEN_FILE:-${HOME:-}/.tok/bots}"
LLM_TOKEN_FILE="${LLM_TOKEN_FILE:-${HOME:-}/.tok/llm}"
BEAMLINE_TOKEN_FILE="${BEAMLINE_TOKEN_FILE:-${HOME:-}/.tok/beamline-con}"

BOTS_TOKEN_VAL="${MASTER_TOKEN:-}"
if [ -z "${BOTS_TOKEN_VAL}" ]; then
    BOTS_TOKEN_VAL="$(read_token_file "${BOTS_TOKEN_FILE}")"
fi
if [ -z "${BOTS_TOKEN_VAL}" ]; then
    die "missing bots master token (set MASTER_TOKEN or create ${BOTS_TOKEN_FILE})"
fi

LLM_TOKEN_VAL="${LLM_API_KEY:-${GEMINI_API_KEY:-}}"
if [ -z "${LLM_TOKEN_VAL}" ]; then
    LLM_TOKEN_VAL="$(read_token_file "${LLM_TOKEN_FILE}")"
fi
if [ -z "${LLM_TOKEN_VAL}" ]; then
    die "missing LLM API token (set LLM_API_KEY/GEMINI_API_KEY or create ${LLM_TOKEN_FILE})"
fi

BEAMLINE_TOKEN_VAL="${ATOMDRIFT_TOKEN:-}"
if [ -z "${BEAMLINE_TOKEN_VAL}" ]; then
    BEAMLINE_TOKEN_VAL="$(read_token_file "${BEAMLINE_TOKEN_FILE}")"
fi
if [ -z "${BEAMLINE_TOKEN_VAL}" ]; then
    printf 'warning: missing Atomdrift Beamline token (set ATOMDRIFT_TOKEN or create %s); Beamline uploads will be unauthenticated\n' "${BEAMLINE_TOKEN_FILE}" >&2
fi

format_listen_stream() {
    p="$1"
    if [ -n "${LISTEN}" ]; then
        case "${LISTEN}" in
            \[*\]) printf '%s:%s' "${LISTEN}" "${p}" ;;
            *:*)   printf '[%s]:%s' "${LISTEN}" "${p}" ;;
            *)     printf '%s:%s' "${LISTEN}" "${p}" ;;
        esac
    else
        printf '%s' "${p}"
    fi
}

is_dynamic_web_port() {
    cand="$1"
    if [ "${cand}" -lt 1024 ]; then
        return 1
    fi
    case " ${RESOLVED_WEB_EXTRA_PORTS} " in
        *" ${cand} "*) return 0 ;;
        *) return 1 ;;
    esac
}

if [ "${HAS_BASE_IMAGE}" = "1" ]; then
    PREPARE_UNIT_SUFFIX=" ${PREPARE_NAME}.service"
    BASE_FLAG="--base=/usr/share/confusshion/${BASE_SUBDIR}/base.mounts"
    READ_ONLY_BASE_LINE="ReadOnlyPaths=/usr/share/confusshion/${BASE_SUBDIR}"
else
    PREPARE_UNIT_SUFFIX=""
    BASE_FLAG=""
    READ_ONLY_BASE_LINE="# Synthetic persona (no mounted base image)."
fi

TMPDIR_DEPLOY="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_DEPLOY}"' EXIT

map_goarch() {
    case "$1" in
        x86_64|amd64)  printf 'amd64' ;;
        aarch64|arm64) printf 'arm64' ;;
        riscv64)       printf 'riscv64' ;;
        *) die "unsupported target architecture: $1" ;;
    esac
}

is_remote=0
if [ -n "${HOST}" ] && [ "${HOST}" != "localhost" ] && [ "${HOST}" != "127.0.0.1" ]; then
    is_remote=1
fi

if [ "${is_remote}" -eq 1 ]; then
    TARGET_UNAME="$(ssh "${HOST}" 'uname -s -m')"
    TARGET_OS="${TARGET_UNAME%% *}"
    TARGET_MACHINE="${TARGET_UNAME##* }"
else
    TARGET_OS="$(uname -s)"
    TARGET_MACHINE="$(uname -m)"
fi

case "${TARGET_OS}" in
    Linux)   GOOS_TARGET="linux" ;;
    FreeBSD) GOOS_TARGET="freebsd" ;;
    *)       die "deployment requires a Linux or FreeBSD target (got ${TARGET_OS}; pass HOST=<host>)" ;;
esac

GOARCH_TARGET="$(map_goarch "${TARGET_MACHINE}")"
BIN_LOCAL="${TMPDIR_DEPLOY}/confusshion"

printf '==> Building static %s/%s binary...\n' "${TARGET_OS}" "${GOARCH_TARGET}"
(
    cd "${REPO_ROOT}"
    GOTOOLCHAIN=auto CGO_ENABLED=0 GOOS="${GOOS_TARGET}" GOARCH="${GOARCH_TARGET}" \
        go build -trimpath -ldflags='-s -w' -o "${BIN_LOCAL}" .
)

# Stage required bots and LLM tokens, plus optional Beamline token (0600), for the service env file.
(umask 077 && printf '%s\n' "${BOTS_TOKEN_VAL}" > "${TMPDIR_DEPLOY}/bots.token")
(umask 077 && printf '%s\n' "${LLM_TOKEN_VAL}" > "${TMPDIR_DEPLOY}/llm.token")
if [ -n "${BEAMLINE_TOKEN_VAL}" ]; then
    (umask 077 && printf '%s\n' "${BEAMLINE_TOKEN_VAL}" > "${TMPDIR_DEPLOY}/beamline.token")
fi
unset BOTS_TOKEN_VAL LLM_TOKEN_VAL BEAMLINE_TOKEN_VAL

CANARY_DIR="${CANARY_DIR:-${HOME:-}/.canaries}"
EXPECTED_CANARY_FILES="webbug.url handover.docx Q4-Executive-Compensation.pdf dns.domain mysql.sql wireguard.conf kubeconfig webdav.url"
if [ ! -d "${CANARY_DIR}" ]; then
    printf 'warning: canary directory %s does not exist; skipping canary tokens (%s)\n' "${CANARY_DIR}" "${EXPECTED_CANARY_FILES}" >&2
elif [ -z "$(ls -A "${CANARY_DIR}" 2>/dev/null || true)" ]; then
    printf 'warning: canary directory %s is empty; skipping canary tokens (%s)\n' "${CANARY_DIR}" "${EXPECTED_CANARY_FILES}" >&2
else
    for canary_file in ${EXPECTED_CANARY_FILES}; do
        if [ ! -s "${CANARY_DIR}/${canary_file}" ]; then
            printf 'warning: %s/%s not found; skipping that canary token\n' "${CANARY_DIR}" "${canary_file}" >&2
        fi
    done
    printf '==> Packaging canary token files from %s...\n' "${CANARY_DIR}"
    (umask 077 && COPYFILE_DISABLE=1 tar -cf "${TMPDIR_DEPLOY}/canaries.tar" -C "${CANARY_DIR}" .)
fi

write_deploy_conf() {
    cat > "${TMPDIR_DEPLOY}/deploy.conf" <<EOF
PORT=$(sh_quote "${PORT}")
RESOLVED_TELNET_PORT=$(sh_quote "${RESOLVED_TELNET_PORT}")
RESOLVED_WEB_PORT=$(sh_quote "${RESOLVED_WEB_PORT}")
RESOLVED_WEB_TLS_PORT=$(sh_quote "${RESOLVED_WEB_TLS_PORT}")
RESOLVED_WEB_EXTRA_PORTS=$(sh_quote "${RESOLVED_WEB_EXTRA_PORTS}")
RESOLVED_PG_PORT=$(sh_quote "${RESOLVED_PG_PORT}")
RESOLVED_REDIS_PORT=$(sh_quote "${RESOLVED_REDIS_PORT}")
RESOLVED_STYX_PORT=$(sh_quote "${RESOLVED_STYX_PORT}")
HTTP_HOST=$(sh_quote "${HTTP_HOST}")
HTTP_PORT=$(sh_quote "${HTTP_PORT}")
ACTIVE_PORTS=$(sh_quote "${ACTIVE_PORTS}")
ACTIVE_PORT_SPECS=$(sh_quote "${ACTIVE_PORT_SPECS}")
SERVICE_PORT_FLAGS=$(sh_quote "${SERVICE_PORT_FLAGS}")
LISTEN=$(sh_quote "${LISTEN}")
ISO_URL=$(sh_quote "${ISO_URL}")
ELEVATE=$(sh_quote "${SUDO}")
SERVICE_NAME=$(sh_quote "${SERVICE_NAME}")
BASE_SUBDIR=$(sh_quote "${BASE_SUBDIR}")
PERSONA_NAME=$(sh_quote "${PERSONA}")
HAS_BASE_IMAGE=$(sh_quote "${HAS_BASE_IMAGE}")
ROTATE_VAL=$(sh_quote "${ROTATE}")
PERSONA_POOL_VAL=$(sh_quote "${PERSONA_POOL}")
EOF
}

render_linux_units() {
    out_dir="$1"
    streams_file="${out_dir}/listen_streams.conf"
    : > "${streams_file}"
    for p in ${ACTIVE_PORTS}; do
        if is_dynamic_web_port "${p}"; then
            continue
        fi
        printf 'ListenStream=%s\n' "$(format_listen_stream "${p}")" >> "${streams_file}"
    done
    awk -v sfile="${streams_file}" -v svc="${SERVICE_NAME}" '
        /__LISTEN_STREAMS__/ {
            while ((getline line < sfile) > 0) print line
            close(sfile)
            next
        }
        { gsub(/__SERVICE_NAME__/, svc); print }
    ' "${REPO_ROOT}/deploy/systemd/confusshion.socket" > "${out_dir}/${SERVICE_NAME}.socket"
    rm -f "${streams_file}"

    if [ "${HAS_BASE_IMAGE}" = "1" ]; then
        sed \
            -e "s|__SERVICE_NAME__|${SERVICE_NAME}|g" \
            -e "s|__PERSONA__|${PERSONA}|g" \
            -e "s|__PERSONA_DESC__|${PERSONA_DESC}|g" \
            -e "s|__BASE_SUBDIR__|${BASE_SUBDIR}|g" \
            "${REPO_ROOT}/deploy/systemd/confusshion-prepare.service" \
            > "${out_dir}/${PREPARE_NAME}.service"
    fi

    bind_file="${out_dir}/socket_bind_allow.conf"
    : > "${bind_file}"
    if [ "${HTTP_PORT}" -gt 0 ]; then
        printf 'SocketBindAllow=tcp:%s\n' "${HTTP_PORT}" >> "${bind_file}"
    fi
    for ep in ${RESOLVED_WEB_EXTRA_PORTS}; do
        if [ "${ep}" -ge 1024 ]; then
            printf 'SocketBindAllow=tcp:%s\n' "${ep}" >> "${bind_file}"
        fi
    done
    if [ ! -s "${bind_file}" ]; then
        printf '# No local listening binds permitted.\n' >> "${bind_file}"
    fi

    persona_pool_flag=""
    if [ -n "${PERSONA_POOL}" ]; then
        persona_pool_flag="--persona-pool=${PERSONA_POOL}"
    fi
    sed \
        -e "s|__SERVICE_NAME__|${SERVICE_NAME}|g" \
        -e "s|__PERSONA__|${PERSONA}|g" \
        -e "s|__PERSONA_DESC__|${PERSONA_DESC}|g" \
        -e "s|__BASE_SUBDIR__|${BASE_SUBDIR}|g" \
        -e "s|__PREPARE_UNIT_SUFFIX__|${PREPARE_UNIT_SUFFIX}|g" \
        -e "s|__BASE_FLAG__|${BASE_FLAG}|g" \
        -e "s|__READ_ONLY_BASE_LINE__|${READ_ONLY_BASE_LINE}|g" \
        -e "s|__ROTATE__|${ROTATE}|g" \
        -e "s|__PERSONA_POOL_FLAG__|${persona_pool_flag}|g" \
        -e "s|__PORT_FLAGS__|${SERVICE_PORT_FLAGS}|g" \
        -e "s|__HOSTNAME__|${PERSONA_HOSTNAME}|g" \
        -e "s|__HTTP_HOST__|${HTTP_HOST}|g" \
        -e "s|__HTTP_PORT__|${HTTP_PORT}|g" \
        "${REPO_ROOT}/deploy/systemd/confusshion.service" \
        | awk -v bfile="${bind_file}" '
            /__SOCKET_BIND_ALLOW__/ {
                while ((getline line < bfile) > 0) print line
                close(bfile)
                next
            }
            { print }
        ' > "${out_dir}/${SERVICE_NAME}.service"
    rm -f "${bind_file}"
}

write_linux_installer() {
    cat > "${TMPDIR_DEPLOY}/install.sh" <<'EOF'
#!/bin/sh
set -eu

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

STAGE="$1"
# shellcheck disable=SC1091
. "${STAGE}/deploy.conf"
PREPARE_NAME="${SERVICE_NAME}-prepare"

if [ "$(id -u)" -ne 0 ]; then
    if [ -n "${ELEVATE}" ]; then
        if [ "${ELEVATE}" != "sudo" ] && [ "${ELEVATE}" != "doas" ]; then
            printf 'error: unsupported privilege helper "%s" (expected sudo or doas)\n' "${ELEVATE}" >&2
            exit 1
        fi
        exec "${ELEVATE}" sh "$0" "$@"
    elif command -v sudo >/dev/null 2>&1; then
        exec sudo sh "$0" "$@"
    elif command -v doas >/dev/null 2>&1; then
        exec doas sh "$0" "$@"
    else
        printf 'error: root privileges required on %s (install sudo or doas, or pass SUDO=sudo|doas)\n' "$(hostname)" >&2
        exit 1
    fi
fi

REMOTE_BIN="/usr/local/bin/confusshion"
REMOTE_BASE_DIR="/usr/share/confusshion/${BASE_SUBDIR}"
REMOTE_CACHE_DIR="/var/cache/confusshion"
UNIT_DIR="/etc/systemd/system"

# Gracefully stop any running previous instance and its socket before checking
# ports so upgrades and port reassignments never conflict with ourselves.
systemctl stop "${SERVICE_NAME}.service" "${SERVICE_NAME}.socket" 2>/dev/null || true

format_listen_stream() {
    p="$1"
    if [ -n "${LISTEN}" ]; then
        case "${LISTEN}" in
            \[*\]) printf '%s:%s' "${LISTEN}" "${p}" ;;
            *:*)   printf '[%s]:%s' "${LISTEN}" "${p}" ;;
            *)     printf '%s:%s' "${LISTEN}" "${p}" ;;
        esac
    else
        printf '%s' "${p}"
    fi
}

ORIG_HTTP_PORT="${HTTP_PORT}"
PORTS_CHANGED=0
HTTP_PORT_CHANGED=0
if command -v ss >/dev/null 2>&1; then
    KEPT_PORTS=""
    for CHECK_PORT in ${ACTIVE_PORTS}; do
        if [ -z "${CHECK_PORT}" ] || [ "${CHECK_PORT}" -eq 0 ]; then
            continue
        fi
        CONFLICTS="$(ss -H -tlnp "sport = :${CHECK_PORT}" 2>/dev/null || true)"
        if [ -n "${CONFLICTS}" ] && [ -n "${LISTEN}" ]; then
            CONFLICTS="$(printf '%s\n' "${CONFLICTS}" | grep -E "(^|[[:space:]])(${LISTEN}|0\.0\.0\.0|\*|\[::\]):${CHECK_PORT}([[:space:]]|$)" || true)"
        fi
        if [ -n "${CONFLICTS}" ]; then
            if [ "${CHECK_PORT}" -eq "${PORT}" ]; then
                printf 'error: primary SSH port %s is already in use on %s:\n%s\n' "${CHECK_PORT}" "$(hostname)" "${CONFLICTS}" >&2
                printf 'hint: override PORT (e.g. PORT=2222) or free port %s.\n' "${CHECK_PORT}" >&2
                exit 1
            fi
            printf 'warning: port %s is already in use on %s; skipping it:\n%s\n' "${CHECK_PORT}" "$(hostname)" "${CONFLICTS}" >&2
            PORTS_CHANGED=1
            if [ "${CHECK_PORT}" -eq "${RESOLVED_TELNET_PORT}" ]; then
                RESOLVED_TELNET_PORT=0
            fi
            if [ "${CHECK_PORT}" -eq "${RESOLVED_WEB_PORT}" ]; then
                RESOLVED_WEB_PORT=0
            fi
            if [ "${CHECK_PORT}" -eq "${RESOLVED_WEB_TLS_PORT}" ]; then
                RESOLVED_WEB_TLS_PORT=0
            fi
            if [ "${CHECK_PORT}" -eq "${RESOLVED_PG_PORT}" ]; then
                RESOLVED_PG_PORT=0
            fi
            if [ "${CHECK_PORT}" -eq "${RESOLVED_REDIS_PORT}" ]; then
                RESOLVED_REDIS_PORT=0
            fi
            if [ "${CHECK_PORT}" -eq "${RESOLVED_STYX_PORT}" ]; then
                RESOLVED_STYX_PORT=0
            fi
            NEW_EXTRA=""
            for ep in ${RESOLVED_WEB_EXTRA_PORTS}; do
                if [ "${ep}" -ne "${CHECK_PORT}" ]; then
                    NEW_EXTRA="${NEW_EXTRA:+${NEW_EXTRA} }${ep}"
                fi
            done
            RESOLVED_WEB_EXTRA_PORTS="${NEW_EXTRA}"
            continue
        fi
        KEPT_PORTS="${KEPT_PORTS:+${KEPT_PORTS} }${CHECK_PORT}"
    done
    ACTIVE_PORTS="${KEPT_PORTS}"

    if [ "${HTTP_PORT}" -gt 0 ]; then
        UI_CONFLICTS="$(ss -H -tlnp "sport = :${HTTP_PORT}" 2>/dev/null || true)"
        if [ -n "${UI_CONFLICTS}" ] && [ -n "${HTTP_HOST}" ]; then
            UI_CONFLICTS="$(printf '%s\n' "${UI_CONFLICTS}" | grep -E "(^|[[:space:]])(${HTTP_HOST}|0\.0\.0\.0|\*|\[::\]):${HTTP_PORT}([[:space:]]|$)" || true)"
        fi
        if [ -n "${UI_CONFLICTS}" ]; then
            printf 'warning: local web UI port %s is already in use on %s; disabling local web UI:\n%s\n' "${HTTP_PORT}" "$(hostname)" "${UI_CONFLICTS}" >&2
            HTTP_PORT=0
            HTTP_PORT_CHANGED=1
        fi
    fi
fi

if [ "${PORTS_CHANGED}" = "1" ]; then
    WEB_PORTS_LIST=""
    for ep in ${RESOLVED_WEB_EXTRA_PORTS}; do
        WEB_PORTS_LIST="${WEB_PORTS_LIST:+${WEB_PORTS_LIST},}${ep}"
    done
    NEW_PORT_FLAGS="--port=${PORT} --telnet-port=${RESOLVED_TELNET_PORT} --web-port=${RESOLVED_WEB_PORT} --web-tls-port=${RESOLVED_WEB_TLS_PORT} --pg-port=${RESOLVED_PG_PORT} --redis-port=${RESOLVED_REDIS_PORT} --styx-port=${RESOLVED_STYX_PORT} --web-ports=${WEB_PORTS_LIST}"
    STREAMS_FILE="${STAGE}/listen_streams.conf"
    : > "${STREAMS_FILE}"
    for p in ${ACTIVE_PORTS}; do
        if [ "${p}" -ge 1024 ]; then
            case " ${RESOLVED_WEB_EXTRA_PORTS} " in
                *" ${p} "*) continue ;;
                *) ;;
            esac
        fi
        printf 'ListenStream=%s\n' "$(format_listen_stream "${p}")" >> "${STREAMS_FILE}"
    done
    awk -v sfile="${STREAMS_FILE}" '
        /^ListenStream=/ {
            if (!done) {
                while ((getline line < sfile) > 0) print line
                close(sfile)
                done = 1
            }
            next
        }
        { print }
    ' "${STAGE}/${SERVICE_NAME}.socket" > "${STAGE}/${SERVICE_NAME}.socket.new"
    mv -f "${STAGE}/${SERVICE_NAME}.socket.new" "${STAGE}/${SERVICE_NAME}.socket"
    rm -f "${STREAMS_FILE}"
    sed -i "s|${SERVICE_PORT_FLAGS}|${NEW_PORT_FLAGS}|g" "${STAGE}/${SERVICE_NAME}.service"
    SERVICE_PORT_FLAGS="${NEW_PORT_FLAGS}"
fi

if [ "${HTTP_PORT_CHANGED}" = "1" ]; then
    sed -i \
        -e "s|--http-port=[0-9]*|--http-port=0|g" \
        -e "s|^SocketBindAllow=tcp:${ORIG_HTTP_PORT}$|# Web UI disabled (--http-port=0).|" \
        "${STAGE}/${SERVICE_NAME}.service"
fi

# Earlier builds set CacheDirectory=confusshion with DynamicUser=yes, which
# turned /var/cache/confusshion into a symlink to private/confusshion owned by
# a transient UID. Replace any such symlink with a real root-owned directory so
# confusshion-prepare.service (which drops CAP_DAC_OVERRIDE) can write to it.
if [ -L "${REMOTE_CACHE_DIR}" ]; then
    systemctl stop "${SERVICE_NAME}.service" 2>/dev/null || true
    rm -f "${REMOTE_CACHE_DIR}"
fi
install -d -o root -g root -m 0755 /usr/local/bin "${REMOTE_BASE_DIR}" "${REMOTE_CACHE_DIR}" "/etc/${SERVICE_NAME}"
chown root:root "${REMOTE_CACHE_DIR}" "${REMOTE_BASE_DIR}"
chmod 0755 "${REMOTE_CACHE_DIR}" "${REMOTE_BASE_DIR}"

install -o root -g root -m 0755 "${STAGE}/confusshion" "${REMOTE_BIN}.new"
mv -f "${REMOTE_BIN}.new" "${REMOTE_BIN}"

if [ ! -f "/etc/${SERVICE_NAME}/env" ]; then
    cat > "/etc/${SERVICE_NAME}/env" <<'ENVEOF'
# Optional environment overrides (0600 root:root).
# Examples:
#   ATOMDRIFT_TOKEN=...
#   MASTER_TOKEN=...
#   LLM_API_KEY=...
#   NTFY_TOKEN=...
#   CONFUSSHION_EXTRA_ARGS=--llm-url=https://router.atomdrift.net/v1 --llm-model=Qwen/Qwen3.8-27B
ENVEOF
    chown root:root "/etc/${SERVICE_NAME}/env"
    chmod 0600 "/etc/${SERVICE_NAME}/env"
fi

if [ -s "${STAGE}/bots.token" ]; then
    sed -i '/^MASTER_TOKEN=/d' "/etc/${SERVICE_NAME}/env"
    printf 'MASTER_TOKEN=%s\n' "$(head -n 1 "${STAGE}/bots.token")" >> "/etc/${SERVICE_NAME}/env"
    chown root:root "/etc/${SERVICE_NAME}/env"
    chmod 0600 "/etc/${SERVICE_NAME}/env"
fi

if [ -s "${STAGE}/llm.token" ]; then
    sed -i '/^LLM_API_KEY=/d' "/etc/${SERVICE_NAME}/env"
    printf 'LLM_API_KEY=%s\n' "$(head -n 1 "${STAGE}/llm.token")" >> "/etc/${SERVICE_NAME}/env"
    chown root:root "/etc/${SERVICE_NAME}/env"
    chmod 0600 "/etc/${SERVICE_NAME}/env"
fi

if [ -s "${STAGE}/beamline.token" ]; then
    sed -i '/^ATOMDRIFT_TOKEN=/d' "/etc/${SERVICE_NAME}/env"
    printf 'ATOMDRIFT_TOKEN=%s\n' "$(head -n 1 "${STAGE}/beamline.token")" >> "/etc/${SERVICE_NAME}/env"
    chown root:root "/etc/${SERVICE_NAME}/env"
    chmod 0600 "/etc/${SERVICE_NAME}/env"
fi

if [ -s "${STAGE}/canaries.tar" ]; then
    rm -rf "/etc/${SERVICE_NAME}/canaries"
    install -d -o root -g root -m 0755 "/etc/${SERVICE_NAME}/canaries"
    tar -xf "${STAGE}/canaries.tar" -C "/etc/${SERVICE_NAME}/canaries"
    chown -R root:root "/etc/${SERVICE_NAME}/canaries"
    find "/etc/${SERVICE_NAME}/canaries" -type d -exec chmod 0755 {} +
    find "/etc/${SERVICE_NAME}/canaries" -type f -exec chmod 0644 {} +
fi

if [ -n "${ISO_URL}" ]; then
    sed -i '/^CONFUSSHION_PREPARE_ARGS=/d' "/etc/${SERVICE_NAME}/env"
    printf 'CONFUSSHION_PREPARE_ARGS=--iso-url=%s\n' "${ISO_URL}" >> "/etc/${SERVICE_NAME}/env"
fi

install -o root -g root -m 0644 "${STAGE}/${SERVICE_NAME}.socket" "${UNIT_DIR}/${SERVICE_NAME}.socket"
if [ -f "${STAGE}/${PREPARE_NAME}.service" ]; then
    install -o root -g root -m 0644 "${STAGE}/${PREPARE_NAME}.service" "${UNIT_DIR}/${PREPARE_NAME}.service"
elif [ -f "${UNIT_DIR}/${PREPARE_NAME}.service" ]; then
    systemctl disable --now "${PREPARE_NAME}.service" 2>/dev/null || true
    rm -f "${UNIT_DIR}/${PREPARE_NAME}.service"
fi
install -o root -g root -m 0644 "${STAGE}/${SERVICE_NAME}.service" "${UNIT_DIR}/${SERVICE_NAME}.service"

if command -v restorecon >/dev/null 2>&1; then
    restorecon -F \
        "${REMOTE_BIN}" \
        "/etc/${SERVICE_NAME}" \
        "/etc/${SERVICE_NAME}/env" \
        "${UNIT_DIR}/${SERVICE_NAME}.socket" \
        "${UNIT_DIR}/${SERVICE_NAME}.service" 2>/dev/null || true
    if [ -f "${UNIT_DIR}/${PREPARE_NAME}.service" ]; then
        restorecon -F "${UNIT_DIR}/${PREPARE_NAME}.service" 2>/dev/null || true
    fi
fi

systemctl daemon-reload
if [ -f "${UNIT_DIR}/${PREPARE_NAME}.service" ]; then
    systemd-analyze verify \
        "${UNIT_DIR}/${SERVICE_NAME}.socket" \
        "${UNIT_DIR}/${PREPARE_NAME}.service" \
        "${UNIT_DIR}/${SERVICE_NAME}.service"
    systemctl enable "${PREPARE_NAME}.service" "${SERVICE_NAME}.socket" "${SERVICE_NAME}.service"
    printf '==> Preparing %s base images (fetches/caches on first run)...\n' "${BASE_SUBDIR}"
    systemctl restart "${PREPARE_NAME}.service"
else
    systemd-analyze verify \
        "${UNIT_DIR}/${SERVICE_NAME}.socket" \
        "${UNIT_DIR}/${SERVICE_NAME}.service"
    systemctl enable "${SERVICE_NAME}.socket" "${SERVICE_NAME}.service"
fi

open_iptables_family() {
    ipt="$1"
    if ! command -v "${ipt}" >/dev/null 2>&1; then
        return 1
    fi
    rules="$("${ipt}" -S INPUT 2>/dev/null || true)"
    if [ -z "${rules}" ]; then
        return 1
    fi
    # Only touch iptables if INPUT is actively filtering (policy DROP/REJECT or a DROP/REJECT rule).
    if ! printf '%s\n' "${rules}" | grep -Eq '^-P INPUT (DROP|REJECT)$| -j (DROP|REJECT)([[:space:]]|$)'; then
        return 1
    fi
    opened=""
    for p in ${ACTIVE_PORTS}; do
        if [ -z "${p}" ] || [ "${p}" -eq 0 ]; then
            continue
        fi
        if "${ipt}" -C INPUT -p tcp --dport "${p}" -j ACCEPT >/dev/null 2>&1 \
            || "${ipt}" -C INPUT -p tcp --dport "${p}" -m comment --comment "${SERVICE_NAME}" -j ACCEPT >/dev/null 2>&1; then
            continue
        fi
        # Insert right before the first DROP/REJECT rule so we are not shadowed by a catch-all reject.
        drop_line="$("${ipt}" -L INPUT --line-numbers -n 2>/dev/null | awk '$2 == "DROP" || $2 == "REJECT" { print $1; exit }')"
        if [ -n "${drop_line}" ]; then
            "${ipt}" -I INPUT "${drop_line}" -p tcp --dport "${p}" -m comment --comment "${SERVICE_NAME}" -j ACCEPT 2>/dev/null \
                || "${ipt}" -I INPUT "${drop_line}" -p tcp --dport "${p}" -j ACCEPT 2>/dev/null || continue
        else
            "${ipt}" -A INPUT -p tcp --dport "${p}" -m comment --comment "${SERVICE_NAME}" -j ACCEPT 2>/dev/null \
                || "${ipt}" -A INPUT -p tcp --dport "${p}" -j ACCEPT 2>/dev/null || continue
        fi
        opened="${opened:+${opened} }${p}/tcp"
    done
    if [ -n "${opened}" ]; then
        printf '==> Opened ports in active %s: %s\n' "${ipt}" "${opened}"
    fi
    return 0
}

open_linux_firewall() {
    if [ -z "${ACTIVE_PORTS}" ]; then
        return 0
    fi

    # 1. ufw (only if already active; never enable an inactive firewall)
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status:[[:space:]]*active'; then
        ufw_status="$(ufw status 2>/dev/null || true)"
        opened=""
        for p in ${ACTIVE_PORTS}; do
            if [ -z "${p}" ] || [ "${p}" -eq 0 ]; then
                continue
            fi
            if printf '%s\n' "${ufw_status}" | grep -Eq "^${p}(/tcp)?([[:space:]]|\(v6\)).*ALLOW"; then
                continue
            fi
            if ufw allow "${p}/tcp" comment "${SERVICE_NAME}" >/dev/null 2>&1; then
                opened="${opened:+${opened} }${p}/tcp"
            fi
        done
        if [ -n "${opened}" ]; then
            printf '==> Opened ports in active ufw: %s\n' "${opened}"
        fi
        return 0
    fi

    # 2. firewalld (only if already running)
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        opened=""
        for p in ${ACTIVE_PORTS}; do
            if [ -z "${p}" ] || [ "${p}" -eq 0 ]; then
                continue
            fi
            changed=0
            if ! firewall-cmd --query-port="${p}/tcp" >/dev/null 2>&1; then
                firewall-cmd --add-port="${p}/tcp" >/dev/null 2>&1 && changed=1
            fi
            if ! firewall-cmd --permanent --query-port="${p}/tcp" >/dev/null 2>&1; then
                firewall-cmd --permanent --add-port="${p}/tcp" >/dev/null 2>&1 && changed=1
            fi
            if [ "${changed}" = "1" ]; then
                opened="${opened:+${opened} }${p}/tcp"
            fi
        done
        if [ -n "${opened}" ]; then
            printf '==> Opened ports in active firewalld: %s\n' "${opened}"
        fi
        return 0
    fi

    # 3. Raw iptables / ip6tables (only if INPUT has DROP/REJECT policy or rules)
    ipt_active=0
    if open_iptables_family iptables; then
        ipt_active=1
    fi
    if open_iptables_family ip6tables; then
        ipt_active=1
    fi
    if [ "${ipt_active}" = "1" ]; then
        if command -v netfilter-persistent >/dev/null 2>&1; then
            netfilter-persistent save >/dev/null 2>&1 || true
        fi
        return 0
    fi

    # 4. Native nftables (only if an input hook chain actively drops/rejects)
    if command -v nft >/dev/null 2>&1; then
        nft_target="$(nft list ruleset 2>/dev/null | awk '
            /^table / { fam=$2; tbl=$3; next }
            /^[[:space:]]*chain / { ch=$2; in_input=0; restrictive=0; next }
            /type filter hook input/ {
                in_input=1
                if ($0 ~ /policy (drop|reject)/) restrictive=1
                next
            }
            in_input && /(^|[[:space:]])(drop|reject)([[:space:];]|$)/ { restrictive=1 }
            /^[[:space:]]*\}/ {
                if (in_input && restrictive) {
                    print fam, tbl, ch
                    exit
                }
                in_input=0; restrictive=0
            }
        ' || true)"
        if [ -n "${nft_target}" ]; then
            # shellcheck disable=SC2086
            set -- ${nft_target}
            nft_fam="$1"
            nft_tbl="$2"
            nft_ch="$3"
            chain_rules="$(nft list chain "${nft_fam}" "${nft_tbl}" "${nft_ch}" 2>/dev/null || true)"
            opened=""
            for p in ${ACTIVE_PORTS}; do
                if [ -z "${p}" ] || [ "${p}" -eq 0 ]; then
                    continue
                fi
                if printf '%s\n' "${chain_rules}" | grep -Eq "tcp dport (\{[^}]*[^0-9])?${p}([^0-9]|$).*accept"; then
                    continue
                fi
                if nft insert rule "${nft_fam}" "${nft_tbl}" "${nft_ch}" tcp dport "${p}" accept comment "\"${SERVICE_NAME}\"" >/dev/null 2>&1; then
                    opened="${opened:+${opened} }${p}/tcp"
                fi
            done
            if [ -n "${opened}" ]; then
                printf '==> Opened ports in active nftables (%s %s %s): %s\n' "${nft_fam}" "${nft_tbl}" "${nft_ch}" "${opened}"
            fi
        fi
    fi
}

open_linux_firewall

systemctl stop "${SERVICE_NAME}.service" 2>/dev/null || true
systemctl restart "${SERVICE_NAME}.socket"
systemctl start "${SERVICE_NAME}.service"

install -d -m 0755 /etc/confusshion
printf '%s\n' "${PERSONA_NAME}" > /etc/confusshion/persona
chmod 0644 /etc/confusshion/persona

systemctl --no-pager status "${SERVICE_NAME}.socket" "${SERVICE_NAME}.service" | head -n 40
systemd-analyze security "${SERVICE_NAME}.service" | tail -n 15
EOF
    chmod 0755 "${TMPDIR_DEPLOY}/install.sh"
}

write_freebsd_rc_script() {
    # Note: FreeBSD rc.subr reserves ${name}_flags, so we name our custom
    # argument variable ${name}_args and pass `--` before /usr/bin/env so
    # daemon(8) getopt_long never consumes confusshion flags.
    rc_name="$(printf '%s' "${SERVICE_NAME}" | tr '-' '_')"
    fb_base_flag=""
    if [ "${HAS_BASE_IMAGE}" = "1" ]; then
        fb_base_flag="--base=/usr/local/share/confusshion/${BASE_SUBDIR}/base.mounts"
    fi

    cat > "${TMPDIR_DEPLOY}/${SERVICE_NAME}.rc" <<EOF
#!/bin/sh
# PROVIDE: ${rc_name}
# REQUIRE: NETWORKING LOGIN
# KEYWORD: shutdown

. /etc/rc.subr

name="${rc_name}"
rcvar="${rc_name}_enable"

load_rc_config "\$name"

: "\${${rc_name}_enable:=NO}"
: "\${${rc_name}_user:=confusshion}"
: "\${${rc_name}_envfile:=/usr/local/etc/${SERVICE_NAME}/env}"
: "\${${rc_name}_logfile:=/var/log/${SERVICE_NAME}.log}"
: "\${${rc_name}_statedir:=/var/db/${SERVICE_NAME}}"
: "\${${rc_name}_cachedir:=/var/cache/confusshion}"
: "\${${rc_name}_dist:=${PERSONA}}"
: "\${${rc_name}_rotate:=${ROTATE}}"
: "\${${rc_name}_persona_pool:=${PERSONA_POOL}}"
: "\${${rc_name}_hostname:=${PERSONA_HOSTNAME}}"
: "\${${rc_name}_listen:=${LISTEN}}"
: "\${${rc_name}_port_flags:=${SERVICE_PORT_FLAGS}}"
: "\${${rc_name}_http_host:=${HTTP_HOST}}"
: "\${${rc_name}_http_port:=${HTTP_PORT}}"
: "\${${rc_name}_ntfy_topic:=${NTFY_TOPIC}}"
: "\${${rc_name}_base_flag:=${fb_base_flag}}"
: "\${${rc_name}_extra_args:=}"

pidfile="/var/run/${SERVICE_NAME}.pid"
child_pidfile="/var/run/${SERVICE_NAME}.child.pid"
procname="/usr/local/bin/confusshion"
start_cmd="${rc_name}_start"
stop_cmd="${rc_name}_stop"
status_cmd="${rc_name}_status"

${rc_name}_start()
{
    umask 077
    install -d -o "\$${rc_name}_user" -g "\$${rc_name}_user" -m 0700 "\$${rc_name}_statedir"
    touch "\$${rc_name}_logfile"
    chown "\$${rc_name}_user":wheel "\$${rc_name}_logfile"
    chmod 0640 "\$${rc_name}_logfile"

    # Load 0600 root-owned secrets into environment before daemon(8) drops privileges.
    if [ -r "\$${rc_name}_envfile" ]; then
        set -a
        # shellcheck disable=SC1090
        . "\$${rc_name}_envfile"
        set +a
    fi

    set -- \
        --dist="\$${rc_name}_dist" \
        --rotate="\$${rc_name}_rotate" \
        --cache-dir="\$${rc_name}_cachedir" \
        --hostname="\$${rc_name}_hostname" \
        --db="\$${rc_name}_statedir/confusshion.db" \
        --host-key="\$${rc_name}_statedir/ssh_host_rsa_key" \
        --http-host="\$${rc_name}_http_host" \
        --http-port="\$${rc_name}_http_port" \
        --canary-dir="/usr/local/etc/${SERVICE_NAME}/canaries"

    if [ -n "\$${rc_name}_persona_pool" ]; then
        set -- "\$@" --persona-pool="\$${rc_name}_persona_pool"
    fi
    if [ -n "\$${rc_name}_port_flags" ]; then
        # shellcheck disable=SC2086
        set -- "\$@" \$${rc_name}_port_flags
    fi
    if [ -n "\$${rc_name}_listen" ]; then
        set -- "\$@" --listen="\$${rc_name}_listen" --web-listen="\$${rc_name}_listen"
    fi
    if [ -n "\$${rc_name}_base_flag" ]; then
        set -- "\$@" "\$${rc_name}_base_flag"
    fi
    if [ -n "\$${rc_name}_ntfy_topic" ]; then
        set -- "\$@" --ntfy-topic="\$${rc_name}_ntfy_topic"
    fi
    if [ -n "\${CONFUSSHION_EXTRA_ARGS:-}" ]; then
        # shellcheck disable=SC2086
        set -- "\$@" \$CONFUSSHION_EXTRA_ARGS
    fi
    if [ -n "\$${rc_name}_extra_args" ]; then
        # shellcheck disable=SC2086
        set -- "\$@" \$${rc_name}_extra_args
    fi

    /usr/bin/limits -c 0 -n 1024 -u 32 -- \
        /usr/sbin/daemon -f -r -R 3 -P "\$pidfile" -p "\$child_pidfile" -u "\$${rc_name}_user" -o "\$${rc_name}_logfile" -- \
        /usr/bin/env HOME="\$${rc_name}_statedir" PATH="/usr/local/bin:/usr/bin:/bin" \
        "\$procname" "\$@"
}

${rc_name}_stop()
{
    if [ -f "\$pidfile" ]; then
        rc_pid="\$(cat "\$pidfile" 2>/dev/null || true)"
        if [ -n "\$rc_pid" ] && kill -0 "\$rc_pid" 2>/dev/null; then
            echo "Stopping ${SERVICE_NAME}."
            kill "\$rc_pid" 2>/dev/null || true
            wait_for_pids "\$rc_pid"
        fi
        rm -f "\$pidfile" "\$child_pidfile"
    fi
}

${rc_name}_status()
{
    if [ -f "\$pidfile" ]; then
        sup_pid="\$(cat "\$pidfile" 2>/dev/null || true)"
        child_pid="\$(cat "\$child_pidfile" 2>/dev/null || true)"
        if [ -n "\$sup_pid" ] && kill -0 "\$sup_pid" 2>/dev/null; then
            echo "${SERVICE_NAME} is running as pid \${child_pid:-\$sup_pid} (supervisor \$sup_pid)."
            return 0
        fi
    fi
    echo "${SERVICE_NAME} is not running."
    return 1
}

run_rc_command "\$1"
EOF
    chmod 0755 "${TMPDIR_DEPLOY}/${SERVICE_NAME}.rc"
}

write_freebsd_installer() {
    cat > "${TMPDIR_DEPLOY}/install.sh" <<'EOF'
#!/bin/sh
set -eu

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

STAGE="$1"
# shellcheck disable=SC1091
. "${STAGE}/deploy.conf"

if [ "$(id -u)" -ne 0 ]; then
    if [ -n "${ELEVATE}" ]; then
        if [ "${ELEVATE}" != "sudo" ] && [ "${ELEVATE}" != "doas" ]; then
            printf 'error: unsupported privilege helper "%s" (expected sudo or doas)\n' "${ELEVATE}" >&2
            exit 1
        fi
        exec "${ELEVATE}" sh "$0" "$@"
    elif command -v doas >/dev/null 2>&1; then
        exec doas sh "$0" "$@"
    elif command -v sudo >/dev/null 2>&1; then
        exec sudo sh "$0" "$@"
    else
        printf 'error: root privileges required on %s (install doas or sudo, or pass SUDO=doas|sudo)\n' "$(hostname)" >&2
        exit 1
    fi
fi

RC_NAME="$(printf '%s' "${SERVICE_NAME}" | tr '-' '_')"
SVC_USER="confusshion"
REMOTE_BIN="/usr/local/bin/confusshion"
REMOTE_BASE_DIR="/usr/local/share/confusshion/${BASE_SUBDIR}"
REMOTE_CACHE_DIR="/var/cache/confusshion"
REMOTE_STATE_DIR="/var/db/${SERVICE_NAME}"
ETC_DIR="/usr/local/etc/${SERVICE_NAME}"
ENV_FILE="${ETC_DIR}/env"
RC_FILE="/usr/local/etc/rc.d/${SERVICE_NAME}"
PID_FILE="/var/run/${SERVICE_NAME}.pid"

# Ensure dedicated unprivileged account exists (nologin shell, no login home).
if ! pw usershow "${SVC_USER}" >/dev/null 2>&1; then
    printf '==> Creating unprivileged user %s...\n' "${SVC_USER}"
    pw useradd "${SVC_USER}" -d /nonexistent -s /usr/sbin/nologin -c "confuSSHion SSH honeypot"
fi
SVC_UID="$(id -u "${SVC_USER}")"

# Stop existing service before port check so upgrades/persona swaps don't self-conflict.
if [ -x "${RC_FILE}" ]; then
    service "${SERVICE_NAME}" stop 2>/dev/null || true
fi

# Verify nothing else (like real sshd/inetd/nginx) is bound to the requested ports.
# Skip busy auxiliary ports with a warning; fail only if the primary SSH port is taken.
ORIG_HTTP_PORT="${HTTP_PORT}"
PORTS_CHANGED=0
HTTP_PORT_CHANGED=0
if command -v sockstat >/dev/null 2>&1; then
    KEPT_PORTS=""
    for CHECK_PORT in ${ACTIVE_PORTS}; do
        if [ -z "${CHECK_PORT}" ] || [ "${CHECK_PORT}" -eq 0 ]; then
            continue
        fi
        CONFLICTS="$(sockstat -46 -l -P tcp -p "${CHECK_PORT}" 2>/dev/null | awk 'NR > 1' || true)"
        if [ -n "${CONFLICTS}" ] && [ -n "${LISTEN}" ]; then
            CONFLICTS="$(printf '%s\n' "${CONFLICTS}" | grep -E "(^|[[:space:]])(${LISTEN}|\*):${CHECK_PORT}([[:space:]]|$)" || true)"
        fi
        if [ -n "${CONFLICTS}" ]; then
            if [ "${CHECK_PORT}" -eq "${PORT}" ]; then
                printf 'error: primary SSH port %s is already in use on %s:\n%s\n' "${CHECK_PORT}" "$(hostname)" "${CONFLICTS}" >&2
                printf 'hint: override PORT (e.g. PORT=2222) or free port %s.\n' "${CHECK_PORT}" >&2
                exit 1
            fi
            printf 'warning: port %s is already in use on %s; skipping it:\n%s\n' "${CHECK_PORT}" "$(hostname)" "${CONFLICTS}" >&2
            PORTS_CHANGED=1
            if [ "${CHECK_PORT}" -eq "${RESOLVED_TELNET_PORT}" ]; then
                RESOLVED_TELNET_PORT=0
            fi
            if [ "${CHECK_PORT}" -eq "${RESOLVED_WEB_PORT}" ]; then
                RESOLVED_WEB_PORT=0
            fi
            if [ "${CHECK_PORT}" -eq "${RESOLVED_WEB_TLS_PORT}" ]; then
                RESOLVED_WEB_TLS_PORT=0
            fi
            if [ "${CHECK_PORT}" -eq "${RESOLVED_PG_PORT}" ]; then
                RESOLVED_PG_PORT=0
            fi
            if [ "${CHECK_PORT}" -eq "${RESOLVED_REDIS_PORT}" ]; then
                RESOLVED_REDIS_PORT=0
            fi
            if [ "${CHECK_PORT}" -eq "${RESOLVED_STYX_PORT}" ]; then
                RESOLVED_STYX_PORT=0
            fi
            NEW_EXTRA=""
            for ep in ${RESOLVED_WEB_EXTRA_PORTS}; do
                if [ "${ep}" -ne "${CHECK_PORT}" ]; then
                    NEW_EXTRA="${NEW_EXTRA:+${NEW_EXTRA} }${ep}"
                fi
            done
            RESOLVED_WEB_EXTRA_PORTS="${NEW_EXTRA}"
            continue
        fi
        KEPT_PORTS="${KEPT_PORTS:+${KEPT_PORTS} }${CHECK_PORT}"
    done
    ACTIVE_PORTS="${KEPT_PORTS}"

    if [ "${HTTP_PORT}" -gt 0 ]; then
        UI_CONFLICTS="$(sockstat -46 -l -P tcp -p "${HTTP_PORT}" 2>/dev/null | awk 'NR > 1' || true)"
        if [ -n "${UI_CONFLICTS}" ] && [ -n "${HTTP_HOST}" ]; then
            UI_CONFLICTS="$(printf '%s\n' "${UI_CONFLICTS}" | grep -E "(^|[[:space:]])(${HTTP_HOST}|\*):${HTTP_PORT}([[:space:]]|$)" || true)"
        fi
        if [ -n "${UI_CONFLICTS}" ]; then
            printf 'warning: local web UI port %s is already in use on %s; disabling local web UI:\n%s\n' "${HTTP_PORT}" "$(hostname)" "${UI_CONFLICTS}" >&2
            HTTP_PORT=0
            HTTP_PORT_CHANGED=1
        fi
    fi
fi
if [ "${PORTS_CHANGED}" = "1" ]; then
    WEB_PORTS_LIST=""
    for ep in ${RESOLVED_WEB_EXTRA_PORTS}; do
        WEB_PORTS_LIST="${WEB_PORTS_LIST:+${WEB_PORTS_LIST},}${ep}"
    done
    SERVICE_PORT_FLAGS="--port=${PORT} --telnet-port=${RESOLVED_TELNET_PORT} --web-port=${RESOLVED_WEB_PORT} --web-tls-port=${RESOLVED_WEB_TLS_PORT} --pg-port=${RESOLVED_PG_PORT} --redis-port=${RESOLVED_REDIS_PORT} --styx-port=${RESOLVED_STYX_PORT} --web-ports=${WEB_PORTS_LIST}"
fi

# If binding privileged ports (<1024) as non-root, configure FreeBSD mac_portacl(4).
NEED_PORTACL=0
for PRIV_PORT in ${ACTIVE_PORTS}; do
    if [ "${PRIV_PORT}" -gt 0 ] && [ "${PRIV_PORT}" -lt 1024 ]; then
        NEED_PORTACL=1
        break
    fi
done
if [ "${NEED_PORTACL}" = "1" ]; then
    if ! sysctl -n security.mac.portacl.enabled >/dev/null 2>&1; then
        kldload mac_portacl 2>/dev/null || true
    fi
    if ! sysctl -n security.mac.portacl.enabled >/dev/null 2>&1; then
        printf 'error: cannot bind privileged ports as unprivileged user "%s" because mac_portacl is unavailable.\n' "${SVC_USER}" >&2
        printf 'hint: either run with PORT=2222 (disabling privileged ports), or load mac_portacl on the FreeBSD host (kldload mac_portacl).\n' >&2
        exit 1
    fi
    NEW_RULES="$(sysctl -n security.mac.portacl.rules 2>/dev/null || true)"
    for PRIV_PORT in ${ACTIVE_PORTS}; do
        if [ -z "${PRIV_PORT}" ] || [ "${PRIV_PORT}" -eq 0 ] || [ "${PRIV_PORT}" -ge 1024 ]; then
            continue
        fi
        printf '==> Granting %s (uid %s) non-root bind on tcp/%s via mac_portacl(4)...\n' "${SVC_USER}" "${SVC_UID}" "${PRIV_PORT}"
        RULE="uid:${SVC_UID}:tcp:${PRIV_PORT}"
        case ",${NEW_RULES}," in
            *",${RULE},"*) ;;
            ",,")          NEW_RULES="${RULE}" ;;
            *)             NEW_RULES="${NEW_RULES},${RULE}" ;;
        esac
    done
    sysctl security.mac.portacl.enabled=1 >/dev/null
    sysctl security.mac.portacl.suser_exempt=1 >/dev/null
    sysctl security.mac.portacl.port_high=1023 >/dev/null
    sysctl net.inet.ip.portrange.reservedlow=0 >/dev/null
    sysctl net.inet.ip.portrange.reservedhigh=0 >/dev/null
    sysctl "security.mac.portacl.rules=${NEW_RULES}" >/dev/null

    # Persist mac_portacl across reboots (host only; harmless if loader.conf exists).
    if [ -w /boot/loader.conf ] || [ ! -e /boot/loader.conf ]; then
        if ! grep -q '^mac_portacl_load=' /boot/loader.conf 2>/dev/null; then
            printf 'mac_portacl_load="YES"\n' >> /boot/loader.conf
        fi
    fi
    if [ -w /etc/sysctl.conf ] || [ ! -e /etc/sysctl.conf ]; then
        for kv in \
            "security.mac.portacl.enabled=1" \
            "security.mac.portacl.suser_exempt=1" \
            "security.mac.portacl.port_high=1023" \
            "net.inet.ip.portrange.reservedlow=0" \
            "net.inet.ip.portrange.reservedhigh=0" \
            "security.mac.portacl.rules=${NEW_RULES}"
        do
            key="${kv%%=*}"
            if grep -q "^${key}=" /etc/sysctl.conf 2>/dev/null; then
                sed -i '' "s|^${key}=.*|${kv}|" /etc/sysctl.conf
            else
                printf '%s\n' "${kv}" >> /etc/sysctl.conf
            fi
        done
    fi
fi

install -d -m 0755 /usr/local/bin /usr/local/etc/rc.d /usr/local/share/confusshion "${REMOTE_BASE_DIR}"
install -d -o root -g wheel -m 0750 "${ETC_DIR}"
install -d -o "${SVC_USER}" -g "${SVC_USER}" -m 0700 "${REMOTE_STATE_DIR}"
install -d -o "${SVC_USER}" -g "${SVC_USER}" -m 0750 "${REMOTE_CACHE_DIR}"

install -o root -g wheel -m 0755 "${STAGE}/confusshion" "${REMOTE_BIN}.new"
mv -f "${REMOTE_BIN}.new" "${REMOTE_BIN}"

if [ ! -f "${ENV_FILE}" ]; then
    cat > "${ENV_FILE}" <<'ENVEOF'
# Optional environment overrides (0600 root:wheel — sourced before privilege drop).
# Examples:
#   ATOMDRIFT_TOKEN=...
#   MASTER_TOKEN=...
#   LLM_API_KEY=...
#   NTFY_TOKEN=...
#   CONFUSSHION_EXTRA_ARGS="--llm-url=https://router.atomdrift.net/v1"
ENVEOF
    chown root:wheel "${ENV_FILE}"
    chmod 0600 "${ENV_FILE}"
fi

if [ -s "${STAGE}/bots.token" ]; then
    sed -i '' '/^MASTER_TOKEN=/d' "${ENV_FILE}"
    printf 'MASTER_TOKEN=%s\n' "$(head -n 1 "${STAGE}/bots.token")" >> "${ENV_FILE}"
    chown root:wheel "${ENV_FILE}"
    chmod 0600 "${ENV_FILE}"
fi

if [ -s "${STAGE}/llm.token" ]; then
    sed -i '' '/^LLM_API_KEY=/d' "${ENV_FILE}"
    printf 'LLM_API_KEY=%s\n' "$(head -n 1 "${STAGE}/llm.token")" >> "${ENV_FILE}"
    chown root:wheel "${ENV_FILE}"
    chmod 0600 "${ENV_FILE}"
fi

if [ -s "${STAGE}/beamline.token" ]; then
    sed -i '' '/^ATOMDRIFT_TOKEN=/d' "${ENV_FILE}"
    printf 'ATOMDRIFT_TOKEN=%s\n' "$(head -n 1 "${STAGE}/beamline.token")" >> "${ENV_FILE}"
    chown root:wheel "${ENV_FILE}"
    chmod 0600 "${ENV_FILE}"
fi

if [ -s "${STAGE}/canaries.tar" ]; then
    rm -rf "${ETC_DIR}/canaries"
    install -d -o root -g "${SVC_USER}" -m 0750 "${ETC_DIR}/canaries"
    tar -xf "${STAGE}/canaries.tar" -C "${ETC_DIR}/canaries"
    chown -R "root:${SVC_USER}" "${ETC_DIR}/canaries"
    find "${ETC_DIR}/canaries" -type d -exec chmod 0750 {} +
    find "${ETC_DIR}/canaries" -type f -exec chmod 0640 {} +
fi

if [ "${HAS_BASE_IMAGE}" = "1" ]; then
    printf '==> Preparing %s base images (fetches/caches on first run)...\n' "${BASE_SUBDIR}"
    chown -R "${SVC_USER}:${SVC_USER}" "${REMOTE_BASE_DIR}"
    chmod -R u+w "${REMOTE_BASE_DIR}"
    if [ -n "${ISO_URL}" ]; then
        su -m "${SVC_USER}" -c "${REMOTE_BIN} --dist=${PERSONA_NAME} --base=${REMOTE_BASE_DIR}/base.mounts --cache-dir=${REMOTE_CACHE_DIR} --iso-url=${ISO_URL} --prepare-only"
    else
        su -m "${SVC_USER}" -c "${REMOTE_BIN} --dist=${PERSONA_NAME} --base=${REMOTE_BASE_DIR}/base.mounts --cache-dir=${REMOTE_CACHE_DIR} --prepare-only"
    fi
    # Lock base images read-only so the running honeypot cannot tamper with them.
    chown -R root:wheel "${REMOTE_BASE_DIR}"
    chmod -R a-w "${REMOTE_BASE_DIR}"
fi

install -o root -g wheel -m 0755 "${STAGE}/${SERVICE_NAME}.rc" "${RC_FILE}"

sysrc "${RC_NAME}_enable=YES" >/dev/null
sysrc "${RC_NAME}_dist=${PERSONA_NAME}" >/dev/null
sysrc "${RC_NAME}_rotate=${ROTATE_VAL}" >/dev/null
if [ -n "${PERSONA_POOL_VAL}" ]; then
    sysrc "${RC_NAME}_persona_pool=${PERSONA_POOL_VAL}" >/dev/null
else
    sysrc -x "${RC_NAME}_persona_pool" >/dev/null 2>&1 || true
fi
sysrc "${RC_NAME}_port_flags=${SERVICE_PORT_FLAGS}" >/dev/null
if [ "${HTTP_PORT_CHANGED}" = "1" ]; then
    sysrc "${RC_NAME}_http_port=0" >/dev/null
else
    sysrc "${RC_NAME}_http_port=${HTTP_PORT}" >/dev/null
fi
sysrc -x "${RC_NAME}_port" >/dev/null 2>&1 || true
sysrc -x "${RC_NAME}_telnet_port" >/dev/null 2>&1 || true
if [ -n "${LISTEN}" ]; then
    sysrc "${RC_NAME}_listen=${LISTEN}" >/dev/null
else
    sysrc -x "${RC_NAME}_listen" >/dev/null 2>&1 || true
fi

install -d -m 0755 /usr/local/etc/confusshion
printf '%s\n' "${PERSONA_NAME}" > /usr/local/etc/confusshion/persona
chmod 0644 /usr/local/etc/confusshion/persona

open_freebsd_firewall() {
    if [ -z "${ACTIVE_PORTS}" ]; then
        return 0
    fi
    if command -v pfctl >/dev/null 2>&1 && pfctl -s info 2>/dev/null | grep -q '^Status: Enabled'; then
        if pfctl -s Anchors 2>/dev/null | grep -Eq "(^|[[:space:]])${SERVICE_NAME}([[:space:]]|$)"; then
            pf_ports=""
            for p in ${ACTIVE_PORTS}; do
                if [ -n "${p}" ] && [ "${p}" -gt 0 ]; then
                    pf_ports="${pf_ports:+${pf_ports}, }${p}"
                fi
            done
            if [ -n "${pf_ports}" ]; then
                printf 'pass in quick proto tcp to any port { %s } keep state\n' "${pf_ports}" \
                    | pfctl -a "${SERVICE_NAME}" -f - >/dev/null 2>&1 \
                    && printf '==> Updated active pf anchor "%s" for tcp ports: %s\n' "${SERVICE_NAME}" "${pf_ports}"
            fi
        else
            printf 'note: pf is enabled on %s; ensure tcp ports (%s) are allowed in /etc/pf.conf (or add '\''anchor "%s"'\'').\n' \
                "$(hostname)" "${ACTIVE_PORTS}" "${SERVICE_NAME}" >&2
        fi
        return 0
    fi
    if [ "$(sysctl -n net.inet.ip.fw.enable 2>/dev/null || printf 0)" = "1" ] && command -v ipfw >/dev/null 2>&1; then
        if ipfw list 2>/dev/null | grep -Eq '[[:space:]](deny|reject|unreach)[[:space:]]'; then
            printf 'note: ipfw is enabled on %s; ensure tcp ports (%s) are allowed.\n' "$(hostname)" "${ACTIVE_PORTS}" >&2
        fi
    fi
}

open_freebsd_firewall

service "${SERVICE_NAME}" start
sleep 1
service "${SERVICE_NAME}" status || true
if [ -f "${PID_FILE}" ]; then
    printf '==> Lockdown summary: user=%s, limits=-c 0 -n 1024 -u 32, umask=077, env=0600 root:wheel, state=0700 %s\n' "${SVC_USER}" "${SVC_USER}"
fi
EOF
    chmod 0755 "${TMPDIR_DEPLOY}/install.sh"
}

write_deploy_conf
if [ "${TARGET_OS}" = "Linux" ]; then
    render_linux_units "${TMPDIR_DEPLOY}"
    write_linux_installer
else
    write_freebsd_rc_script
    write_freebsd_installer
fi

if [ "${is_remote}" -eq 1 ]; then
    REMOTE_STAGE="$(ssh "${HOST}" 'mktemp -d /tmp/confusshion-deploy.XXXXXXXXXX')"
    printf '==> Staging %s binary and service files to %s:%s...\n' "${TARGET_OS}" "${HOST}" "${REMOTE_STAGE}"

    set -- "${BIN_LOCAL}" "${TMPDIR_DEPLOY}/install.sh" "${TMPDIR_DEPLOY}/deploy.conf" "${TMPDIR_DEPLOY}/bots.token" "${TMPDIR_DEPLOY}/llm.token"
    if [ -s "${TMPDIR_DEPLOY}/beamline.token" ]; then
        set -- "$@" "${TMPDIR_DEPLOY}/beamline.token"
    fi
    if [ -s "${TMPDIR_DEPLOY}/canaries.tar" ]; then
        set -- "$@" "${TMPDIR_DEPLOY}/canaries.tar"
    fi
    if [ "${TARGET_OS}" = "Linux" ]; then
        set -- "$@" \
            "${TMPDIR_DEPLOY}/${SERVICE_NAME}.socket" \
            "${TMPDIR_DEPLOY}/${SERVICE_NAME}.service"
        if [ -f "${TMPDIR_DEPLOY}/${PREPARE_NAME}.service" ]; then
            set -- "$@" "${TMPDIR_DEPLOY}/${PREPARE_NAME}.service"
        fi
    else
        set -- "$@" "${TMPDIR_DEPLOY}/${SERVICE_NAME}.rc"
    fi

    if command -v rsync >/dev/null 2>&1 && ssh "${HOST}" 'command -v rsync >/dev/null 2>&1'; then
        rsync -avz --progress "$@" "${HOST}:${REMOTE_STAGE}/"
    else
        scp -p "$@" "${HOST}:${REMOTE_STAGE}/"
    fi

    printf '==> Installing and starting %s (%s) on %s (%s)...\n' "${SERVICE_NAME}" "${PERSONA}" "${HOST}" "${ACTIVE_PORT_SPECS}"
    REMOTE_CMD="sh $(sh_quote "${REMOTE_STAGE}/install.sh") $(sh_quote "${REMOTE_STAGE}"); rc=\$?; rm -rf -- $(sh_quote "${REMOTE_STAGE}"); exit \$rc"
    ssh -t "${HOST}" "${REMOTE_CMD}"
    if [ "${TARGET_OS}" = "FreeBSD" ]; then
        printf '\n==> Deployed %s (rc.d/%s) on %s (%s)\n' "${PERSONA}" "${SERVICE_NAME}" "${HOST}" "${ACTIVE_PORT_SPECS}"
        if [ "${ROTATE_ENABLED}" = "1" ]; then
            printf '==> Rotation: native --rotate=%s%s (persists across reboots)\n' "${ROTATE}" "${ROTATE_SCOPE}"
        fi
        printf '==> Logs: ssh %s '\''tail -f /var/log/%s.log'\''\n' "${HOST}" "${SERVICE_NAME}"
    else
        printf '\n==> Deployed %s (%s.service) on %s (%s)\n' "${PERSONA}" "${SERVICE_NAME}" "${HOST}" "${ACTIVE_PORT_SPECS}"
        if [ "${ROTATE_ENABLED}" = "1" ]; then
            printf '==> Rotation: native --rotate=%s%s (persists across reboots)\n' "${ROTATE}" "${ROTATE_SCOPE}"
        fi
        printf '==> Logs: ssh %s '\''journalctl -fu %s.service'\''\n' "${HOST}" "${SERVICE_NAME}"
    fi
else
    printf '==> Installing and starting %s (%s) locally (%s)...\n' "${SERVICE_NAME}" "${PERSONA}" "${ACTIVE_PORT_SPECS}"
    sh "${TMPDIR_DEPLOY}/install.sh" "${TMPDIR_DEPLOY}"
    if [ "${TARGET_OS}" = "FreeBSD" ]; then
        printf '\n==> Deployed %s (rc.d/%s) locally (%s)\n' "${PERSONA}" "${SERVICE_NAME}" "${ACTIVE_PORT_SPECS}"
        if [ "${ROTATE_ENABLED}" = "1" ]; then
            printf '==> Rotation: native --rotate=%s%s (persists across reboots)\n' "${ROTATE}" "${ROTATE_SCOPE}"
        fi
        printf '==> Logs: tail -f /var/log/%s.log\n' "${SERVICE_NAME}"
    else
        printf '\n==> Deployed %s (%s.service) locally (%s)\n' "${PERSONA}" "${SERVICE_NAME}" "${ACTIVE_PORT_SPECS}"
        if [ "${ROTATE_ENABLED}" = "1" ]; then
            printf '==> Rotation: native --rotate=%s%s (persists across reboots)\n' "${ROTATE}" "${ROTATE_SCOPE}"
        fi
        printf '==> Logs: journalctl -fu %s.service\n' "${SERVICE_NAME}"
    fi
fi
