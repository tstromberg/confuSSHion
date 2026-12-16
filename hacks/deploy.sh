#!/bin/sh
# Deploy a sticky random confuSSHion persona to HOST (or local machine).
# Supports both Linux (systemd) and FreeBSD (rc.d) targets using pure POSIX sh.
#
# - `make deploy HOST=<host>`: remembers the persona previously installed on the
#   host (via /etc/confusshion/persona, /usr/local/etc/confusshion/persona, or
#   an active service unit). If none is installed yet, picks a random persona
#   and remembers it.
# - `make deploy-random HOST=<host>` (RANDOM_DEPLOY=1): re-rolls to a new random
#   persona (avoiding the current one when possible), deploys it, and remembers it.
# - `make deploy-linux HOST=<host>` (LINUX_DEPLOY=1): same re-roll, but only among
#   Linux distros. The service keeps rotating inside that Linux set.
# - `make deploy-windows HOST=<host>` (WINDOWS_DEPLOY=1): same re-roll, but only
#   among Windows flavors. The service keeps rotating inside that Windows set.
set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"

HOST="${HOST:-}"
PORT="${PORT:-22}"
RANDOM_DEPLOY="${RANDOM_DEPLOY:-0}"
LINUX_DEPLOY="${LINUX_DEPLOY:-0}"
WINDOWS_DEPLOY="${WINDOWS_DEPLOY:-0}"
# Cleared unless this deploy targets a subset pool, so a later deploy-random
# does not inherit a pool from the environment.
PERSONA_POOL=""

read_token_file() {
    tok_path="$1"
    if [ -s "${tok_path}" ]; then
        awk '!/^[[:space:]]*#/ && NF {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "")
            if ($0 ~ /^[^=]+=.+$/ && $0 !~ /^[^=]+==+$/) {
                sub(/^[^=]*=/, "")
                gsub(/^[[:space:]]+|[[:space:]]+$/, "")
            }
            print
            exit
        }' "${tok_path}"
    fi
}

BOTS_TOKEN_FILE="${BOTS_TOKEN_FILE:-${HOME:-}/.tok/bots}"
LLM_TOKEN_FILE="${LLM_TOKEN_FILE:-${HOME:-}/.tok/llm}"
if [ -z "${MASTER_TOKEN:-}" ] && [ -z "$(read_token_file "${BOTS_TOKEN_FILE}")" ]; then
    printf 'error: missing bots master token (set MASTER_TOKEN or create %s)\n' "${BOTS_TOKEN_FILE}" >&2
    exit 1
fi
if [ -z "${LLM_API_KEY:-${GEMINI_API_KEY:-}}" ] && [ -z "$(read_token_file "${LLM_TOKEN_FILE}")" ]; then
    printf 'error: missing LLM API token (set LLM_API_KEY/GEMINI_API_KEY or create %s)\n' "${LLM_TOKEN_FILE}" >&2
    exit 1
fi

ALL_PERSONAS="solaris11 debian-amd64 debian-riscv ubuntu-amd64 endeavouros raspios fedora openeuler-loongarch opensuse-leap almalinux-ua astra-linux redstar openwrt wolfi hisilicon-dvr windows11 windows-xp windows-server-2022 windows-server-2025 windows-311 windows-95 windows-nt-351 windows-nt-40 freebsd-amd64 freebsd-arm64 openbsd-arm64 netbsd-vax dragonflybsd haiku aix unixware hurd plan9 inferno openvms ultrix netlink-gpon arcaos macos rhapsody nextstep irix"
# Deployable Linux distros (matches linuxPersonas in rotate.go).
LINUX_PERSONAS="debian-amd64 debian-riscv ubuntu-amd64 endeavouros raspios fedora openeuler-loongarch opensuse-leap almalinux-ua astra-linux redstar openwrt netlink-gpon hisilicon-dvr wolfi"
# Deployable Windows flavors (matches windowsPersonas in rotate.go).
WINDOWS_PERSONAS="windows11 windows-xp windows-server-2022 windows-server-2025 windows-311 windows-95 windows-nt-351 windows-nt-40"

is_valid_persona() {
    want="$1"
    for p in ${ALL_PERSONAS}; do
        if [ "${p}" = "${want}" ]; then
            return 0
        fi
    done
    return 1
}

detect_existing_persona() {
    # shellcheck disable=SC2016
    probe_cmd='
if [ -r /etc/confusshion/persona ]; then
    head -n 1 /etc/confusshion/persona
    exit 0
fi
if [ -r /usr/local/etc/confusshion/persona ]; then
    head -n 1 /usr/local/etc/confusshion/persona
    exit 0
fi
if [ -r /etc/systemd/system/confusshion.service ]; then
    dist="$(sed -n "s/.*--dist=\([a-z0-9-]*\).*/\1/p" /etc/systemd/system/confusshion.service | head -n 1)"
    if [ -n "${dist}" ]; then
        echo "${dist}"
        exit 0
    fi
fi
'
    if [ -n "${HOST}" ] && [ "${HOST}" != "localhost" ] && [ "${HOST}" != "127.0.0.1" ]; then
        # shellcheck disable=SC2029
        ssh "${HOST}" "${probe_cmd}" 2>/dev/null | tr -d '\r\n ' || true
    else
        sh -c "${probe_cmd}" 2>/dev/null | tr -d '\r\n ' || true
    fi
}

rand_u16() {
    if [ -r /dev/urandom ] && command -v od >/dev/null 2>&1; then
        od -An -tu2 -N2 /dev/urandom 2>/dev/null | tr -d ' \t\n'
        return
    fi
    awk 'BEGIN { srand(); printf "%d\n", int(rand() * 65535) }'
}

pick_from_pool() {
    exclude="${1:-}"
    pool="${2:-${ALL_PERSONAS}}"
    count=0
    for p in ${pool}; do
        if [ -n "${exclude}" ] && [ "${p}" = "${exclude}" ]; then
            continue
        fi
        count=$((count + 1))
    done
    if [ "${count}" -eq 0 ]; then
        return 1
    fi
    r="$(rand_u16)"
    r="${r:-$$}"
    target=$(((r % count) + 1))
    i=0
    for p in ${pool}; do
        if [ -n "${exclude}" ] && [ "${p}" = "${exclude}" ]; then
            continue
        fi
        i=$((i + 1))
        if [ "${i}" -eq "${target}" ]; then
            printf '%s\n' "${p}"
            return 0
        fi
    done
    return 1
}

pick_random_persona() {
    exclude="${1:-}"
    pool="${2:-${ALL_PERSONAS}}"
    if ! pick_from_pool "${exclude}" "${pool}"; then
        pick_from_pool "" "${pool}"
    fi
}

TARGET_LABEL="${HOST:-localhost}"
EXISTING="$(detect_existing_persona)"
if [ -n "${EXISTING}" ] && ! is_valid_persona "${EXISTING}"; then
    EXISTING=""
fi

CHOSEN=""
if [ "${WINDOWS_DEPLOY}" = "1" ]; then
    PERSONA_POOL="windows"
    CHOSEN="$(pick_random_persona "${EXISTING}" "${WINDOWS_PERSONAS}")"
    if [ -n "${EXISTING}" ]; then
        printf '==> Re-rolling Windows persona on %s: %s -> %s\n' "${TARGET_LABEL}" "${EXISTING}" "${CHOSEN}"
    else
        printf '==> Selected Windows persona "%s" for %s\n' "${CHOSEN}" "${TARGET_LABEL}"
    fi
elif [ "${LINUX_DEPLOY}" = "1" ]; then
    PERSONA_POOL="linux"
    CHOSEN="$(pick_random_persona "${EXISTING}" "${LINUX_PERSONAS}")"
    if [ -n "${EXISTING}" ]; then
        printf '==> Re-rolling Linux persona on %s: %s -> %s\n' "${TARGET_LABEL}" "${EXISTING}" "${CHOSEN}"
    else
        printf '==> Selected Linux persona "%s" for %s\n' "${CHOSEN}" "${TARGET_LABEL}"
    fi
elif [ "${RANDOM_DEPLOY}" = "1" ]; then
    CHOSEN="$(pick_random_persona "${EXISTING}")"
    if [ -n "${EXISTING}" ]; then
        printf '==> Re-rolling persona on %s: %s -> %s\n' "${TARGET_LABEL}" "${EXISTING}" "${CHOSEN}"
    else
        printf '==> Selected random persona "%s" for %s\n' "${CHOSEN}" "${TARGET_LABEL}"
    fi
elif [ -n "${EXISTING}" ]; then
    CHOSEN="${EXISTING}"
    printf '==> Keeping remembered persona "%s" on %s (use "make deploy-random" to re-roll)\n' "${CHOSEN}" "${TARGET_LABEL}"
else
    CHOSEN="$(pick_random_persona "")"
    printf '==> Selected random persona "%s" for %s (will be remembered for future deploys)\n' "${CHOSEN}" "${TARGET_LABEL}"
fi

PERSONA="${CHOSEN}" PERSONA_POOL="${PERSONA_POOL}" PORT="${PORT}" ROTATE="${ROTATE:-80h}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
