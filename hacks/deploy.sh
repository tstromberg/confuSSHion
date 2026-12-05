#!/usr/bin/env bash
# Deploy a sticky random confuSSHion persona to HOST (or local machine).
#
# - `make deploy HOST=<host>`: remembers the persona previously installed on the
#   host (via /etc/confusshion/persona or any active confusshion-*.socket unit).
#   If none is installed yet, picks a random persona and remembers it.
# - `make deploy-random HOST=<host>` (RANDOM_DEPLOY=1): re-rolls to a new random
#   persona (avoiding the current one when possible), stops the old persona's
#   units, deploys the new one, and remembers it.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

HOST="${HOST:-}"
PORT="${PORT:-22}"
RANDOM_DEPLOY="${RANDOM_DEPLOY:-0}"

ALL_PERSONAS=(
    solaris11
    debian-riscv
    ubuntu-amd64
    fedora
    openwrt
    windows11
    freebsd-amd64
    openbsd-arm64
    netbsd-vax
    haiku
    aix
    plan9
    openvms
    ultrix
)

is_valid_persona() {
    local want="$1" p
    for p in "${ALL_PERSONAS[@]}"; do
        if [[ "${p}" == "${want}" ]]; then
            return 0
        fi
    done
    return 1
}

detect_existing_persona() {
    # shellcheck disable=SC2016
    local probe_cmd='
if [ -r /etc/confusshion/persona ]; then
    head -n 1 /etc/confusshion/persona
    exit 0
fi
if [ -r /etc/systemd/system/confusshion.service ]; then
    dist="$(sed -n "s/.*--dist=\([a-z0-9-]*\).*/\1/p" /etc/systemd/system/confusshion.service | head -n 1)"
    if [ -n "${dist}" ]; then
        echo "${dist}"
        exit 0
    fi
fi
if command -v systemctl >/dev/null 2>&1; then
    unit="$(systemctl list-units --type=socket --state=active --no-legend "confusshion-*.socket" 2>/dev/null | awk "NR==1 {print \$1}")"
    if [ -z "${unit}" ]; then
        unit="$(systemctl list-unit-files --type=socket --state=enabled --no-legend "confusshion-*.socket" 2>/dev/null | awk "NR==1 {print \$1}")"
    fi
    case "${unit}" in
        confusshion-solaris.socket) echo "solaris11" ;;
        confusshion-*.socket)
            name="${unit#confusshion-}"
            echo "${name%.socket}"
            ;;
    esac
fi
'
    if [[ -n "${HOST}" && "${HOST}" != "localhost" && "${HOST}" != "127.0.0.1" ]]; then
        # shellcheck disable=SC2029
        ssh "${HOST}" "${probe_cmd}" 2>/dev/null | tr -d '\r\n ' || true
    else
        bash -c "${probe_cmd}" 2>/dev/null | tr -d '\r\n ' || true
    fi
}

pick_random_persona() {
    local exclude="${1:-}"
    local candidates=() p
    for p in "${ALL_PERSONAS[@]}"; do
        if [[ -n "${exclude}" && "${p}" == "${exclude}" ]]; then
            continue
        fi
        candidates+=("${p}")
    done
    local idx
    idx=$(( RANDOM % ${#candidates[@]} ))
    printf '%s\n' "${candidates[${idx}]}"
}

TARGET_LABEL="${HOST:-localhost}"
EXISTING="$(detect_existing_persona)"
if [[ -n "${EXISTING}" ]] && ! is_valid_persona "${EXISTING}"; then
    EXISTING=""
fi

CHOSEN=""
if [[ "${RANDOM_DEPLOY}" == "1" ]]; then
    CHOSEN="$(pick_random_persona "${EXISTING}")"
    if [[ -n "${EXISTING}" ]]; then
        printf '==> Re-rolling persona on %s: %s -> %s\n' "${TARGET_LABEL}" "${EXISTING}" "${CHOSEN}"
    else
        printf '==> Selected random persona %q for %s\n' "${CHOSEN}" "${TARGET_LABEL}"
    fi
elif [[ -n "${EXISTING}" ]]; then
    CHOSEN="${EXISTING}"
    printf '==> Keeping remembered persona %q on %s (use "make deploy-random" to re-roll)\n' "${CHOSEN}" "${TARGET_LABEL}"
else
    CHOSEN="$(pick_random_persona "")"
    printf '==> Selected random persona %q for %s (will be remembered for future deploys)\n' "${CHOSEN}" "${TARGET_LABEL}"
fi

PERSONA="${CHOSEN}" PORT="${PORT}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
