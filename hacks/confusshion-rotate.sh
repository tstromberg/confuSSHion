#!/usr/bin/env bash
# Automatically rotate the active confuSSHion OS personality once
# ROTATE_INTERVAL_SECS (default: 80 hours = 288000s) have elapsed since
# /etc/confusshion/rotated_at. Safe across reboots: reboots before 80h keep
# the current personality and filesystem state untouched; rotations prepare
# the new OS base image first, switch the systemd unit, and let confusshion
# clear old filesystem overlays cleanly on startup.
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

FORCE=0
REQUESTED_PERSONA=""
for arg in "$@"; do
    case "${arg}" in
        --force|-f)
            FORCE=1
            ;;
        --persona=*)
            REQUESTED_PERSONA="${arg#--persona=}"
            FORCE=1
            ;;
        *)
            printf 'usage: %s [--force] [--persona=<name>]\n' "$0" >&2
            exit 2
            ;;
    esac
done

CONF_DIR="/etc/confusshion"
TEMPLATE_DIR="/usr/share/confusshion/templates"
UNIT_DIR="/etc/systemd/system"
REMOTE_BIN="/usr/local/bin/confusshion"
CACHE_DIR="/var/cache/confusshion"

SERVICE_NAME="confusshion"
HTTP_HOST="127.0.0.1"
HTTP_PORT="8080"
NTFY_TOPIC="confusshion"
ROTATE_INTERVAL_SECS=288000

if [[ -r "${CONF_DIR}/deploy.conf" ]]; then
    # shellcheck disable=SC1091
    source "${CONF_DIR}/deploy.conf"
fi
PREPARE_NAME="${SERVICE_NAME}-prepare"

NOW="$(date -u +%s)"
LAST=0
if [[ -r "${CONF_DIR}/rotated_at" ]]; then
    LAST="$(tr -cd '0-9' < "${CONF_DIR}/rotated_at")"
    LAST="${LAST:-0}"
fi

if [[ "${FORCE}" != "1" ]] && (( NOW - LAST < ROTATE_INTERVAL_SECS )); then
    exit 0
fi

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

CURRENT=""
if [[ -r "${CONF_DIR}/persona" ]]; then
    CURRENT="$(head -n 1 "${CONF_DIR}/persona" | tr -d '\r\n ')"
fi

NEXT="${REQUESTED_PERSONA}"
if [[ -z "${NEXT}" ]]; then
    CANDIDATES=()
    for p in "${ALL_PERSONAS[@]}"; do
        if [[ -n "${CURRENT}" && "${p}" == "${CURRENT}" ]]; then
            continue
        fi
        CANDIDATES+=("${p}")
    done
    idx=$(( RANDOM % ${#CANDIDATES[@]} ))
    NEXT="${CANDIDATES[${idx}]}"
fi

BASE_SUBDIR="${NEXT}"
PERSONA_HOSTNAME=""
PERSONA_DESC=""
HAS_BASE_IMAGE=0
case "${NEXT}" in
    haiku)         PERSONA_HOSTNAME="shredder";       PERSONA_DESC="Haiku R1/beta5 x86_64";  HAS_BASE_IMAGE=1 ;;
    freebsd-amd64) PERSONA_HOSTNAME="beastie-01";     PERSONA_DESC="FreeBSD 15.1 amd64";     HAS_BASE_IMAGE=1 ;;
    openbsd-arm64) PERSONA_HOSTNAME="puffy-arm64";    PERSONA_DESC="OpenBSD 8.0 arm64";      HAS_BASE_IMAGE=1 ;;
    debian-riscv)  PERSONA_HOSTNAME="rv64-01";        PERSONA_DESC="Debian 13 riscv64";      HAS_BASE_IMAGE=1 ;;
    solaris11)     PERSONA_HOSTNAME="sparky-t4";      PERSONA_DESC="Solaris 11.2 SPARC";     HAS_BASE_IMAGE=1 ;;
    ubuntu-amd64)  PERSONA_HOSTNAME="ml-node-01";     PERSONA_DESC="Ubuntu 24.04.5 LTS amd64"; HAS_BASE_IMAGE=1 ;;
    openwrt)       PERSONA_HOSTNAME="OpenWrt";        PERSONA_DESC="OpenWrt 24.10.1 mipsel"; HAS_BASE_IMAGE=1 ;;
    fedora)        PERSONA_HOSTNAME="fedora-srv-01";  PERSONA_DESC="Fedora Linux 42 x86_64"; HAS_BASE_IMAGE=1 ;;
    netbsd-vax)    PERSONA_HOSTNAME="vaxstation-01";  PERSONA_DESC="NetBSD 10.1/vax";        HAS_BASE_IMAGE=1 ;;
    plan9)         PERSONA_HOSTNAME="glenda";         PERSONA_DESC="Plan 9 (9front amd64)";  HAS_BASE_IMAGE=1 ;;
    windows11)     PERSONA_HOSTNAME="WORKSTATION-01"; PERSONA_DESC="Windows 11 Pro";         HAS_BASE_IMAGE=0 ;;
    aix)           PERSONA_HOSTNAME="p9-lpar01";      PERSONA_DESC="IBM AIX 7.3 POWER9";     HAS_BASE_IMAGE=0 ;;
    openvms)       PERSONA_HOSTNAME="VMSNODE";        PERSONA_DESC="VSI OpenVMS V9.2-3";     HAS_BASE_IMAGE=0 ;;
    ultrix)        PERSONA_HOSTNAME="ds5000-01";      PERSONA_DESC="DEC ULTRIX V4.5 RISC";   HAS_BASE_IMAGE=0 ;;
    *)
        printf 'error: unknown persona %q\n' "${NEXT}" >&2
        exit 1
        ;;
esac

printf 'Rotating confuSSHion persona: %s -> %s (%s)\n' "${CURRENT:-none}" "${NEXT}" "${PERSONA_DESC}"

if [[ "${HTTP_PORT}" -gt 0 ]]; then
    SOCKET_BIND_ALLOW="SocketBindAllow=tcp:${HTTP_PORT}"
else
    SOCKET_BIND_ALLOW="# Web UI disabled (--http-port=0); no listening binds permitted."
fi

if [[ "${HAS_BASE_IMAGE}" == "1" ]]; then
    BASE_DIR="/usr/share/confusshion/${BASE_SUBDIR}"
    install -d -m 0755 "${BASE_DIR}" "${CACHE_DIR}"
    printf 'Preparing %s base image before switching...\n' "${NEXT}"
    "${REMOTE_BIN}" \
        --prepare-only \
        --dist="${NEXT}" \
        --cache-dir="${CACHE_DIR}" \
        --base="${BASE_DIR}/base.mounts"

    PREPARE_UNIT_SUFFIX=" ${PREPARE_NAME}.service"
    BASE_FLAG="--base=${BASE_DIR}/base.mounts"
    READ_ONLY_BASE_LINE="ReadOnlyPaths=${BASE_DIR}"

    sed \
        -e "s|__SERVICE_NAME__|${SERVICE_NAME}|g" \
        -e "s|__PERSONA__|${NEXT}|g" \
        -e "s|__PERSONA_DESC__|${PERSONA_DESC}|g" \
        -e "s|__BASE_SUBDIR__|${BASE_SUBDIR}|g" \
        "${TEMPLATE_DIR}/confusshion-prepare.service" \
        > "${UNIT_DIR}/${PREPARE_NAME}.service.new"
    chmod 0644 "${UNIT_DIR}/${PREPARE_NAME}.service.new"
    mv -f "${UNIT_DIR}/${PREPARE_NAME}.service.new" "${UNIT_DIR}/${PREPARE_NAME}.service"
else
    PREPARE_UNIT_SUFFIX=""
    BASE_FLAG=""
    READ_ONLY_BASE_LINE="# Synthetic persona (no mounted base image)."
    if [[ -f "${UNIT_DIR}/${PREPARE_NAME}.service" ]]; then
        systemctl disable --now "${PREPARE_NAME}.service" 2>/dev/null || true
        rm -f "${UNIT_DIR}/${PREPARE_NAME}.service"
    fi
fi

sed \
    -e "s|__SERVICE_NAME__|${SERVICE_NAME}|g" \
    -e "s|__PERSONA__|${NEXT}|g" \
    -e "s|__PERSONA_DESC__|${PERSONA_DESC}|g" \
    -e "s|__BASE_SUBDIR__|${BASE_SUBDIR}|g" \
    -e "s|__PREPARE_UNIT_SUFFIX__|${PREPARE_UNIT_SUFFIX}|g" \
    -e "s|__BASE_FLAG__|${BASE_FLAG}|g" \
    -e "s|__READ_ONLY_BASE_LINE__|${READ_ONLY_BASE_LINE}|g" \
    -e "s|__HOSTNAME__|${PERSONA_HOSTNAME}|g" \
    -e "s|__HTTP_HOST__|${HTTP_HOST}|g" \
    -e "s|__HTTP_PORT__|${HTTP_PORT}|g" \
    -e "s|__NTFY_TOPIC__|${NTFY_TOPIC}|g" \
    -e "s|__SOCKET_BIND_ALLOW__|${SOCKET_BIND_ALLOW}|g" \
    "${TEMPLATE_DIR}/confusshion.service" \
    > "${UNIT_DIR}/${SERVICE_NAME}.service.new"
chmod 0644 "${UNIT_DIR}/${SERVICE_NAME}.service.new"
mv -f "${UNIT_DIR}/${SERVICE_NAME}.service.new" "${UNIT_DIR}/${SERVICE_NAME}.service"

if command -v restorecon >/dev/null 2>&1; then
    restorecon -F "${UNIT_DIR}/${SERVICE_NAME}.service" 2>/dev/null || true
    if [[ -f "${UNIT_DIR}/${PREPARE_NAME}.service" ]]; then
        restorecon -F "${UNIT_DIR}/${PREPARE_NAME}.service" 2>/dev/null || true
    fi
fi

systemctl daemon-reload
if [[ "${HAS_BASE_IMAGE}" == "1" ]]; then
    systemctl enable "${PREPARE_NAME}.service" 2>/dev/null || true
fi
systemctl restart "${SERVICE_NAME}.service"

install -d -m 0755 "${CONF_DIR}"
printf '%s\n' "${NEXT}" > "${CONF_DIR}/persona"
printf '%s\n' "${NOW}" > "${CONF_DIR}/rotated_at"
chmod 0644 "${CONF_DIR}/persona" "${CONF_DIR}/rotated_at"

printf 'Rotated confuSSHion to %s (%s); next rotation in %dh\n' \
    "${NEXT}" "${PERSONA_DESC}" "$(( ROTATE_INTERVAL_SECS / 3600 ))"
