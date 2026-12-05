#!/usr/bin/env bash
# Generic hardened socket-activated systemd deployment script for confuSSHion.
# Installs a single unified systemd service (default: confusshion.service /
# confusshion.socket / confusshion-prepare.service) so swapping OS personas
# never leaves stale per-persona units behind.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PERSONA="${PERSONA:-}"
SERVICE_NAME="${SERVICE_NAME:-confusshion}"
BASE_SUBDIR="${BASE_SUBDIR:-}"
PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-}"
PERSONA_DESC=""
HAS_BASE_IMAGE=0
HOST="${HOST:-}"
PORT="${PORT:-22}"
LISTEN="${LISTEN:-}"
HTTP_HOST="${HTTP_HOST:-127.0.0.1}"
HTTP_PORT="${HTTP_PORT:-8080}"
ISO_URL="${ISO_URL:-}"
NTFY_TOPIC="${NTFY_TOPIC-confusshion}"
SUDO="${SUDO:-}"

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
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
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-beastie-01}"
        PERSONA_DESC="FreeBSD 15.1 amd64"
        HAS_BASE_IMAGE=1
        ;;
    openbsd-arm64)
        BASE_SUBDIR="${BASE_SUBDIR:-openbsd-arm64}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-puffy-arm64}"
        PERSONA_DESC="OpenBSD 8.0 arm64"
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
        ;;
    openvms)
        BASE_SUBDIR="${BASE_SUBDIR:-openvms}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-VMSNODE}"
        PERSONA_DESC="VSI OpenVMS V9.2-3"
        HAS_BASE_IMAGE=0
        ;;
    ultrix)
        BASE_SUBDIR="${BASE_SUBDIR:-ultrix}"
        PERSONA_HOSTNAME="${PERSONA_HOSTNAME:-ds5000-01}"
        PERSONA_DESC="DEC ULTRIX V4.5 RISC"
        HAS_BASE_IMAGE=0
        ;;
    *)
        die "PERSONA must be one of solaris11, debian-riscv, ubuntu-amd64, fedora, openwrt, windows11, freebsd-amd64, openbsd-arm64, netbsd-vax, haiku, aix, plan9, openvms, ultrix (got '${PERSONA}')"
        ;;
esac
PREPARE_NAME="${SERVICE_NAME}-prepare"

if [[ ! "${SERVICE_NAME}" =~ ^[a-z0-9][a-z0-9_-]{0,63}$ ]]; then
    die "SERVICE_NAME must match ^[a-z0-9][a-z0-9_-]{0,63}$, got '${SERVICE_NAME}'"
fi

validate_port() {
    local val="$1" label="$2" allow_zero="$3"
    if [[ ! "${val}" =~ ^[0-9]+$ ]]; then
        die "${label} must be a numeric port, got '${val}'"
    fi
    if [[ "${allow_zero}" == "1" && "${val}" -eq 0 ]]; then
        return 0
    fi
    if (( val < 1 || val > 65535 )); then
        die "${label} must be between 1 and 65535, got '${val}'"
    fi
}

validate_port "${PORT}" "PORT" 0
validate_port "${HTTP_PORT}" "HTTP_PORT" 1

if [[ -n "${ISO_URL}" ]]; then
    if [[ ! "${ISO_URL}" =~ ^https?://[^[:space:]\'\"\`\$\;\\]+$ ]]; then
        die "ISO_URL must be an http(s) URL without whitespace or shell metacharacters"
    fi
fi

if [[ -n "${NTFY_TOPIC}" ]]; then
    if [[ ! "${NTFY_TOPIC}" =~ ^[A-Za-z0-9_-]{1,128}$ && ! "${NTFY_TOPIC}" =~ ^https?://[^[:space:]\'\"\`\$\;\\\|]+$ ]]; then
        die "NTFY_TOPIC must be an alphanumeric/dash/underscore topic name or http(s) URL"
    fi
fi

if [[ -n "${SUDO}" && "${SUDO}" != "sudo" && "${SUDO}" != "doas" ]]; then
    die "SUDO must be 'sudo', 'doas', or empty (auto-detect), got '${SUDO}'"
fi

if [[ -n "${LISTEN}" ]]; then
    if [[ "${LISTEN}" == *:* && "${LISTEN}" != \[*\] ]]; then
        LISTEN_STREAM="[${LISTEN}]:${PORT}"
    else
        LISTEN_STREAM="${LISTEN}:${PORT}"
    fi
else
    LISTEN_STREAM="${PORT}"
fi

if [[ "${HTTP_PORT}" -gt 0 ]]; then
    SOCKET_BIND_ALLOW="SocketBindAllow=tcp:${HTTP_PORT}"
else
    SOCKET_BIND_ALLOW="# Web UI disabled (--http-port=0); no listening binds permitted."
fi

if [[ "${HAS_BASE_IMAGE}" == "1" ]]; then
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

render_units() {
    local out_dir="$1"
    sed \
        -e "s|__LISTEN_STREAM__|${LISTEN_STREAM}|g" \
        -e "s|__SERVICE_NAME__|${SERVICE_NAME}|g" \
        "${REPO_ROOT}/deploy/systemd/confusshion.socket" \
        > "${out_dir}/${SERVICE_NAME}.socket"

    if [[ "${HAS_BASE_IMAGE}" == "1" ]]; then
        sed \
            -e "s|__SERVICE_NAME__|${SERVICE_NAME}|g" \
            -e "s|__PERSONA__|${PERSONA}|g" \
            -e "s|__PERSONA_DESC__|${PERSONA_DESC}|g" \
            -e "s|__BASE_SUBDIR__|${BASE_SUBDIR}|g" \
            "${REPO_ROOT}/deploy/systemd/confusshion-prepare.service" \
            > "${out_dir}/${PREPARE_NAME}.service"
    fi

    sed \
        -e "s|__SERVICE_NAME__|${SERVICE_NAME}|g" \
        -e "s|__PERSONA__|${PERSONA}|g" \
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
        "${REPO_ROOT}/deploy/systemd/confusshion.service" \
        > "${out_dir}/${SERVICE_NAME}.service"
}

map_goarch() {
    case "$1" in
        x86_64|amd64) printf 'amd64' ;;
        aarch64|arm64) printf 'arm64' ;;
        riscv64) printf 'riscv64' ;;
        *) die "unsupported target architecture: $1" ;;
    esac
}

is_remote=0
if [[ -n "${HOST}" && "${HOST}" != "localhost" && "${HOST}" != "127.0.0.1" ]]; then
    is_remote=1
fi

if [[ "${is_remote}" -eq 1 ]]; then
    TARGET_UNAME="$(ssh "${HOST}" 'uname -s -m')"
    TARGET_OS="${TARGET_UNAME%% *}"
    TARGET_MACHINE="${TARGET_UNAME##* }"
else
    TARGET_OS="$(uname -s)"
    TARGET_MACHINE="$(uname -m)"
fi

if [[ "${TARGET_OS}" != "Linux" ]]; then
    die "systemd deployment requires a Linux target (got ${TARGET_OS}; pass HOST=<linux-host>)"
fi

GOARCH_TARGET="$(map_goarch "${TARGET_MACHINE}")"
BIN_LOCAL="${TMPDIR_DEPLOY}/confusshion"

printf '==> Building static Linux/%s binary...\n' "${GOARCH_TARGET}"
(
    cd "${REPO_ROOT}"
    GOTOOLCHAIN=auto CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH_TARGET}" \
        go build -trimpath -ldflags='-s -w' -o "${BIN_LOCAL}" .
)

render_units "${TMPDIR_DEPLOY}"

cat > "${TMPDIR_DEPLOY}/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

STAGE="$1"
PORT="$2"
LISTEN="$3"
ISO_URL="$4"
ELEVATE="${5:-}"
SERVICE_NAME="$6"
BASE_SUBDIR="$7"
PERSONA_NAME="$8"
PREPARE_NAME="${SERVICE_NAME}-prepare"

if [[ "$(id -u)" -ne 0 ]]; then
    if [[ -n "${ELEVATE}" ]]; then
        if [[ "${ELEVATE}" != "sudo" && "${ELEVATE}" != "doas" ]]; then
            printf 'error: unsupported privilege helper %q (expected sudo or doas)\n' "${ELEVATE}" >&2
            exit 1
        fi
        exec "${ELEVATE}" bash "$0" "$@"
    elif command -v sudo >/dev/null 2>&1; then
        exec sudo bash "$0" "$@"
    elif command -v doas >/dev/null 2>&1; then
        exec doas bash "$0" "$@"
    else
        printf 'error: root privileges required on %s (install sudo or doas, or pass SUDO=sudo|doas)\n' "$(hostname)" >&2
        exit 1
    fi
fi

REMOTE_BIN="/usr/local/bin/confusshion"
REMOTE_BASE_DIR="/usr/share/confusshion/${BASE_SUBDIR}"
REMOTE_CACHE_DIR="/var/cache/confusshion"
UNIT_DIR="/etc/systemd/system"

# Cleanly retire any legacy per-persona confusshion-*.socket units (preserving
# confusshion-master) when deploying the unified default confusshion service.
if [[ "${SERVICE_NAME}" == "confusshion" ]]; then
    for old_unit in "${UNIT_DIR}"/confusshion-*.socket; do
        [[ -e "${old_unit}" ]] || continue
        base="$(basename "${old_unit}" .socket)"
        if [[ "${base}" == "confusshion-master" || "${base}" == "${SERVICE_NAME}" ]]; then
            continue
        fi
        printf '==> Migrating legacy unit %s -> %s...\n' "${base}" "${SERVICE_NAME}"
        systemctl disable --now "${base}.socket" "${base}.service" "${base}-prepare.service" 2>/dev/null || true
    done
fi

if command -v ss >/dev/null 2>&1; then
    CONFLICTS="$(ss -H -tlnp "sport = :${PORT}" 2>/dev/null || true)"
    if [[ -n "${CONFLICTS}" && -n "${LISTEN}" ]]; then
        CONFLICTS="$(grep -E "(^|[[:space:]])(${LISTEN}|0\.0\.0\.0|\*|\[::\]):${PORT}([[:space:]]|$)" <<<"${CONFLICTS}" || true)"
    fi
    if [[ -n "${CONFLICTS}" ]]; then
        OWN_ACTIVE="$(systemctl is-active "${SERVICE_NAME}.socket" 2>/dev/null || true)"
        if [[ "${OWN_ACTIVE}" != "active" ]] || grep -qv '"systemd"' <<<"${CONFLICTS}"; then
            printf 'error: port %s is already in use on %s:\n%s\n' "${PORT}" "$(hostname)" "${CONFLICTS}" >&2
            printf 'hint: pass PORT=2222 to test on an alternate port, or move sshd off port %s first.\n' "${PORT}" >&2
            exit 1
        fi
    fi
fi

install -d -m 0755 /usr/local/bin "${REMOTE_BASE_DIR}" "${REMOTE_CACHE_DIR}" "/etc/${SERVICE_NAME}"

install -o root -g root -m 0755 "${STAGE}/confusshion" "${REMOTE_BIN}.new"
mv -f "${REMOTE_BIN}.new" "${REMOTE_BIN}"

# Migrate legacy /etc/confusshion-<persona>/env into /etc/confusshion/env on first unified deploy.
if [[ ! -f "/etc/${SERVICE_NAME}/env" && "${SERVICE_NAME}" == "confusshion" ]]; then
    for old_env in /etc/confusshion-*/env; do
        [[ -f "${old_env}" ]] || continue
        if [[ "${old_env}" == "/etc/confusshion-master/env" ]]; then
            continue
        fi
        cp -p "${old_env}" "/etc/${SERVICE_NAME}/env"
        chown root:root "/etc/${SERVICE_NAME}/env"
        chmod 0600 "/etc/${SERVICE_NAME}/env"
        break
    done
fi

if [[ ! -f "/etc/${SERVICE_NAME}/env" ]]; then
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

if [[ -s "${STAGE}/bots.token" ]]; then
    sed -i '/^MASTER_TOKEN=/d' "/etc/${SERVICE_NAME}/env"
    printf 'MASTER_TOKEN=%s\n' "$(head -n 1 "${STAGE}/bots.token")" >> "/etc/${SERVICE_NAME}/env"
    chown root:root "/etc/${SERVICE_NAME}/env"
    chmod 0600 "/etc/${SERVICE_NAME}/env"
fi

if [[ -n "${ISO_URL}" ]]; then
    sed -i '/^CONFUSSHION_PREPARE_ARGS=/d' "/etc/${SERVICE_NAME}/env"
    printf 'CONFUSSHION_PREPARE_ARGS=--iso-url=%s\n' "${ISO_URL}" >> "/etc/${SERVICE_NAME}/env"
fi

install -o root -g root -m 0644 "${STAGE}/${SERVICE_NAME}.socket" "${UNIT_DIR}/${SERVICE_NAME}.socket"
if [[ -f "${STAGE}/${PREPARE_NAME}.service" ]]; then
    install -o root -g root -m 0644 "${STAGE}/${PREPARE_NAME}.service" "${UNIT_DIR}/${PREPARE_NAME}.service"
elif [[ -f "${UNIT_DIR}/${PREPARE_NAME}.service" ]]; then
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
    if [[ -f "${UNIT_DIR}/${PREPARE_NAME}.service" ]]; then
        restorecon -F "${UNIT_DIR}/${PREPARE_NAME}.service" 2>/dev/null || true
    fi
fi

systemctl daemon-reload
if [[ -f "${UNIT_DIR}/${PREPARE_NAME}.service" ]]; then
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

BOTS_TOKEN_FILE="${BOTS_TOKEN_FILE:-${HOME:-}/.tok/bots}"
if [[ -s "${BOTS_TOKEN_FILE}" ]]; then
    BOTS_TOKEN_VAL="$(awk '!/^[[:space:]]*#/ && NF { sub(/^[^=]*=/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); print; exit }' "${BOTS_TOKEN_FILE}")"
    if [[ -n "${BOTS_TOKEN_VAL}" ]]; then
        (umask 077 && printf '%s\n' "${BOTS_TOKEN_VAL}" > "${TMPDIR_DEPLOY}/bots.token")
    fi
    unset BOTS_TOKEN_VAL
fi

if [[ "${is_remote}" -eq 1 ]]; then
    REMOTE_STAGE="$(ssh "${HOST}" 'mktemp -d /tmp/confusshion-deploy.XXXXXXXXXX')"
    printf '==> Staging binary and systemd units to %s:%s...\n' "${HOST}" "${REMOTE_STAGE}"
    STAGE_FILES=(
        "${BIN_LOCAL}"
        "${TMPDIR_DEPLOY}/${SERVICE_NAME}.socket"
        "${TMPDIR_DEPLOY}/${SERVICE_NAME}.service"
        "${TMPDIR_DEPLOY}/install.sh"
    )
    if [[ -f "${TMPDIR_DEPLOY}/${PREPARE_NAME}.service" ]]; then
        STAGE_FILES+=("${TMPDIR_DEPLOY}/${PREPARE_NAME}.service")
    fi
    if [[ -f "${TMPDIR_DEPLOY}/bots.token" ]]; then
        STAGE_FILES+=("${TMPDIR_DEPLOY}/bots.token")
    fi
    if command -v rsync >/dev/null 2>&1 && ssh "${HOST}" 'command -v rsync >/dev/null 2>&1'; then
        rsync -avz --progress "${STAGE_FILES[@]}" "${HOST}:${REMOTE_STAGE}/"
    else
        scp -p "${STAGE_FILES[@]}" "${HOST}:${REMOTE_STAGE}/"
    fi

    printf '==> Installing and starting %s (%s) on %s (port %s)...\n' "${SERVICE_NAME}" "${PERSONA}" "${HOST}" "${PORT}"
    # shellcheck disable=SC2016
    printf -v REMOTE_CMD 'bash %q %q %q %q %q %q %q %q %q; rc=$?; rm -rf -- %q; exit $rc' \
        "${REMOTE_STAGE}/install.sh" "${REMOTE_STAGE}" "${PORT}" "${LISTEN}" "${ISO_URL}" "${SUDO}" "${SERVICE_NAME}" "${BASE_SUBDIR}" "${PERSONA}" "${REMOTE_STAGE}"
    ssh -t "${HOST}" "${REMOTE_CMD}"
    printf '\n==> Deployed %s (%s.service) on %s (port %s)\n' "${PERSONA}" "${SERVICE_NAME}" "${HOST}" "${PORT}"
    printf '==> Logs: ssh %s '\''journalctl -fu %s.service'\''\n' "${HOST}" "${SERVICE_NAME}"
else
    printf '==> Installing and starting %s (%s) locally (port %s)...\n' "${SERVICE_NAME}" "${PERSONA}" "${PORT}"
    bash "${TMPDIR_DEPLOY}/install.sh" "${TMPDIR_DEPLOY}" "${PORT}" "${LISTEN}" "${ISO_URL}" "${SUDO}" "${SERVICE_NAME}" "${BASE_SUBDIR}" "${PERSONA}"
    printf '\n==> Deployed %s (%s.service) locally (port %s)\n' "${PERSONA}" "${SERVICE_NAME}" "${PORT}"
    printf '==> Logs: journalctl -fu %s.service\n' "${SERVICE_NAME}"
fi
