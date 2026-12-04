#!/usr/bin/env bash
# Deploy confuSSHion (Solaris 11.2 SPARC persona) as a hardened, socket-activated
# systemd service. The target host fetches, verifies, caches, and converts the
# Solaris 11.2 ISO in pure Go via confusshion-solaris-prepare.service.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST="${HOST:-}"
PORT="${PORT:-22}"
LISTEN="${LISTEN:-}"
HTTP_HOST="${HTTP_HOST:-127.0.0.1}"
HTTP_PORT="${HTTP_PORT:-8080}"
HOSTNAME_SOLARIS="${HOSTNAME_SOLARIS:-sparky-t4}"
ISO_URL="${ISO_URL:-}"
NTFY_TOPIC="${NTFY_TOPIC-confusshion}"

SERVICE_NAME="confusshion-solaris"
PREPARE_NAME="confusshion-solaris-prepare"

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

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

TMPDIR_DEPLOY="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_DEPLOY}"' EXIT

render_units() {
    local out_dir="$1"
    sed \
        -e "s|__LISTEN_STREAM__|${LISTEN_STREAM}|g" \
        "${REPO_ROOT}/deploy/systemd/${SERVICE_NAME}.socket" \
        > "${out_dir}/${SERVICE_NAME}.socket"

    cp "${REPO_ROOT}/deploy/systemd/${PREPARE_NAME}.service" \
        "${out_dir}/${PREPARE_NAME}.service"

    sed \
        -e "s|__HOSTNAME__|${HOSTNAME_SOLARIS}|g" \
        -e "s|__HTTP_HOST__|${HTTP_HOST}|g" \
        -e "s|__HTTP_PORT__|${HTTP_PORT}|g" \
        -e "s|__NTFY_TOPIC__|${NTFY_TOPIC}|g" \
        -e "s|__SOCKET_BIND_ALLOW__|${SOCKET_BIND_ALLOW}|g" \
        "${REPO_ROOT}/deploy/systemd/${SERVICE_NAME}.service" \
        > "${out_dir}/${SERVICE_NAME}.service"
}

map_goarch() {
    case "$1" in
        x86_64|amd64) printf 'amd64' ;;
        aarch64|arm64) printf 'arm64' ;;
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
    CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH_TARGET}" \
        go build -trimpath -ldflags='-s -w' -o "${BIN_LOCAL}" .
)

render_units "${TMPDIR_DEPLOY}"

# Privileged install script executed via sudo on the target host.
cat > "${TMPDIR_DEPLOY}/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

STAGE="$1"
PORT="$2"
LISTEN="$3"
ISO_URL="$4"
SERVICE_NAME="confusshion-solaris"
PREPARE_NAME="confusshion-solaris-prepare"
REMOTE_BIN="/usr/local/bin/confusshion"
REMOTE_BASE_DIR="/usr/share/confusshion/solaris11"
REMOTE_CACHE_DIR="/var/cache/confusshion"
UNIT_DIR="/etc/systemd/system"

# Abort before modifying units if another daemon (such as sshd) already owns PORT.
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

install -d -m 0755 /usr/local/bin "${REMOTE_BASE_DIR}" "${REMOTE_CACHE_DIR}"
install -d -m 0750 "/etc/${SERVICE_NAME}"

install -o root -g root -m 0755 "${STAGE}/confusshion" "${REMOTE_BIN}.new"
mv -f "${REMOTE_BIN}.new" "${REMOTE_BIN}"

if [[ ! -f "/etc/${SERVICE_NAME}/env" ]]; then
    cat > "/etc/${SERVICE_NAME}/env" <<'ENVEOF'
# Optional environment overrides for confusshion-solaris (0600 root:root).
# Examples:
#   ATOMDRIFT_TOKEN=...
#   LLM_API_KEY=...
#   NTFY_TOKEN=...
#   CONFUSSHION_EXTRA_ARGS=--llm-url=https://router.atomdrift.net/v1 --llm-model=Qwen/Qwen3.8-27B
#   CONFUSSHION_PREPARE_ARGS=--iso-url=http://major.butt.care/mirrors/Unix/Sun/Solaris/sol-11_2-ai-sparc.iso
ENVEOF
    chown root:root "/etc/${SERVICE_NAME}/env"
    chmod 0600 "/etc/${SERVICE_NAME}/env"
fi

if [[ -n "${ISO_URL}" ]]; then
    sed -i '/^CONFUSSHION_PREPARE_ARGS=/d' "/etc/${SERVICE_NAME}/env"
    printf 'CONFUSSHION_PREPARE_ARGS=--iso-url=%s\n' "${ISO_URL}" >> "/etc/${SERVICE_NAME}/env"
fi

install -o root -g root -m 0644 "${STAGE}/${SERVICE_NAME}.socket" "${UNIT_DIR}/${SERVICE_NAME}.socket"
install -o root -g root -m 0644 "${STAGE}/${PREPARE_NAME}.service" "${UNIT_DIR}/${PREPARE_NAME}.service"
install -o root -g root -m 0644 "${STAGE}/${SERVICE_NAME}.service" "${UNIT_DIR}/${SERVICE_NAME}.service"

systemctl daemon-reload
systemd-analyze verify \
    "${UNIT_DIR}/${SERVICE_NAME}.socket" \
    "${UNIT_DIR}/${PREPARE_NAME}.service" \
    "${UNIT_DIR}/${SERVICE_NAME}.service"

systemctl enable "${PREPARE_NAME}.service" "${SERVICE_NAME}.socket" "${SERVICE_NAME}.service"

printf '==> Preparing Solaris 11.2 base images (fetches/caches ISO on first run)...\n'
systemctl restart "${PREPARE_NAME}.service"

systemctl stop "${SERVICE_NAME}.service" 2>/dev/null || true
systemctl restart "${SERVICE_NAME}.socket"
systemctl start "${SERVICE_NAME}.service"

systemctl --no-pager status "${SERVICE_NAME}.socket" "${SERVICE_NAME}.service" | head -n 40
systemd-analyze security "${SERVICE_NAME}.service" | tail -n 15
EOF
chmod 0755 "${TMPDIR_DEPLOY}/install.sh"

if [[ "${is_remote}" -eq 1 ]]; then
    REMOTE_STAGE="$(ssh "${HOST}" 'mktemp -d /tmp/confusshion-deploy.XXXXXXXXXX')"
    printf '==> Staging binary and systemd units to %s:%s...\n' "${HOST}" "${REMOTE_STAGE}"
    rsync -avz --progress \
        "${BIN_LOCAL}" \
        "${TMPDIR_DEPLOY}/${SERVICE_NAME}.socket" \
        "${TMPDIR_DEPLOY}/${PREPARE_NAME}.service" \
        "${TMPDIR_DEPLOY}/${SERVICE_NAME}.service" \
        "${TMPDIR_DEPLOY}/install.sh" \
        "${HOST}:${REMOTE_STAGE}/"

    printf '==> Installing and starting %s on %s (port %s)...\n' "${SERVICE_NAME}" "${HOST}" "${PORT}"
    printf -v REMOTE_CMD 'sudo bash %q %q %q %q %q && rm -rf %q' \
        "${REMOTE_STAGE}/install.sh" "${REMOTE_STAGE}" "${PORT}" "${LISTEN}" "${ISO_URL}" "${REMOTE_STAGE}"
    ssh -t "${HOST}" "${REMOTE_CMD}"
else
    printf '==> Installing and starting %s locally (port %s)...\n' "${SERVICE_NAME}" "${PORT}"
    sudo bash "${TMPDIR_DEPLOY}/install.sh" "${TMPDIR_DEPLOY}" "${PORT}" "${LISTEN}" "${ISO_URL}"
fi
