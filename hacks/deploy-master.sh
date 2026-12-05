#!/usr/bin/env bash
# Deploy cmd/master (bots.atomdrift.org) as a hardened systemd service.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST="${HOST:-}"
MASTER_HOST="${MASTER_HOST:-127.0.0.1}"
MASTER_PORT="${MASTER_PORT:-8090}"
PUBLIC_URL="${PUBLIC_URL:-https://bots.atomdrift.org}"
SITE_TITLE="${SITE_TITLE:-bots.atomdrift.org}"
SUDO="${SUDO:-}"

SERVICE_NAME="confusshion-master"

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

if [[ ! "${MASTER_PORT}" =~ ^[0-9]+$ ]] || (( MASTER_PORT < 1 || MASTER_PORT > 65535 )); then
    die "MASTER_PORT must be between 1 and 65535, got '${MASTER_PORT}'"
fi

if [[ -n "${SUDO}" && "${SUDO}" != "sudo" && "${SUDO}" != "doas" ]]; then
    die "SUDO must be 'sudo', 'doas', or empty, got '${SUDO}'"
fi

LISTEN_ADDR="${MASTER_HOST}:${MASTER_PORT}"
if [[ "${MASTER_HOST}" == *:* && "${MASTER_HOST}" != \[*\] ]]; then
    LISTEN_ADDR="[${MASTER_HOST}]:${MASTER_PORT}"
fi

TMPDIR_DEPLOY="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_DEPLOY}"' EXIT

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
BIN_LOCAL="${TMPDIR_DEPLOY}/${SERVICE_NAME}"

printf '==> Building static Linux/%s cmd/master binary...\n' "${GOARCH_TARGET}"
(
    cd "${REPO_ROOT}"
    GOTOOLCHAIN=auto CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH_TARGET}" \
        go build -trimpath -ldflags='-s -w' -o "${BIN_LOCAL}" ./cmd/master
)

sed \
    -e "s|__LISTEN__|${LISTEN_ADDR}|g" \
    -e "s|__PORT__|${MASTER_PORT}|g" \
    -e "s|__PUBLIC_URL__|${PUBLIC_URL}|g" \
    -e "s|__SITE_TITLE__|${SITE_TITLE}|g" \
    "${REPO_ROOT}/deploy/systemd/${SERVICE_NAME}.service" \
    > "${TMPDIR_DEPLOY}/${SERVICE_NAME}.service"

cat > "${TMPDIR_DEPLOY}/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

STAGE="$1"
ELEVATE="${2:-}"

if [[ "$(id -u)" -ne 0 ]]; then
    if [[ -n "${ELEVATE}" ]]; then
        if [[ "${ELEVATE}" != "sudo" && "${ELEVATE}" != "doas" ]]; then
            printf 'error: unsupported privilege helper %q\n' "${ELEVATE}" >&2
            exit 1
        fi
        exec "${ELEVATE}" bash "$0" "$@"
    elif command -v sudo >/dev/null 2>&1; then
        exec sudo bash "$0" "$@"
    elif command -v doas >/dev/null 2>&1; then
        exec doas bash "$0" "$@"
    else
        printf 'error: root privileges required on %s\n' "$(hostname)" >&2
        exit 1
    fi
fi

SERVICE_NAME="confusshion-master"
REMOTE_BIN="/usr/local/bin/${SERVICE_NAME}"
UNIT_DIR="/etc/systemd/system"

install -d -m 0755 /usr/local/bin
install -d -m 0750 "/etc/${SERVICE_NAME}"

install -o root -g root -m 0755 "${STAGE}/${SERVICE_NAME}" "${REMOTE_BIN}.new"
mv -f "${REMOTE_BIN}.new" "${REMOTE_BIN}"

if [[ ! -f "/etc/${SERVICE_NAME}/env" ]]; then
    cat > "/etc/${SERVICE_NAME}/env" <<'ENVEOF'
# Optional environment overrides for confusshion-master (0600 root:root).
# Examples:
#   LLM_API_KEY=...
#   NTFY_TOKEN=...
#   MASTER_EXTRA_ARGS=--ntfy-topic=confusshion-bots
ENVEOF
    chown root:root "/etc/${SERVICE_NAME}/env"
    chmod 0600 "/etc/${SERVICE_NAME}/env"
fi

if [[ ! -f "/etc/${SERVICE_NAME}/tokens" ]]; then
    cat > "/etc/${SERVICE_NAME}/tokens" <<'TOKEOF'
# Sensor ingest bearer tokens (one per line: token or sensor_name=token).
# Generate one with: openssl rand -hex 32
TOKEOF
    chown root:root "/etc/${SERVICE_NAME}/tokens"
    chmod 0640 "/etc/${SERVICE_NAME}/tokens"
fi

install -o root -g root -m 0644 "${STAGE}/${SERVICE_NAME}.service" "${UNIT_DIR}/${SERVICE_NAME}.service"

systemctl daemon-reload
systemd-analyze verify "${UNIT_DIR}/${SERVICE_NAME}.service"
systemctl enable "${SERVICE_NAME}.service"
systemctl restart "${SERVICE_NAME}.service"
systemctl --no-pager status "${SERVICE_NAME}.service" | head -n 30
EOF
chmod 0755 "${TMPDIR_DEPLOY}/install.sh"

if [[ "${is_remote}" -eq 1 ]]; then
    REMOTE_STAGE="$(ssh "${HOST}" 'mktemp -d /tmp/confusshion-master.XXXXXXXXXX')"
    STAGE_FILES=(
        "${BIN_LOCAL}"
        "${TMPDIR_DEPLOY}/${SERVICE_NAME}.service"
        "${TMPDIR_DEPLOY}/install.sh"
    )
    if command -v rsync >/dev/null 2>&1 && ssh "${HOST}" 'command -v rsync >/dev/null 2>&1'; then
        rsync -avz --progress "${STAGE_FILES[@]}" "${HOST}:${REMOTE_STAGE}/"
    else
        scp -p "${STAGE_FILES[@]}" "${HOST}:${REMOTE_STAGE}/"
    fi
    # shellcheck disable=SC2016
    printf -v REMOTE_CMD 'bash %q %q %q; rc=$?; rm -rf -- %q; exit $rc' \
        "${REMOTE_STAGE}/install.sh" "${REMOTE_STAGE}" "${SUDO}" "${REMOTE_STAGE}"
    ssh -t "${HOST}" "${REMOTE_CMD}"
else
    bash "${TMPDIR_DEPLOY}/install.sh" "${TMPDIR_DEPLOY}" "${SUDO}"
fi
