#!/bin/sh
# Deploy the hardened confuSSHion Debian GNU/Hurd 0.9 honeypot.
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA="hurd" \
PERSONA_HOSTNAME="${HOSTNAME_HURD:-wildebeest}" \
    exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
