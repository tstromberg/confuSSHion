#!/bin/sh
# Deploy the hardened confuSSHion DragonFly BSD 6.4.0-RELEASE honeypot.
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA="dragonflybsd" \
PERSONA_HOSTNAME="${HOSTNAME_DRAGONFLYBSD:-dfly-01}" \
    exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
