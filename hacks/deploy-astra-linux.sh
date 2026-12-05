#!/bin/sh
# Deploy the hardened confuSSHion Russian Astra Linux SE 1.7.5 honeypot.
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA="astra-linux" \
PERSONA_HOSTNAME="${HOSTNAME_ASTRA_LINUX:-msk-astra-01}" \
    exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
