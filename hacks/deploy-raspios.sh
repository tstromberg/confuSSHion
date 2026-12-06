#!/bin/sh
# Deploy the hardened confuSSHion Raspberry Pi OS 12 (Bookworm) honeypot.
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA="raspios" \
PERSONA_HOSTNAME="${HOSTNAME_RASPIOS:-raspberrypi}" \
    exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
