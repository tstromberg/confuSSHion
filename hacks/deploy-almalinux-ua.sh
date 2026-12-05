#!/bin/sh
# Deploy the hardened confuSSHion Ukrainian AlmaLinux 9 x86_64 honeypot.
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA="almalinux-ua" \
PERSONA_HOSTNAME="${HOSTNAME_ALMALINUX_UA:-kyiv-alma-01}" \
    exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
