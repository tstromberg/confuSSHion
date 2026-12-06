#!/bin/sh
# Deploy the hardened confuSSHion SCO UnixWare 7.1.4 honeypot.
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA="unixware" \
PERSONA_HOSTNAME="${HOSTNAME_UNIXWARE:-uw7-srv01}" \
    exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
