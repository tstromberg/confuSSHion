#!/bin/sh
# Deploy the hardened confuSSHion North Korean Red Star OS 3.0 Server honeypot.
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA="redstar" \
PERSONA_HOSTNAME="${HOSTNAME_REDSTAR:-pyongyang-srv01}" \
    exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
