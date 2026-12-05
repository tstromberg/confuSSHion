#!/bin/sh
# Deploy the hardened confuSSHion openSUSE Leap 15.6 x86_64 honeypot.
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA="opensuse-leap" \
PERSONA_HOSTNAME="${HOSTNAME_OPENSUSE_LEAP:-nbg-suse-01}" \
    exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
