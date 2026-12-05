#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=ubuntu-amd64 PERSONA_HOSTNAME="${HOSTNAME_UBUNTU_AMD64:-ml-node-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
