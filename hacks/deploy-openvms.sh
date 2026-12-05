#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=openvms PERSONA_HOSTNAME="${HOSTNAME_OPENVMS:-VMSNODE}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
