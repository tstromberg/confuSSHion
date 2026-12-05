#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=arcaos PERSONA_HOSTNAME="${HOSTNAME_ARCAOS:-warpgw01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
