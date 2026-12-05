#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=ultrix PERSONA_HOSTNAME="${HOSTNAME_ULTRIX:-ds5000-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
