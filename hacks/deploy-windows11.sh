#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=windows11 PERSONA_HOSTNAME="${HOSTNAME_WINDOWS11:-WORKSTATION-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
