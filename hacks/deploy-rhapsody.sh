#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=rhapsody PERSONA_HOSTNAME="${HOSTNAME_RHAPSODY:-yellowbox}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
