#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=plan9 PERSONA_HOSTNAME="${HOSTNAME_PLAN9:-glenda}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
