#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=solaris11 PERSONA_HOSTNAME="${HOSTNAME_SOLARIS:-sparky-t4}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
