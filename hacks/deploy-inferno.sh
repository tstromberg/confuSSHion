#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=inferno PERSONA_HOSTNAME="${HOSTNAME_INFERNO:-virgil}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
