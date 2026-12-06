#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=nextstep PERSONA_HOSTNAME="${HOSTNAME_NEXTSTEP:-slab}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
