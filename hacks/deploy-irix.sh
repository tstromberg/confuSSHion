#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=irix PERSONA_HOSTNAME="${HOSTNAME_IRIX:-o2-edit}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
