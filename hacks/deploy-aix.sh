#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=aix PERSONA_HOSTNAME="${HOSTNAME_AIX:-p9-lpar01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
