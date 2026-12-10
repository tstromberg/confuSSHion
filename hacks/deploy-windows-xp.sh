#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=windows-xp PERSONA_HOSTNAME="${HOSTNAME_WINDOWS_XP:-OFFICE-XP01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
