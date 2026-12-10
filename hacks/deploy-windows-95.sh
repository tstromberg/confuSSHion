#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=windows-95 PERSONA_HOSTNAME="${HOSTNAME_WINDOWS_95:-DESKTOP-95}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
