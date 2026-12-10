#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=windows-server-2025 PERSONA_HOSTNAME="${HOSTNAME_WINDOWS_SERVER_2025:-WEB-DC02}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
