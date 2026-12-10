#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=windows-server-2022 PERSONA_HOSTNAME="${HOSTNAME_WINDOWS_SERVER_2022:-APP-SRV01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
