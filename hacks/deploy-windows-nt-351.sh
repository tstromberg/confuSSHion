#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=windows-nt-351 PERSONA_HOSTNAME="${HOSTNAME_WINDOWS_NT_351:-NT351-SRV01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
