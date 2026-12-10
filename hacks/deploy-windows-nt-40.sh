#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=windows-nt-40 PERSONA_HOSTNAME="${HOSTNAME_WINDOWS_NT_40:-NT4-PDC01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
