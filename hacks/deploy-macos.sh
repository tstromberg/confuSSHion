#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=macos PERSONA_HOSTNAME="${HOSTNAME_MACOS:-studio-mini}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
