#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=openbsd-arm64 PERSONA_HOSTNAME="${HOSTNAME_OPENBSD_ARM64:-puffy-arm64}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
