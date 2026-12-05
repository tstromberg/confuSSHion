#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=fedora PERSONA_HOSTNAME="${HOSTNAME_FEDORA:-fedora-srv-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
