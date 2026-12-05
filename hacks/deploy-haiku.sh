#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=haiku PERSONA_HOSTNAME="${HOSTNAME_HAIKU:-shredder}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
