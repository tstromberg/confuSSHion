#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=openeuler-loongarch PERSONA_HOSTNAME="${HOSTNAME_OPENEULER_LOONGARCH:-loong-srv-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
