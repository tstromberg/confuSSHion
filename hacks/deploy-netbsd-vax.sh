#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=netbsd-vax PERSONA_HOSTNAME="${HOSTNAME_NETBSD_VAX:-vaxstation-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
