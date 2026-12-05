#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=debian-riscv PERSONA_HOSTNAME="${HOSTNAME_DEBIAN_RISCV:-rv64-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
