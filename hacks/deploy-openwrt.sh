#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=openwrt PERSONA_HOSTNAME="${HOSTNAME_OPENWRT:-OpenWrt}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
