#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=openwrt PERSONA_HOSTNAME="${HOSTNAME_OPENWRT:-OpenWrt}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
