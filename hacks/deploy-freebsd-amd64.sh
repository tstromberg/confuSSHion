#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=freebsd-amd64 PERSONA_HOSTNAME="${HOSTNAME_FREEBSD_AMD64:-beastie-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
