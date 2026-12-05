#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=openvms PERSONA_HOSTNAME="${HOSTNAME_OPENVMS:-VMSNODE}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
