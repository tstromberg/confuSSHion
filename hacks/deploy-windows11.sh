#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=windows11 PERSONA_HOSTNAME="${HOSTNAME_WINDOWS11:-WORKSTATION-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
