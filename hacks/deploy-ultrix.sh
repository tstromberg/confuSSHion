#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=ultrix PERSONA_HOSTNAME="${HOSTNAME_ULTRIX:-ds5000-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
