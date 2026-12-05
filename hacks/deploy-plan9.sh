#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=plan9 PERSONA_HOSTNAME="${HOSTNAME_PLAN9:-glenda}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
