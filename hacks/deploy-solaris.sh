#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=solaris11 PERSONA_HOSTNAME="${HOSTNAME_SOLARIS:-sparky-t4}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
