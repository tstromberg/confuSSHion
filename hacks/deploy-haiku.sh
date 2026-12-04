#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=haiku PERSONA_HOSTNAME="${HOSTNAME_HAIKU:-shredder}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
