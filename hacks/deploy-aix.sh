#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=aix PERSONA_HOSTNAME="${HOSTNAME_AIX:-p9-lpar01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
