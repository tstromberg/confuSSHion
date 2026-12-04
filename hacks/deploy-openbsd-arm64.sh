#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=openbsd-arm64 PERSONA_HOSTNAME="${HOSTNAME_OPENBSD_ARM64:-puffy-arm64}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
