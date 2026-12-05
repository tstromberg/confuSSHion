#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=fedora PERSONA_HOSTNAME="${HOSTNAME_FEDORA:-fedora-srv-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
