#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=ubuntu-amd64 PERSONA_HOSTNAME="${HOSTNAME_UBUNTU_AMD64:-ml-node-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
