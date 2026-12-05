#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=debian-riscv PERSONA_HOSTNAME="${HOSTNAME_DEBIAN_RISCV:-rv64-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
