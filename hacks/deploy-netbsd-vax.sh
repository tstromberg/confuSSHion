#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PERSONA=netbsd-vax PERSONA_HOSTNAME="${HOSTNAME_NETBSD_VAX:-vaxstation-01}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
