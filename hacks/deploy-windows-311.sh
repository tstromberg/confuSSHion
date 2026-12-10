#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=windows-311 PERSONA_HOSTNAME="${HOSTNAME_WINDOWS_311:-WORKGRP-486}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
