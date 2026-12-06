#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PERSONA=hisilicon-dvr PERSONA_HOSTNAME="${HOSTNAME_HISILICON_DVR:-hi3520d}" exec "${SCRIPT_DIR}/deploy-persona.sh" "$@"
