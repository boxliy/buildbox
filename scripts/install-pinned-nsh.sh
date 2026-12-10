#!/usr/bin/env bash
set -Eeuo pipefail
set +x
source_root=${1:?}
prefix=${2:?}
(cd "$source_root/waterfowl" && just install-nsh "$prefix") >&2
printf "NSH_BIN=%s/bin/nsh\n" "$prefix"
