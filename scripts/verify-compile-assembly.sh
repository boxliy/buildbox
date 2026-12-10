#!/usr/bin/env bash
set -Eeuo pipefail
set +x
state=${BUILDBOX_STATE_DIR:?}
source_root=${BUILDBOX_SOURCE_ROOT:-${GITHUB_WORKSPACE:?}/aviary-source}
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/swan_build.sh
source "$script_dir/lib/swan_build.sh"
runtime=$(jq -er '.config.assembly.catalog.runtime // "flutter"' "$state/spec.json")
[[ "$runtime" == "nsh" ]] || exit 0
run_swan_build "$source_root" verify-compile-stage --spec "$state/spec.json" --checkout "$source_root" >/dev/null
expected=$("$script_dir/resolve-runtime-toolchain" "$source_root" "$state/spec.json")
nsh_bin=${NSH_BIN:-$(command -v nsh || true)}
[[ -n "$nsh_bin" ]] || { echo 'Native NSH assembly requires the pinned NSH CLI' >&2; exit 1; }
actual=$($nsh_bin --version | awk '{print $2}' | tr -d '()')
[[ "$actual" == "$expected" ]] || { echo 'NSH toolchain does not match frozen inputs' >&2; exit 1; }
