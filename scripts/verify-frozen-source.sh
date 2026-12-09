#!/usr/bin/env bash
set -Eeuo pipefail
set +x
state=${BUILDBOX_STATE_DIR:?}
source_root=${BUILDBOX_SOURCE_ROOT:-${GITHUB_WORKSPACE:?}/aviary-source}
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[[ -z "${HAWK_STAGE_TOKEN+x}" && -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN+x}" && -z "${ACTIONS_ID_TOKEN_REQUEST_URL+x}" ]]   || { echo 'compile runner must not carry stage credentials' >&2; exit 1; }
actual=$("$script_dir/dart-tool" spec-identity "$state/spec.json")   || { echo 'Prepared Build Spec failed validation before native assembly' >&2; exit 1; }
expected=$(jq -er '.specHash' "$state/spec.json")
[[ "$actual" == "$expected" ]] || { echo 'Prepared Spec digest mismatch' >&2; exit 1; }
commit=$(jq -er '.config.commitSha' "$state/spec.json")
head=$(git -C "$source_root" rev-parse HEAD)
[[ "$head" == "$commit" ]] || { echo 'build checkout is not frozen source commit' >&2; exit 1; }
git -C "$source_root" diff --quiet || { echo 'build checkout has local modifications' >&2; exit 1; }
git -C "$source_root" diff --cached --quiet || { echo 'build checkout has staged modifications' >&2; exit 1; }
[[ -z "$(git -C "$source_root" status --porcelain)" ]] || { echo 'build checkout has untracked paths' >&2; exit 1; }
runtime=$(jq -er '.config.assembly.catalog.runtime // "flutter"' "$state/spec.json")
if [[ "$runtime" == "nsh" ]]; then
  "$script_dir/dart-tool" verify-source-catalog "$state/spec.json" "$source_root"
  exit 0
fi
# shellcheck source=lib/mirrors.sh
source "$script_dir/lib/mirrors.sh"
configure_source_mirrors "$source_root"
"$script_dir/dart-tool" verify-source-catalog "$state/spec.json" "$source_root"
