#!/usr/bin/env bash

# Public rejection reports failed without a spec env or a running callback.
# Finalize writes only the platform run id before this callback.
CURL_LOG="$TMP_DIR/curl-public.log"
BUILDBOX_STATE_DIR="$TMP_DIR/state-public"
GITHUB_OUTPUT="$TMP_DIR/github-output-public.log"
export CURL_LOG BUILDBOX_STATE_DIR GITHUB_OUTPUT
mkdir -p "$BUILDBOX_STATE_DIR"
export BUILDBOX_RUN_ID=401
use_finalize_credential
"$ROOT/scripts/report-result" failed "public repository cannot carry unsigned build artifacts"
if [[ -e "$BUILDBOX_STATE_DIR/callback-running.json" || -e "$BUILDBOX_STATE_DIR/spec.env" ]]; then
  printf 'public rejection must not report running or require a spec env\n' >&2
  exit 1
fi
jq -e '
  .status == "failed" and
  .githubRunId == 987654321 and
  .artifacts == [] and
  .errorCode == "BUILD_FAILED" and
  .errorMessage == "public repository cannot carry unsigned build artifacts"
' "$BUILDBOX_STATE_DIR/callback-failed.json" >/dev/null

# Cancellation uses the same artifact-free failed callback. Hawk has no cancelled status.
CURL_LOG="$TMP_DIR/curl-cancel.log"
BUILDBOX_STATE_DIR="$TMP_DIR/state-cancel"
export CURL_LOG BUILDBOX_STATE_DIR
mkdir -p "$BUILDBOX_STATE_DIR"
export BUILDBOX_RUN_ID=401
use_finalize_credential
"$ROOT/scripts/report-result" failed "Buildbox workflow was cancelled in GitHub run $BUILDBOX_GITHUB_RUN_ID"
if [[ -e "$BUILDBOX_STATE_DIR/spec.env" ]]; then
  printf 'cancellation callback must not require a spec env\n' >&2
  exit 1
fi
jq -e '
  .status == "failed" and
  .artifacts == [] and
  .errorMessage == "Buildbox workflow was cancelled in GitHub run 987654321"
' "$BUILDBOX_STATE_DIR/callback-failed.json" >/dev/null

# A platform run id reaches the same frozen Spec without a caller-supplied spec id.
CURL_LOG="$TMP_DIR/curl-run.log"
BUILDBOX_STATE_DIR="$TMP_DIR/state-run"
GITHUB_OUTPUT="$TMP_DIR/github-output-run.log"
export CURL_LOG BUILDBOX_STATE_DIR GITHUB_OUTPUT
mkdir -p "$BUILDBOX_STATE_DIR"
export MOCK_GIT_HEAD='1111111111111111111111111111111111111111'
export BUILDBOX_RUN_ID=401
"$ROOT/scripts/exchange-stage" prepare >/dev/null
set -a
# shellcheck disable=SC1090
source "$GITHUB_ENV"
set +a
"$ROOT/scripts/load-build-spec" 401
assert_file_contains "$CURL_LOG" '/api/v1/buildbox/runs/401/spec'
if grep -F '/build-specs/' "$CURL_LOG" >/dev/null; then
  printf 'a platform run id must not call the spec-id endpoint\n' >&2
  exit 1
fi

# A numeric runId is rejected before Hawk issues a credential.
jq -nc --arg oidcToken mock-oidc-token --argjson runId 401 --arg stage prepare \
  '{oidcToken:$oidcToken,runId:$runId,stage:$stage}' >"$TMP_DIR/numeric-run.json"
if curl --fail --silent --show-error --request POST --data-binary "@$TMP_DIR/numeric-run.json" \
  "$HAWK_BASE_URL/api/v1/buildbox/auth/exchange" >/dev/null 2>"$TMP_DIR/numeric-run.err"; then
  printf 'expected a numeric runId to be rejected\n' >&2
  exit 1
fi

# A prepare credential cannot record a callback. Hawk checks the stage, not a token prefix.
export HAWK_STAGE_TOKEN=stage-prepare-token
export HAWK_CALLBACK_STAGE=prepare
if "$ROOT/scripts/report-result" failed "prepare credential" >/dev/null 2>"$TMP_DIR/prepare-callback.err"; then
  printf 'expected a prepare credential to be rejected for callback\n' >&2
  exit 1
fi
assert_file_contains "$TMP_DIR/prepare-callback.err" "callback requires a finalize stage credential"


# sourceRef checkout resolves semantic tags, main, and an existing local tree.
SOURCE_FIXTURE=$(mktemp -d)
GIT=(/usr/bin/env PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" git)
"${GIT[@]}" init -b main --quiet "$SOURCE_FIXTURE/src"
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" config user.email fixture@example.invalid
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" config user.name "Buildbox Fixture"
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" config commit.gpgsign false
printf 'one\n' >"$SOURCE_FIXTURE/src/README"
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" add README
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" commit --quiet -m one
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" tag v1.0.0
printf 'two\n' >"$SOURCE_FIXTURE/src/README"
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" commit --quiet -am two
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" tag v1.2.0
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" tag v1.2.0-rc.1
printf 'ten\n' >"$SOURCE_FIXTURE/src/README"
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" commit --quiet -am ten
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" tag v1.10.0
printf 'main\n' >"$SOURCE_FIXTURE/src/README"
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" commit --quiet -am main
"${GIT[@]}" init --bare --quiet "$SOURCE_FIXTURE/origin"
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" remote add origin "$SOURCE_FIXTURE/origin"
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" push --quiet origin main --tags
"${GIT[@]}" clone --quiet "$SOURCE_FIXTURE/origin" "$SOURCE_FIXTURE/work"
LATEST=$(PATH="/usr/bin:/bin" "$ROOT/scripts/checkout-source" "$SOURCE_FIXTURE/work" latest)
TAG_COMMIT=$("${GIT[@]}" -C "$SOURCE_FIXTURE/src" rev-parse v1.10.0)
[[ "$LATEST" == "$TAG_COMMIT" ]] || { printf 'latest did not resolve the highest version tag\n' >&2; exit 1; }
MAIN=$(PATH="/usr/bin:/bin" "$ROOT/scripts/checkout-source" "$SOURCE_FIXTURE/work" main)
MAIN_COMMIT=$("${GIT[@]}" -C "$SOURCE_FIXTURE/src" rev-parse main)
[[ "$MAIN" == "$MAIN_COMMIT" ]] || { printf 'main checkout mismatch\n' >&2; exit 1; }
PIN=$(PATH="/usr/bin:/bin" "$ROOT/scripts/checkout-source" "$SOURCE_FIXTURE/work" v1.0.0)
PIN_COMMIT=$("${GIT[@]}" -C "$SOURCE_FIXTURE/src" rev-parse v1.0.0)
[[ "$PIN" == "$PIN_COMMIT" ]] || { printf 'tag checkout mismatch\n' >&2; exit 1; }
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" branch release/v1.2.3 v1.2.0
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" push --quiet origin release/v1.2.3
BRANCH=$(PATH="/usr/bin:/bin" "$ROOT/scripts/checkout-source" "$SOURCE_FIXTURE/work" release/v1.2.3)
BRANCH_COMMIT=$("${GIT[@]}" -C "$SOURCE_FIXTURE/src" rev-parse v1.2.0)
[[ "$BRANCH" == "$BRANCH_COMMIT" ]] || { printf 'branch checkout mismatch\n' >&2; exit 1; }
LOCAL_BASE=$("${GIT[@]}" -C "$SOURCE_FIXTURE/work" rev-parse HEAD)
"${GIT[@]}" -C "$SOURCE_FIXTURE/work" remote set-url origin "https://invalid.example/not/a-repo.git"
LOCAL=$(PATH="/usr/bin:/bin" "$ROOT/scripts/checkout-source" "$SOURCE_FIXTURE/work" local)
[[ "$LOCAL" == "$LOCAL_BASE" ]] || { printf 'local checkout moved HEAD\n' >&2; exit 1; }
if PATH="/usr/bin:/bin" "$ROOT/scripts/checkout-source" "$SOURCE_FIXTURE/work" '../main' >/dev/null 2>"$TMP_DIR/bad-ref.err"; then
  printf 'expected illegal sourceRef to fail\n' >&2
  exit 1
fi
assert_file_contains "$TMP_DIR/bad-ref.err" "illegal sourceRef"

"${GIT[@]}" -C "$SOURCE_FIXTURE/work" remote set-url origin "$SOURCE_FIXTURE/origin"

# latest follows version sort, including tags outside vX.Y.Z, then falls back to main.
printf 'plain\n' >"$SOURCE_FIXTURE/src/README"
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" commit --quiet -am plain
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" tag v2.0.0-rc.1
"${GIT[@]}" -C "$SOURCE_FIXTURE/src" push --quiet origin v2.0.0-rc.1
PLAIN=$(PATH="/usr/bin:/bin" "$ROOT/scripts/checkout-source" "$SOURCE_FIXTURE/work" latest)
PLAIN_COMMIT=$("${GIT[@]}" -C "$SOURCE_FIXTURE/src" rev-parse v2.0.0-rc.1)
[[ "$PLAIN" == "$PLAIN_COMMIT" ]] || { printf 'latest did not select the highest version tag\n' >&2; exit 1; }

UNTAGGED=$(mktemp -d)
"${GIT[@]}" init -b main --quiet "$UNTAGGED/src"
"${GIT[@]}" -C "$UNTAGGED/src" config user.email fixture@example.invalid
"${GIT[@]}" -C "$UNTAGGED/src" config user.name "Buildbox Fixture"
"${GIT[@]}" -C "$UNTAGGED/src" config commit.gpgsign false
printf 'bare\n' >"$UNTAGGED/src/README"
"${GIT[@]}" -C "$UNTAGGED/src" add README
"${GIT[@]}" -C "$UNTAGGED/src" commit --quiet -m bare
"${GIT[@]}" init --bare --quiet "$UNTAGGED/origin"
"${GIT[@]}" -C "$UNTAGGED/src" remote add origin "$UNTAGGED/origin"
"${GIT[@]}" -C "$UNTAGGED/src" push --quiet origin main
"${GIT[@]}" clone --quiet "$UNTAGGED/origin" "$UNTAGGED/work"
UNPINNED=$(PATH="/usr/bin:/bin" "$ROOT/scripts/checkout-source" "$UNTAGGED/work" latest)
UNPINNED_MAIN=$("${GIT[@]}" -C "$UNTAGGED/src" rev-parse main)
[[ "$UNPINNED" == "$UNPINNED_MAIN" ]] || { printf 'latest without tags did not fall back to main\n' >&2; exit 1; }

SHA=$("${GIT[@]}" -C "$SOURCE_FIXTURE/src" rev-parse v1.0.0)
SHA_OUT=$(PATH="/usr/bin:/bin" "$ROOT/scripts/checkout-source" "$SOURCE_FIXTURE/work" "$SHA")
[[ "$SHA_OUT" == "$SHA" ]] || { printf 'commit checkout mismatch\n' >&2; exit 1; }

MOCK_BIN=$(mktemp -d)
cat >"$MOCK_BIN/git" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${MOCK_GIT_LOG:?}"
if [[ "$1" == "-c" ]]; then
  shift 2
fi
if [[ "$1" == "-C" ]]; then
  shift 2
fi
case "$1 $2" in
  "remote get-url")
    printf 'https://github.com/example/repo.git\n'
    exit 0
    ;;
esac
if [[ "$1" == tag ]]; then
  if [[ -n "${MOCK_TAGS:-}" ]]; then
    printf '%s\n' "$MOCK_TAGS"
  fi
  exit 0
fi
if [[ "$1" == rev-parse ]]; then
  printf '%s\n' "${MOCK_HEAD:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"
  exit 0
fi
if [[ "$1" == fetch && "$*" == *refs/heads/* && "${MOCK_BRANCH_OK:-1}" != 1 ]]; then
  exit 1
fi
if [[ "$1" == clone && "${MOCK_FAIL_ALL_CLONES:-}" == 1 ]]; then
  mkdir -p "${*: -1}/objects/partial"
  exit 1
fi
if [[ "$1" == clone && "${MOCK_FAIL_FIRST_CLONE:-}" == 1 && ! -e "${MOCK_GIT_LOG}.clone-failed" ]]; then
  : >"${MOCK_GIT_LOG}.clone-failed"
  exit 1
fi
exit 0
MOCK
chmod +x "$MOCK_BIN/git"
MOCK_REPO=$(mktemp -d)
mkdir -p "$MOCK_REPO/.git"
MOCK_LOG="$TMP_DIR/checkout-git.log"
: >"$MOCK_LOG"
MOCK_TAGS=$'v1.2.0-rc.1\nv1.10.0' MOCK_GIT_LOG="$MOCK_LOG" PATH="$MOCK_BIN:/usr/bin:/bin" \
  "$ROOT/scripts/checkout-source" "$MOCK_REPO" latest >/dev/null
assert_file_contains "$MOCK_LOG" "fetch --filter=blob:none --tags --force origin"
assert_file_contains "$MOCK_LOG" "tag --list --sort=-version:refname"
assert_file_contains "$MOCK_LOG" "checkout --detach --quiet v1.2.0-rc.1"
if grep -F 'refs/heads/main' "$MOCK_LOG" >/dev/null; then
  printf 'latest with a tag fetched main\n' >&2
  exit 1
fi
: >"$MOCK_LOG"
MOCK_TAGS= MOCK_GIT_LOG="$MOCK_LOG" PATH="$MOCK_BIN:/usr/bin:/bin" \
  "$ROOT/scripts/checkout-source" "$MOCK_REPO" latest >/dev/null
assert_file_contains "$MOCK_LOG" "fetch --filter=blob:none --force origin +refs/heads/main:refs/remotes/origin/main"
assert_file_contains "$MOCK_LOG" "checkout --detach --quiet refs/remotes/origin/main"
: >"$MOCK_LOG"
MOCK_GIT_LOG="$MOCK_LOG" PATH="$MOCK_BIN:/usr/bin:/bin" \
  "$ROOT/scripts/checkout-source" "$MOCK_REPO" main >/dev/null
assert_file_contains "$MOCK_LOG" "fetch --filter=blob:none --force origin +refs/heads/main:refs/remotes/origin/main"
: >"$MOCK_LOG"
MOCK_BRANCH_OK=0 MOCK_GIT_LOG="$MOCK_LOG" PATH="$MOCK_BIN:/usr/bin:/bin" \
  "$ROOT/scripts/checkout-source" "$MOCK_REPO" v1.0.0 >/dev/null
assert_file_contains "$MOCK_LOG" "fetch --filter=blob:none --force origin +refs/tags/v1.0.0:refs/tags/v1.0.0"
assert_file_contains "$MOCK_LOG" "checkout --detach --quiet v1.0.0"
: >"$MOCK_LOG"
MOCK_BRANCH_OK=1 MOCK_GIT_LOG="$MOCK_LOG" PATH="$MOCK_BIN:/usr/bin:/bin" \
  "$ROOT/scripts/checkout-source" "$MOCK_REPO" release/v1.2.3 >/dev/null
assert_file_contains "$MOCK_LOG" "fetch --filter=blob:none --force origin +refs/heads/release/v1.2.3:refs/remotes/origin/release/v1.2.3"
assert_file_contains "$MOCK_LOG" "checkout --detach --quiet refs/remotes/origin/release/v1.2.3"
BAD_SHA=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
: >"$MOCK_LOG"
if MOCK_HEAD=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa MOCK_GIT_LOG="$MOCK_LOG" PATH="$MOCK_BIN:/usr/bin:/bin" \
  "$ROOT/scripts/checkout-source" "$MOCK_REPO" "$BAD_SHA" >/dev/null 2>"$TMP_DIR/sha-mismatch.err"; then
  printf 'expected a commit SHA mismatch to fail\n' >&2
  exit 1
fi
assert_file_contains "$MOCK_LOG" "fetch --filter=blob:none --force origin $BAD_SHA"
assert_file_contains "$TMP_DIR/sha-mismatch.err" "source HEAD mismatch"

# shellcheck source=contract_mirrors_and_ndk.sh
source "$ROOT/tests/contract_mirrors_and_ndk.sh"


# A failed chunk member must not borrow the primary run's state or a prepare-job finalize credential.
CHUNK_ROOT=$(mktemp -d)
CHUNK_PRIMARY="$CHUNK_ROOT/runner/buildbox/401"
CHUNK_ENV="$CHUNK_ROOT/github-env"
CHUNK_OUT="$CHUNK_ROOT/github-output"
CHUNK_CURL="$CHUNK_ROOT/curl.log"
mkdir -p "$CHUNK_PRIMARY" "$CHUNK_ROOT/workspace/aviary-source"
cp -a "$GITHUB_WORKSPACE/aviary-source/." "$CHUNK_ROOT/workspace/aviary-source/"
printf 'BUILDBOX_STATE_DIR=%s\nBUILDBOX_RUN_ID=401\n' "$CHUNK_PRIMARY" >"$CHUNK_ENV"
CHUNK_CURL_LOG="$CHUNK_CURL" \
  BUILDBOX_STATE_DIR="$CHUNK_PRIMARY" \
  GITHUB_ENV="$CHUNK_ENV" \
  GITHUB_OUTPUT="$CHUNK_ROOT/load-output" \
  GITHUB_WORKSPACE="$CHUNK_ROOT/workspace" \
  RUNNER_TEMP="$CHUNK_ROOT/runner" \
  BUILDBOX_RUN_ID=401 \
  "$ROOT/scripts/exchange-stage" prepare >/dev/null
set -a
# shellcheck disable=SC1090
source "$CHUNK_ENV"
set +a
BUILDBOX_STATE_DIR="$CHUNK_PRIMARY" GITHUB_ENV="$CHUNK_ENV" GITHUB_OUTPUT="$CHUNK_ROOT/load-output" \
  BUILDBOX_RUN_ID=401 "$ROOT/scripts/load-build-spec" 401 >/dev/null
cp "$CHUNK_PRIMARY/spec.env" "$CHUNK_ROOT/primary-spec.env"
cp "$CHUNK_PRIMARY/spec.json" "$CHUNK_ROOT/primary-spec.json"
: >"$CHUNK_CURL"
CHUNK_CURL_LOG="$CHUNK_CURL" \
  BUILDBOX_STATE_DIR="$CHUNK_PRIMARY" \
  GITHUB_ENV="$CHUNK_ENV" \
  GITHUB_OUTPUT="$CHUNK_OUT" \
  GITHUB_WORKSPACE="$CHUNK_ROOT/workspace" \
  RUNNER_TEMP="$CHUNK_ROOT/runner" \
  CURL_LOG="$CHUNK_CURL" \
  ALLOWED_SOURCE=boxliy/aviary \
  BUILD_RUN_IDS='401,402' \
  BUILDBOX_RUN_ID=401 \
  "$ROOT/scripts/prepare-chunk" >"$CHUNK_ROOT/prepare.out" 2>"$CHUNK_ROOT/prepare.err"
cmp -s "$CHUNK_PRIMARY/spec.env" "$CHUNK_ROOT/primary-spec.env"
cmp -s "$CHUNK_PRIMARY/spec.json" "$CHUNK_ROOT/primary-spec.json"
assert_file_contains "$CHUNK_OUT" 'failed_matrix=[{"build_run_id":"402"}]'
assert_file_contains "$CHUNK_OUT" 'has_failed=true'
assert_file_contains "$CHUNK_OUT" 'android_matrix=[{"build_run_id":"401","flutter_version":"3.47.4"}]'
assert_file_not_contains "$CHUNK_CURL" '/runs/401/callback'
assert_file_not_contains "$CHUNK_CURL" '/runs/402/callback'
exchanges=$(grep -c '/api/v1/buildbox/auth/exchange' "$CHUNK_CURL")
[[ "$exchanges" -eq 1 ]] || {
  printf 'failed member exchanged %s credentials; expected one prepare exchange\n' "$exchanges" >&2
  exit 1
}
if [[ -e "$ROOT/scripts/report-chunk-failure" ]]; then
  printf 'prepare must not keep a finalize credential helper\n' >&2
  exit 1
fi
if grep -F 'exchange-stage finalize' "$ROOT/scripts/prepare-chunk" "$ROOT/.github/workflows/prepare.yml" >/dev/null; then
  printf 'prepare must not exchange a finalize credential\n' >&2
  exit 1
fi
REQ_OUT="$CHUNK_ROOT/requested-output"
BUILD_RUN_IDS='401, 402' BUILDBOX_RUN_ID=401 GITHUB_OUTPUT="$REQ_OUT" "$ROOT/scripts/requested-runs"
assert_file_contains "$REQ_OUT" 'requested_matrix=[{"build_run_id":"401"},{"build_run_id":"402"}]'
if BUILD_RUN_IDS='402,401' BUILDBOX_RUN_ID=401 GITHUB_OUTPUT="$CHUNK_ROOT/bad-order" "$ROOT/scripts/requested-runs" >/dev/null 2>"$CHUNK_ROOT/bad-order.err"; then
  printf 'expected the first chunk run to match build_run_id\n' >&2
  exit 1
fi
assert_file_contains "$CHUNK_ROOT/bad-order.err" 'the first chunk run must be the dispatched build_run_id'
MANY=401
for ((i = 2; i <= 21; i++)); do
  MANY="$MANY,$i"
done
if BUILD_RUN_IDS="$MANY" BUILDBOX_RUN_ID=401 GITHUB_OUTPUT="$CHUNK_ROOT/too-many" "$ROOT/scripts/requested-runs" >/dev/null 2>"$CHUNK_ROOT/too-many.err"; then
  printf 'expected a 21-run chunk to be rejected\n' >&2
  exit 1
fi
assert_file_contains "$CHUNK_ROOT/too-many.err" 'a chunk can contain at most 20 runs'


# Four chunk members exchange prepare credentials even when GITHUB_ENV holds only the previous token.
FOUR_ROOT=$(mktemp -d)
FOUR_PRIMARY="$FOUR_ROOT/runner/buildbox/401"
FOUR_ENV="$FOUR_ROOT/github-env"
FOUR_OUT="$FOUR_ROOT/github-output"
FOUR_CURL="$FOUR_ROOT/curl.log"
mkdir -p "$FOUR_PRIMARY" "$FOUR_ROOT/workspace/aviary-source"
cp -a "$GITHUB_WORKSPACE/aviary-source/." "$FOUR_ROOT/workspace/aviary-source/"
printf 'BUILDBOX_STATE_DIR=%s\n' "$FOUR_PRIMARY" >"$FOUR_ROOT/preload-env"
BUILDBOX_STATE_DIR="$FOUR_PRIMARY" \
  GITHUB_ENV="$FOUR_ROOT/preload-env" \
  GITHUB_OUTPUT="$FOUR_ROOT/preload-output" \
  GITHUB_WORKSPACE="$FOUR_ROOT/workspace" \
  RUNNER_TEMP="$FOUR_ROOT/runner" \
  BUILDBOX_RUN_ID=401 \
  "$ROOT/scripts/exchange-stage" prepare >/dev/null
set -a
# shellcheck disable=SC1090
source "$FOUR_ROOT/preload-env"
set +a
BUILDBOX_STATE_DIR="$FOUR_PRIMARY" \
  GITHUB_ENV="$FOUR_ROOT/preload-env" \
  GITHUB_OUTPUT="$FOUR_ROOT/preload-output" \
  BUILDBOX_RUN_ID=401 \
  "$ROOT/scripts/load-build-spec" 401 >/dev/null
: >"$FOUR_ENV"
: >"$FOUR_CURL"
GITHUB_ENV="$FOUR_ENV" \
  GITHUB_OUTPUT="$FOUR_OUT" \
  GITHUB_WORKSPACE="$FOUR_ROOT/workspace" \
  RUNNER_TEMP="$FOUR_ROOT/runner" \
  CURL_LOG="$FOUR_CURL" \
  ALLOWED_SOURCE=boxliy/aviary \
  MOCK_SHARED_SOURCE_SPECS=1 \
  BUILD_RUN_IDS='401,402,403,404' \
  BUILDBOX_RUN_ID=401 \
  "$ROOT/scripts/prepare-chunk" >"$FOUR_ROOT/prepare.out" 2>"$FOUR_ROOT/prepare.err" || {
    printf 'prepare-chunk failed for four runs\n' >&2
    cat "$FOUR_ROOT/prepare.err" >&2
    exit 1
  }
assert_file_contains "$FOUR_OUT" 'has_failed=false'
assert_file_contains "$FOUR_OUT" 'failed_matrix=[]'
four_ids=$(sed -n 's/^android_matrix=//p' "$FOUR_OUT" | jq -r 'map(.build_run_id) | join(",")')
[[ "$four_ids" == "401,402,403,404" ]] || {
  printf 'expected four prepared android runs, got %s\n' "$four_ids" >&2
  exit 1
}
token_lines=$(grep -c '^HAWK_STAGE_TOKEN=' "$FOUR_ENV" || true)
[[ "$token_lines" -eq 1 ]] || {
  printf 'expected one stage token line after four exchanges, got %s\n' "$token_lines" >&2
  exit 1
}
four_exchanges=$(grep -c '/api/v1/buildbox/auth/exchange' "$FOUR_CURL" || true)
[[ "$four_exchanges" -eq 3 ]] || {
  printf 'expected three member exchanges after the preloaded primary, got %s\n' "$four_exchanges" >&2
  exit 1
}
assert_file_not_contains "$FOUR_CURL" '/callback'
