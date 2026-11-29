#!/usr/bin/env bash
# Finalize calls keep HTTP status separate from the private response body.

hawk_refresh_finalize() {
  local exchange=${BUILDBOX_EXCHANGE_STAGE_CMD:-$SCRIPT_DIR/exchange-stage}
  local refresh_env token
  if [[ -z "${BUILDBOX_EXCHANGE_STAGE_CMD:-}" ]]; then
    [[ -n "${HAWK_OIDC_AUDIENCE:-}" && -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ]] || return 1
  fi
  refresh_env=$(mktemp "$STATE_DIR/.finalize-env.XXXXXX") || return 1
  if ! GITHUB_ENV="$refresh_env" BUILDBOX_RUN_ID="$BUILDBOX_RUN_ID" "$exchange" finalize >/dev/null 2>&1; then
    rm -f "$refresh_env" "$refresh_env.next"
    return 1
  fi
  # Read the credential as data, without evaluating a shell command file.
  token=$(sed -n 's/^HAWK_STAGE_TOKEN=//p' "$refresh_env" | tail -n 1)
  rm -f "$refresh_env" "$refresh_env.next"
  [[ -n "$token" ]] || return 1
  HAWK_STAGE_TOKEN=$token
}

hawk_post() {
  local endpoint=$1 body=$2 response=$3
  local url="${HAWK_BASE_URL%/}/api/v1/buildbox/runs/$BUILDBOX_RUN_ID/$endpoint"
  HAWK_HTTP_STATUS=
  if ! hawk_post_once "$url" "$body" "$response"; then
    return 1
  fi
  if [[ "$HAWK_HTTP_STATUS" == 401 ]] && hawk_refresh_finalize; then
    hawk_post_once "$url" "$body" "$response" || return 1
  fi
  [[ "$HAWK_HTTP_STATUS" == 2[0-9][0-9] ]]
}

hawk_post_once() {
  HAWK_HTTP_STATUS=$(curl_retry --disable --silent --globoff --request POST \
    --header "Authorization: Bearer $HAWK_STAGE_TOKEN" \
    --header 'Content-Type: application/json' \
    --header 'Accept: application/json' \
    --data-binary "$2" --output "$3" --write-out '%{http_code}' "$1" 2>/dev/null) \
    || { HAWK_HTTP_STATUS=; return 1; }
}
