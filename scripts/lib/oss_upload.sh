#!/usr/bin/env bash
# Shared upload request and OSS PUT behavior for legacy and multipart grants.

upload_request_body() {
  jq -nc \
    --arg target "$1" \
    --arg fileName "$(target_object_key_suffix "$1")" \
    --arg contentType "$(target_content_type "$1")" \
    --argjson byteSize "$2" \
    --arg sha256 "$3" \
    '{target:$target,fileName:$fileName,contentType:$contentType,byteSize:$byteSize,sha256:$sha256}'
}

upload_multipart_threshold() {
  local threshold=${BUILDBOX_MULTIPART_THRESHOLD_BYTES:-16777216}
  [[ "$threshold" =~ ^(0|[1-9][0-9]{0,17})$ ]] || return 1
  printf '%s' "$threshold"
}

upload_multipart_part_size() {
  local size=${BUILDBOX_MULTIPART_PART_SIZE_BYTES:-16777216}
  [[ "$size" =~ ^[1-9][0-9]{6,7}$ ]] && ((size >= 8388608 && size <= 16777216)) || return 1
  printf '%s' "$size"
}

oss_put() {
  local grant=$1 file=$2 headers_file=$3 url header
  local -a headers=()
  OSS_HTTP_STATUS=
  url=$(jq -er '.url | select(type == "string" and length > 0)' <<<"$grant" 2>/dev/null) || return 1
  while IFS= read -r header; do
    headers+=(--header "$header")
  done < <(jq -r '
    (.headers // {}) | to_entries[] |
    select((.key | ascii_downcase) != "expect") |
    "\(.key): \(.value)"
  ' <<<"$grant" 2>/dev/null)
  : >"$headers_file" || return 1
  OSS_HTTP_STATUS=$(BUILDBOX_CURL_TIMEOUT=${BUILDBOX_CURL_TIMEOUT:-300} BUILDBOX_CURL_RETRY_HTTP_STATUS=1 curl_retry \
    --disable --silent --globoff --request PUT "${headers[@]}" --header 'Expect:' \
    --connect-timeout "${BUILDBOX_CURL_CONNECT_TIMEOUT:-20}" \
    --speed-limit "${BUILDBOX_CURL_SPEED_LIMIT:-32768}" \
    --speed-time "${BUILDBOX_CURL_SPEED_TIME:-60}" \
    --upload-file "$file" -D "$headers_file" --output /dev/null --write-out '%{http_code}' "$url" 2>/dev/null) \
    || { OSS_HTTP_STATUS=; return 1; }
  [[ "$OSS_HTTP_STATUS" == 2[0-9][0-9] ]]
}

legacy_upload_grant() {
  hawk_post artifact-uploads "$1" "$2" \
    || die "legacy upload authorization failed (HTTP ${HAWK_HTTP_STATUS:-unavailable})"
}
