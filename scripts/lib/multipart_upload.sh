#!/usr/bin/env bash
# Multipart state belongs to the upload process so it can abort unfinished work.

MULTIPART_ENDPOINT=artifact-uploads/multipart
MULTIPART_ABORT_BODY=

multipart_upload() {
  local body=$1 artifact_path=$2 part_size=$3
  local response="$UPLOAD_WORK_DIR/hawk.json"
  local chunk="$UPLOAD_WORK_DIR/chunk" headers="$UPLOAD_WORK_DIR/put.headers"
  local completed="$UPLOAD_WORK_DIR/completed.jsonl"
  local init upload_id grants byte_size part_count part_number offset size grant etag refreshed complete
  init=$(jq -c --argjson partSize "$part_size" '. + {partSize:$partSize}' <<<"$body")
  if ! hawk_post "$MULTIPART_ENDPOINT/init" "$init" "$response"; then
    case "$HAWK_HTTP_STATUS" in
      404 | 405)
        legacy_upload_grant "$body" "$response"
        oss_put "$(cat "$response")" "$artifact_path" "$headers" || die "legacy upload failed (HTTP ${OSS_HTTP_STATUS:-unavailable})"
        return
        ;;
      *) die "multipart init failed (HTTP ${HAWK_HTTP_STATUS:-unavailable})" ;;
    esac
  fi

  upload_id=$(jq -er '.uploadId | select(type == "string" and length > 0)' "$response" 2>/dev/null) \
    || die 'multipart init returned no upload ID'
  MULTIPART_ABORT_BODY=$(jq -c --arg uploadId "$upload_id" '{target,uploadId:$uploadId}' <<<"$body")
  part_size=$(jq -er '.partSize | select(type == "number" and floor == . and . >= 8388608 and . <= 16777216)' "$response" 2>/dev/null) \
    || die 'multipart init returned an invalid part size'
  byte_size=$(jq -r '.byteSize' <<<"$body")
  part_count=$(((byte_size - 1) / part_size + 1))
  jq -e --argjson count "$part_count" '.partCount == $count' "$response" >/dev/null 2>&1 \
    || die 'multipart init returned an unexpected part count'
  grants=$(multipart_grants "$response") || die 'multipart init returned invalid part grants'
  : >"$completed"

  for ((part_number = 1; part_number <= part_count; part_number++)); do
    offset=$(((part_number - 1) * part_size))
    size=$((byte_size - offset))
    if ((size > part_size)); then
      size=$part_size
    fi
    # GNU dd on the finalize runner supports byte offsets with buffered reads.
    dd if="$artifact_path" of="$chunk" bs=1048576 iflag=skip_bytes,count_bytes,fullblock \
      skip="$offset" count="$size" status=none
    [[ "$(wc -c <"$chunk")" -eq "$size" ]] || die "multipart part $part_number is incomplete"
    refreshed=false
    while true; do
      grant=$(jq -ce --argjson number "$part_number" '.[] | select(.partNumber == $number)' <<<"$grants") \
        || die "multipart part $part_number has no grant"
      if oss_put "$grant" "$chunk" "$headers"; then
        break
      fi
      if [[ "$refreshed" == true || ( "$OSS_HTTP_STATUS" != 401 && "$OSS_HTTP_STATUS" != 403 ) ]]; then
        die "multipart part $part_number failed (HTTP ${OSS_HTTP_STATUS:-unavailable})"
      fi
      multipart_refresh_grants "$part_number" "$part_count" "$response"
      grants=$(multipart_grants "$response") || die 'multipart URL refresh returned invalid part grants'
      refreshed=true
    done
    etag=$(multipart_etag "$headers")
    [[ -n "$etag" ]] || die "multipart part $part_number returned no ETag"
    jq -nc --argjson partNumber "$part_number" --arg etag "$etag" '{partNumber:$partNumber,etag:$etag}' >>"$completed"
    rm -f "$chunk" "$headers"
  done

  complete=$(jq -c --arg uploadId "$upload_id" --slurpfile parts "$completed" '. + {uploadId:$uploadId,parts:$parts}' <<<"$body")
  hawk_post "$MULTIPART_ENDPOINT/complete" "$complete" "$response" \
    || die "multipart completion failed (HTTP ${HAWK_HTTP_STATUS:-unavailable})"
  MULTIPART_ABORT_BODY=
}

multipart_grants() {
  jq -ce '
    .parts |
    select(type == "array" and all(.[];
      (.partNumber | type == "number" and floor == . and . > 0)
      and (.url | type == "string" and length > 0)
      and ((.headers // {}) | type == "object")
    )) |
    select(length == (map(.partNumber) | unique | length))
  ' "$1" 2>/dev/null
}

multipart_refresh_grants() {
  local body
  body=$(jq -c --argjson first "$1" --argjson last "$2" '. + {partNumbers:[range($first; $last + 1)]}' <<<"$MULTIPART_ABORT_BODY")
  hawk_post "$MULTIPART_ENDPOINT/part-urls" "$body" "$3" \
    || die "multipart URL refresh failed (HTTP ${HAWK_HTTP_STATUS:-unavailable})"
}

multipart_etag() {
  awk '
    /^HTTP\// { etag = "" }
    tolower($0) ~ /^etag:/ {
      etag = $0
      sub(/^[^:]*:[[:space:]]*/, "", etag)
      sub(/[[:space:]]*$/, "", etag)
    }
    END { print etag }
  ' "$1"
}
