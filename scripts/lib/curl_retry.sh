#!/usr/bin/env bash
# Retry one curl invocation when the failure is a transient transport or TLS
# error. PUT callers that write only an HTTP status can opt into HTTP retries.
# Partial stdout from a failed attempt is discarded. Response bodies stay in a
# mode-0600 temporary file until the attempt finishes.

curl_retry() {
  local attempt=1
  local max_attempts=5
  local delay=${BUILDBOX_RETRY_DELAY:-2}
  local max_time=${BUILDBOX_CURL_TIMEOUT:-30}
  local status retry
  local out err previous_umask
  [[ "$delay" =~ ^[0-9]+([.][0-9]+)?$ ]] || delay=2
  [[ "$max_time" =~ ^[0-9]+([.][0-9]+)?$ ]] || max_time=30
  previous_umask=$(umask)
  umask 077
  out=$(mktemp)
  err=$(mktemp)
  umask "$previous_umask"

  while true; do
    : >"$out"
    : >"$err"
    if command -v timeout >/dev/null 2>&1 && [[ "$max_time" != "0" ]]; then
      if timeout "$max_time" curl "$@" >"$out" 2>"$err"; then status=0; else status=$?; fi
    else
      if curl "$@" >"$out" 2>"$err"; then status=0; else status=$?; fi
    fi
    if [[ "$status" -eq 124 ]]; then
      status=28
      printf 'curl_retry: attempt timed out\n' >>"$err"
    fi
    retry=false
    case "$status" in
      7 | 18 | 28 | 35 | 52 | 55 | 56) retry=true ;;
      0)
        if [[ "${BUILDBOX_CURL_RETRY_HTTP_STATUS:-0}" == 1 ]]; then
          case "$(<"$out")" in
            408 | 429 | 500 | 502 | 503 | 504) retry=true ;;
          esac
        fi
        ;;
    esac
    cat "$err" >&2
    if [[ "$retry" == false || "$attempt" -ge "$max_attempts" ]]; then
      cat "$out"
      rm -f "$out" "$err"
      return "$status"
    fi
    sleep "$delay"
    attempt=$((attempt + 1))
  done
}
