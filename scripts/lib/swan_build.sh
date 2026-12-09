#!/usr/bin/env bash
# Run the pinned swan-build CLI from a checked-out Aviary source tree.
run_swan_build() {
  local source_root=${1:?}; shift
  (
    cd "$source_root/waterfowl" || exit 1
    CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} cargo run --locked -q -p swan_build -- "$@"
  )
}
