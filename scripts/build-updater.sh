#!/usr/bin/env bash
# Build the TV-side updater for the TV: static armv7 Linux, no cgo.
#
# The TV has no HTTPS client (toybox wget refuses https, there is no
# openssl on the box), so the fetch needs TLS, and TLS needs a binary
# with it in it.  Go's standard library has TLS, so the updater is a Go
# program - one static file on the TV, like the Rust filter.
#
# The Rust filter stays std-only and dependency-free; this is the one
# tool in the project that needs a Go toolchain, and it needs nothing
# else - go.mod has no requires, so the build is offline.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE/updater"

OUT="$HERE/target/armv7/vidaa-adblocker-update"
mkdir -p "$(dirname "$OUT")"

CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build \
  -ldflags "-s -w" -o "$OUT" .

file "$OUT"
ls -l "$OUT"
sha256sum "$OUT"
