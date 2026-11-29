#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-/tmp/exposure-bench/certs}"
mkdir -p "$OUT_DIR"

openssl req -x509 -nodes -newkey rsa:2048 -days 1 \
  -subj "/CN=bench.local" \
  -keyout "$OUT_DIR/server.key" \
  -out "$OUT_DIR/server.crt" 2>/dev/null

chmod 600 "$OUT_DIR/server.key"
printf 'certs written to %s\n' "$OUT_DIR"
