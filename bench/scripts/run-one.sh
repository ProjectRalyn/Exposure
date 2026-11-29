#!/usr/bin/env bash
set -euo pipefail

URL="${URL:-http://127.0.0.1:8080/}"
RATE="${RATE:-1000}"
DURATION="${DURATION:-60s}"
WARMUP="${WARMUP:-30s}"
THREADS="${THREADS:-4}"
CONNS="${CONNS:-256}"
LABEL="${LABEL:-run}"
OUTDIR="${OUTDIR:-/tmp/exposure-bench/results}"
PROXY_PID="${PROXY_PID:-}"

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="${SCRIPT:-$BASE_DIR/wrk2-get.lua}"

if [[ "$SCRIPT" != /* ]]; then
  SCRIPT="$BASE_DIR/$SCRIPT"
fi

command -v wrk >/dev/null 2>&1 || { echo "wrk2 binary (wrk) not found" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "curl not found" >&2; exit 1; }
[[ -f "$SCRIPT" ]] || { echo "lua script not found: $SCRIPT" >&2; exit 1; }

mkdir -p "$OUTDIR"
curl -fsS --max-time 5 "$URL" >/dev/null || { echo "smoke check failed: $URL" >&2; exit 1; }

COMMON_ARGS=(-t"$THREADS" -c"$CONNS" -R"$RATE" --latency -s"$SCRIPT" "$URL")

echo "warmup ${WARMUP} @ ${RATE} rps -> ${URL}"
wrk "${COMMON_ARGS[@]}" -d"$WARMUP" >/dev/null

if [[ -n "$PROXY_PID" ]]; then
  (
    while kill -0 "$PROXY_PID" 2>/dev/null; do
      ps -o etime=,%cpu=,rss= -p "$PROXY_PID" >> "$OUTDIR/$LABEL.proc.txt"
      sleep 1
    done
  ) &
  SAMPLER_PID=$!
fi

echo "measure ${DURATION} @ ${RATE} rps -> ${URL}"
wrk "${COMMON_ARGS[@]}" -d"$DURATION" | tee "$OUTDIR/$LABEL.wrk.txt"

if [[ -n "${SAMPLER_PID:-}" ]]; then
  kill "$SAMPLER_PID" 2>/dev/null || true
  wait "$SAMPLER_PID" 2>/dev/null || true
fi

echo "raw results: $OUTDIR/$LABEL.*"
