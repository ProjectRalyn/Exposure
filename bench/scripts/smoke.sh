#!/usr/bin/env bash
set -euo pipefail

URL="${1:-http://127.0.0.1:8080/}"
EXPECT="${2:-}"
BODY="$(mktemp)"
trap 'rm -f "$BODY"' EXIT

CODE="$(curl -sS -o "$BODY" -w '%{http_code}' --max-time 5 "$URL")"
if [[ "$CODE" != "200" ]]; then
  echo "smoke failed: HTTP $CODE from $URL" >&2
  exit 1
fi

if [[ -n "$EXPECT" ]] && ! grep -qF "$EXPECT" "$BODY"; then
  echo "smoke failed: response body does not contain: $EXPECT" >&2
  exit 1
fi

echo "smoke ok: $URL (HTTP 200, $(wc -c < "$BODY") bytes)"
