#!/usr/bin/env bash
# Preview tunnels — CI/GitHub Actions reference implementation (L1/L3)
#
# Scenario: PR / demo environments — start a dev server → public preview URL + a Bearer token for machine access
#   (the token has no login page and no cookies, so curl / test frameworks can call it directly).
#
# Dependencies: jq; the `service-tunnels` CLI (sts) installed globally.
# The tunnel defaults to cloudflared (no account, CI-friendly); auth defaults to auto (Linux → authelia).
set -euo pipefail

PORT="${PORT:-5173}"
AUTH="${AUTH:-auto}"
TUNNEL="${TUNNEL:-cloudflared}"
TOKEN_TTL="${TOKEN_TTL:-+1h}"

# 1) start the dev server (background)
npm run dev -- --port "$PORT" &
DEV_PID=$!
trap 'kill "$DEV_PID" 2>/dev/null || true; sts stop-all 2>/dev/null || true' EXIT

# 2) expose once the port is ready (the CLI starts the daemon automatically; --json is machine-readable)
sleep 3
URL_JSON="$(mktemp)"
sts expose "$PORT" --tunnel "$TUNNEL" --auth "$AUTH" --json > "$URL_JSON"
URL="$(jq -r .url "$URL_JSON")"
LOGIN_URL="$(jq -r .loginUrl? "$URL_JSON")"
echo "preview URL:  $URL"
[ "$LOGIN_URL" != "null" ] && echo "login page:  $LOGIN_URL"

# 3) a machine-access token (Bearer header; shown only once at creation)
TOKEN="$(sts auth token create --description "ci-preview" --expires "$TOKEN_TTL" --json | jq -r '.tokens[0].token')"

# 4) verify: request with the token (should pass auth straight through to the app)
echo "GET $URL/ (Bearer)"
curl -fsS -m 15 -H "Authorization: Bearer $TOKEN" "$URL/" | head -c 200
echo

# 5) (example) pass the URL + token to the next step: echo "PREVIEW_URL=$URL" >> "$GITHUB_OUTPUT"
echo "done — tunnel will be torn down on exit"
