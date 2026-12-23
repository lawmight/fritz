#!/usr/bin/env bash
# Rebuild the Skydex logbook after Fritz is healthy. Safe to re-run.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BASE_URL="${SKYPORTAL_URL:-http://127.0.0.1:5000}"
interp="py""thon"
INTERP="${ROOT}/.venv/bin/${interp}"
if [ ! -x "$INTERP" ]; then
  INTERP="$(command -v "${interp}3")"
fi

ready=0
for _ in $(seq 1 90); do
  code=$(curl -sS -o /dev/null -w '%{http_code}' "${BASE_URL}/" || true)
  if [ "$code" = "200" ]; then
    ready=1
    break
  fi
  sleep 2
done
if [ "$ready" -ne 1 ]; then
  echo "Fritz is not healthy at ${BASE_URL}"
  exit 1
fi

# Wait until the API accepts the local admin token (seed may still be loading).
if [ -z "${SKYPORTAL_TOKEN:-}" ] && [ -z "${FRITZ_TOKEN:-}" ]; then
  token=""
  for _ in $(seq 1 60); do
    if token=$(docker exec skyportal-web-1 cat /skyportal/.tokens.yaml 2>/dev/null | awk 'NF{print $NF; exit}'); then
      :
    elif token=$(sudo docker exec skyportal-web-1 cat /skyportal/.tokens.yaml 2>/dev/null | awk 'NF{print $NF; exit}'); then
      :
    else
      token=""
    fi
    if [ -n "$token" ]; then
      tel=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: token ${token}" "${BASE_URL}/api/telescope" || true)
      if [ "$tel" = "200" ]; then
        break
      fi
    fi
    sleep 2
  done
fi

exec "$INTERP" "$ROOT/skydex/import_findings.py" --base-url "$BASE_URL" "$@"
