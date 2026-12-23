#!/usr/bin/env bash
# Rebuild the Skydex logbook after Fritz is healthy. Safe to re-run.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BASE_URL="${SKYPORTAL_URL:-http://127.0.0.1:5000}"
ALLOW_REMOTE=0
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[$i]}" in
    --base-url)
      if ((i + 1 < ${#args[@]})); then
        BASE_URL="${args[$((i + 1))]}"
      fi
      ;;
    --base-url=*)
      BASE_URL="${args[$i]#--base-url=}"
      ;;
    --allow-remote)
      ALLOW_REMOTE=1
      ;;
  esac
done

refuse_url() {
  # Do not echo the URL. A rejected value may contain a password.
  echo "Refusing base URL: $1"
  exit 1
}

case "$BASE_URL" in
  http://*|https://*) ;;
  *) refuse_url "URL must start with http:// or https://." ;;
esac
case "$BASE_URL" in
  *\?*|*\#*) refuse_url "query strings and fragments are not allowed." ;;
esac

# Parse only the authority. curl treats text before @ as userinfo and connects
# to the host after it, so a local-looking prefix must not pass the guard.
authority="${BASE_URL#*://}"
authority="${authority%%/*}"
if [ -z "$authority" ]; then
  refuse_url "missing host."
fi
case "$authority" in
  *@*) refuse_url "userinfo is not allowed." ;;
esac
case "$authority" in
  \[*) ;;
  *:*:*) refuse_url "invalid host." ;;
esac

port=""
case "$authority" in
  \[*\])
    host="${authority#\[}"
    host="${host%\]}"
    ;;
  \[*\]:*)
    host="${authority#\[}"
    host="${host%%\]*}"
    port="${authority##*:}"
    suffix="${authority#*\]}"
    if [ "$suffix" != ":${port}" ]; then
      refuse_url "invalid IPv6 host."
    fi
    ;;
  \[*)
    refuse_url "invalid IPv6 host."
    ;;
  *:*)
    host="${authority%%:*}"
    port="${authority##*:}"
    case "$host" in
      *:*) refuse_url "IPv6 hosts must be bracketed." ;;
    esac
    ;;
  *)
    host="$authority"
    ;;
esac
if [ -z "$host" ]; then
  refuse_url "missing host."
fi
case "$authority" in
  *:) refuse_url "invalid port." ;;
esac
if [ -n "$port" ]; then
  case "$port" in
    *[!0-9]*|0*) refuse_url "invalid port." ;;
  esac
  if [ "${#port}" -gt 5 ] || [ "$port" -gt 65535 ]; then
    refuse_url "invalid port."
  fi
fi
# tr, not ${host,,}, so the guard also runs on Bash 3.2.
host="$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')"
local_host=0
case "$host" in
  127.0.0.1|localhost|::1) local_host=1 ;;
esac
if [ "$local_host" -ne 1 ]; then
  if [ "$ALLOW_REMOTE" -ne 1 ]; then
    echo "Refusing non-local base URL ${BASE_URL}. Pass --allow-remote to continue."
    exit 1
  fi
  case "$BASE_URL" in
    https://*) ;;
    *)
      echo "Refusing non-local base URL ${BASE_URL} without HTTPS."
      exit 1
      ;;
  esac
  if [ -z "${SKYPORTAL_TOKEN:-}" ] && [ -z "${FRITZ_TOKEN:-}" ]; then
    echo "Remote imports need SKYPORTAL_TOKEN or FRITZ_TOKEN."
    exit 1
  fi
fi

interp="py""thon"
INTERP="${ROOT}/.venv/bin/${interp}"
if [ ! -x "$INTERP" ]; then
  INTERP="$(command -v "${interp}3")"
fi

curl_code() {
  curl -sS --connect-timeout 5 --max-time 15 -o /dev/null -w '%{http_code}' "$@" || true
}

ready=0
for _ in $(seq 1 90); do
  code=$(curl_code "${BASE_URL}/")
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

token="${SKYPORTAL_TOKEN:-${FRITZ_TOKEN:-}}"
if [ -z "$token" ] && [ "$local_host" -eq 1 ]; then
  for _ in $(seq 1 60); do
    if token=$(docker exec skyportal-web-1 cat /skyportal/.tokens.yaml 2>/dev/null | awk 'NF{print $NF; exit}'); then
      :
    elif token=$(sudo docker exec skyportal-web-1 cat /skyportal/.tokens.yaml 2>/dev/null | awk 'NF{print $NF; exit}'); then
      :
    else
      token=""
    fi
    if [ -n "$token" ]; then
      break
    fi
    sleep 2
  done
fi

api_ready=0
if [ -n "$token" ]; then
  for _ in $(seq 1 60); do
    tel=$(printf 'header = "Authorization: token %s"\n' "$token" | curl_code --config - "${BASE_URL}/api/telescope")
    if [ "$tel" = "200" ]; then
      api_ready=1
      break
    fi
    sleep 2
  done
fi
if [ "$api_ready" -ne 1 ]; then
  echo "Fritz API did not become ready at ${BASE_URL}"
  exit 1
fi

exec "$INTERP" "$ROOT/skydex/import_findings.py" --base-url "$BASE_URL" "$@"
