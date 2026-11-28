#!/usr/bin/env bash
# Auth0 tenant log watch (LAV-258).
#
# Reads new Auth0 tenant logs since the saved checkpoint and sends a
# PagerDuty Events API v2 trigger for each log that matches the rules in
# auth0-log-filter.jq (dedup_key auth0-<log_id>).
#
# Checkpoint: the log_id of the last log handled, in
# $AUTH0_LOGWATCH_STATE_DIR/checkpoint (the workflow keeps that directory in
# actions/cache).
#   - No checkpoint (first run, cache evicted, or AUTH0_LOGWATCH_RESET=1):
#     saves the newest log_id and sends no alerts.
#   - Otherwise pages GET /api/v2/logs?from=<checkpoint>&take=100 until a page
#     is empty or shorter than 100 logs, or the time budget runs out.
#   - Moves the checkpoint one log at a time, and only past a log once its
#     alert (if any) was accepted by PagerDuty. If an alert fails, the
#     checkpoint stays before that log so the next run retries it.
#
# Exit status:
#   0  done, or skipped because a secret is missing (a notice is logged)
#   1  an Auth0 or PagerDuty call failed, or the configuration is invalid
# Writes checkpoint_changed=true to $GITHUB_OUTPUT when the checkpoint moved
# (also on a failed run that made progress), so the workflow saves it.
#
# Environment:
#   AUTH0_DOMAIN, AUTH0_LOGWATCH_CLIENT_ID, AUTH0_LOGWATCH_CLIENT_SECRET
#   PD_KEY_AUTH0                  PagerDuty Events API v2 routing key
#   AUTH0_LOGWATCH_STATE_DIR      checkpoint directory (default .auth0-logwatch)
#   AUTH0_LOGWATCH_TIME_BUDGET    seconds before no new request starts (default 180)
#   AUTH0_LOGWATCH_MAX_PAGES      page limit per run (default 50)
#   AUTH0_LOGWATCH_RESET=1        ignore the saved checkpoint (start from now)
#
# Privacy: this script logs counts only. It never prints tokens, secrets,
# log contents, emails or IPs. Secrets reach curl and jq through stdin or the
# environment, never the command line.

set -uo pipefail
umask 077

readonly PD_ENQUEUE_URL="https://events.pagerduty.com/v2/enqueue"
readonly USER_AGENT="LavaLabs-auth0-log-watch/1.0 (+https://github.com/LavaLabsAI/.github)"
readonly TAKE=100

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
state_dir="${AUTH0_LOGWATCH_STATE_DIR:-.auth0-logwatch}"
checkpoint_file="$state_dir/checkpoint"
time_budget="${AUTH0_LOGWATCH_TIME_BUDGET:-180}"
max_pages="${AUTH0_LOGWATCH_MAX_PAGES:-50}"
reset="${AUTH0_LOGWATCH_RESET:-0}"

set_output() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"
  fi
}

summary() {
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '%s\n' "$1" >>"$GITHUB_STEP_SUMMARY"
  fi
}

# --- Missing secrets: notice and exit 0 ---------------------------------------
missing=""
for name in AUTH0_DOMAIN AUTH0_LOGWATCH_CLIENT_ID AUTH0_LOGWATCH_CLIENT_SECRET PD_KEY_AUTH0; do
  if [ -z "${!name:-}" ]; then
    missing="$missing $name"
  fi
done
if [ -n "$missing" ]; then
  echo "::notice title=Auth0 log watch skipped::Missing secret(s):$missing. No logs were read and no alerts were sent."
  summary "Auth0 log watch skipped: missing secret(s):$missing."
  exit 0
fi

case "$time_budget$max_pages" in
  *[!0-9]*)
    echo "::error::AUTH0_LOGWATCH_TIME_BUDGET and AUTH0_LOGWATCH_MAX_PAGES must be whole numbers."
    exit 1
    ;;
esac

for tool in curl jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "::error::$tool is required but was not found on PATH."
    exit 1
  fi
done

if [ ! -f "$script_dir/auth0-log-filter.jq" ]; then
  echo "::error::auth0-log-filter.jq not found next to this script."
  exit 1
fi

# Accept "tenant.us.auth0.com", with or without https:// and a trailing slash.
domain="${AUTH0_DOMAIN#https://}"
domain="${domain%/}"
if ! [[ "$domain" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then
  echo "::error::AUTH0_DOMAIN must be a bare host name such as tenant.us.auth0.com."
  exit 1
fi

work_dir="$(mktemp -d)" || {
  echo "::error::mktemp failed"
  exit 1
}
# shellcheck disable=SC2329 # called by the EXIT trap below
cleanup() {
  rm -f -- "$work_dir"/page.json "$work_dir"/lines.txt "$work_dir"/pd.json
  rmdir -- "$work_dir" 2>/dev/null
}
trap cleanup EXIT
page_file="$work_dir/page.json"
lines_file="$work_dir/lines.txt"
pd_resp="$work_dir/pd.json"

deadline=$((SECONDS + time_budget))

# --- Management API token (client credentials) --------------------------------
# Auth0's client credentials reference documents no "scope" request parameter,
# so the token carries whatever the M2M application is granted. Grant it
# read:logs only; the scope check below warns if it has more.
token_response="$(
  jq -n --arg audience "https://$domain/api/v2/" '{
      grant_type: "client_credentials",
      client_id: $ENV.AUTH0_LOGWATCH_CLIENT_ID,
      client_secret: $ENV.AUTH0_LOGWATCH_CLIENT_SECRET,
      audience: $audience
    }' |
    curl --silent --max-time 15 --connect-timeout 5 --retry 1 --retry-delay 2 \
      --header 'Content-Type: application/json' --user-agent "$USER_AGENT" \
      --data-binary @- --write-out '\n%{http_code}' \
      "https://$domain/oauth/token" 2>/dev/null
)"
rc=$?
token_http="${token_response##*$'\n'}"
token_body="${token_response%$'\n'*}"
unset token_response
token=""
if [ "$rc" -eq 0 ] && [ "$token_http" = "200" ]; then
  token="$(printf '%s' "$token_body" | jq -r '.access_token // empty' 2>/dev/null)"
fi
if [ -n "$token" ] && [ "${GITHUB_ACTIONS:-}" = "true" ]; then
  echo "::add-mask::$token"
fi
if [ -z "$token" ]; then
  err="$(printf '%s' "$token_body" | jq -r '.error // empty' 2>/dev/null | tr -cd 'a-z_' | cut -c1-40)"
  echo "::error title=Auth0 token request failed::HTTP ${token_http:-none}, exit $rc${err:+, error \"$err\"}. Check AUTH0_DOMAIN and the M2M client credentials."
  exit 1
fi

# The scope from the response, or else from the JWT payload. Scope names only.
scopes="$(printf '%s' "$token_body" | jq -r '.scope // empty' 2>/dev/null)"
if [ -z "$scopes" ]; then
  scopes="$(printf '%s' "$token" | jq -R -r '
      split(".")[1] // ""
      | gsub("-"; "+") | gsub("_"; "/")
      | . + ("=" * ((4 - (length % 4)) % 4))
      | @base64d | fromjson | .scope // empty' 2>/dev/null)"
fi
unset token_body
extra_scopes="$(printf '%s' "$scopes" | tr ' ' '\n' | grep -v -x -e 'read:logs' -e '' | tr '\n' ' ' | tr -cd 'a-z_: ')"
if [ -z "$scopes" ]; then
  echo "::notice::Could not read the token's scopes. Make sure the M2M application is granted read:logs only."
elif [ -n "$extra_scopes" ]; then
  echo "::warning title=Auth0 token has extra scopes::The log watch needs only read:logs but the token also has: $extra_scopes. Remove them from the M2M application's Management API grant."
fi

# GET https://$domain$1 into $page_file. Sets API_HTTP. The bearer token goes to
# curl through a config file on stdin, not the command line.
auth0_get() {
  local rc
  : >"$page_file"
  API_HTTP="$(printf 'header = "Authorization: Bearer %s"\n' "$token" |
    curl --silent --config - --output "$page_file" --write-out '%{http_code}' \
      --max-time 20 --connect-timeout 5 --retry 1 --retry-delay 3 \
      --header 'Accept: application/json' --user-agent "$USER_AGENT" \
      "https://$domain$1" 2>/dev/null)"
  rc=$?
  return "$rc"
}

api_error_detail() {
  jq -r '.errorCode // .error // empty' "$page_file" 2>/dev/null | tr -cd 'A-Za-z0-9_:-' | cut -c1-60
}

save_checkpoint() {
  mkdir -p -- "$state_dir" || return 1
  printf '%s\n' "$1" >"$checkpoint_file.tmp" && mv -f -- "$checkpoint_file.tmp" "$checkpoint_file"
}

# --- Load the checkpoint -------------------------------------------------------
checkpoint=""
if [ "$reset" = "1" ] || [ "$reset" = "true" ]; then
  echo "AUTH0_LOGWATCH_RESET is set, so the saved checkpoint is ignored."
elif [ -s "$checkpoint_file" ]; then
  checkpoint="$(head -c 256 "$checkpoint_file" | tr -d '[:space:]')"
  if ! [[ "$checkpoint" =~ ^[A-Za-z0-9]{1,128}$ ]]; then
    echo "::warning::The saved checkpoint is malformed, so it is ignored."
    checkpoint=""
  fi
fi

# --- First run: checkpoint the newest log, send nothing ------------------------
if [ -z "$checkpoint" ]; then
  echo "No checkpoint (first run, cache evicted, or reset). Starting from the newest log; no alerts are sent this run."
  # take only applies together with from, so search mode uses per_page.
  if ! auth0_get "/api/v2/logs?sort=date:-1&per_page=1&page=0&fields=log_id&include_fields=true" || [ "$API_HTTP" != "200" ]; then
    echo "::error title=Auth0 logs request failed::HTTP ${API_HTTP:-none}$(d="$(api_error_detail)"; [ -n "$d" ] && printf ', %s' "$d"). Needs the read:logs scope."
    exit 1
  fi
  newest="$(jq -r 'if type == "array" then (.[0].log_id // empty) else empty end' "$page_file" 2>/dev/null)"
  if [ -z "$newest" ]; then
    echo "::notice::The tenant returned no logs, so there is nothing to checkpoint yet."
    summary "Auth0 log watch: no logs yet; no checkpoint saved."
    exit 0
  fi
  if ! [[ "$newest" =~ ^[A-Za-z0-9]{1,128}$ ]] || ! save_checkpoint "$newest"; then
    echo "::error::Could not save the starting checkpoint."
    exit 1
  fi
  set_output checkpoint_changed true
  echo "Saved the starting checkpoint."
  summary "Auth0 log watch: first run, starting checkpoint saved, no alerts sent."
  exit 0
fi

# --- Page through new logs -----------------------------------------------------
# Sends one alert from the JSON in $1 (no routing key). 0 on HTTP 202.
pd_send() {
  local http rc pd_status
  : >"$pd_resp"
  http="$(printf '%s' "$1" | jq -c '. + {routing_key: $ENV.PD_KEY_AUTH0}' |
    curl --silent --output "$pd_resp" --write-out '%{http_code}' \
      --max-time 10 --connect-timeout 5 --retry 1 --retry-delay 3 \
      --header 'Content-Type: application/json' --user-agent "$USER_AGENT" \
      --data-binary @- "$PD_ENQUEUE_URL" 2>/dev/null)"
  rc=$?
  if [ "$rc" -eq 0 ] && [ "$http" = "202" ]; then
    return 0
  fi
  pd_status="$(jq -r '.status // empty' "$pd_resp" 2>/dev/null | tr -cd 'A-Za-z0-9 _-' | cut -c1-40)"
  echo "::error title=PagerDuty alert failed::HTTP ${http:-none}, exit $rc${pd_status:+, status \"$pd_status\"}. The checkpoint stays before this log so the next run retries it."
  return 1
}

current="$checkpoint"
pages=0
processed=0
alerts=0
failed=0
stop_reason=""

while :; do
  if [ "$SECONDS" -ge "$deadline" ]; then
    stop_reason="time budget reached"
    break
  fi
  if [ "$pages" -ge "$max_pages" ]; then
    stop_reason="page limit ($max_pages) reached"
    break
  fi
  if [ "$pages" -gt 0 ]; then
    sleep 1 # stay well under the Management API rate limit
  fi

  if ! auth0_get "/api/v2/logs?from=$current&take=$TAKE" || [ "$API_HTTP" != "200" ]; then
    if [ "${API_HTTP:-}" = "429" ]; then
      echo "::warning::Auth0 rate limit hit; the rest is read on the next run."
      stop_reason="rate limited"
    else
      echo "::error title=Auth0 logs request failed::HTTP ${API_HTTP:-none}$(d="$(api_error_detail)"; [ -n "$d" ] && printf ', %s' "$d"). If this repeats with HTTP 400, the checkpoint may be older than the tenant's log retention: run the workflow manually with reset_checkpoint."
      failed=1
    fi
    break
  fi

  count="$(jq 'if type == "array" then length else -1 end' "$page_file" 2>/dev/null)"
  if ! [[ "$count" =~ ^[0-9]+$ ]]; then
    echo "::error::Auth0 returned something other than a JSON array of logs."
    failed=1
    break
  fi
  if [ "$count" -eq 0 ]; then
    break
  fi
  pages=$((pages + 1))

  if ! jq -r -L "$script_dir" --arg source "$domain" \
    'include "auth0-log-filter"; alert_lines($source)' "$page_file" >"$lines_file" 2>/dev/null; then
    echo "::error::Could not classify the Auth0 logs page."
    failed=1
    break
  fi

  # The loop reads from fd 3 so nothing inside it can eat its input.
  while IFS=' ' read -r log_id alert <&3; do
    if ! [[ "$log_id" =~ ^[A-Za-z0-9]{1,128}$ ]]; then
      echo "::error::An Auth0 log has a missing or malformed log_id."
      failed=1
      break 2
    fi
    if [ "$alert" != "null" ]; then
      if [ "$SECONDS" -ge "$deadline" ]; then
        stop_reason="time budget reached"
        break 2
      fi
      if ! pd_send "$alert"; then
        failed=1
        break 2
      fi
      alerts=$((alerts + 1))
    fi
    current="$log_id"
    processed=$((processed + 1))
  done 3<"$lines_file"

  if [ "$count" -lt "$TAKE" ]; then
    break
  fi
done

if [ "$current" != "$checkpoint" ]; then
  if save_checkpoint "$current"; then
    set_output checkpoint_changed true
  else
    echo "::error::Could not save the checkpoint."
    failed=1
  fi
fi

echo "Read $processed new log(s) over $pages page(s); sent $alerts PagerDuty alert(s).${stop_reason:+ Stopped early: $stop_reason; the rest is read on the next run.}"
summary "Auth0 log watch: $processed new log(s), $pages page(s), $alerts alert(s)${stop_reason:+, stopped early ($stop_reason)}."

if [ "$failed" -ne 0 ]; then
  exit 1
fi
exit 0
