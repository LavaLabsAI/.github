#!/usr/bin/env bash
# Auth0 tenant log watch (LAV-258).
#
# Reads new Auth0 tenant logs since the saved checkpoint and sends an
# Events API v2 JSON trigger to a Grafana Cloud IRM webhook for each log that matches the rules in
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
#     alert (if any) was accepted by Grafana IRM. If an alert fails, the
#     checkpoint stays before that log so the next run retries it.
#
# Exit status:
#   0  done, or skipped because a secret is missing (a notice is logged)
#   1  an Auth0 or Grafana IRM call failed, or the configuration is invalid
# Writes checkpoint_changed=true to $GITHUB_OUTPUT when the checkpoint moved
# (also on a failed run that made progress), so the workflow saves it.
#
# Environment:
#   AUTH0_DOMAIN, AUTH0_LOGWATCH_CLIENT_ID, AUTH0_LOGWATCH_CLIENT_SECRET
#   GRAFANA_IRM_AUTH0_URL         Grafana IRM integration webhook URL (a secret; https only)
#   AUTH0_LOGWATCH_STATE_DIR      checkpoint directory (default .auth0-logwatch)
#   AUTH0_LOGWATCH_TIME_BUDGET    seconds before no new request starts (default 150;
#                                 the workflow also kills the script at 225 s)
#   AUTH0_LOGWATCH_MAX_PAGES      page limit per run (default 50)
#   AUTH0_LOGWATCH_RESET=1        ignore the saved checkpoint (start from now)
#
# Privacy: this script logs log and page counts only (no alert counts, log
# contents, emails, IPs, tokens or scope names; Actions logs are public). The
# client secret, token and webhook URL reach curl and jq through stdin or the
# environment, never the command line (the webhook URL goes in a curl config on
# stdin, the alert body in a private temp file). routing_key in the sent event is
# the constant IRM_ROUTING_KEY_PLACEHOLDER (Grafana IRM ignores it; it stays for
# Events API v2 shape compatibility), never a secret. AUTH0_DOMAIN is part of request URLs.

set -uo pipefail
umask 077

readonly IRM_ROUTING_KEY_PLACEHOLDER="grafana-irm"
readonly USER_AGENT="LavaLabs-auth0-log-watch/1.0 (+https://github.com/LavaLabsAI/.github)"
readonly TAKE=100
# Auth0 log ids are long decimal strings (the docs show 56 digits). The same
# shape is enforced by auth0-log-filter.jq for the alert's log_id field.
readonly LOG_ID_RE='^[0-9]{20,64}$'

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=lib/clock.sh
. "$script_dir/lib/clock.sh" || exit 1
state_dir="${AUTH0_LOGWATCH_STATE_DIR:-.auth0-logwatch}"
checkpoint_file="$state_dir/checkpoint"
time_budget="${AUTH0_LOGWATCH_TIME_BUDGET:-150}"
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
for name in AUTH0_DOMAIN AUTH0_LOGWATCH_CLIENT_ID AUTH0_LOGWATCH_CLIENT_SECRET GRAFANA_IRM_AUTH0_URL; do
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

# Only https webhook URLs, with nothing that could break out of a curl config
# line (whitespace, control characters, double or single quote, backslash). The
# value is never echoed. curl runs with --disable and --globoff (see irm_send).
case "$GRAFANA_IRM_AUTH0_URL" in
  https://?*) irm_url_shape=ok ;;
  *) irm_url_shape=bad ;;
esac
case "$GRAFANA_IRM_AUTH0_URL" in
  *[[:space:]\"\\\']* | *[[:cntrl:]]*) irm_url_shape=bad ;;
esac
if [ "$irm_url_shape" != "ok" ]; then
  echo "::error::GRAFANA_IRM_AUTH0_URL must be an https URL without spaces, quotes or backslashes (the value is not logged). No logs were read."
  exit 1
fi
if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
  echo "::add-mask::$GRAFANA_IRM_AUTH0_URL"
fi

# An explicit template, so TMPDIR is honoured on macOS too.
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/auth0-logwatch.XXXXXX")" || {
  echo "::error::mktemp failed"
  exit 1
}
# shellcheck disable=SC2329 # called by the EXIT trap below
cleanup() {
  rm -f -- "$work_dir"/page.json "$work_dir"/lines.txt "$work_dir"/irm.json "$work_dir"/irm-body.json
  rmdir -- "$work_dir" 2>/dev/null
}
trap cleanup EXIT
page_file="$work_dir/page.json"
lines_file="$work_dir/lines.txt"
irm_resp="$work_dir/irm.json"
irm_body="$work_dir/irm-body.json"

# The time budget starts here; budget_expired (lib/clock.sh) never fires
# before time_budget real seconds have passed.
clock_start

# Every HTTP call below is tried at most twice, 3 seconds apart, and only for
# a network error, 429 or 5xx. curl's own --retry is not used because it obeys
# Retry-After, which could stretch a run past the job timeout. Worst cases:
# token 15+3+15 s, logs page 20+3+20 s, Grafana IRM event 10+3+10 s.
retryable() { # $1 = curl exit status, $2 = HTTP status
  [ "$1" -ne 0 ] || [ "$2" = "000" ] || [ "$2" = "429" ] || [[ "$2" =~ ^5[0-9][0-9]$ ]]
}

# --- Management API token (client credentials) --------------------------------
# Auth0's client credentials reference documents no "scope" request parameter,
# so the token carries whatever the M2M application is granted. Grant it
# read:logs only; the scope check below refuses a token with anything else.
attempt=1
while :; do
  token_response="$(
    jq -n --arg audience "https://$domain/api/v2/" '{
        grant_type: "client_credentials",
        client_id: $ENV.AUTH0_LOGWATCH_CLIENT_ID,
        client_secret: $ENV.AUTH0_LOGWATCH_CLIENT_SECRET,
        audience: $audience
      }' |
      curl --silent --max-time 15 --connect-timeout 5 \
        --header 'Content-Type: application/json' --user-agent "$USER_AGENT" \
        --data-binary @- --write-out '\n%{http_code}' \
        "https://$domain/oauth/token" 2>/dev/null
  )"
  rc=$?
  token_http="${token_response##*$'\n'}"
  if [ "$attempt" -ge 2 ] || ! retryable "$rc" "$token_http"; then
    break
  fi
  attempt=2
  sleep 3
done
token_body="${token_response%$'\n'*}"
unset token_response
token=""
if [ "$rc" -eq 0 ] && [ "$token_http" = "200" ]; then
  token="$(printf '%s' "$token_body" | jq -r '.access_token // empty' 2>/dev/null)"
fi
# Only token-safe characters may reach the curl config line or ::add-mask::.
if [ -n "$token" ] && ! [[ "$token" =~ ^[A-Za-z0-9._~+/=-]+$ ]]; then
  echo "::error title=Auth0 token rejected::The token endpoint returned a token with unexpected characters. No logs were read."
  exit 1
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
# Least privilege is required, not advised: refuse to read logs unless the
# token's scopes are exactly read:logs. Only scope names are printed.
normalized_scopes="$(printf '%s' "$scopes" | tr ' ' '\n' | grep -v -x -e '' | sort -u | tr '\n' ' ' | tr -cd 'A-Za-z0-9_:. ')"
normalized_scopes="${normalized_scopes% }"
if [ -z "$normalized_scopes" ]; then
  echo "::error title=Auth0 token scope unknown::Could not read the token's scopes, so no logs were read. Grant the M2M application read:logs only."
  exit 1
fi
if [ "$normalized_scopes" != "read:logs" ]; then
  echo "::error title=Auth0 token scope is not read:logs only::The token has scopes other than read:logs (names not logged; this log is public). No logs were read. Change the M2M application's Management API grant to read:logs only."
  exit 1
fi

# GET https://$domain$1 into $page_file. Sets API_HTTP; returns curl's status.
# The bearer token goes to curl through a config file on stdin, not argv.
auth0_get() {
  local rc attempt=1
  while :; do
    : >"$page_file"
    API_HTTP="$(printf 'header = "Authorization: Bearer %s"\n' "$token" |
      curl --silent --config - --output "$page_file" --write-out '%{http_code}' \
        --max-time 20 --connect-timeout 5 \
        --header 'Accept: application/json' --user-agent "$USER_AGENT" \
        "https://$domain$1" 2>/dev/null)"
    rc=$?
    if [ "$attempt" -ge 2 ] || ! retryable "$rc" "$API_HTTP"; then
      return "$rc"
    fi
    attempt=2
    sleep 3
  done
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
  if ! [[ "$checkpoint" =~ $LOG_ID_RE ]]; then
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
  if ! [[ "$newest" =~ $LOG_ID_RE ]] || ! save_checkpoint "$newest"; then
    echo "::error::Could not save the starting checkpoint."
    exit 1
  fi
  set_output checkpoint_changed true
  echo "Saved the starting checkpoint."
  summary "Auth0 log watch: first run, starting checkpoint saved, no alerts sent."
  exit 0
fi

# --- Page through new logs -----------------------------------------------------
# Sends one alert from the JSON in $1 (no routing key). 0 on HTTP 200 or 202
# (Grafana IRM answers 200 "Ok.").
irm_send() {
  local http rc irm_status attempt=1
  if ! printf '%s' "$1" | jq -e 'type == "object"' >/dev/null 2>&1; then
    echo "::error::Internal error: an alert was not a JSON object, so nothing was sent."
    return 1
  fi
  if ! printf '%s' "$1" | jq -c --arg rk "$IRM_ROUTING_KEY_PLACEHOLDER" '. + {routing_key: $rk}' >"$irm_body"; then
    echo "::error::Could not build the alert body, so nothing was sent."
    return 1
  fi
  while :; do
    : >"$irm_resp"
    http="$(printf 'url = "%s"\n' "$GRAFANA_IRM_AUTH0_URL" |
      curl --disable --silent --globoff --config - --output "$irm_resp" --write-out '%{http_code}' \
        --max-time 10 --connect-timeout 5 --proto '=https' \
        --header 'Content-Type: application/json' --user-agent "$USER_AGENT" \
        --data-binary @"$irm_body" 2>/dev/null)"
    rc=$?
    if [ "$rc" -eq 0 ] && { [ "$http" = "200" ] || [ "$http" = "202" ]; }; then
      return 0
    fi
    if [ "$attempt" -ge 2 ] || ! retryable "$rc" "$http"; then
      break
    fi
    attempt=2
    sleep 3
  done
  irm_status="$(jq -r '.status // empty' "$irm_resp" 2>/dev/null | tr -cd 'A-Za-z0-9 _-' | cut -c1-40)"
  echo "::error title=Grafana IRM alert failed::HTTP ${http:-none}, exit $rc${irm_status:+, status \"$irm_status\"}. The checkpoint stays before this log so the next run retries it."
  return 1
}

current="$checkpoint"
saved="$checkpoint"
changed_reported=0

# Writes the checkpoint file (and, once, checkpoint_changed=true) if it moved.
save_progress() {
  if [ "$current" = "$saved" ]; then
    return 0
  fi
  if ! save_checkpoint "$current"; then
    echo "::error::Could not save the checkpoint."
    return 1
  fi
  saved="$current"
  if [ "$changed_reported" -eq 0 ]; then
    set_output checkpoint_changed true
    changed_reported=1
  fi
}

# Progress is saved as it is made, not only at the end: before each alert
# (covering the logs read so far), after each accepted alert, and at the end
# of each page. If the run is killed mid-page (the workflow wraps it in
# `timeout`), the checkpoint file and output already cover every alerted log,
# and the workflow's save step persists them for the next run.
checkpoint_progress() { save_progress; }

pages=0
processed=0
alerts=0
noid=0
failed=0
stop_reason=""

while :; do
  if budget_expired "$time_budget"; then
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

  # Lines are "ok <log_id> <alert|null>" or "noid - <alert|null>". The loop
  # reads from fd 3 so nothing inside it can eat its input.
  while IFS=' ' read -r kind log_id alert <&3; do
    if [ "$kind" = "noid" ]; then
      noid=$((noid + 1))
    elif [ "$kind" != "ok" ] || ! [[ "$log_id" =~ $LOG_ID_RE ]]; then
      echo "::error::Could not parse the classified Auth0 logs."
      failed=1
      break 2
    fi
    if [ "$alert" != "null" ]; then
      if budget_expired "$time_budget"; then
        stop_reason="time budget reached"
        break 2
      fi
      if ! checkpoint_progress; then
        failed=1
        break 2
      fi
      if ! irm_send "$alert"; then
        failed=1
        break 2
      fi
      alerts=$((alerts + 1))
    fi
    # A log without a valid log_id is handled (its alert sent) but cannot be
    # a checkpoint; the next valid log moves the checkpoint past it.
    if [ "$kind" = "ok" ]; then
      current="$log_id"
    fi
    processed=$((processed + 1))
    if [ "$alert" != "null" ] && ! checkpoint_progress; then
      failed=1
      break 2
    fi
  done 3<"$lines_file"

  if ! checkpoint_progress; then
    failed=1
    break
  fi
  if [ "$count" -lt "$TAKE" ]; then
    break
  fi
done

if ! save_progress; then
  failed=1
fi

# The alert count is deliberately not logged: Actions logs here are public.
if [ "$noid" -gt 0 ]; then
  echo "::warning::$noid log(s) had no valid log_id; they were handled but cannot be used as a checkpoint."
fi
echo "Read $processed new log(s) over $pages page(s).${stop_reason:+ Stopped early: $stop_reason; the rest is read on the next run.}"
summary "Auth0 log watch: $processed new log(s), $pages page(s)${stop_reason:+, stopped early ($stop_reason)}."

if [ "$failed" -ne 0 ]; then
  exit 1
fi
exit 0
