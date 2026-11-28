#!/usr/bin/env bash
# Site health check for the LavaLabs public sites (LAV-258).
#
# 1. Checks every site with curl. HTTP 2xx/3xx counts as up. Redirects are not
#    followed, so a 3xx is up as-is.
# 2. Checks the sites that failed once more after SITE_HEALTH_RETRY_DELAY seconds.
# 3. Sends one PagerDuty Events API v2 event per site:
#      down -> trigger, dedup_key site-down-<site>, severity critical
#      up   -> resolve, same dedup_key (PagerDuty ignores it if nothing is open)
#
# Exit status: 1 if any site is still down after the retry, otherwise 0.
# A missing routing key or a failed PagerDuty request never changes the exit
# status. It is logged as a notice or a warning.
#
# Usage:
#   .github/scripts/site-health.sh               check the built-in sites
#   .github/scripts/site-health.sh id=url ...    check only these (local testing)
#
# Environment:
#   PD_KEY_LAVALABS_SITE, PD_KEY_DEV_DASHBOARD, PD_KEY_T2DO
#       PagerDuty Events API v2 routing keys for lavalabs, dev-dashboard and
#       t2do. If one is empty or unset, alerts for that site are skipped with a
#       notice. Any other site id has no key and is never alerted.
#   SITE_HEALTH_RETRY_DELAY   seconds to wait before the retry (default 20)
#   SITE_HEALTH_MAX_TIME      curl --max-time for each check, seconds (default 10)
#   SITE_HEALTH_DRY_RUN=1     print each PagerDuty event (routing key redacted)
#                             instead of sending it
#
# Bash 3.2 compatible (the macOS /bin/bash), so it can be run locally.
# Secrets never go on a command line or into the log: the routing key reaches
# jq only through its environment ($ENV) and curl reads the body from stdin.

set -uo pipefail
umask 077

readonly PD_ENQUEUE_URL="https://events.pagerduty.com/v2/enqueue"
readonly USER_AGENT="LavaLabs-site-health/1.0 (+https://github.com/LavaLabsAI/.github)"

retry_delay="${SITE_HEALTH_RETRY_DELAY:-20}"
max_time="${SITE_HEALTH_MAX_TIME:-10}"
dry_run="${SITE_HEALTH_DRY_RUN:-0}"

is_whole_number() {
  case "$1" in
    '' | *[!0-9]*) return 1 ;;
    *) return 0 ;;
  esac
}

if ! is_whole_number "$retry_delay" || ! is_whole_number "$max_time" || [ "$max_time" -eq 0 ]; then
  echo "::error::SITE_HEALTH_RETRY_DELAY and SITE_HEALTH_MAX_TIME must be whole numbers of seconds (max time > 0)."
  exit 2
fi

for tool in curl jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "::error::$tool is required but was not found on PATH."
    exit 2
  fi
done

# ---------------------------------------------------------------------------
# Sites: parallel indexed arrays (no associative arrays in bash 3.2).
# ---------------------------------------------------------------------------
site_ids=()
site_urls=()

if [ "$#" -gt 0 ]; then
  for arg in "$@"; do
    id="${arg%%=*}"
    url="${arg#*=}"
    if [ "$id" = "$arg" ] || ! [[ "$id" =~ ^[a-z0-9][a-z0-9-]*$ ]] || ! [[ "$url" =~ ^https?://[^[:space:]]+$ ]]; then
      echo "::error::Bad site argument '$arg'. Expected id=url, e.g. lavalabs=https://lavalabs.ai"
      exit 2
    fi
    site_ids+=("$id")
    site_urls+=("$url")
  done
else
  site_ids=(lavalabs dev-dashboard t2do)
  site_urls=(https://lavalabs.ai https://kj-dev-dashboard.netlify.app https://t2do.app)
fi

# Name of the env var holding a site's routing key ("" when there is none).
key_var_for() {
  case "$1" in
    lavalabs) printf '%s' PD_KEY_LAVALABS_SITE ;;
    dev-dashboard) printf '%s' PD_KEY_DEV_DASHBOARD ;;
    t2do) printf '%s' PD_KEY_T2DO ;;
    *) printf '' ;;
  esac
}

# ---------------------------------------------------------------------------
# HTTP check
# ---------------------------------------------------------------------------
curl_reason() {
  local rc="$1" code="$2"
  case "$rc" in
    0) printf 'no valid HTTP response (status "%s")' "$code" ;;
    6) printf 'DNS lookup failed (curl exit 6)' ;;
    7) printf 'connection failed (curl exit 7)' ;;
    28) printf 'timed out after %ss (curl exit 28)' "$max_time" ;;
    35) printf 'TLS handshake failed (curl exit 35)' ;;
    52) printf 'empty reply from server (curl exit 52)' ;;
    56) printf 'connection reset while receiving data (curl exit 56)' ;;
    60) printf 'TLS certificate problem (curl exit 60)' ;;
    *) printf 'curl error (exit %s)' "$rc" ;;
  esac
}

# Sets CHECK_UP (1 or 0) and CHECK_DETAIL.
check_once() {
  local url="$1" code rc
  code="$(curl --silent --output /dev/null --write-out '%{http_code}' \
    --max-time "$max_time" --connect-timeout 5 --proto '=http,https' \
    --user-agent "$USER_AGENT" "$url" 2>/dev/null)"
  rc=$?
  if [ "$rc" -eq 0 ] && [[ "$code" =~ ^[23][0-9][0-9]$ ]]; then
    CHECK_UP=1
    CHECK_DETAIL="HTTP $code"
  elif [ "$rc" -eq 0 ] && [[ "$code" =~ ^[1-9][0-9][0-9]$ ]]; then
    CHECK_UP=0
    CHECK_DETAIL="HTTP $code"
  else
    CHECK_UP=0
    CHECK_DETAIL="$(curl_reason "$rc" "$code")"
  fi
}

# ---------------------------------------------------------------------------
# PagerDuty
# ---------------------------------------------------------------------------
resp_file="$(mktemp)" || {
  echo "::error::mktemp failed"
  exit 2
}
trap 'rm -f -- "$resp_file"' EXIT

run_url=""
if [ -n "${GITHUB_RUN_ID:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then
  run_url="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}"
fi

# Prints the event JSON. The routing key comes from the environment variable
# named in $1 ($ENV inside jq), or is replaced by "[redacted]" when $1 is "".
build_event() {
  local key_var="$1" action="$2" site="$3" url="$4" summary="$5" reason="$6"
  jq -c -n \
    --arg kv "$key_var" --arg action "$action" --arg site "$site" \
    --arg url "$url" --arg summary "$summary" --arg reason "$reason" \
    --arg run_url "$run_url" \
    --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '
    {
      routing_key: (if $kv == "" then "[redacted]" else $ENV[$kv] end),
      event_action: $action,
      dedup_key: ("site-down-" + $site)
    }
    + if $action == "trigger" then {
        payload: {
          summary: $summary,
          source: $url,
          severity: "critical",
          timestamp: $ts,
          component: $site,
          group: "site-health",
          class: "site-down",
          custom_details: { site: $site, url: $url, reason: $reason }
        },
        client: "LavaLabsAI/.github site-health"
      }
      + (if $run_url != "" then { client_url: $run_url } else {} end)
      else {} end'
}

# Sends one event. Returns 0 on HTTP 202, 1 otherwise. Logs no secrets: only
# the HTTP status and PagerDuty's fixed "status" word.
#
# Tried at most twice, 3 seconds apart, and only for a network error, 429 or
# 5xx (worst case 10+3+10 s). curl's --retry is not used because it obeys
# Retry-After, which could push the run past the job timeout.
pd_send() {
  local key_var="$1" action="$2" site="$3" url="$4" summary="$5" reason="$6"
  local http rc pd_status attempt=1
  while :; do
    : >"$resp_file"
    http="$(build_event "$key_var" "$action" "$site" "$url" "$summary" "$reason" |
      curl --silent --output "$resp_file" --write-out '%{http_code}' \
        --max-time 10 --connect-timeout 5 \
        --header 'Content-Type: application/json' --user-agent "$USER_AGENT" \
        --data-binary @- "$PD_ENQUEUE_URL" 2>/dev/null)"
    rc=$?
    if [ "$rc" -eq 0 ] && [ "$http" = "202" ]; then
      break
    fi
    if [ "$attempt" -ge 2 ] || ! { [ "$rc" -ne 0 ] || [ "$http" = "000" ] || [ "$http" = "429" ] || [[ "$http" =~ ^5[0-9][0-9]$ ]]; }; then
      break
    fi
    attempt=2
    sleep 3
  done
  pd_status="$(jq -r '.status // empty' "$resp_file" 2>/dev/null | tr -cd 'A-Za-z0-9 _-' | cut -c1-40)"
  if [ "$rc" -eq 0 ] && [ "$http" = "202" ]; then
    echo "PagerDuty $action for $site: accepted (HTTP 202${pd_status:+, $pd_status})."
    return 0
  fi
  echo "::warning title=PagerDuty $action failed::$site: HTTP ${http:-none}, exit $rc${pd_status:+, status \"$pd_status\"}. The site state is still reported by this job."
  return 1
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
count=${#site_ids[@]}
states=()
details=()

echo "Checking $count site(s) (curl --max-time ${max_time}s, 2xx/3xx = up, no redirects followed)."
i=0
while [ "$i" -lt "$count" ]; do
  check_once "${site_urls[$i]}"
  states[i]=$CHECK_UP
  details[i]=$CHECK_DETAIL
  if [ "$CHECK_UP" -eq 1 ]; then
    echo "  up    ${site_ids[$i]}  ${site_urls[$i]}  $CHECK_DETAIL"
  else
    echo "  FAIL  ${site_ids[$i]}  ${site_urls[$i]}  $CHECK_DETAIL (will retry)"
  fi
  i=$((i + 1))
done

failed=0
i=0
while [ "$i" -lt "$count" ]; do
  [ "${states[$i]}" -eq 0 ] && failed=$((failed + 1))
  i=$((i + 1))
done

if [ "$failed" -gt 0 ]; then
  echo "Retrying $failed failed site(s) in ${retry_delay}s."
  sleep "$retry_delay"
  i=0
  while [ "$i" -lt "$count" ]; do
    if [ "${states[$i]}" -eq 0 ]; then
      check_once "${site_urls[$i]}"
      states[i]=$CHECK_UP
      details[i]=$CHECK_DETAIL
      if [ "$CHECK_UP" -eq 1 ]; then
        echo "  up    ${site_ids[$i]}  ${site_urls[$i]}  $CHECK_DETAIL (recovered on retry)"
      else
        echo "  DOWN  ${site_ids[$i]}  ${site_urls[$i]}  $CHECK_DETAIL"
      fi
    fi
    i=$((i + 1))
  done
fi

echo "Sending PagerDuty events."
down=0
alert_notes=()
i=0
while [ "$i" -lt "$count" ]; do
  site="${site_ids[$i]}"
  url="${site_urls[$i]}"
  detail="${details[$i]}"
  if [ "${states[$i]}" -eq 1 ]; then
    action=resolve
    summary="$site ($url) is up: $detail"
  else
    action=trigger
    down=$((down + 1))
    summary="$site ($url) is down: $detail"
    echo "::error title=Site down::$summary"
  fi

  key_var="$(key_var_for "$site")"
  key_set=0
  if [ -n "$key_var" ] && [ -n "${!key_var:-}" ]; then
    key_set=1
  fi

  if [ "$dry_run" = "1" ]; then
    echo "DRY RUN: would send this $action for $site (routing key ${key_var:-none}: $([ "$key_set" -eq 1 ] && echo set || echo not set)):"
    build_event "" "$action" "$site" "$url" "$summary" "$detail"
    alert_notes[i]="dry run"
  elif [ "$key_set" -eq 0 ]; then
    if [ -n "$key_var" ]; then
      echo "::notice title=PagerDuty alert skipped::$key_var is empty or unset, so no PagerDuty $action was sent for $site."
    else
      echo "::notice title=PagerDuty alert skipped::$site has no PagerDuty routing key, so no PagerDuty $action was sent."
    fi
    alert_notes[i]="skipped (no routing key)"
  else
    if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
      echo "::add-mask::${!key_var}"
    fi
    if pd_send "$key_var" "$action" "$site" "$url" "$summary" "$detail"; then
      alert_notes[i]="$action sent"
    else
      alert_notes[i]="$action FAILED"
    fi
  fi
  i=$((i + 1))
done

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Site health"
    echo
    echo "| Site | URL | State | Detail | PagerDuty |"
    echo "| --- | --- | --- | --- | --- |"
    i=0
    while [ "$i" -lt "$count" ]; do
      state=up
      [ "${states[$i]}" -eq 0 ] && state=DOWN
      echo "| ${site_ids[$i]} | ${site_urls[$i]} | $state | ${details[$i]} | ${alert_notes[$i]} |"
      i=$((i + 1))
    done
  } >>"$GITHUB_STEP_SUMMARY"
fi

if [ "$down" -gt 0 ]; then
  echo "::error::$down of $count site(s) down."
  exit 1
fi
echo "All $count site(s) up."
exit 0
