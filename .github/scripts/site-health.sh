#!/usr/bin/env bash
# Site health check for the LavaLabs public sites and COrE HQ (LAV-258).
#
# 1. Checks every site with curl. HTTP 2xx/3xx counts as up. Redirects are not
#    followed, so a 3xx is up as-is. Exception: core-hq must answer 2xx, because
#    HQ redirects signed-out visitors before any page renders, so a redirect
#    does not show that its pages work.
# 2. Checks the sites that failed once more after SITE_HEALTH_RETRY_DELAY seconds.
# 3. Sends one Events API v2 JSON event per site to a Grafana Cloud IRM
#    (Alerting integration) webhook:
#      down -> trigger, dedup_key site-down-<site>, severity critical
#      up after being down -> resolve, same dedup_key
#      up and not down before -> nothing is sent
#    "Down before" comes from a small state file (see SITE_HEALTH_STATE_DIR).
#    A resolve is sent ONLY on recovery: Grafana IRM turns a resolve with no
#    open alert group into a new alert group (that resolves itself), which
#    would wake triage on every healthy check.
#    State rules: a site is recorded as down once a trigger was sent (accepted
#    or not); it is forgotten only when its resolve was accepted, so a failed
#    resolve is retried next run. Missing or corrupt state counts as "no site
#    was down". With no usable webhook, or on a dry run, nothing is sent and
#    the state is left unchanged (dry run never writes it).
#
# Exit status: 1 if any site is still down after the retry, otherwise 0.
# A missing or invalid webhook URL or a failed Grafana IRM request never
# changes the exit status. It is logged as a notice or a warning.
#
# Usage:
#   .github/scripts/site-health.sh               check the built-in sites
#   .github/scripts/site-health.sh id=url ...    check only these (local testing)
#
# Environment:
#   GRAFANA_IRM_SITE_HEALTH_URL
#       The Grafana IRM integration webhook URL (a secret) that receives the
#       events for every site. If it is empty or unset, alerts are skipped with
#       a notice. Only https URLs are used; anything else is skipped with a
#       warning.
#   SITE_HEALTH_HQ_URL
#       The address checked for the extra site "core-hq" (COrE HQ): the exact
#       sign-in page, which answers 2xx when signed out (a 3xx is down). This repo
#       and its Actions logs are public, so the address is a secret: it is
#       masked, and the log and job summary show "private address" instead.
#       Only the alert sent to Grafana IRM carries it. If it is empty or unset,
#       that site is skipped with a notice; if it is not a usable https URL, with
#       a warning. While it is skipped, a recorded core-hq outage stays recorded,
#       so its alert is resolved once HQ is checked again and is up. Used only
#       with the built-in sites, not with id=url arguments.
#   SITE_HEALTH_STATE_DIR     directory for the down-state file `down` (one site
#                             id per line, never a URL; default
#                             .site-health-state). The workflow keeps it in
#                             actions/cache. Writes state_changed=true to
#                             $GITHUB_OUTPUT when the file was rewritten.
#   SITE_HEALTH_RETRY_DELAY   seconds to wait before the retry (default 20)
#   SITE_HEALTH_MAX_TIME      curl --max-time for each check, seconds (default 10)
#   SITE_HEALTH_DRY_RUN=1     print each event instead of sending it (the
#                             webhook URL is never printed)
#
# Bash 3.2 compatible (the macOS /bin/bash), so it can be run locally.
# The webhook URL never goes on a command line or into the log: curl reads it
# from a config on stdin (`--config -`), so it is not visible in `ps`, and the
# event body comes from a private temp file. The event's routing_key is the
# constant IRM_ROUTING_KEY_PLACEHOLDER (Grafana IRM ignores it; it stays for
# Events API v2 shape compatibility) and never holds a secret.

set -uo pipefail
umask 077

readonly IRM_ROUTING_KEY_PLACEHOLDER="grafana-irm"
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
# site_labels is what the public log and job summary show for a site's address:
# the URL itself, or PRIVATE_LABEL when the URL is a secret.
readonly PRIVATE_LABEL="private address"
site_ids=()
site_urls=()
site_labels=()
hq_skipped=0 # 1 when the built-in list is used but core-hq could not be checked

# 0 if $1 is a usable secret URL: https only, and no whitespace, control
# character, double or single quote or backslash (the webhook URL goes into a
# curl config line).
secret_url_ok() {
  case "$1" in
    https://?*) ;;
    *) return 1 ;;
  esac
  case "$1" in
    *[[:space:]\"\\\']* | *[[:cntrl:]]*) return 1 ;;
  esac
  return 0
}

# 0 if $1 is a usable COrE HQ address: a usable secret URL with a full host name
# (at least one dot, DNS length limits, no user:password@) and, if it has a
# port, one in 1-65535. A final root dot and a zero-padded port are valid.
# A malformed address is skipped with a warning, never reported as an outage.
hq_url_ok() {
  local label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?' re port
  secret_url_ok "$1" || return 1
  re="^https://($label(\\.$label)+)\\.?(:0*([0-9]{1,5}))?([/?#].*)?\$"
  [[ "$1" =~ $re ]] || return 1
  port="${BASH_REMATCH[6]:-}"
  [ "${#BASH_REMATCH[1]}" -le 253 ] || return 1
  [ -z "$port" ] || { [ "$((10#$port))" -ge 1 ] && [ "$((10#$port))" -le 65535 ]; }
}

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
    site_labels+=("$url")
  done
else
  site_ids=(lavalabs dev-dashboard t2do)
  site_urls=(https://lavalabs.ai https://kj-dev-dashboard.netlify.app https://t2do.app)
  site_labels=("${site_urls[@]}")

  hq_url="${SITE_HEALTH_HQ_URL:-}"
  if [ -z "$hq_url" ]; then
    hq_skipped=1
    echo "::notice title=COrE HQ not checked::SITE_HEALTH_HQ_URL is empty or unset, so core-hq was not checked."
  elif ! hq_url_ok "$hq_url"; then
    hq_skipped=1
    echo "::warning title=COrE HQ not checked::SITE_HEALTH_HQ_URL is not a usable https URL (the value is not logged), so core-hq was not checked."
  else
    if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
      echo "::add-mask::$hq_url"
    fi
    site_ids+=(core-hq)
    site_urls+=("$hq_url")
    site_labels+=("$PRIVATE_LABEL")
  fi
fi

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

# check_once <id> <url>. Sets CHECK_UP (1 or 0) and CHECK_DETAIL.
# --globoff: {} and [] in a URL are sent as they are, not expanded by curl.
check_once() {
  local id="$1" url="$2" code rc
  code="$(curl --silent --globoff --output /dev/null --write-out '%{http_code}' \
    --max-time "$max_time" --connect-timeout 5 --proto '=http,https' \
    --user-agent "$USER_AGENT" "$url" 2>/dev/null)"
  rc=$?
  if [ "$id" = "core-hq" ] && [ "$rc" -eq 0 ] && [[ "$code" =~ ^3[0-9][0-9]$ ]]; then
    CHECK_UP=0
    CHECK_DETAIL="HTTP $code (redirect, expected 2xx)"
  elif [ "$rc" -eq 0 ] && [[ "$code" =~ ^[23][0-9][0-9]$ ]]; then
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
# Grafana IRM
# ---------------------------------------------------------------------------
resp_file="$(mktemp)" || {
  echo "::error::mktemp failed"
  exit 2
}
body_file="$(mktemp)" || {
  rm -f -- "$resp_file"
  echo "::error::mktemp failed"
  exit 2
}
trap 'rm -f -- "$resp_file" "$body_file"' EXIT

# The webhook URL must pass secret_url_ok (above). curl runs with --disable (no
# ~/.curlrc) and --globoff (no {} [] globbing).
run_url=""
if [ -n "${GITHUB_RUN_ID:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then
  run_url="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}"
fi

# Prints the event JSON. routing_key is the constant placeholder, never a secret.
build_event() {
  local action="$1" site="$2" url="$3" summary="$4" reason="$5"
  jq -c -n \
    --arg rk "$IRM_ROUTING_KEY_PLACEHOLDER" --arg action "$action" --arg site "$site" \
    --arg url "$url" --arg summary "$summary" --arg reason "$reason" \
    --arg run_url "$run_url" \
    --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '
    {
      routing_key: $rk,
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

# Sends one event to $IRM_URL. Returns 0 on HTTP 200 or 202 (Grafana IRM
# answers 200 "Ok."), 1 otherwise. Logs no secrets: only the HTTP status and the
# response's fixed "status" word (if any).
#
# Tried at most twice, 3 seconds apart, and only for a network error, 429 or
# 5xx (worst case 10+3+10 s). curl's --retry is not used because it obeys
# Retry-After, which could push the run past the job timeout.
irm_send() {
  local action="$1" site="$2" url="$3" summary="$4" reason="$5"
  local http rc irm_status attempt=1
  build_event "$action" "$site" "$url" "$summary" "$reason" >"$body_file" || return 1
  while :; do
    : >"$resp_file"
    http="$(printf 'url = "%s"\n' "$IRM_URL" |
      curl --disable --silent --globoff --config - --output "$resp_file" --write-out '%{http_code}' \
        --max-time 10 --connect-timeout 5 --proto '=https' \
        --header 'Content-Type: application/json' --user-agent "$USER_AGENT" \
        --data-binary @"$body_file" 2>/dev/null)"
    rc=$?
    if [ "$rc" -eq 0 ] && { [ "$http" = "200" ] || [ "$http" = "202" ]; }; then
      break
    fi
    if [ "$attempt" -ge 2 ] || ! { [ "$rc" -ne 0 ] || [ "$http" = "000" ] || [ "$http" = "429" ] || [[ "$http" =~ ^5[0-9][0-9]$ ]]; }; then
      break
    fi
    attempt=2
    sleep 3
  done
  irm_status="$(jq -r '.status // empty' "$resp_file" 2>/dev/null | tr -cd 'A-Za-z0-9 _-' | cut -c1-40)"
  if [ "$rc" -eq 0 ] && { [ "$http" = "200" ] || [ "$http" = "202" ]; }; then
    echo "Grafana IRM $action for $site: accepted (HTTP $http${irm_status:+, $irm_status})."
    return 0
  fi
  echo "::warning title=Grafana IRM $action failed::$site: HTTP ${http:-none}, exit $rc${irm_status:+, status \"$irm_status\"}. The site state is still reported by this job."
  return 1
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
count=${#site_ids[@]}
states=()
details=()

echo "Checking $count site(s) (curl --max-time ${max_time}s, 2xx/3xx = up, core-hq 2xx only, no redirects followed)."
i=0
while [ "$i" -lt "$count" ]; do
  check_once "${site_ids[$i]}" "${site_urls[$i]}"
  states[i]=$CHECK_UP
  details[i]=$CHECK_DETAIL
  if [ "$CHECK_UP" -eq 1 ]; then
    echo "  up    ${site_ids[$i]}  ${site_labels[$i]}  $CHECK_DETAIL"
  else
    echo "  FAIL  ${site_ids[$i]}  ${site_labels[$i]}  $CHECK_DETAIL (will retry)"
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
      check_once "${site_ids[$i]}" "${site_urls[$i]}"
      states[i]=$CHECK_UP
      details[i]=$CHECK_DETAIL
      if [ "$CHECK_UP" -eq 1 ]; then
        echo "  up    ${site_ids[$i]}  ${site_labels[$i]}  $CHECK_DETAIL (recovered on retry)"
      else
        echo "  DOWN  ${site_ids[$i]}  ${site_labels[$i]}  $CHECK_DETAIL"
      fi
    fi
    i=$((i + 1))
  done
fi

echo "Sending Grafana IRM events."
IRM_URL="${GRAFANA_IRM_SITE_HEALTH_URL:-}"
irm_ready=0
irm_skip_note="skipped (no webhook)"
if [ -z "$IRM_URL" ]; then
  echo "::notice title=Grafana IRM alerts skipped::GRAFANA_IRM_SITE_HEALTH_URL is empty or unset, so no Grafana IRM alerts were sent."
elif ! secret_url_ok "$IRM_URL"; then
  echo "::warning title=Grafana IRM alerts skipped::GRAFANA_IRM_SITE_HEALTH_URL is not a usable https URL (the value is not logged), so no Grafana IRM alerts were sent."
  irm_skip_note="skipped (invalid webhook URL)"
else
  irm_ready=1
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    echo "::add-mask::$IRM_URL"
  fi
fi

# Down-state: the ids of the sites we last told Grafana IRM are down. It is the
# only thing that lets a healthy check know whether a "resolve" is needed.
# Missing, unreadable or corrupt state means "no site was down" (only exact id
# lines count), so a cold start sends nothing for healthy sites.
state_dir="${SITE_HEALTH_STATE_DIR:-.site-health-state}"
state_file="$state_dir/down"

# Only a regular file is read. A symlink (to anything) or a directory at that
# path is ignored and counts as no state: a symlink is never followed.
was_down() { [ -f "$state_file" ] && [ ! -L "$state_file" ] && grep -a -F -x -q -- "$1" "$state_file" 2>/dev/null; }

# Writes $new_down (current sites only) atomically. Never contains a URL.
# If "down" is a symlink or anything but a regular file, it is first moved aside
# (renamed, never followed, never deleted) to down.bad.<random> in the state
# dir, so the new file is a regular file and `mv` cannot drop it inside a
# directory. Returns 0 only when "down" is then a regular, non-symlink file.
write_state() {
  local tmp id aside
  mkdir -p -- "$state_dir" 2>/dev/null || return 1
  if [ -L "$state_file" ] || { [ -e "$state_file" ] && [ ! -f "$state_file" ]; }; then
    aside="$(mktemp -u "$state_dir/down.bad.XXXXXX" 2>/dev/null)" || return 1
    mv -- "$state_file" "$aside" 2>/dev/null || return 1
    echo "::warning title=Site health state moved aside::$state_file was not a regular file; moved to $aside."
  fi
  tmp="$(mktemp "$state_dir/down.XXXXXX" 2>/dev/null)" || return 1
  {
    for id in ${new_down[@]+"${new_down[@]}"}; do
      printf '%s\n' "$id"
    done
  } >"$tmp" 2>/dev/null && mv -f -- "$tmp" "$state_file" 2>/dev/null &&
    [ -f "$state_file" ] && [ ! -L "$state_file" ] && return 0
  rm -f -- "$tmp"
  return 1
}

down=0
alert_notes=()
new_down=()
old_down_list=""
new_down_list=""
i=0
while [ "$i" -lt "$count" ]; do
  site="${site_ids[$i]}"
  url="${site_urls[$i]}"
  label="${site_labels[$i]}"
  detail="${details[$i]}"
  prev_down=0
  if was_down "$site"; then
    prev_down=1
    old_down_list="$old_down_list $site"
  fi

  # What to send, and what to remember afterwards:
  #   up,   was not down -> nothing at all
  #   up,   was down     -> resolve; forget the site only if it was accepted
  #   down               -> trigger (same dedup_key, so repeats are deduped);
  #                         remember the site once a real send was attempted
  # With no usable webhook, or on a dry run, nothing is sent, so the recorded
  # state is left exactly as it was: marking a site down that IRM never heard
  # about would later send a resolve with no open alert (a new alert group).
  action=none
  keep_down=$prev_down
  if [ "${states[$i]}" -eq 1 ]; then
    if [ "$prev_down" -eq 1 ]; then
      action=resolve
      summary="$site ($url) is up: $detail"
    fi
  else
    action=trigger
    down=$((down + 1))
    summary="$site ($url) is down: $detail"
    echo "::error title=Site down::$site ($label) is down: $detail"
  fi

  if [ "$action" = "none" ]; then
    alert_notes[i]="no change"
  elif [ "$dry_run" = "1" ]; then
    echo "DRY RUN: would send this $action for $site (webhook GRAFANA_IRM_SITE_HEALTH_URL: $([ "$irm_ready" -eq 1 ] && echo set || echo "not set or not usable")):"
    # Printed to the log, so with the label, never a private address.
    if [ "$action" = "trigger" ]; then
      summary="$site ($label) is down: $detail"
    fi
    build_event "$action" "$site" "$label" "$summary" "$detail"
    alert_notes[i]="dry run"
  elif [ "$irm_ready" -eq 0 ]; then
    alert_notes[i]="$irm_skip_note"
  elif irm_send "$action" "$site" "$url" "$summary" "$detail"; then
    alert_notes[i]="$action sent"
    [ "$action" = "resolve" ] && keep_down=0
    [ "$action" = "trigger" ] && keep_down=1
  else
    alert_notes[i]="$action FAILED"
    # A failed trigger may still have been delivered (timeout after send), so
    # remember it: a missed resolve strands an open alert, a spurious one only
    # opens an alert group that resolves itself. A failed resolve stays
    # recorded, so the next run retries it.
    [ "$action" = "trigger" ] && keep_down=1
  fi
  if [ "$keep_down" -eq 1 ]; then
    new_down+=("$site")
    new_down_list="$new_down_list $site"
  fi
  i=$((i + 1))
done

# core-hq was not checked this run: keep its recorded outage, or a state write
# for another site would drop it and its alert would never be resolved.
if [ "$hq_skipped" -eq 1 ] && was_down core-hq; then
  old_down_list="$old_down_list core-hq"
  new_down+=(core-hq)
  new_down_list="$new_down_list core-hq"
  echo "core-hq was not checked and stays recorded as down."
fi

# Persist only when the set of down sites changed, and only on a real run.
if [ "$dry_run" != "1" ] && [ "$new_down_list" != "$old_down_list" ]; then
  if write_state; then
    echo "Recorded down sites:${new_down_list:- none}."
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
      echo "state_changed=true" >>"$GITHUB_OUTPUT"
    fi
  else
    echo "::warning title=Site health state not saved::Could not write $state_file. A later recovery may not send its resolve."
  fi
fi

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Site health"
    echo
    echo "| Site | URL | State | Detail | Grafana IRM |"
    echo "| --- | --- | --- | --- | --- |"
    i=0
    while [ "$i" -lt "$count" ]; do
      state=up
      [ "${states[$i]}" -eq 0 ] && state=DOWN
      echo "| ${site_ids[$i]} | ${site_labels[$i]} | $state | ${details[$i]} | ${alert_notes[$i]} |"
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
