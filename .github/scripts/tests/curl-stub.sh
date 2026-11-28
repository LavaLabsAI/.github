#!/usr/bin/env bash
# curl stub for the offline tests (LAV-258). It never touches the network.
# The tests copy it to <tmp>/bin/curl, put that directory first on PATH, and
# refuse to run unless `curl` resolves to it.
#
# Answers the fake Auth0 tenant (tenant.auth0.test) and PagerDuty from files
# in $STUB_STATE. Every other URL is refused like a closed port: HTTP code 000
# and exit 7. Each call's argv and URL are appended to $STUB_STATE/argv.log
# and $STUB_STATE/requests.log.
set -u
state="${STUB_STATE:?STUB_STATE must be set}"
mkdir -p "$state"
printf '%s\n' "$*" >>"$state/argv.log"
out="" wout="" url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) out="$2"; shift 2 ;;
    --write-out) wout="$2"; shift 2 ;;
    --config | --data-binary | --max-time | --connect-timeout | --header | --user-agent | --proto) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
stdin=""
if [ ! -t 0 ]; then
  stdin="$(cat)"
fi
printf '%s\n' "$url" >>"$state/requests.log"
code=200
body='[]'
case "$url" in
  https://tenant.auth0.test/oauth/token)
    printf '%s' "$stdin" >"$state/token-request.json"
    code="$(cat "$state/token-status" 2>/dev/null || echo 200)"
    body="$(cat "$state/token-response.json" 2>/dev/null)"
    ;;
  https://tenant.auth0.test/api/v2/logs\?sort=*)
    printf '%s' "$stdin" >>"$state/auth-config.txt"
    body="[{\"log_id\":\"$(printf '90020261128%045d' 0)\"}]"
    ;;
  https://tenant.auth0.test/api/v2/logs\?from=*)
    printf '%s' "$stdin" >>"$state/auth-config.txt"
    from="${url#*from=}"
    from="${from%%&*}"
    [ -f "$state/status-$from" ] && code="$(cat "$state/status-$from")"
    [ -f "$state/pages/$from.json" ] && body="$(cat "$state/pages/$from.json")"
    ;;
  https://events.pagerduty.com/v2/enqueue)
    n=$(($(cat "$state/pd-count" 2>/dev/null || echo 0) + 1))
    echo "$n" >"$state/pd-count"
    printf '%s' "$stdin" >"$state/pd-$n.json"
    dedup="$(printf '%s' "$stdin" | jq -r .dedup_key)"
    # STUB_PD_HANG_DEDUP: hang on this alert, to test a run killed mid-page.
    if [ -n "${STUB_PD_HANG_DEDUP:-}" ] && [ "$dedup" = "$STUB_PD_HANG_DEDUP" ]; then
      sleep "${STUB_PD_HANG_SECONDS:-5}"
    fi
    if [ "$dedup" = "${STUB_PD_FAIL_DEDUP:-}" ]; then
      code=500
      body='{"status":"error"}'
    else
      code=202
      body='{"status":"success","message":"Event processed"}'
    fi
    ;;
  *)
    # Refused, like a closed port (curl exit 7, no HTTP status).
    code=000
    body=""
    ;;
esac
if [ -n "$out" ]; then printf '%s' "$body" >"$out"; else printf '%s' "$body"; fi
case "$wout" in
  '\n%{http_code}') printf '\n%s' "$code" ;;
  '%{http_code}') printf '%s' "$code" ;;
esac
[ "$code" = "000" ] && exit 7
exit 0
