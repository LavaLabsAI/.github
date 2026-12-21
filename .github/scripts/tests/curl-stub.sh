#!/usr/bin/env bash
# curl stub for the offline tests (LAV-258). It never touches the network.
# The tests copy it to <tmp>/bin/curl, put that directory first on PATH, and
# refuse to run unless `curl` resolves to it.
#
# Answers the fake Auth0 tenant (tenant.auth0.test) and the fake Grafana IRM
# webhook (irm.grafana.test) from files in $STUB_STATE. Every other URL is
# refused like a closed port: HTTP code 000 and exit 7. Each call's argv and
# URL are appended to $STUB_STATE/argv.log and $STUB_STATE/requests.log.
#
# The URL may be a positional argument or, with `--config -`, a
# `url = "..."` line on stdin (how the scripts pass the secret webhook URL).
# The request body is `--data-binary @-` (stdin) or `--data-binary @<file>`.
#
# Grafana IRM webhook behaviour (the request body is saved as irm-<n>.json,
# the count in irm-count):
#   default                      HTTP 200, body "Ok." (what Grafana IRM returns)
#   STUB_IRM_STATUS=<code>       answer this HTTP code for every request
#   STUB_IRM_FAIL_DEDUP=<key>    HTTP 500 for the event with this dedup_key
#   STUB_IRM_HANG_DEDUP=<key>    sleep STUB_IRM_HANG_SECONDS (default 5) first
set -u
state="${STUB_STATE:?STUB_STATE must be set}"
mkdir -p "$state"
printf '%s\n' "$*" >>"$state/argv.log"
first_arg="${1:-}" globoff=0
out="" wout="" url="" data="" config=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) out="$2"; shift 2 ;;
    --write-out) wout="$2"; shift 2 ;;
    --globoff) globoff=1; shift ;;
    --config) config="$2"; shift 2 ;;
    --data-binary) data="$2"; shift 2 ;;
    --max-time | --connect-timeout | --header | --user-agent | --proto) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
stdin=""
if [ ! -t 0 ]; then
  stdin="$(cat)"
fi
# A url line in the stdin config wins over a positional URL.
if [ "$config" = "-" ]; then
  cfg_url="$(printf '%s\n' "$stdin" | sed -n 's/^url = "\(.*\)"$/\1/p' | head -n 1)"
  [ -n "$cfg_url" ] && url="$cfg_url"
fi
body=""
case "$data" in
  @-) body="$stdin" ;;
  @?*) body="$(cat "${data#@}" 2>/dev/null)" ;;
esac
printf '%s\n' "$url" >>"$state/requests.log"
code=200
resp='[]'
case "$url" in
  https://tenant.auth0.test/oauth/token)
    printf '%s' "$body" >"$state/token-request.json"
    code="$(cat "$state/token-status" 2>/dev/null || echo 200)"
    resp="$(cat "$state/token-response.json" 2>/dev/null)"
    ;;
  https://tenant.auth0.test/api/v2/logs\?sort=*)
    printf '%s' "$stdin" >>"$state/auth-config.txt"
    resp="[{\"log_id\":\"$(printf '90020261128%045d' 0)\"}]"
    ;;
  https://tenant.auth0.test/api/v2/logs\?from=*)
    printf '%s' "$stdin" >>"$state/auth-config.txt"
    from="${url#*from=}"
    from="${from%%&*}"
    [ -f "$state/status-$from" ] && code="$(cat "$state/status-$from")"
    [ -f "$state/pages/$from.json" ] && resp="$(cat "$state/pages/$from.json")"
    ;;
  # Fake sites for the site-health tests: up.sites.test (200),
  # redirect.sites.test (301, not followed), down.sites.test (503).
  https://up.sites.test*) ;;
  https://redirect.sites.test*) code=301 ;;
  https://down.sites.test*) code=503 ;;
  https://irm.grafana.test/*)
    # Every webhook send must start with --disable (no ~/.curlrc) and pass
    # --globoff. A violation is logged and the request refused, so tests fail.
    if [ "$first_arg" != "--disable" ] || [ "$globoff" -ne 1 ]; then
      echo "first=$first_arg globoff=$globoff" >>"$state/irm-argv-violations"
      printf '' >"${out:-/dev/null}"
      [ "$wout" = '%{http_code}' ] && printf '000'
      exit 7
    fi
    printf 'ok\n' >>"$state/irm-argv-ok"
    n=$(($(cat "$state/irm-count" 2>/dev/null || echo 0) + 1))
    echo "$n" >"$state/irm-count"
    printf '%s' "$body" >"$state/irm-$n.json"
    dedup="$(printf '%s' "$body" | jq -r .dedup_key 2>/dev/null)"
    # STUB_IRM_HANG_DEDUP: hang on this alert, to test a run killed mid-page.
    if [ -n "${STUB_IRM_HANG_DEDUP:-}" ] && [ "$dedup" = "$STUB_IRM_HANG_DEDUP" ]; then
      sleep "${STUB_IRM_HANG_SECONDS:-5}"
    fi
    if [ -n "${STUB_IRM_FAIL_DEDUP:-}" ] && [ "$dedup" = "$STUB_IRM_FAIL_DEDUP" ]; then
      code=500
      resp='{"status":"error"}'
    elif [ -n "${STUB_IRM_STATUS:-}" ]; then
      code="$STUB_IRM_STATUS"
      case "$code" in 2??) resp='Ok.' ;; *) resp='{"status":"error"}' ;; esac
    else
      code=200
      resp='Ok.'
    fi
    ;;
  *)
    # Refused, like a closed port (curl exit 7, no HTTP status).
    code=000
    resp=""
    ;;
esac
if [ -n "$out" ]; then printf '%s' "$resp" >"$out"; else printf '%s' "$resp"; fi
case "$wout" in
  '\n%{http_code}') printf '\n%s' "$code" ;;
  '%{http_code}') printf '%s' "$code" ;;
esac
[ "$code" = "000" ] && exit 7
exit 0
