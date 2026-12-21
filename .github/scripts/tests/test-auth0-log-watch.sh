#!/usr/bin/env bash
# Offline integration tests for auth0-log-watch.sh (LAV-258).
#
# The shared stub "curl" (tests/curl-stub.sh), first on PATH, answers every
# request from local files. Nothing reaches the network: the stub never calls
# the real curl, and the test stops if "curl" does not resolve to the stub.
# Scripts run under "$BASH", the same bash that runs this test. Checks paging,
# the checkpoint (first run, advance, hold on alert failure, resume), the
# scope rule, error handling, the time budget, the alert schema as sent to
# Grafana IRM, that planted hostile values never reach Grafana IRM or the log, and
# that no secret ever appears in curl's argv or the log.
#
# Run: bash .github/scripts/tests/test-auth0-log-watch.sh   (bash 3.2+, jq)

set -uo pipefail

tests_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
watch="$(cd "$tests_dir/.." && pwd)/auth0-log-watch.sh"

tmp="$(mktemp -d)" || exit 2
cleanup() {
  # Leftovers of a run killed on purpose (jq, the stub) reference $tmp.
  if command -v pkill >/dev/null 2>&1; then pkill -f -- "$tmp" 2>/dev/null; fi
  find "$tmp" -type f -delete 2>/dev/null
  find "$tmp" -depth -type d -exec rmdir {} \; 2>/dev/null
}
trap cleanup EXIT

stub_dir="$tmp/bin"
mkdir -p "$stub_dir"

# The shared curl stub (tests/curl-stub.sh). State lives in $STUB_STATE.
cp "$tests_dir/curl-stub.sh" "$stub_dir/curl" || exit 2
chmod +x "$stub_dir/curl"

if [ "$(PATH="$stub_dir:$PATH" command -v curl)" != "$stub_dir/curl" ]; then
  echo "ABORT: curl does not resolve to the stub; refusing to run (it could reach the network)."
  exit 2
fi

pass=0
fail=0
ok() {
  pass=$((pass + 1))
  echo "PASS  $1"
}
not_ok() {
  fail=$((fail + 1))
  echo "FAIL  $1"
}
expect() { # <name> <command...>
  local name="$1"
  shift
  if "$@" >/dev/null 2>&1; then ok "$name"; else not_ok "$name"; fi
}

readonly CLIENT_SECRET="test-client-secret-value-9f8e"
# The webhook URL is a secret: its path carries a token. The tests check that
# neither the URL nor the token ever reaches curl's argv, the log or the body.
readonly IRM_TOKEN="test-webhook-token-7d6c"
readonly IRM_URL="https://irm.grafana.test/integrations/v1/formatted_webhook/$IRM_TOKEN/"
readonly ROUTING_PLACEHOLDER="grafana-irm"
# JWT-shaped test token whose payload is {"scope":"read:logs"}, built at
# runtime so no token-like literal sits in the repo (secret scanners flag it).
jwt_payload="$(printf '%s' '{"scope":"read:logs"}' | base64 | tr -d '=\n' | tr '/+' '_-')"
readonly TOKEN="hdr.${jwt_payload}.sig-5b4a"

# lid <n>: a 56-digit Auth0-style log id. lid 0 is the stub's "newest log".
lid() { printf '90020261128%045d' "$1"; }

# log <id> <type> [description] -> one log event, with free text and an IP
# that must never reach Grafana IRM.
log() { jq -n -c --arg id "$1" --arg t "$2" --arg d "${3:-}" \
  '{log_id: $id, type: $t, date: "2026-11-28T08:00:00.000Z", description: $d,
    ip: "203.0.113.9", user_name: "eve@example.com", user_id: "auth0|5f7c8ec7c33c6c004bbafe82"}'; }

# Page lid0: lid1..lid100 (lid10 limit_wc, lid50 pwd_leak). Page lid100:
# lid101..lid103 (lid102 gd_tenant_update). Page lid49 (the resume case):
# lid50..lid100, lid101..lid103.
make_pages() {
  local dir="$1" i
  mkdir -p "$dir"
  {
    i=1
    while [ "$i" -le 100 ]; do
      case "$i" in
        10) log "$(lid "$i")" limit_wc "Blocked: too many attempts from 203.0.113.9 for eve@example.com" ;;
        50) log "$(lid "$i")" pwd_leak "Leaked password from 2001:db8::9" ;;
        *) log "$(lid "$i")" s "Success Login" ;;
      esac
      i=$((i + 1))
    done
  } | jq -s -c . >"$dir/$(lid 0).json"
  { log "$(lid 101)" s; log "$(lid 102)" gd_tenant_update "Multi-factor tenant settings updated"; log "$(lid 103)" s; } |
    jq -s -c . >"$dir/$(lid 100).json"
  jq -c --slurpfile tail "$dir/$(lid 100).json" '.[49:] + $tail[0]' "$dir/$(lid 0).json" >"$dir/$(lid 49).json"
}

# new_case <name>: fresh stub state and watcher state under $tmp/<name>.
new_case() {
  case_dir="$tmp/$1"
  mkdir -p "$case_dir/stub" "$case_dir/state"
  make_pages "$case_dir/stub/pages"
  jq -n -c --arg t "$TOKEN" '{access_token: $t, scope: "read:logs", expires_in: 86400, token_type: "Bearer"}' \
    >"$case_dir/stub/token-response.json"
  : >"$case_dir/output.txt"
}

set_checkpoint() { printf '%s\n' "$1" >"$case_dir/state/checkpoint"; }

# run_watch [extra env assignments...]: runs the watcher; sets out and rc.
run_watch() {
  out="$(env -u GITHUB_STEP_SUMMARY -u GITHUB_ACTIONS \
    PATH="$stub_dir:$PATH" STUB_STATE="$case_dir/stub" \
    AUTH0_DOMAIN=tenant.auth0.test AUTH0_LOGWATCH_CLIENT_ID=test-client-id \
    AUTH0_LOGWATCH_CLIENT_SECRET="$CLIENT_SECRET" GRAFANA_IRM_AUTH0_URL="$IRM_URL" \
    AUTH0_LOGWATCH_STATE_DIR="$case_dir/state" GITHUB_OUTPUT="$case_dir/output.txt" \
    "$@" "$BASH" "$watch" 2>&1 </dev/null)"
  rc=$?
}

# run_watch_limited <seconds> [extra env assignments...]: like run_watch, but
# the watcher is killed (rc 143) if it runs longer than <seconds>. Its temp
# files go under $case_dir so leftovers of a killed run can be found.
run_watch_limited() {
  local limit="$1" pid dog
  shift
  mkdir -p "$case_dir/tmpdir"
  env -u GITHUB_STEP_SUMMARY -u GITHUB_ACTIONS \
    PATH="$stub_dir:$PATH" STUB_STATE="$case_dir/stub" TMPDIR="$case_dir/tmpdir" \
    AUTH0_DOMAIN=tenant.auth0.test AUTH0_LOGWATCH_CLIENT_ID=test-client-id \
    AUTH0_LOGWATCH_CLIENT_SECRET="$CLIENT_SECRET" GRAFANA_IRM_AUTH0_URL="$IRM_URL" \
    AUTH0_LOGWATCH_STATE_DIR="$case_dir/state" GITHUB_OUTPUT="$case_dir/output.txt" \
    "$@" "$BASH" "$watch" >"$case_dir/out.txt" 2>&1 </dev/null &
  pid=$!
  (sleep "$limit" && kill -TERM "$pid" 2>/dev/null) &
  dog=$!
  wait "$pid"
  rc=$?
  kill "$dog" 2>/dev/null
  out="$(cat "$case_dir/out.txt")"
  if command -v pkill >/dev/null 2>&1; then pkill -f -- "$case_dir" 2>/dev/null; fi
  return 0
}

checkpoint_is() { [ "$(cat "$case_dir/state/checkpoint" 2>/dev/null)" = "$1" ]; }
changed_flag() { grep -q '^checkpoint_changed=true$' "$case_dir/output.txt"; }
no_changed_flag() { ! grep -q checkpoint_changed "$case_dir/output.txt"; }
pd_count_is() { [ "$(cat "$case_dir/stub/irm-count" 2>/dev/null || echo 0)" = "$1" ]; }
# Every event the Grafana IRM stub received, in order (irm-1.json, irm-2.json, ...).
pd_events() {
  local i=1 n
  n="$(cat "$case_dir/stub/irm-count" 2>/dev/null || echo 0)"
  while [ "$i" -le "$n" ]; do
    cat "$case_dir/stub/irm-$i.json" 2>/dev/null
    echo
    i=$((i + 1))
  done
}
dedups_are() { [ "$(pd_events | jq -r -s 'map(.dedup_key) | join(" ")')" = "$1" ]; }
requests_match() { # <pattern> <expected count>
  local n
  n="$(grep -c -- "$1" "$case_dir/stub/requests.log" 2>/dev/null)"
  [ "${n:-0}" = "$2" ]
}
pd_events_clean() { ! pd_events | grep -E -q '@|203\.0\.113|2001:db8|eve|Success Login|Leaked password'; }
# Every event Grafana IRM received matches the independent schema (with routing_key).
pd_schema_ok() {
  [ "$(pd_events | jq -s -c -L "$tests_dir" 'include "alert-schema"; [.[] | alert_problems(true)[]] | unique')" = "[]" ]
}
out_has() { printf '%s' "$out" | grep -q -- "$1"; }
not_in_out() { ! printf '%s' "$out" | grep -F -q -- "$1"; }
# No secret in curl argv or in the script's output.
no_secret_leaks() {
  local s
  for s in "$CLIENT_SECRET" "$IRM_URL" "$IRM_TOKEN" "$TOKEN"; do
    if grep -F -q -- "$s" "$case_dir/stub/argv.log" 2>/dev/null || printf '%s' "$out" | grep -F -q -- "$s"; then
      return 1
    fi
  done
  return 0
}

# ---------------------------------------------------------------------------
echo "== first run (no checkpoint)"
new_case first
run_watch
expect "exit 0" [ "$rc" -eq 0 ]
expect "saves the newest log_id as the checkpoint" checkpoint_is "$(lid 0)"
expect "sets checkpoint_changed=true" changed_flag
expect "sends no alerts" pd_count_is 0
expect "uses search mode: sort=date:-1, per_page=1" requests_match 'logs?sort=date:-1&per_page=1&page=0' 1
expect "token request: client_credentials, Management API audience, no scope param" \
  jq -e '.grant_type == "client_credentials" and .audience == "https://tenant.auth0.test/api/v2/" and (has("scope") | not)' "$case_dir/stub/token-request.json"
expect "bearer token sent through curl's stdin config, not argv" grep -q -F "Authorization: Bearer $TOKEN" "$case_dir/stub/auth-config.txt"
expect "no secret in curl argv or output" no_secret_leaks

echo "== two pages with alerts"
new_case pages
set_checkpoint "$(lid 0)"
run_watch
expect "exit 0" [ "$rc" -eq 0 ]
expect "pages from=lid0 then from=lid100, take=100" \
  [ "$(grep -o 'from=[0-9]*&take=100' "$case_dir/stub/requests.log" | tr '\n' ' ')" = "from=$(lid 0)&take=100 from=$(lid 100)&take=100 " ]
expect "three alerts, in log order" dedups_are "auth0-$(lid 10) auth0-$(lid 50) auth0-$(lid 102)"
expect "checkpoint advanced to the last log" checkpoint_is "$(lid 103)"
expect "sets checkpoint_changed=true" changed_flag
expect "routing_key is the constant placeholder, never the webhook URL or its token" \
  [ "$(pd_events | jq -r -s 'map(.routing_key) | unique | join(",")')" = "$ROUTING_PLACEHOLDER" ]
expect "every alert was POSTed to the webhook URL from the secret, and only there" \
  [ "$(grep -c -F -x -- "$IRM_URL" "$case_dir/stub/requests.log")" = "$(cat "$case_dir/stub/irm-count")" ]
expect "every event sent to Grafana IRM matches the schema (with routing_key)" pd_schema_ok
expect "no free text, email or IP in any Grafana IRM event" pd_events_clean
expect "log line has log/page counts only (no alert count)" out_has 'Read 103 new log(s) over 2 page(s)\.$'
expect "no secret in curl argv or output" no_secret_leaks

echo "== Grafana IRM failure holds the checkpoint, next run resumes"
new_case failure
set_checkpoint "$(lid 0)"
run_watch STUB_IRM_FAIL_DEDUP="auth0-$(lid 50)"
expect "exit 1" [ "$rc" -eq 1 ]
expect "error names the failed alert, not its content" out_has '::error title=Grafana IRM alert failed::HTTP 500'
expect "lid10 sent once, lid50 tried twice (one retry)" dedups_are "auth0-$(lid 10) auth0-$(lid 50) auth0-$(lid 50)"
expect "checkpoint stops just before the failed log (lid49)" checkpoint_is "$(lid 49)"
expect "progress still saved (checkpoint_changed=true)" changed_flag
rm -f "$case_dir"/stub/irm-*.json "$case_dir/stub/irm-count"
: >"$case_dir/output.txt"
run_watch
expect "resume run: exit 0" [ "$rc" -eq 0 ]
expect "resume run: starts from lid49" requests_match "from=$(lid 49)&take=100" 1
expect "resume run: sends lid50 and lid102 only" dedups_are "auth0-$(lid 50) auth0-$(lid 102)"
expect "resume run: checkpoint lid103" checkpoint_is "$(lid 103)"

echo "== token scope must be exactly read:logs"
new_case scopes
set_checkpoint "$(lid 0)"
jq -n -c --arg t "$TOKEN" '{access_token: $t, scope: "read:logs update:clients"}' >"$case_dir/stub/token-response.json"
run_watch
expect "extra scope -> exit 1" [ "$rc" -eq 1 ]
expect "error does not name the scopes (public log)" out_has 'The token has scopes other than read:logs (names not logged'
expect "scope names not printed" not_in_out update:clients
expect "no logs requested" requests_match 'api/v2/logs' 0
expect "checkpoint untouched" checkpoint_is "$(lid 0)"
expect "no checkpoint_changed output" no_changed_flag

new_case jwtscope
jq -n -c --arg t "$TOKEN" '{access_token: $t}' >"$case_dir/stub/token-response.json"
run_watch
expect "no scope field -> read from the JWT payload, run proceeds" [ "$rc" -eq 0 ]
expect "first run completes" checkpoint_is "$(lid 0)"

new_case noscope
jq -n -c '{access_token: "opaque-token-no-scope"}' >"$case_dir/stub/token-response.json"
run_watch
expect "unreadable scope -> exit 1, nothing read" [ "$rc" -eq 1 ]
expect "unreadable scope -> no logs requested" requests_match 'api/v2/logs' 0

echo "== errors"
new_case tokenfail
echo 401 >"$case_dir/stub/token-status"
echo '{"error":"access_denied","error_description":"Unauthorized"}' >"$case_dir/stub/token-response.json"
run_watch
expect "token 401 -> exit 1 with the error code only" [ "$rc" -eq 1 ]
expect "token 401 message" out_has 'HTTP 401, exit 0, error "access_denied"'
expect "token 401 -> not retried" requests_match 'oauth/token' 1

new_case ratelimit
set_checkpoint "$(lid 0)"
echo 429 >"$case_dir/stub/status-$(lid 0)"
run_watch
expect "429 -> warning, exit 0" [ "$rc" -eq 0 ]
expect "429 -> retried once" requests_match "from=$(lid 0)" 2
expect "429 -> checkpoint untouched" checkpoint_is "$(lid 0)"
expect "429 -> no checkpoint_changed" no_changed_flag

new_case malformed
set_checkpoint "$(lid 0)"
echo '{"oops":1}' >"$case_dir/stub/pages/$(lid 0).json"
run_watch
expect "non-array page -> exit 1" [ "$rc" -eq 1 ]
expect "non-array page -> checkpoint untouched" checkpoint_is "$(lid 0)"

new_case badid
set_checkpoint "$(lid 0)"
jq -n -c --arg next "$(lid 999)" '[{log_id: "bad id/1", type: "limit_wc", date: "2026-11-28T08:00:00.000Z"},
  {log_id: $next, type: "s"}]' >"$case_dir/stub/pages/$(lid 0).json"
run_watch
expect "malformed log_id -> no wedge: exit 0" [ "$rc" -eq 0 ]
expect "malformed log_id -> alert still sent with a noid dedup_key from type and date" dedups_are "auth0-noid-limit_wc-20261128080000000"
expect "malformed log_id -> checkpoint moves to the next valid log" checkpoint_is "$(lid 999)"
expect "malformed log_id -> warning logged" out_has 'had no valid log_id'

new_case badcheckpoint
printf '../../etc\n' >"$case_dir/state/checkpoint"
run_watch
expect "malformed saved checkpoint -> ignored, treated as first run" checkpoint_is "$(lid 0)"

new_case alphacheckpoint
printf 'L00\n' >"$case_dir/state/checkpoint"
run_watch
expect "non-numeric saved checkpoint -> ignored, treated as first run" checkpoint_is "$(lid 0)"

new_case budget
set_checkpoint "$(lid 0)"
run_watch AUTH0_LOGWATCH_TIME_BUDGET=0
expect "time budget 0 -> exit 0, stops before paging" [ "$rc" -eq 0 ]
expect "time budget 0 -> says it stopped early" out_has 'Stopped early: time budget reached'
expect "time budget 0 -> no logs requested" requests_match 'api/v2/logs' 0

new_case reset
set_checkpoint "$(lid 100)"
run_watch AUTH0_LOGWATCH_RESET=1
expect "reset -> re-baselines to the newest log" checkpoint_is "$(lid 0)"
expect "reset -> no alerts" pd_count_is 0

echo "== Grafana IRM: HTTP 200 and 202 are success"
for st in 200 202; do
  new_case "ok$st"
  set_checkpoint "$(lid 0)"
  run_watch STUB_IRM_STATUS="$st"
  expect "HTTP $st treated as success: exit 0" [ "$rc" -eq 0 ]
  expect "HTTP $st: all three alerts sent once each, no retry" dedups_are "auth0-$(lid 10) auth0-$(lid 50) auth0-$(lid 102)"
  expect "HTTP $st: checkpoint advanced to the last log" checkpoint_is "$(lid 103)"
  expect "HTTP $st: no secret in curl argv or output" no_secret_leaks
done
new_case ok-default
set_checkpoint "$(lid 0)"
run_watch
expect "default stub answer (HTTP 200, body Ok.) is success" [ "$rc" -eq 0 ]

echo "== Grafana IRM: non-2xx is a failure"
for st in 400 500; do
  new_case "bad$st"
  set_checkpoint "$(lid 0)"
  run_watch STUB_IRM_STATUS="$st"
  expect "HTTP $st: exit 1" [ "$rc" -eq 1 ]
  expect "HTTP $st: error names the status, not the URL" out_has "::error title=Grafana IRM alert failed::HTTP $st"
  expect "HTTP $st: checkpoint stays before the first alert (lid9)" checkpoint_is "$(lid 9)"
  expect "HTTP $st: no secret in curl argv or output" no_secret_leaks
done
new_case retry400
set_checkpoint "$(lid 0)"
run_watch STUB_IRM_STATUS=400
expect "HTTP 400 is not retried (one attempt)" pd_count_is 1
new_case retry500
set_checkpoint "$(lid 0)"
run_watch STUB_IRM_STATUS=500
expect "HTTP 500 is retried once (two attempts)" pd_count_is 2

echo "== Grafana IRM: webhook URL must be https, and is never printed"
for bad in "http://irm.grafana.test/hook" "ftp://irm.grafana.test/hook" "https://" 'https://irm.grafana.test/a"b' 'https://irm.grafana.test/a\b' "https://irm.grafana.test/a b" "https://irm.grafana.test/a'b" "https://irm.grafana.test/'"; do
  new_case badurl
  set_checkpoint "$(lid 0)"
  run_watch GRAFANA_IRM_AUTH0_URL="$bad"
  expect "rejected URL '$bad': exit 1" [ "$rc" -eq 1 ]
  expect "rejected URL '$bad': error names the variable" out_has 'GRAFANA_IRM_AUTH0_URL must be an https URL'
  expect "rejected URL '$bad': no request made" [ ! -s "$case_dir/stub/requests.log" ]
  expect "rejected URL '$bad': URL not echoed" not_in_out "irm.grafana.test"
done
echo "== Grafana IRM: every webhook send is hardened; brace URLs are one transfer"
new_case hardened
set_checkpoint "$(lid 0)"
run_watch
expect "no webhook send lacked --disable as first argument or --globoff" [ ! -e "$case_dir/stub/irm-argv-violations" ]
expect "every webhook send was counted as hardened" \
  [ "$(wc -l <"$case_dir/stub/irm-argv-ok" | tr -d ' ')" = "$(cat "$case_dir/stub/irm-count")" ]
new_case braces
set_checkpoint "$(lid 0)"
run_watch GRAFANA_IRM_AUTH0_URL='https://irm.grafana.test/h/{a,b}/[1-2]/'
expect "a URL with { } , [ ] is accepted: exit 0" [ "$rc" -eq 0 ]
expect "brace URL: three alerts, one request each (no globbing)" pd_count_is 3
expect "brace URL: no argv violation" [ ! -e "$case_dir/stub/irm-argv-violations" ]
new_case missing
run_watch GRAFANA_IRM_AUTH0_URL=
expect "missing GRAFANA_IRM_AUTH0_URL -> notice and exit 0" [ "$rc" -eq 0 ]
expect "missing GRAFANA_IRM_AUTH0_URL is named in the notice" out_has 'Missing secret(s): GRAFANA_IRM_AUTH0_URL\.'
expect "missing GRAFANA_IRM_AUTH0_URL -> no request at all" [ ! -s "$case_dir/stub/requests.log" ]
new_case mask
set_checkpoint "$(lid 0)"
run_watch GITHUB_ACTIONS=true
expect "on Actions the webhook URL is masked with ::add-mask::" out_has "^::add-mask::$IRM_URL\$"
expect "outside ::add-mask:: the URL appears nowhere in the log" \
  [ "$(printf '%s\n' "$out" | grep -v '^::add-mask::' | grep -c -F -- "$IRM_TOKEN")" = "0" ]

echo "== plant: hostile values in every field never reach Grafana IRM or the log"
new_case plant
set_checkpoint "$(lid 0)"
"$BASH" "$tests_dir/plant-corpus.sh" >"$case_dir/corpus.json"
jq -c --arg base "$(lid 0 | cut -c1-40)" '. as $hs | [range(0; $hs | length) as $i | $hs[$i] as $h
  | ($base + ((1000 + $i * 10) | tostring)) as $p
  | {log_id: ($p + "0"), type: "limit_wc", date: $h, description: $h, client_name: $h, connection: $h,
     user_agent: $h, user_name: $h, user_id: $h, client_id: $h, connection_id: $h, ip: $h,
     details: {request: {body: $h, method: $h}, response: {statusCode: $h}}, ($h): $h},
    {log_id: ($p + "1"), type: "fapi", date: "2026-11-28T08:00:00.000Z", description: $h,
     details: {request: {method: $h}, response: {statusCode: $h}}},
    {log_id: ($p + "2"), type: "f", date: "2026-11-28T08:00:00.000Z", client_name: "All Applications", connection: $h},
    {log_id: $h, type: "limit_wc", date: "2026-11-28T08:00:00.000Z", description: $h}
  ]' "$case_dir/corpus.json" >"$case_dir/stub/pages/$(lid 0).json"
run_watch
n_hostile="$(jq 'length' "$case_dir/corpus.json")"
expect "plant: exit 0" [ "$rc" -eq 0 ]
expect "plant: 4 alerts per hostile value reached Grafana IRM" pd_count_is $((4 * n_hostile))
expect "plant: every event sent to Grafana IRM matches the schema" pd_schema_ok
pd_events >"$case_dir/pd-all.json"
printf '%s' "$out" >"$case_dir/out-all.txt"
leaked="$(jq -n -c --rawfile pd "$case_dir/pd-all.json" --rawfile log "$case_dir/out-all.txt" --slurpfile corpus "$case_dir/corpus.json" \
  '($corpus[0] + ["PLNT", "plnt", "SYNTHETIC", "TAIL", "example", "@", "eyJh", "ewog", "eyB9", "%40",
    "3221225985", "203.0.113", "2001:db8", "Alice", "neil"])
   | map(select(. as $n | $n != "" and (($pd | contains($n)) or ($log | contains($n)))))')"
expect "plant: no planted value or marker in any Grafana IRM event or the Actions log" [ "$leaked" = "[]" ]
[ "$leaked" = "[]" ] || echo "      leaked: $leaked"

echo "== huge entry cannot stall a page (R3 P2)"
new_case huge
set_checkpoint "$(lid 0)"
jq -n -c --argjson n 209716 --arg h1 "$(lid 201)" --arg n1 "$(lid 202)" --arg n2 "$(lid 203)" --arg n3 "$(lid 204)" '[
    {log_id: $h1, type: "limit_wc", date: "2026-11-28T08:00:00.000Z", description: ("%2540" * $n), user_id: ("%2540" * $n), ip: ("%2540" * $n)},
    {log_id: $n1, type: "pwd_leak", date: "2026-11-28T08:00:01.000Z", description: "Leaked password"},
    {log_id: $n2, type: "s", date: "2026-11-28T08:00:02.000Z"},
    {log_id: $n3, type: "gd_tenant_update", date: "2026-11-28T08:00:03.000Z"}
  ]' >"$case_dir/stub/pages/$(lid 0).json"
run_watch_limited 30 AUTH0_LOGWATCH_TIME_BUDGET=2
expect "1 MiB entry + 2s budget: run finishes, exit 0" [ "$rc" -eq 0 ]
expect "1 MiB entry + 2s budget: the normal entries are alerted too" dedups_are "auth0-$(lid 201) auth0-$(lid 202) auth0-$(lid 204)"
expect "1 MiB entry + 2s budget: checkpoint moves past lid0 to the last log" checkpoint_is "$(lid 204)"
expect "1 MiB entry: its fields are withheld and no description is sent" \
  jq -e '.payload.custom_details | .user_id == "[withheld]" and .ip_class == "[withheld]" and (has("description") | not)' "$case_dir/stub/irm-1.json"

echo "== a run killed mid-page keeps its progress (R3 P2)"
new_case killed
set_checkpoint "$(lid 0)"
{
  log "$(lid 301)" limit_wc "Blocked"
  log "$(lid 302)" s
  log "$(lid 303)" pwd_leak "Leaked password"
  log "$(lid 304)" s
} | jq -s -c . >"$case_dir/stub/pages/$(lid 0).json"
run_watch_limited 4 STUB_IRM_HANG_DEDUP="auth0-$(lid 303)" STUB_IRM_HANG_SECONDS=8
expect "the run was killed while Grafana IRM hung on lid303" [ "$rc" -eq 143 ]
# shellcheck disable=SC2016 # $d is a jq variable, not a shell one
expect "lid301 was alerted before the hang" jq -e --arg d "auth0-$(lid 301)" '.dedup_key == $d' "$case_dir/stub/irm-1.json"
expect "the checkpoint file already holds lid302 (past alerted lid301, before unsent lid303)" checkpoint_is "$(lid 302)"
expect "checkpoint_changed=true was already written" changed_flag

echo "== time budget clock never fires early (R5 P3)"
# SECONDS counts whole wall-clock seconds. Start the clock 0.85 s into a
# second; 0.3 s later the next tick has arrived, but only ~0.3 s has passed,
# so a 1 s budget must not be expired yet.
# shellcheck source-path=SCRIPTDIR source=../lib/clock.sh
. "$tests_dir/../lib/clock.sh"
not() { ! "$@"; }
s0="$(date +%s)"
while [ "$(date +%s)" = "$s0" ]; do :; done
sleep 0.85
clock_start
sleep 0.3
expect "budget 1 not expired ~0.3 s after start, across a second boundary" not budget_expired 1
sleep 2.2
expect "budget 1 expired ~2.5 s after start" budget_expired 1
expect "budget 0 is expired at once" budget_expired 0

new_case actionsmask
run_watch GITHUB_ACTIONS=true
expect "in Actions, the token is masked with ::add-mask::" out_has "^::add-mask::$TOKEN\$"
expect "in Actions, the token appears only in the add-mask line" \
  [ "$(printf '%s\n' "$out" | grep -F -c -- "$TOKEN")" = "1" ]

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
