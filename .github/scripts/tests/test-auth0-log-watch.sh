#!/usr/bin/env bash
# Offline integration tests for auth0-log-watch.sh (LAV-258).
#
# The shared stub "curl" (tests/curl-stub.sh), first on PATH, answers every
# request from local files. Nothing reaches the network: the stub never calls
# the real curl, and the test stops if "curl" does not resolve to the stub.
# Scripts run under "$BASH", the same bash that runs this test. Checks paging, the checkpoint (first
# run, advance, hold on alert failure, resume), the scope rule, error handling,
# the time budget, and that no secret ever appears in curl's argv or the log.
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
readonly ROUTING_KEY="test-routing-key-value-7d6c"
# JWT-shaped test token whose payload is {"scope":"read:logs"}, built at
# runtime so no token-like literal sits in the repo (secret scanners flag it).
jwt_payload="$(printf '%s' '{"scope":"read:logs"}' | base64 | tr -d '=\n' | tr '/+' '_-')"
readonly TOKEN="hdr.${jwt_payload}.sig-5b4a"

# log <id> <type> [description] -> one log event
log() { jq -n -c --arg id "$1" --arg t "$2" --arg d "${3:-}" \
  '{log_id: $id, type: $t, date: "2026-11-28T08:00:00.000Z", description: $d,
    ip: "203.0.113.9", user_name: "eve@example.com", user_id: "auth0|u1"}'; }

# Page L00: P001..P100 (P010 limit_wc, P050 pwd_leak). Page P100: Q01..Q03
# (Q02 gd_tenant_update). Page P049 (the resume case): P050..P100, Q01..Q03.
make_pages() {
  local dir="$1" i id
  mkdir -p "$dir"
  {
    i=1
    while [ "$i" -le 100 ]; do
      id="$(printf 'P%03d' "$i")"
      case "$id" in
        P010) log "$id" limit_wc "Blocked: too many attempts from 203.0.113.9 for eve@example.com" ;;
        P050) log "$id" pwd_leak "Leaked password from 2001:db8::9" ;;
        *) log "$id" s "Success Login" ;;
      esac
      i=$((i + 1))
    done
  } | jq -s -c . >"$dir/L00.json"
  { log Q01 s; log Q02 gd_tenant_update "Multi-factor tenant settings updated"; log Q03 s; } | jq -s -c . >"$dir/P100.json"
  jq -c --slurpfile tail "$dir/P100.json" '.[49:] + $tail[0]' "$dir/L00.json" >"$dir/P049.json"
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
    AUTH0_DOMAIN=tenant.example.test AUTH0_LOGWATCH_CLIENT_ID=test-client-id \
    AUTH0_LOGWATCH_CLIENT_SECRET="$CLIENT_SECRET" PD_KEY_AUTH0="$ROUTING_KEY" \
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
    AUTH0_DOMAIN=tenant.example.test AUTH0_LOGWATCH_CLIENT_ID=test-client-id \
    AUTH0_LOGWATCH_CLIENT_SECRET="$CLIENT_SECRET" PD_KEY_AUTH0="$ROUTING_KEY" \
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
pd_count_is() { [ "$(cat "$case_dir/stub/pd-count" 2>/dev/null || echo 0)" = "$1" ]; }
dedups_are() { [ "$(cat "$case_dir"/stub/pd-*.json 2>/dev/null | jq -r -s 'map(.dedup_key) | join(" ")')" = "$1" ]; }
requests_match() { # <pattern> <expected count>
  local n
  n="$(grep -c -- "$1" "$case_dir/stub/requests.log" 2>/dev/null)"
  [ "${n:-0}" = "$2" ]
}
pd_events_clean() { ! cat "$case_dir"/stub/pd-*.json | grep -E -q '@|203\.0\.113|2001:db8'; }
out_has() { printf '%s' "$out" | grep -q -- "$1"; }
not_in_out() { ! printf '%s' "$out" | grep -F -q -- "$1"; }
# No secret in curl argv or in the script's output.
no_secret_leaks() {
  local s
  for s in "$CLIENT_SECRET" "$ROUTING_KEY" "$TOKEN"; do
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
expect "saves the newest log_id (L00) as the checkpoint" checkpoint_is L00
expect "sets checkpoint_changed=true" changed_flag
expect "sends no alerts" pd_count_is 0
expect "uses search mode: sort=date:-1, per_page=1" requests_match 'logs?sort=date:-1&per_page=1&page=0' 1
expect "token request: client_credentials, Management API audience, no scope param" \
  jq -e '.grant_type == "client_credentials" and .audience == "https://tenant.example.test/api/v2/" and (has("scope") | not)' "$case_dir/stub/token-request.json"
expect "bearer token sent through curl's stdin config, not argv" grep -q -F "Authorization: Bearer $TOKEN" "$case_dir/stub/auth-config.txt"
expect "no secret in curl argv or output" no_secret_leaks

echo "== two pages with alerts"
new_case pages
set_checkpoint L00
run_watch
expect "exit 0" [ "$rc" -eq 0 ]
expect "pages from=L00 then from=P100, take=100" \
  [ "$(grep -o 'from=[A-Z0-9]*&take=100' "$case_dir/stub/requests.log" | tr '\n' ' ')" = "from=L00&take=100 from=P100&take=100 " ]
expect "three alerts, in log order" dedups_are "auth0-P010 auth0-P050 auth0-Q02"
expect "checkpoint advanced to the last log (Q03)" checkpoint_is Q03
expect "sets checkpoint_changed=true" changed_flag
expect "routing key added from the environment" \
  [ "$(cat "$case_dir"/stub/pd-*.json | jq -r -s 'map(.routing_key) | unique | join(",")')" = "$ROUTING_KEY" ]
expect "no email or IP in any PagerDuty event" pd_events_clean
expect "log line has log/page counts only (no alert count)" out_has 'Read 103 new log(s) over 2 page(s)\.$'
expect "no secret in curl argv or output" no_secret_leaks

echo "== PagerDuty failure holds the checkpoint, next run resumes"
new_case failure
set_checkpoint L00
run_watch STUB_PD_FAIL_DEDUP=auth0-P050
expect "exit 1" [ "$rc" -eq 1 ]
expect "error names the failed alert, not its content" out_has '::error title=PagerDuty alert failed::HTTP 500'
expect "P010 sent once, P050 tried twice (one retry)" dedups_are "auth0-P010 auth0-P050 auth0-P050"
expect "checkpoint stops just before the failed log (P049)" checkpoint_is P049
expect "progress still saved (checkpoint_changed=true)" changed_flag
rm -f "$case_dir"/stub/pd-*.json "$case_dir/stub/pd-count"
: >"$case_dir/output.txt"
run_watch
expect "resume run: exit 0" [ "$rc" -eq 0 ]
expect "resume run: starts from P049" requests_match 'from=P049&take=100' 1
expect "resume run: sends P050 and Q02 only" dedups_are "auth0-P050 auth0-Q02"
expect "resume run: checkpoint Q03" checkpoint_is Q03

echo "== token scope must be exactly read:logs"
new_case scopes
set_checkpoint L00
jq -n -c --arg t "$TOKEN" '{access_token: $t, scope: "read:logs update:clients"}' >"$case_dir/stub/token-response.json"
run_watch
expect "extra scope -> exit 1" [ "$rc" -eq 1 ]
expect "error does not name the scopes (public log)" out_has 'The token has scopes other than read:logs (names not logged'
expect "scope names not printed" not_in_out update:clients
expect "no logs requested" requests_match 'api/v2/logs' 0
expect "checkpoint untouched" checkpoint_is L00
expect "no checkpoint_changed output" no_changed_flag

new_case jwtscope
jq -n -c --arg t "$TOKEN" '{access_token: $t}' >"$case_dir/stub/token-response.json"
run_watch
expect "no scope field -> read from the JWT payload, run proceeds" [ "$rc" -eq 0 ]
expect "first run completes" checkpoint_is L00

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
set_checkpoint L00
echo 429 >"$case_dir/stub/status-L00"
run_watch
expect "429 -> warning, exit 0" [ "$rc" -eq 0 ]
expect "429 -> retried once" requests_match 'from=L00' 2
expect "429 -> checkpoint untouched" checkpoint_is L00
expect "429 -> no checkpoint_changed" no_changed_flag

new_case malformed
set_checkpoint L00
echo '{"oops":1}' >"$case_dir/stub/pages/L00.json"
run_watch
expect "non-array page -> exit 1" [ "$rc" -eq 1 ]
expect "non-array page -> checkpoint untouched" checkpoint_is L00

new_case badid
set_checkpoint L00
echo '[{"log_id":"bad id/1","type":"limit_wc","date":"2026-11-28T08:00:00.000Z"},{"log_id":"Z01","type":"s"}]' >"$case_dir/stub/pages/L00.json"
run_watch
expect "malformed log_id -> no wedge: exit 0" [ "$rc" -eq 0 ]
expect "malformed log_id -> its alert still sent with a noid dedup_key" dedups_are "auth0-noid-2026-11-28T080000000Z-limit_wc"
expect "malformed log_id -> checkpoint moves to the next valid log (Z01)" checkpoint_is Z01
expect "malformed log_id -> warning logged" out_has 'had no valid log_id'

new_case badcheckpoint
printf '../../etc\n' >"$case_dir/state/checkpoint"
run_watch
expect "malformed saved checkpoint -> ignored, treated as first run" checkpoint_is L00

new_case budget
set_checkpoint L00
run_watch AUTH0_LOGWATCH_TIME_BUDGET=0
expect "time budget 0 -> exit 0, stops before paging" [ "$rc" -eq 0 ]
expect "time budget 0 -> says it stopped early" out_has 'Stopped early: time budget reached'
expect "time budget 0 -> no logs requested" requests_match 'api/v2/logs' 0

new_case reset
set_checkpoint P100
run_watch AUTH0_LOGWATCH_RESET=1
expect "reset -> re-baselines to the newest log" checkpoint_is L00
expect "reset -> no alerts" pd_count_is 0

echo "== huge entry cannot stall a page (R3 P2)"
new_case huge
set_checkpoint L00
jq -n -c --argjson n 209716 '[
    {log_id: "H01", type: "limit_wc", date: "2026-11-28T08:00:00.000Z", description: ("%2540" * $n), user_id: ("%2540" * $n)},
    {log_id: "N01", type: "pwd_leak", date: "2026-11-28T08:00:01.000Z", description: "Leaked password"},
    {log_id: "N02", type: "s", date: "2026-11-28T08:00:02.000Z"},
    {log_id: "N03", type: "gd_tenant_update", date: "2026-11-28T08:00:03.000Z"}
  ]' >"$case_dir/stub/pages/L00.json"
run_watch_limited 30 AUTH0_LOGWATCH_TIME_BUDGET=2
expect "1 MiB entry + 2s budget: run finishes, exit 0" [ "$rc" -eq 0 ]
expect "1 MiB entry + 2s budget: the normal entries are alerted too" dedups_are "auth0-H01 auth0-N01 auth0-N03"
expect "1 MiB entry + 2s budget: checkpoint moves past L00 to N03" checkpoint_is N03
expect "1 MiB entry: its fields are withheld in the alert" \
  jq -e '.payload.custom_details.description == "[withheld]" and .payload.custom_details.user_id == "[withheld]"' "$case_dir/stub/pd-1.json"

echo "== a run killed mid-page keeps its progress (R3 P2)"
new_case killed
set_checkpoint L00
{
  log K01 limit_wc "Blocked"
  log K02 s
  log K03 pwd_leak "Leaked password"
  log K04 s
} | jq -s -c . >"$case_dir/stub/pages/L00.json"
run_watch_limited 4 STUB_PD_HANG_DEDUP=auth0-K03 STUB_PD_HANG_SECONDS=8
expect "the run was killed while PagerDuty hung on K03" [ "$rc" -eq 143 ]
expect "K01 was alerted before the hang" jq -e '.dedup_key == "auth0-K01"' "$case_dir/stub/pd-1.json"
expect "the checkpoint file already holds K02 (past alerted K01, before unsent K03)" checkpoint_is K02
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
