#!/usr/bin/env bash
# Offline tests for auth0-log-filter.jq (classification, summary, redaction)
# and the no-network paths of auth0-log-watch.sh and site-health.sh (LAV-258).
#
# Run: bash .github/scripts/tests/test-auth0-log-filter.sh
# Needs bash 3.2+ and jq. Never touches the network: every script run here
# uses the shared curl stub (tests/curl-stub.sh), which refuses every URL
# like a closed port, and the test stops if `curl` does not resolve to it.
# Scripts run under "$BASH", the same bash that runs this test.

set -uo pipefail

tests_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
scripts_dir="$(cd "$tests_dir/.." && pwd)"
fixture_src="$tests_dir/fixtures/auth0-logs.json"

tmp="$(mktemp -d)" || exit 2
cleanup() {
  find "$tmp" -type f -delete 2>/dev/null
  find "$tmp" -depth -type d -exec rmdir {} \; 2>/dev/null
}
trap cleanup EXIT

stub_dir="$tmp/bin"
mkdir -p "$stub_dir"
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

# check <name> <jq expression that must be true for results.json>
check() {
  if jq -e "$2" "$tmp/results.json" >/dev/null 2>&1; then ok "$1"; else not_ok "$1"; fi
}

# jqf <filter> [jq args...]: run a filter with the module loaded, no input.
jqf() {
  local filter="$1"
  shift
  jq -n -r -L "$scripts_dir" "$@" "include \"auth0-log-filter\"; $filter"
}

# A single backslash, so escape sequences such as backslash-u0040 are built at
# runtime and never sit in this file literally.
bs="\\"

# The long-description case: 2,000 characters, then an email at the very end.
long="$(printf 'x%.0s' $(seq 1 2000)) dave@example.com"
# A JWT-shaped test value, assembled at runtime so no token-like literal sits
# in the repo (secret scanners flag those).
jwt="$(printf '%s.%s.%s' "eyJ""hbGciOiJIUzI1NiJ9" "eyJ""zdWIiOiJqb2huIn0" "c2lnbmF0""dXJl")"
jq --arg long "$long" --arg jwt "$jwt" --arg bs "$bs" 'map(
    if .description == "LONG_DESCRIPTION_PLACEHOLDER" then .description = $long else . end
    | if (.description | type) == "string" then .description |= (gsub("JWT_PLACEHOLDER"; $jwt) | gsub("BACKSLASH"; $bs)) else . end
    | if (.user_id | type) == "string" then .user_id |= gsub("BACKSLASH"; $bs) else . end)' \
  "$fixture_src" >"$tmp/logs.json" || exit 2

# ---------------------------------------------------------------------------
echo "== auth0-log-filter.jq: classification"
if ! jq -r -L "$scripts_dir" --arg source example.auth0.com \
  'include "auth0-log-filter"; alert_lines($source)' "$tmp/logs.json" >"$tmp/lines.txt"; then
  not_ok "filter runs on the fixture page"
fi
# Lines are "ok <log_id> <alert>" or "noid - <alert>"; key results by log_id
# ("-" for the log without one).
jq -R -s 'split("\n") | map(select(length > 0) | capture("^(?<kind>\\S+) (?<id>\\S+) (?<alert>.*)$")
  | {key: .id, value: (.alert | fromjson)}) | from_entries' "$tmp/lines.txt" >"$tmp/results.json"

if [ "$(cut -d' ' -f2 "$tmp/lines.txt" | tr '\n' ' ')" = "$(jq -r '.[] | .log_id // "-"' "$tmp/logs.json" | tr '\n' ' ')" ]; then
  ok "one output line per log, in input order"
else
  not_ok "one output line per log, in input order"
fi

check "limit_wc -> critical brute-force" '.L01.payload.severity == "critical" and .L01.payload.class == "brute-force"'
check "limit_mu -> critical brute-force" '.L02.payload.severity == "critical" and .L02.payload.class == "brute-force"'
check "limit_sul -> critical brute-force" '.L03.payload.severity == "critical" and .L03.payload.class == "brute-force"'
check "pwd_leak -> error breached-password" '.L04.payload.severity == "error" and .L04.payload.class == "breached-password"'
check "signup_pwd_leak -> error breached-password" '.L05.payload.severity == "error" and .L05.payload.class == "breached-password"'
check "reset_pwd_leak -> error breached-password" '.L06.payload.severity == "error" and .L06.payload.class == "breached-password"'
check "fapi -> error management-api-failure" '.L07.payload.severity == "error" and .L07.payload.class == "management-api-failure"'
check "sapi (a success) -> no alert, even with client All Applications" '.L08 == null'
check "sapi with statusCode 500 (defensive rule) -> error management-api-failure" '.L20.payload.severity == "error" and .L20.payload.class == "management-api-failure"'
check "sapi with statusCode 204 -> no alert" '.L21 == null'
check "gd_tenant_update -> error mfa-settings-change" '.L09.payload.severity == "error" and .L09.payload.class == "mfa-settings-change"'
check "fp with client_name All Applications -> admin alert" '.L10.payload.class == "admin-dashboard-failure" and .L10.payload.severity == "error"'
check "fs with a manage.auth0.com connection -> admin alert" '.L11.payload.class == "admin-dashboard-failure"'
check "f with client_name Auth0 Dashboard -> admin alert" '.L12.payload.class == "admin-dashboard-failure"'
check "fu with client_name manage.auth0.com -> admin alert" '.L13.payload.class == "admin-dashboard-failure"'
check "fp on an ordinary app -> no alert" '.L14 == null'
check "fp on \"Dev Dashboard\" (not the Auth0 Dashboard) -> no alert" '.L23 == null'
check "f on \"Dashboarding Co\" -> no alert" '.L15 == null'
check "s (successful login) -> no alert" '.L16 == null'
check "mgmt_api_read -> no alert" '.L17 == null'
check "log without log_id -> still alerts with a noid dedup_key" \
  '.["-"].dedup_key == "auth0-noid-2026-11-28T080024000Z-limit_wc" and .["-"].payload.custom_details.log_id == null'
check "every alert is a trigger with dedup_key auth0-<log_id>" \
  'to_entries | map(select(.value != null and .key != "-")) | length > 0 and all(.value.event_action == "trigger" and .value.dedup_key == ("auth0-" + .key))'
check "source is the Auth0 domain" '[.[] | select(. != null) | .payload.source] | unique == ["example.auth0.com"]'
check "no routing_key in filter output" '[.. | objects | has("routing_key")] | any | not'

echo "== summary: fixed vocabulary only"
check "every summary is exactly: Auth0 <type>: <fixed label> (<date>)" \
  '[.[] | select(. != null) | .payload] | length > 0 and all(.summary == ("Auth0 " + .custom_details.type + ": " + .custom_details.type_description + " (" + (.timestamp // "unknown date") + ")"))'
check "summaries use only letters, digits and _ :,.()- (no free text)" \
  '[.[] | select(. != null) | .payload.summary] | all(test("^[A-Za-z0-9 _:,.()-]+$"))'
check "limit_wc summary" '.L01.payload.summary == "Auth0 limit_wc: IP blocked after reaching the maximum failed logins into one account (2026-11-28T08:00:01.123Z)"'
check "invalid date -> \"unknown date\" in the summary, no payload.timestamp" \
  '.L19.payload.summary == "Auth0 pwd_leak: Login attempted with a leaked password (unknown date)" and (.L19.payload | has("timestamp") | not)'
check "valid ISO date becomes payload.timestamp" '.L01.payload.timestamp == "2026-11-28T08:00:01.123Z"'
check "user IDs in the description never reach the summary (P2)" \
  '.L27.payload.summary == "Auth0 pwd_leak: Login attempted with a leaked password (2026-11-28T08:00:27.000Z)"'

echo "== custom_details: sanitized description and fields"
check "custom_details has only the allowed fields" \
  '[.[] | select(. != null) | .payload.custom_details | keys] | flatten | unique == ["category","client_name","connection","description","log_id","type","type_description","user_id"]'
check "no raw-log fields (ip, user_name, details, hostname, user_agent) anywhere" \
  '[.. | objects | keys[]] | map(select(IN("ip","user_name","details","hostname","user_agent"))) | length == 0'
check "description: email and IPv4 redacted" '.L01.payload.custom_details.description == "Too many failed login attempts from [redacted-ip] for [redacted-email]"'
check "description: compressed IPv6 redacted" '.L02.payload.custom_details.description == "IP [redacted-ip] was blocked"'
check "description: IPv4-mapped IPv6 redacted" '.L07.payload.custom_details.description == "Failed API operation from [redacted-ip]"'
check "description: full IPv6, ::1 and MAC redacted; a time is kept" \
  '.L19.payload.custom_details.description == "Leaked password from [redacted-ip] and [redacted-ip] at 12:30:45 via MAC [redacted-ip]"'
check "description: empty -> null" '.L03.payload.custom_details.description == null'
check "description: capped at 500 characters" '(.L18.payload.custom_details.description | length) == 500 and (.L18.payload.custom_details.description | endswith("..."))'
check "description: quoted credential values -> withheld (P1)" '.L25.payload.custom_details.description == "[withheld: could not be safely redacted]"'
check "description: residual & and quotes after redaction -> withheld" '.L22.payload.custom_details.description == "[withheld: could not be safely redacted]"'
check "description: escaped/encoded emails and IPs decoded then redacted (P1)" \
  '.L26.payload.custom_details.description == "[redacted-email] from [redacted-ip] and [redacted-email] and [redacted-email] via [redacted-ip]"'
check "description: provider|id user IDs redacted (P2)" \
  '.L27.payload.custom_details.description == "Blocked [redacted-user-id] and [redacted-user-id] from [redacted-ip]"'
check "user_id kept in custom_details" '.L01.payload.custom_details.user_id == "auth0|5f7c8ec7c33c6c004bbafe82"'
check "email inside user_id redacted" '.L04.payload.custom_details.user_id == "samlp|corp|[redacted-email]"'
check "escaped email inside user_id decoded then redacted" '.L26.payload.custom_details.user_id == "samlp|corp|[redacted-email]"'

# No fixture email, IP, credential, encoded form or user ID from a description
# may appear anywhere in any alert.
leaks=""
for needle in '@' 'alice' 'bob' 'carol' 'dave' 'john' 'sample' '203.0.113' '198.51.100' '192.0.2' \
  '2001:db8' '2001:0db8' '::1' 'ffff' 'eyJ' 'abc123' 'c2lnbmF0dXJl' 'SYNTHETIC' '%40' '%3A' '%2E' \
  'u0040' '109876543210' '5f7c8ec7c33c6c004bbafe99' 'google-oauth2'; do
  if jq -c '[.[] | select(. != null)]' "$tmp/results.json" | grep -F -q -- "$needle"; then
    leaks="$leaks $needle"
  fi
done
if [ -z "$leaks" ]; then ok "no email, IP, credential or encoded PII anywhere in the alerts"; else not_ok "alerts leak:$leaks"; fi

echo "== redact_text()"
# input<TAB>expected
while IFS='	' read -r input expected; do
  # shellcheck disable=SC2016 # $s is a jq variable, not a shell one
  got="$(jqf '$s | redact_text' --arg s "$input")"
  if [ "$got" = "$expected" ]; then ok "redact_text: $input"; else not_ok "redact_text: '$input' gave '$got', expected '$expected'"; fi
done <<'CASES'
login from 10.0.0.1 failed	login from [redacted-ip] failed
user first.last+tag@sub.example.co.uk did it	user [redacted-email] did it
<x@example.com>	<[redacted-email]>
ip=fe80::1%eth0	ip=[redacted-ip]%eth0
2001:db8::	[redacted-ip]
time 23:59:59.123	time 23:59:59.123
version 1.2.3	version 1.2.3
Error::Something	Error::Something
https://example.com/path	https://example.com/path
no pii here	no pii here
"john doe"@example.com said hi	[redacted-email] said hi
see @example.com	see [redacted-email]
IP:2001:db8::1 blocked	IP:[redacted-ip] blocked
from2001:db8::1 blocked	from[redacted-ip] blocked
IP:2001:db8:85a3:0:0:8a2e:370:7334	IP:[redacted-ip]
std::vector	st[redacted-ip]vector
token=sekrit; next	token=[redacted]; next
password: hunter2	password: [redacted]
Wrong email or password.	Wrong email or password.
GET /cb?code=abc&state=x	GET /cb?code=[redacted]&state=x
Basic dXNlcjpwYXNz	Basic [redacted-token]
password: "SYNTHETIC FIRST SECOND"	password: "[redacted]"
{"client_secret":"SYNTHETIC,TAIL"}	{"client_secret":"[redacted]"}
secret: "SYNTH\"ETIC TAIL;MORE" next	secret: "[redacted]" next
token='SYNTHETIC;TAIL' next	token='[redacted]' next
password: "SYNTHETIC OPEN TAIL	password: [redacted]
"sample\"local"@example.com tried	[redacted-email] tried
john.doe%40example.com tried	[redacted-email] tried
user%2540example.com tried	[redacted-email] tried
user&#64;example.com tried	[redacted-email] tried
user&#x40;example.com tried	[redacted-email] tried
user&commat;example.com tried	[redacted-email] tried
from 2001%3Adb8%3A%3A1 now	from [redacted-ip] now
from 192%2E0%2E2%2E1 now	from [redacted-ip] now
user auth0|5f7c8ec7c33c6c004bbafe82 blocked	user [redacted-user-id] blocked
google-oauth2|109876543210 failed	[redacted-user-id] failed
samlp|corp|bob@example.org failed	[redacted-user-id] failed
CASES

# Backslash escapes, built at runtime: input|expected pairs.
for pair in \
  "user${bs}u0040example.com tried|[redacted-email] tried" \
  "user${bs}x40example.com tried|[redacted-email] tried" \
  "ip 192${bs}u002e0${bs}u002e2${bs}u002e1 x|ip [redacted-ip] x" \
  "2001${bs}u003adb8${bs}u003a${bs}u003a1|[redacted-ip]" \
  "auth0${bs}u007c5f7c8ec7c33c6c004bbafe82 x|[redacted-user-id] x"; do
  input="${pair%%|*}"
  expected="${pair#*|}"
  # shellcheck disable=SC2016 # $s is a jq variable, not a shell one
  got="$(jqf '$s | redact_text' --arg s "$input")"
  if [ "$got" = "$expected" ]; then ok "redact_text (escaped): $expected"; else not_ok "redact_text: escaped input gave '$got', expected '$expected'"; fi
done

echo "== fail closed"
# filter<TAB>expected
while IFS='	' read -r filter expected; do
  got="$(jqf "$filter")"
  if [ "$got" = "$expected" ]; then ok "$filter"; else not_ok "$filter gave '$got', expected '$expected'"; fi
done <<'CASES'
"password: \"SYNTHETIC FIRST SECOND\"" | safe_text	[withheld: could not be safely redacted]
"{\"client_secret\":\"SYNTHETIC,TAIL\"}" | safe_text	[withheld: could not be safely redacted]
"x%2525252540example.com" | safe_text	[withheld: could not be safely redacted]
"auth0|x%2525252540example.com" | safe_user_id	[withheld]
"Wrong email or password." | safe_text	Wrong email or password.
"Café login" | safe_text	[withheld: could not be safely redacted]
"   " | safe_text	null
null | safe_text	null
null | redact	null
null | safe_user_id	null
CASES

if jq -r -L "$scripts_dir" --arg source x 'include "auth0-log-filter"; alert_lines($source)' \
  <<<'{"not":"an array"}' >/dev/null 2>&1; then
  not_ok "non-array input is rejected"
else
  ok "non-array input is rejected"
fi

# ---------------------------------------------------------------------------
# Script runs below: curl is the refusing stub; stdin is /dev/null.
run_script() { # <stub state dir> <env args...> <interpreter> <script> [args...]
  local state="$1"
  shift
  mkdir -p "$state"
  # The outer env sets the stub; the inner env applies the caller's -u
  # options and assignments (env options must come before assignments).
  out="$(env PATH="$stub_dir:$PATH" STUB_STATE="$state" env -u GITHUB_STEP_SUMMARY "$@" 2>&1 </dev/null)"
  rc=$?
}
requests_are() { # <state dir> <expected requests, each followed by a space>
  [ "$(cat "$1/requests.log" 2>/dev/null | tr '\n' ' ')" = "$2" ]
}

echo "== auth0-log-watch.sh: no-network paths"
run_script "$tmp/s1" -u AUTH0_DOMAIN -u AUTH0_LOGWATCH_CLIENT_ID -u AUTH0_LOGWATCH_CLIENT_SECRET -u PD_KEY_AUTH0 \
  -u GITHUB_OUTPUT "$BASH" "$scripts_dir/auth0-log-watch.sh"
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q '^::notice title=Auth0 log watch skipped::Missing secret(s): AUTH0_DOMAIN AUTH0_LOGWATCH_CLIENT_ID AUTH0_LOGWATCH_CLIENT_SECRET PD_KEY_AUTH0\.'; then
  ok "all secrets missing -> notice, exit 0"
else
  not_ok "all secrets missing -> notice, exit 0 (rc=$rc)"
fi
if requests_are "$tmp/s1" ""; then ok "all secrets missing -> no curl call"; else not_ok "all secrets missing -> no curl call"; fi

run_script "$tmp/s2" AUTH0_DOMAIN=tenant.example.com AUTH0_LOGWATCH_CLIENT_ID=placeholder \
  AUTH0_LOGWATCH_CLIENT_SECRET=placeholder PD_KEY_AUTH0= GITHUB_OUTPUT="$tmp/output.txt" \
  "$BASH" "$scripts_dir/auth0-log-watch.sh"
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q 'Missing secret(s): PD_KEY_AUTH0\.' && ! grep -q checkpoint_changed "$tmp/output.txt" 2>/dev/null; then
  ok "only PD_KEY_AUTH0 empty -> notice, exit 0, checkpoint untouched"
else
  not_ok "only PD_KEY_AUTH0 empty -> notice, exit 0, checkpoint untouched (rc=$rc)"
fi
if printf '%s' "$out" | grep -q placeholder; then not_ok "secret values never printed"; else ok "secret values never printed"; fi
if requests_are "$tmp/s2" ""; then ok "PD_KEY_AUTH0 empty -> no curl call"; else not_ok "PD_KEY_AUTH0 empty -> no curl call"; fi

run_script "$tmp/s3" -u GITHUB_OUTPUT AUTH0_DOMAIN='bad domain/with path' \
  AUTH0_LOGWATCH_CLIENT_ID=placeholder AUTH0_LOGWATCH_CLIENT_SECRET=placeholder PD_KEY_AUTH0=placeholder \
  "$BASH" "$scripts_dir/auth0-log-watch.sh"
if [ "$rc" -eq 1 ] && printf '%s' "$out" | grep -q 'AUTH0_DOMAIN must be a bare host name'; then
  ok "malformed AUTH0_DOMAIN -> error, exit 1"
else
  not_ok "malformed AUTH0_DOMAIN -> error, exit 1 (rc=$rc)"
fi
if requests_are "$tmp/s3" ""; then ok "malformed AUTH0_DOMAIN -> no curl call"; else not_ok "malformed AUTH0_DOMAIN -> no curl call"; fi

# ---------------------------------------------------------------------------
echo "== site-health.sh: refused connection (stub), no routing keys"
run_script "$tmp/s4" -u PD_KEY_LAVALABS_SITE -u PD_KEY_DEV_DASHBOARD -u PD_KEY_T2DO \
  SITE_HEALTH_RETRY_DELAY=0 "$BASH" "$scripts_dir/site-health.sh" closed=http://127.0.0.1:9
if [ "$rc" -eq 1 ] && printf '%s' "$out" | grep -q '::error title=Site down::closed (http://127.0.0.1:9) is down: connection failed (curl exit 7)' \
  && printf '%s' "$out" | grep -q '::notice title=PagerDuty alert skipped::closed has no PagerDuty routing key'; then
  ok "down site -> error, skip-alert notice, exit 1"
else
  not_ok "down site -> error, skip-alert notice, exit 1 (rc=$rc)"
fi
if requests_are "$tmp/s4" "http://127.0.0.1:9 http://127.0.0.1:9 "; then
  ok "site check went to the stub only: first try + one retry, nothing else (P3)"
else
  not_ok "site check went to the stub only: first try + one retry, nothing else (P3)"
fi

run_script "$tmp/s5" -u PD_KEY_LAVALABS_SITE -u PD_KEY_DEV_DASHBOARD -u PD_KEY_T2DO \
  SITE_HEALTH_RETRY_DELAY=0 SITE_HEALTH_DRY_RUN=1 "$BASH" "$scripts_dir/site-health.sh" lavalabs=http://127.0.0.1:9
event="$(printf '%s\n' "$out" | sed -n '/^DRY RUN/{n;p;}')"
if [ "$rc" -eq 1 ] && printf '%s' "$event" | jq -e '
    .routing_key == "[redacted]" and .event_action == "trigger" and .dedup_key == "site-down-lavalabs"
    and .payload.severity == "critical" and .payload.source == "http://127.0.0.1:9"
    and .payload.summary == "lavalabs (http://127.0.0.1:9) is down: connection failed (curl exit 7)"' >/dev/null 2>&1; then
  ok "dry run prints the trigger event with the routing key redacted"
else
  not_ok "dry run prints the trigger event with the routing key redacted (rc=$rc)"
fi
if requests_are "$tmp/s5" "http://127.0.0.1:9 http://127.0.0.1:9 "; then
  ok "dry run sent nothing to PagerDuty (stub saw only the site checks)"
else
  not_ok "dry run sent nothing to PagerDuty (stub saw only the site checks)"
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
