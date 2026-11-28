#!/usr/bin/env bash
# Offline tests for auth0-log-filter.jq (classification and redaction) and the
# no-network paths of auth0-log-watch.sh and site-health.sh (LAV-258).
#
# Run: bash .github/scripts/tests/test-auth0-log-filter.sh
# Needs bash 3.2+, jq and curl. Makes no calls to Auth0 or PagerDuty. The
# site-health checks only connect to a closed port on 127.0.0.1.

set -uo pipefail

tests_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
scripts_dir="$(cd "$tests_dir/.." && pwd)"
fixture_src="$tests_dir/fixtures/auth0-logs.json"

tmp="$(mktemp -d)" || exit 2
cleanup() {
  rm -f -- "$tmp"/*
  rmdir -- "$tmp" 2>/dev/null
}
trap cleanup EXIT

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

# The long-description case: 2,000 characters, then an email at the very end.
long="$(printf 'x%.0s' $(seq 1 2000)) dave@example.com"
# A JWT-shaped test value, assembled at runtime so no token-like literal sits
# in the repo (secret scanners flag those).
jwt="$(printf '%s.%s.%s' "eyJ""hbGciOiJIUzI1NiJ9" "eyJ""zdWIiOiJqb2huIn0" "c2lnbmF0""dXJl")"
jq --arg long "$long" --arg jwt "$jwt" 'map(
    if .description == "LONG_DESCRIPTION_PLACEHOLDER" then .description = $long else . end
    | if (.description | type) == "string" then .description |= gsub("JWT_PLACEHOLDER"; $jwt) else . end)' \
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
check "quoted email, IPv6 after a colon, bearer JWT and token param all redacted" \
  '.L22.payload.summary == "Auth0 fapi: [redacted-email] from IP:[redacted-ip] sent Authorization: [redacted] [redacted-token] to /cb?access_token=[redacted]&x=1 (2026-11-28T08:00:22.000Z)"'
check "gd_tenant_update -> error mfa-settings-change" '.L09.payload.severity == "error" and .L09.payload.class == "mfa-settings-change"'
check "fp with client_name All Applications -> admin alert" '.L10.payload.class == "admin-dashboard-failure" and .L10.payload.severity == "error"'
check "fs with a dashboard connection -> admin alert" '.L11.payload.class == "admin-dashboard-failure"'
check "f with client_name Auth0 Dashboard -> admin alert" '.L12.payload.class == "admin-dashboard-failure"'
check "fu with client_name manage.auth0.com -> admin alert" '.L13.payload.class == "admin-dashboard-failure"'
check "fp on an ordinary app -> no alert" '.L14 == null'
check "fp on \"Dev Dashboard\" (not the Auth0 Dashboard) -> no alert" '.L23 == null'
check "log without log_id -> still alerts, noid dedup_key, lines say noid" \
  '.["-"].dedup_key == "auth0-noid-2026-11-28T080024000Z-limit_wc" and .["-"].payload.custom_details.log_id == null'
check "f on \"Dashboarding Co\" (not the word dashboard) -> no alert" '.L15 == null'
check "s (successful login) -> no alert" '.L16 == null'
check "mgmt_api_read -> no alert" '.L17 == null'
check "every alert is a trigger with dedup_key auth0-<log_id>" \
  'to_entries | map(select(.value != null and .key != "-")) | length > 0 and all(.value.event_action == "trigger" and .value.dedup_key == ("auth0-" + .key))'
check "source is the Auth0 domain" '[.[] | select(. != null) | .payload.source] | unique == ["example.auth0.com"]'
check "no routing_key in filter output" '[.. | objects | has("routing_key")] | any | not'

echo "== auth0-log-filter.jq: privacy"
check "custom_details has only the allowed fields" \
  '[.[] | select(. != null) | .payload.custom_details | keys] | flatten | unique == ["category","client_name","connection","log_id","type","type_description","user_id"]'
check "no raw-log fields (ip, user_name, details, hostname, user_agent) anywhere" \
  '[.. | objects | keys[]] | map(select(IN("ip","user_name","details","hostname","user_agent"))) | length == 0'
check "user_id only in custom_details, never in the summary" \
  '.L01.payload.custom_details.user_id == "auth0|5f7c8ec7c33c6c004bbafe82" and (.L01.payload.summary | contains("5f7c8ec7") | not)'
check "email inside user_id is redacted" '.L04.payload.custom_details.user_id == "samlp|corp|[redacted-email]"'
check "summary is type, redacted description and date" \
  '.L01.payload.summary == "Auth0 limit_wc: Too many failed login attempts from [redacted-ip] for [redacted-email] (2026-11-28T08:00:01.123Z)"'
check "empty description falls back to the type label" \
  '.L03.payload.summary == "Auth0 limit_sul: User temporarily blocked after the maximum logins per time period from one IP (2026-11-28T08:00:03.000Z)"'
check "compressed IPv6 redacted" '.L02.payload.summary == "Auth0 limit_mu: IP [redacted-ip] was blocked (2026-11-28T08:00:02.000Z)"'
check "IPv4-mapped IPv6 redacted" '.L07.payload.summary | contains("from [redacted-ip] (")'
check "full IPv6, ::1 and MAC redacted; a time is kept" \
  '.L19.payload.summary == "Auth0 pwd_leak: Leaked password from [redacted-ip] and [redacted-ip] at 12:30:45 via MAC [redacted-ip] (not-a-date)"'
check "summary capped at 1024 characters" '(.L18.payload.summary | length) == 1024 and (.L18.payload.summary | endswith("..."))'
check "valid ISO date becomes payload.timestamp" '.L01.payload.timestamp == "2026-11-28T08:00:01.123Z"'
check "invalid date is left out of payload.timestamp" '.L19.payload | has("timestamp") | not'

# No fixture email, IP or local part may appear anywhere in any alert.
leaks=""
for needle in '@' 'alice' 'bob' 'carol' 'dave' 'john' '203.0.113' '198.51.100' '192.0.2' '2001:db8' '2001:0db8' '::1' 'ffff' 'eyJ' 'abc123' 'c2lnbmF0dXJl'; do
  if jq -c '[.[] | select(. != null)]' "$tmp/results.json" | grep -F -q -- "$needle"; then
    leaks="$leaks $needle"
  fi
done
if [ -z "$leaks" ]; then ok "no email or IP text anywhere in the alerts"; else not_ok "alerts leak:$leaks"; fi

echo "== auth0-log-filter.jq: redact()"
# input<TAB>expected
while IFS='	' read -r input expected; do
  got="$(jq -n -r -L "$scripts_dir" --arg s "$input" 'include "auth0-log-filter"; $s | redact')"
  if [ "$got" = "$expected" ]; then ok "redact: $input"; else not_ok "redact: '$input' gave '$got', expected '$expected'"; fi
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
john.doe%40example.com tried	[redacted-email] tried
std::vector	st[redacted-ip]vector
token=sekrit; next	token=[redacted]; next
password: hunter2	password: [redacted]
Wrong email or password.	Wrong email or password.
GET /cb?code=abc&state=x	GET /cb?code=[redacted]&state=x
Basic dXNlcjpwYXNz	Basic [redacted-token]
CASES

if jq -e -n -L "$scripts_dir" 'include "auth0-log-filter"; null | redact == null' >/dev/null; then
  ok "redact: null stays null"
else
  not_ok "redact: null stays null"
fi

if jq -r -L "$scripts_dir" --arg source x 'include "auth0-log-filter"; alert_lines($source)' \
  <<<'{"not":"an array"}' >/dev/null 2>&1; then
  not_ok "non-array input is rejected"
else
  ok "non-array input is rejected"
fi

# ---------------------------------------------------------------------------
echo "== auth0-log-watch.sh: no-network paths"
out="$(env -u AUTH0_DOMAIN -u AUTH0_LOGWATCH_CLIENT_ID -u AUTH0_LOGWATCH_CLIENT_SECRET -u PD_KEY_AUTH0 \
  -u GITHUB_OUTPUT -u GITHUB_STEP_SUMMARY bash "$scripts_dir/auth0-log-watch.sh" 2>&1)"
rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q '^::notice title=Auth0 log watch skipped::Missing secret(s): AUTH0_DOMAIN AUTH0_LOGWATCH_CLIENT_ID AUTH0_LOGWATCH_CLIENT_SECRET PD_KEY_AUTH0\.'; then
  ok "all secrets missing -> notice, exit 0"
else
  not_ok "all secrets missing -> notice, exit 0 (rc=$rc)"
fi

out="$(env -u GITHUB_STEP_SUMMARY AUTH0_DOMAIN=tenant.example.com AUTH0_LOGWATCH_CLIENT_ID=placeholder \
  AUTH0_LOGWATCH_CLIENT_SECRET=placeholder PD_KEY_AUTH0= GITHUB_OUTPUT="$tmp/output.txt" \
  bash "$scripts_dir/auth0-log-watch.sh" 2>&1)"
rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q 'Missing secret(s): PD_KEY_AUTH0\.' && ! grep -q checkpoint_changed "$tmp/output.txt" 2>/dev/null; then
  ok "only PD_KEY_AUTH0 empty -> notice, exit 0, checkpoint untouched"
else
  not_ok "only PD_KEY_AUTH0 empty -> notice, exit 0, checkpoint untouched (rc=$rc)"
fi
if printf '%s' "$out" | grep -q placeholder; then not_ok "secret values never printed"; else ok "secret values never printed"; fi

out="$(env -u GITHUB_OUTPUT -u GITHUB_STEP_SUMMARY AUTH0_DOMAIN='bad domain/with path' \
  AUTH0_LOGWATCH_CLIENT_ID=placeholder AUTH0_LOGWATCH_CLIENT_SECRET=placeholder PD_KEY_AUTH0=placeholder \
  bash "$scripts_dir/auth0-log-watch.sh" 2>&1)"
rc=$?
if [ "$rc" -eq 1 ] && printf '%s' "$out" | grep -q 'AUTH0_DOMAIN must be a bare host name'; then
  ok "malformed AUTH0_DOMAIN -> error before any request, exit 1"
else
  not_ok "malformed AUTH0_DOMAIN -> error before any request, exit 1 (rc=$rc)"
fi

# ---------------------------------------------------------------------------
echo "== site-health.sh: closed port, no routing keys"
out="$(env -u PD_KEY_LAVALABS_SITE -u PD_KEY_DEV_DASHBOARD -u PD_KEY_T2DO -u GITHUB_STEP_SUMMARY \
  SITE_HEALTH_RETRY_DELAY=0 bash "$scripts_dir/site-health.sh" closed=http://127.0.0.1:9 2>&1)"
rc=$?
if [ "$rc" -eq 1 ] && printf '%s' "$out" | grep -q '::error title=Site down::closed (http://127.0.0.1:9) is down: connection failed (curl exit 7)' \
  && printf '%s' "$out" | grep -q '::notice title=PagerDuty alert skipped::closed has no PagerDuty routing key'; then
  ok "down site -> error, skip-alert notice, exit 1"
else
  not_ok "down site -> error, skip-alert notice, exit 1 (rc=$rc)"
fi

out="$(env -u PD_KEY_LAVALABS_SITE -u PD_KEY_DEV_DASHBOARD -u PD_KEY_T2DO -u GITHUB_STEP_SUMMARY \
  SITE_HEALTH_RETRY_DELAY=0 SITE_HEALTH_DRY_RUN=1 bash "$scripts_dir/site-health.sh" lavalabs=http://127.0.0.1:9 2>&1)"
rc=$?
event="$(printf '%s\n' "$out" | sed -n '/^DRY RUN/{n;p;}')"
if [ "$rc" -eq 1 ] && printf '%s' "$event" | jq -e '
    .routing_key == "[redacted]" and .event_action == "trigger" and .dedup_key == "site-down-lavalabs"
    and .payload.severity == "critical" and .payload.source == "http://127.0.0.1:9"
    and .payload.summary == "lavalabs (http://127.0.0.1:9) is down: connection failed (curl exit 7)"' >/dev/null 2>&1; then
  ok "dry run prints the trigger event with the routing key redacted"
else
  not_ok "dry run prints the trigger event with the routing key redacted (rc=$rc)"
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
