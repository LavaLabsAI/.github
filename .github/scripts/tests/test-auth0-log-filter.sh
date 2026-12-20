#!/usr/bin/env bash
# Offline tests for auth0-log-filter.jq (structured-only alerts) and the
# no-network paths of auth0-log-watch.sh and site-health.sh (LAV-258).
#
# Run: bash .github/scripts/tests/test-auth0-log-filter.sh
# Needs bash 3.2+ and jq. Never touches the network: every script run here
# uses the shared curl stub (tests/curl-stub.sh), which refuses every URL
# like a closed port, and the test stops if `curl` does not resolve to it.
# Scripts run under "$BASH", the same bash that runs this test.

set -uo pipefail

tests_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
scripts_dir="$(cd "$tests_dir/.." && pwd)"
fixture="$tests_dir/fixtures/auth0-logs.json"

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

# filter <page.json> <out lines file>: runs alert_lines.
filter() {
  # shellcheck disable=SC2016 # $source is a jq variable, not a shell one
  jq -r -L "$scripts_dir" --arg source acme-tenant.auth0.test \
    'include "auth0-log-filter"; alert_lines($source)' "$1" >"$2"
}
# results <lines file> <results.json>: one {kind, id, alert} per line, in order.
results() {
  jq -R -s 'split("\n") | map(select(length > 0) | capture("\\A(?<kind>\\S+) (?<id>\\S+) (?<alert>.*)\\z")
    | {kind, id, alert: (.alert | fromjson)})' "$1" >"$2"
}
# check <name> <jq expression over results.json; e($n) is the n-th entry's alert>
check() {
  if jq -e "def e(\$n): .[\$n - 1].alert; $2" "$tmp/results.json" >/dev/null 2>&1; then ok "$1"; else not_ok "$1"; fi
}
# schema_problems <results.json>: every alert's schema problems, [] if none.
schema_problems() {
  jq -c -L "$tests_dir" 'include "alert-schema"; [.[] | select(.alert != null) | .alert | alert_problems(false)[]] | unique' "$1"
}
# jqf <filter> [jq args...]: runs a filter with the module loaded, no input.
jqf() {
  local f="$1"
  shift
  jq -n -c -L "$scripts_dir" "$@" "include \"auth0-log-filter\"; $f"
}

L() { printf '900202611280000000%02d' "$1"; } # fixture log ids
HINT='Open Auth0 Dashboard > Monitoring > Logs and search for this log_id'

# ---------------------------------------------------------------------------
echo "== fixture page: classification"
filter "$fixture" "$tmp/lines.txt" || not_ok "filter runs on the fixture page"
results "$tmp/lines.txt" "$tmp/results.json"
check "one line per log (26), in input order" 'length == 26'
check "ok lines carry the numeric log_id; L21 and the log without log_id are noid" \
  "[.[] | .kind] == ([range(19)] | map(\"ok\")) + [\"noid\", \"noid\"] + ([range(5)] | map(\"ok\")) and .[0].id == \"$(L 1)\""
check "limit_wc, limit_mu, limit_sul -> critical brute-force" '[e(1), e(2), e(3)] | all(.payload.severity == "critical" and .payload.class == "brute-force")'
check "pwd_leak, signup_pwd_leak, reset_pwd_leak -> error breached-password" '[e(4), e(5), e(6)] | all(.payload.severity == "error" and .payload.class == "breached-password")'
check "fapi -> error management-api-failure" 'e(7).payload.class == "management-api-failure"'
check "sapi with status 200 -> no alert" 'e(8) == null'
check "gd_tenant_update -> error mfa-settings-change" 'e(9).payload.class == "mfa-settings-change"'
check "f/fp/fu/fs on the Auth0 Dashboard -> admin alerts" '[e(10), e(11), e(12), e(13)] | all(.payload.class == "admin-dashboard-failure")'
check "fp on an ordinary app and on \"Dev Dashboard\" -> no alert" 'e(14) == null and e(15) == null'
check "s and mgmt_api_read -> no alert" 'e(16) == null and e(17) == null'
check "sapi with status \"500\" -> alert" 'e(18).payload.class == "management-api-failure"'

echo "== fixture page: exact structured values"
check "limit_wc: custom_details is exactly the validated fields" \
  "e(1).payload.custom_details == {log_id: \"$(L 1)\", type: \"limit_wc\",
     type_description: \"IP blocked after reaching the maximum failed logins into one account\",
     category: \"brute-force\", outcome: \"blocked\", date: \"2026-11-28T08:00:01.123Z\",
     user_id: \"auth0|5f7c8ec7c33c6c004bbafe82\", client_id: \"AbCdEfGhIjKlMnOpQrStUvWxYz012345\",
     connection_id: \"con_AbCdEfGhIjKlMnOp\", is_dashboard: false, ip_class: \"ipv4-public\", lookup: \"$HINT\"}"
check "limit_wc: summary, timestamp, dedup_key, source" \
  "e(1) | .payload.summary == \"Auth0 limit_wc: IP blocked after reaching the maximum failed logins into one account (2026-11-28T08:00:01.123Z)\"
     and .payload.timestamp == \"2026-11-28T08:00:01.123Z\" and .dedup_key == \"auth0-$(L 1)\" and .payload.source == \"acme-tenant.auth0.test\""
check "absent optional fields are null (user_id, client_id, connection_id)" \
  'e(2).payload.custom_details | .user_id == null and .client_id == null and .connection_id == null and .ip_class == "ipv6-public"'
check "ip_class: private, loopback, link-local (v4), link-local (v6), other" \
  '[e(3), e(4), e(5), e(6), e(7)] | map(.payload.custom_details.ip_class) == ["ipv4-private", "ipv4-loopback", "ipv4-link-local", "ipv6-link-local", "ipv4-other"]'
check "user_id: enterprise -> samlp|[withheld]; google id kept; decimal-IP google id withheld" \
  '[e(4), e(5), e(6)] | map(.payload.custom_details.user_id) == ["samlp|[withheld]", "google-oauth2|109876543210987654321", "google-oauth2|[withheld]"]'
check "fapi: method PATCH and status 403 from the enum/int, management key set" \
  'e(7).payload.custom_details | .method == "PATCH" and .status == 403 and (keys | index("method") != null)'
check "auth events have no method/status keys" 'e(1).payload.custom_details | has("method") or has("status") | not'
check "is_dashboard true for the Dashboard events, false otherwise" \
  '[e(10), e(11), e(12), e(13)] | all(.payload.custom_details.is_dashboard == true)'
check "sapi: DELETE and \"500\" -> DELETE, 500 (number)" 'e(18).payload.custom_details | .method == "DELETE" and .status == 500'
check "invalid date -> [withheld], summary says unknown date, no timestamp" \
  'e(19) | .payload.custom_details.date == "[withheld]" and (.payload.summary | endswith("(unknown date)")) and (.payload | has("timestamp") | not)'
check "missing log_id -> log_id [withheld], noid dedup_key from type and date" \
  'e(20) | .payload.custom_details.log_id == "[withheld]" and .dedup_key == "auth0-noid-limit_wc-20261128080020000"'
check "non-numeric log_id (L21) -> [withheld], noid dedup_key" \
  'e(21) | .payload.custom_details.log_id == "[withheld]" and .dedup_key == "auth0-noid-limit_wc-20261128080021000"'
check "fapi: TRACE and \"700\" -> method and status [withheld]" 'e(22).payload.custom_details | .method == "[withheld]" and .status == "[withheld]"'
check "invalid user_id (number), client_id, connection_id, ip -> [withheld]" \
  'e(23).payload.custom_details | [.user_id, .client_id, .connection_id, .ip_class] == ["[withheld]", "[withheld]", "[withheld]", "[withheld]"]'
check "github|1234567 (could be an IPv4 integer) -> github|[withheld]; ::ffff: IPv4 -> ipv4-private" \
  'e(24).payload.custom_details | .user_id == "github|[withheld]" and .ip_class == "ipv4-private"'
check "fapi with no details -> method and status null" 'e(25).payload.custom_details | .method == null and .status == null'
check "impossible calendar date (Feb 30) -> [withheld]" 'e(26).payload.custom_details.date == "[withheld]"'

echo "== schema: key sets and value types (independent checker)"
problems="$(schema_problems "$tmp/results.json")"
if [ "$problems" = "[]" ]; then ok "every fixture alert matches the schema"; else not_ok "schema problems: $problems"; fi
check "no dropped field name appears as a key anywhere" \
  '[.. | objects | keys[]] | map(select(IN("description", "client_name", "connection", "user_name", "hostname", "user_agent", "details", "ip"))) | length == 0'
leaked="$(jq -n -c --rawfile out "$tmp/lines.txt" '[ "alice", "bob", "example", "Lava Labs", "Username-Password",
  "Mozilla", "tenant.us", "/api/v2", "All Applications", "Dev Dashboard", "manage.auth0", "203.0.113", "2606:4700", "8.8.8.8", "10.1.2.3",
  "@", "Too many", "3221225985" ] | map(select(. as $n | $out | contains($n)))')"
if [ "$leaked" = "[]" ]; then ok "no fixture free text, name or IP anywhere in the output"; else not_ok "fixture text leaked: $leaked"; fi

# ---------------------------------------------------------------------------
echo "== plant: hostile values in every field and nested location"
"$BASH" "$tests_dir/plant-corpus.sh" >"$tmp/corpus.json" || not_ok "corpus builds"
# For each hostile value H: (k0) H in every top-level, unknown, nested and
# array location, including the validated fields; (k1) H as HTTP method and
# status; (k2) a Dashboard failure with H in connection and user_id; (k3) H as
# log_id; (k4) H wrapped in objects/arrays where strings are expected; (k5) H
# as the event type; plus H as a bare page element.
jq -c '. as $hs | [range(0; $hs | length) as $i | $hs[$i] as $h
  | ("9002026112810" + ((1000000 + $i * 10) | tostring)) as $p
  | {log_id: ($p + "0"), type: "limit_wc", date: $h, description: $h, client_name: $h, connection: $h,
     user_agent: $h, user_name: $h, hostname: $h, extra_unknown_key: $h, user_id: $h, client_id: $h,
     connection_id: $h, ip: $h, details: {request: {body: {password: $h}, headers: [$h]}, response: {body: $h}},
     nested: {a: {b: [$h, {c: $h}]}}, ($h): $h},
    {log_id: ($p + "1"), type: "fapi", date: "2026-11-28T08:00:00.000Z", description: $h,
     details: {request: {method: $h}, response: {statusCode: $h}}},
    {log_id: ($p + "2"), type: "f", date: "2026-11-28T08:00:00.000Z", client_name: "All Applications",
     connection: $h, description: $h, user_id: $h},
    {log_id: $h, type: "limit_wc", date: "2026-11-28T08:00:00.000Z", description: $h},
    {log_id: ($p + "4"), type: "limit_wc", date: [$h], user_id: {id: $h}, client_id: [$h],
     connection_id: {x: $h}, ip: {v: $h}, details: $h},
    {log_id: ($p + "5"), type: $h, description: $h},
    $h
  ]' "$tmp/corpus.json" >"$tmp/plant-page.json"
filter "$tmp/plant-page.json" "$tmp/plant-lines.txt" || not_ok "filter runs on the plant page"
results "$tmp/plant-lines.txt" "$tmp/plant-results.json"
n_hostile="$(jq 'length' "$tmp/corpus.json")"
if jq -e --argjson n "$n_hostile" '([.[] | select(.alert != null)] | length) == 5 * $n and length == 7 * $n' "$tmp/plant-results.json" >/dev/null; then
  ok "plant page: 7 lines and 5 alerts per hostile value ($n_hostile values)"
else
  not_ok "plant page: unexpected line or alert count"
fi
problems="$(schema_problems "$tmp/plant-results.json")"
if [ "$problems" = "[]" ]; then ok "every plant alert matches the schema"; else not_ok "plant schema problems: $problems"; fi
leaked="$(jq -n -c --rawfile out "$tmp/plant-lines.txt" --slurpfile corpus "$tmp/corpus.json" \
  '($corpus[0] + ["PLNT", "plnt", "SYNTHETIC", "TAIL", "example", "@", "eyJh", "ewog", "eyB9", "%40", "%25",
    "3221225985", "203.0.113", "2001:db8", "Alice", "neil", "token/", "password.", "Bearer", "con_PLNT"])
   | map(select(. as $n | $n != "" and ($out | contains($n))))')"
if [ "$leaked" = "[]" ]; then ok "no planted value or marker appears anywhere in the output"; else not_ok "planted values leaked: $leaked"; fi
if jq -e '[.[] | .alert | .. | strings] | all(test("\\A[ -~]*\\z"))' "$tmp/plant-results.json" >/dev/null; then
  ok "every output string is printable ASCII (no CR, LF, U+2028, NEL, fullwidth)"
else
  not_ok "non-printable or non-ASCII output string"
fi
if jq -e '[.[] | select(.kind == "noid")] | length > 0 and all(.id == "-")' "$tmp/plant-results.json" >/dev/null; then
  ok "hostile log_id never becomes a checkpoint id (noid lines only)"
else
  not_ok "hostile log_id reached the checkpoint column"
fi

# ---------------------------------------------------------------------------
echo "== validators (valid, invalid, boundary, trailing LF, non-string, fullwidth)"
fw7="$(printf '\357\274\227')" # U+FF17 fullwidth digit 7
# filter<TAB>expected compact JSON
while IFS='	' read -r expr expected; do
  got="$(jqf "$expr" --arg fw7 "$fw7")"
  if [ "$got" = "$expected" ]; then ok "$expr -> $expected"; else not_ok "$expr gave $got, expected $expected"; fi
done <<'CASES'
"limit_wc" | v_type	"limit_wc"
"LIMIT_WC" | v_type	null
"limit_wc\n" | v_type	null
"s" | v_type	null
5 | v_type	null
"90020261128000000001" | v_log_id	"90020261128000000001"
("9" * 64) | v_log_id	"9999999999999999999999999999999999999999999999999999999999999999"
("9" * 19) | v_log_id	"[withheld]"
("9" * 65) | v_log_id	"[withheld]"
"90020261128000000001\n" | v_log_id	"[withheld]"
"9002026112800000000a" | v_log_id	"[withheld]"
("9002026112800000000" + $fw7) | v_log_id	"[withheld]"
90020261128000000001 | v_log_id	"[withheld]"
null | v_log_id	"[withheld]"
"2026-11-28T08:00:01.123Z" | v_date	"2026-11-28T08:00:01.123Z"
"2026-11-28T08:00:01Z" | v_date	"2026-11-28T08:00:01Z"
"2024-02-29T23:59:59Z" | v_date	"2024-02-29T23:59:59Z"
"2026-02-29T00:00:00Z" | v_date	"[withheld]"
"2026-04-31T00:00:00Z" | v_date	"[withheld]"
"2026-13-01T00:00:00Z" | v_date	"[withheld]"
"2026-11-28T24:00:00Z" | v_date	"[withheld]"
"2026-11-28T08:60:00Z" | v_date	"[withheld]"
"1999-12-31T23:59:59Z" | v_date	"[withheld]"
"2026-11-28T08:00:01.1234Z" | v_date	"[withheld]"
"2026-11-28T08:00:01+01:00" | v_date	"[withheld]"
"2026-11-28T08:00:01Z\n" | v_date	"[withheld]"
1764316801 | v_date	"[withheld]"
"auth0|5f7c8ec7c33c6c004bbafe82" | v_user_id	"auth0|5f7c8ec7c33c6c004bbafe82"
"email|5f7c8ec7c33c6c004bbafe82" | v_user_id	"email|5f7c8ec7c33c6c004bbafe82"
"auth0|5F7C8EC7C33C6C004BBAFE82" | v_user_id	"auth0|[withheld]"
"auth0|5f7c8ec7c33c6c004bbafe82\n" | v_user_id	"auth0|[withheld]"
"auth0|5f7c8ec7c33c6c004bbafe82\r" | v_user_id	"auth0|[withheld]"
"auth0|5f7c8ec7c33c6c004bbafe82\t" | v_user_id	"auth0|[withheld]"
("auth0|5f7c8ec7c33c6c004bbafe8" + $fw7) | v_user_id	"auth0|[withheld]"
"auth0|5f7c8ec7c33c6c004bbafe82|x" | v_user_id	"auth0|[withheld]"
"google-oauth2|109876543210987654321" | v_user_id	"google-oauth2|109876543210987654321"
"google-oauth2|3221225985" | v_user_id	"google-oauth2|[withheld]"
"google-oauth2|4294967295" | v_user_id	"google-oauth2|[withheld]"
"google-oauth2|4294967296" | v_user_id	"google-oauth2|4294967296"
"google-oauth2|0000003221225985" | v_user_id	"google-oauth2|[withheld]"
"github|1234567" | v_user_id	"github|[withheld]"
"twitter|1234567890123456789" | v_user_id	"twitter|1234567890123456789"
"facebook|10000000000000001" | v_user_id	"facebook|10000000000000001"
("google-oauth2|" + ("1" * 33)) | v_user_id	"google-oauth2|[withheld]"
"samlp|corp|bob@example.org" | v_user_id	"samlp|[withheld]"
"waad|tenant|abc" | v_user_id	"waad|[withheld]"
"okta|conn|00u1" | v_user_id	"okta|[withheld]"
"evilcorp|123" | v_user_id	"[withheld]"
"Auth0|5f7c8ec7c33c6c004bbafe82" | v_user_id	"[withheld]"
"no-pipe" | v_user_id	"[withheld]"
12345 | v_user_id	"[withheld]"
{"id":"auth0|x"} | v_user_id	"[withheld]"
null | v_user_id	null
"AbCdEfGhIjKlMnOpQrStUvWxYz012345" | v_client_id	"AbCdEfGhIjKlMnOpQrStUvWxYz012345"
"AbCdEfGhIjKlMnOpQrStUvWxYz01234" | v_client_id	"[withheld]"
"AbCdEfGhIjKlMnOpQrStUvWxYz0123456" | v_client_id	"[withheld]"
"AbCdEfGhIjKlMnOpQrStUvWxYz01234-" | v_client_id	"[withheld]"
"AbCdEfGhIjKlMnOpQrStUvWxYz012345\n" | v_client_id	"[withheld]"
("AbCdEfGhIjKlMnOpQrStUvWxYz01234" + $fw7) | v_client_id	"[withheld]"
12345 | v_client_id	"[withheld]"
null | v_client_id	null
"con_AbCdEfGhIjKlMnOp" | v_connection_id	"con_AbCdEfGhIjKlMnOp"
"con_AbCdEfGhIjKlMnO" | v_connection_id	"[withheld]"
"con_AbCdEfGhIjKlMnOpQ" | v_connection_id	"[withheld]"
"CON_AbCdEfGhIjKlMnOp" | v_connection_id	"[withheld]"
"con_AbCdEfGhIjKlMnOp\n" | v_connection_id	"[withheld]"
["con_AbCdEfGhIjKlMnOp"] | v_connection_id	"[withheld]"
null | v_connection_id	null
"get" | v_method	"GET"
"PATCH" | v_method	"PATCH"
"Delete" | v_method	"DELETE"
"TRACE" | v_method	"[withheld]"
"GET\n" | v_method	"[withheld]"
1 | v_method	"[withheld]"
null | v_method	null
200 | v_status	200
"404" | v_status	404
100 | v_status	100
599 | v_status	599
99 | v_status	"[withheld]"
600 | v_status	"[withheld]"
404.5 | v_status	"[withheld]"
"4o4" | v_status	"[withheld]"
"404\n" | v_status	"[withheld]"
true | v_status	"[withheld]"
null | v_status	null
"8.8.8.8" | v_ip_class	"ipv4-public"
"10.0.0.1" | v_ip_class	"ipv4-private"
"172.16.0.1" | v_ip_class	"ipv4-private"
"172.32.0.1" | v_ip_class	"ipv4-public"
"192.168.1.1" | v_ip_class	"ipv4-private"
"100.64.0.1" | v_ip_class	"ipv4-private"
"127.0.0.1" | v_ip_class	"ipv4-loopback"
"169.254.1.1" | v_ip_class	"ipv4-link-local"
"192.0.2.1" | v_ip_class	"ipv4-other"
"224.0.0.1" | v_ip_class	"ipv4-other"
"0.0.0.0" | v_ip_class	"ipv4-other"
"256.1.1.1" | v_ip_class	"[withheld]"
"01.2.3.4" | v_ip_class	"[withheld]"
"8.8.8.8\n" | v_ip_class	"[withheld]"
"2606:4700::1111" | v_ip_class	"ipv6-public"
"::1" | v_ip_class	"ipv6-loopback"
"fe80::1" | v_ip_class	"ipv6-link-local"
"fd00::1" | v_ip_class	"ipv6-private"
"ff02::1" | v_ip_class	"ipv6-other"
"2001:db8::1" | v_ip_class	"ipv6-other"
"::" | v_ip_class	"ipv6-other"
"1:2:3:4:5:6:7:8" | v_ip_class	"ipv6-other"
"2001:4860:4860:0:0:0:0:8888" | v_ip_class	"ipv6-public"
"::ffff:192.168.1.1" | v_ip_class	"ipv4-private"
"1:2:3:4:5:6:7:8:9" | v_ip_class	"[withheld]"
"1::2::3" | v_ip_class	"[withheld]"
"12345::1" | v_ip_class	"[withheld]"
"fe80::1%eth0" | v_ip_class	"[withheld]"
"not-an-ip" | v_ip_class	"[withheld]"
{"v":"8.8.8.8"} | v_ip_class	"[withheld]"
null | v_ip_class	null
{"client_name":"All Applications"} | is_dashboard	true
{"client_name":" auth0 dashboard "} | is_dashboard	true
{"connection":"https://manage.auth0.com/"} | is_dashboard	true
{"client_name":"Dev Dashboard"} | is_dashboard	false
{"client_name":12345} | is_dashboard	false
{} | is_dashboard	false
"tenant.us.auth0.com" | v_source	"tenant.us.auth0.com"
"bad domain/with path" | v_source	"auth0"
("x" * 5000) | raw_cap | length	256
{"a":1} | raw_cap	{"non_scalar":true}
CASES

if jq -r -L "$scripts_dir" --arg source x 'include "auth0-log-filter"; alert_lines($source)' \
  <<<'{"not":"an array"}' >/dev/null 2>&1; then
  not_ok "non-array input is rejected"
else
  ok "non-array input is rejected"
fi

# ---------------------------------------------------------------------------
echo "== timing: huge entries are capped before any regex work"
# run_limited <seconds> <cmd...>: runs cmd in the background and kills it
# after <seconds>. Returns the command's status (143 if it was killed).
run_limited() {
  local limit="$1" pid dog rc
  shift
  "$@" &
  pid=$!
  (sleep "$limit" && kill -TERM "$pid" 2>/dev/null) &
  dog=$!
  wait "$pid"
  rc=$?
  kill "$dog" 2>/dev/null
  return "$rc"
}
huge_page() { # <file> <repeated string> <count>
  jq -n -c --arg s "$2" --argjson n "$3" \
    '($s * $n) as $big | [{log_id: "90020261128000000099", type: "limit_wc", date: $big, description: $big,
       client_name: $big, connection: $big, user_id: $big, client_id: $big, connection_id: $big, ip: $big}]' >"$1"
}
huge_page "$tmp/pct64k.json" '%2540' 13108  # 64 KiB per field
huge_page "$tmp/pct1m.json" '%2540' 209716  # 1 MiB per field
huge_page "$tmp/plain1m.json" 'x' 1048576   # 1 MiB per field
for c in pct64k pct1m plain1m; do
  t0="$(jq -n now)"
  # shellcheck disable=SC2016 # $source is a jq variable, not a shell one
  run_limited 20 jq -r -L "$scripts_dir" --arg source x 'include "auth0-log-filter"; alert_lines($source)' \
    "$tmp/$c.json" >"$tmp/$c.out" 2>/dev/null
  rc=$?
  secs="$(jq -n --argjson a "$t0" --argjson b "$(jq -n now)" '($b - $a) * 100 | round / 100')"
  if [ "$rc" -eq 0 ] && jq -n -e --argjson s "$secs" '$s < 5' >/dev/null \
    && cut -d' ' -f3- "$tmp/$c.out" | jq -e '.payload.custom_details | [.date, .user_id, .client_id, .connection_id, .ip_class] == ["[withheld]", "[withheld]", "[withheld]", "[withheld]", "[withheld]"]' >/dev/null; then
    ok "$c entry: filtered in ${secs}s (< 5s), every field withheld"
  else
    not_ok "$c entry: rc=$rc after ${secs}s (limit 20s, must be < 5s with every field withheld)"
  fi
done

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
run_script "$tmp/s1" -u AUTH0_DOMAIN -u AUTH0_LOGWATCH_CLIENT_ID -u AUTH0_LOGWATCH_CLIENT_SECRET -u GRAFANA_IRM_AUTH0_URL \
  -u GITHUB_OUTPUT "$BASH" "$scripts_dir/auth0-log-watch.sh"
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q '^::notice title=Auth0 log watch skipped::Missing secret(s): AUTH0_DOMAIN AUTH0_LOGWATCH_CLIENT_ID AUTH0_LOGWATCH_CLIENT_SECRET GRAFANA_IRM_AUTH0_URL\.'; then
  ok "all secrets missing -> notice, exit 0"
else
  not_ok "all secrets missing -> notice, exit 0 (rc=$rc)"
fi
if requests_are "$tmp/s1" ""; then ok "all secrets missing -> no curl call"; else not_ok "all secrets missing -> no curl call"; fi

run_script "$tmp/s2" AUTH0_DOMAIN=tenant.example.com AUTH0_LOGWATCH_CLIENT_ID=placeholder \
  AUTH0_LOGWATCH_CLIENT_SECRET=placeholder GRAFANA_IRM_AUTH0_URL= GITHUB_OUTPUT="$tmp/output.txt" \
  "$BASH" "$scripts_dir/auth0-log-watch.sh"
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q 'Missing secret(s): GRAFANA_IRM_AUTH0_URL\.' && ! grep -q checkpoint_changed "$tmp/output.txt" 2>/dev/null; then
  ok "only GRAFANA_IRM_AUTH0_URL empty -> notice, exit 0, checkpoint untouched"
else
  not_ok "only GRAFANA_IRM_AUTH0_URL empty -> notice, exit 0, checkpoint untouched (rc=$rc)"
fi
if printf '%s' "$out" | grep -q placeholder; then not_ok "secret values never printed"; else ok "secret values never printed"; fi
if requests_are "$tmp/s2" ""; then ok "GRAFANA_IRM_AUTH0_URL empty -> no curl call"; else not_ok "GRAFANA_IRM_AUTH0_URL empty -> no curl call"; fi

run_script "$tmp/s3" -u GITHUB_OUTPUT AUTH0_DOMAIN='bad domain/with path' \
  AUTH0_LOGWATCH_CLIENT_ID=placeholder AUTH0_LOGWATCH_CLIENT_SECRET=placeholder GRAFANA_IRM_AUTH0_URL=placeholder \
  "$BASH" "$scripts_dir/auth0-log-watch.sh"
if [ "$rc" -eq 1 ] && printf '%s' "$out" | grep -q 'AUTH0_DOMAIN must be a bare host name'; then
  ok "malformed AUTH0_DOMAIN -> error, exit 1"
else
  not_ok "malformed AUTH0_DOMAIN -> error, exit 1 (rc=$rc)"
fi
if requests_are "$tmp/s3" ""; then ok "malformed AUTH0_DOMAIN -> no curl call"; else not_ok "malformed AUTH0_DOMAIN -> no curl call"; fi

# ---------------------------------------------------------------------------
echo "== site-health.sh: refused connection (stub), no webhook URL"
run_script "$tmp/s4" -u GRAFANA_IRM_SITE_HEALTH_URL \
  SITE_HEALTH_RETRY_DELAY=0 "$BASH" "$scripts_dir/site-health.sh" closed=http://127.0.0.1:9
if [ "$rc" -eq 1 ] && printf '%s' "$out" | grep -q '::error title=Site down::closed (http://127.0.0.1:9) is down: connection failed (curl exit 7)' \
  && printf '%s' "$out" | grep -q '::notice title=Grafana IRM alerts skipped::GRAFANA_IRM_SITE_HEALTH_URL is empty or unset'; then
  ok "down site -> error, skip-alert notice, exit 1"
else
  not_ok "down site -> error, skip-alert notice, exit 1 (rc=$rc)"
fi
if requests_are "$tmp/s4" "http://127.0.0.1:9 http://127.0.0.1:9 "; then
  ok "site check went to the stub only: first try + one retry, nothing else"
else
  not_ok "site check went to the stub only: first try + one retry, nothing else"
fi

run_script "$tmp/s5" -u GRAFANA_IRM_SITE_HEALTH_URL \
  SITE_HEALTH_RETRY_DELAY=0 SITE_HEALTH_DRY_RUN=1 "$BASH" "$scripts_dir/site-health.sh" lavalabs=http://127.0.0.1:9
event="$(printf '%s\n' "$out" | sed -n '/^DRY RUN/{n;p;}')"
if [ "$rc" -eq 1 ] && printf '%s' "$event" | jq -e '
    .routing_key == "grafana-irm" and .event_action == "trigger" and .dedup_key == "site-down-lavalabs"
    and .payload.severity == "critical" and .payload.source == "http://127.0.0.1:9"
    and .payload.summary == "lavalabs (http://127.0.0.1:9) is down: connection failed (curl exit 7)"' >/dev/null 2>&1; then
  ok "dry run prints the trigger event with the placeholder routing key"
else
  not_ok "dry run prints the trigger event with the placeholder routing key (rc=$rc)"
fi
if requests_are "$tmp/s5" "http://127.0.0.1:9 http://127.0.0.1:9 "; then
  ok "dry run sent nothing to Grafana IRM (stub saw only the site checks)"
else
  not_ok "dry run sent nothing to Grafana IRM (stub saw only the site checks)"
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
