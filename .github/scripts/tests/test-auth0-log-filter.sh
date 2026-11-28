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

# The long-description case: 2,800 characters of words, then an email at the
# very end (beyond the 2,048-character raw cap).
long="$(printf 'blocked login %.0s' $(seq 1 200)) dave@example.com"
# A JWT-shaped test value, assembled at runtime so no token-like literal sits
# in the repo (secret scanners flag those).
jwt="$(printf '%s.%s.%s' "eyJ""hbGciOiJIUzI1NiJ9" "eyJ""zdWIiOiJqb2huIn0" "c2lnbmF0""dXJl")"
# Base64 / base64url test values, built at runtime from synthetic inputs.
b64() { printf '%s' "$1" | base64 | tr -d '\n'; }
b64url() { printf '%s' "$1" | base64 | tr '+/' '-_' | tr -d '=\n'; }
b64_email="$(b64 'alice@example.com')"
b64_ip="$(b64 '203.0.113.5')"
b64_ip_short="$(b64 '192.0.2.1')"
b64_password="$(b64 'SYNTHETIC-PASSWORD')"
b64url_plain="$(b64url 'abcdef')"
# A JWT whose header has whitespace, so it starts with "ewog", not "eyJ".
jwt_ws="$(b64url '{
 "alg":"none"}').$(b64url '{"sub":"x"}').sig"
# An unsigned JWT with short segments: header "{ }", payload "{}", no signature.
jwt_min="$(b64url '{ }').$(b64url '{}')."
jq --arg long "$long" --arg jwt "$jwt" --arg bs "$bs" --arg b64ip "$b64_ip" --arg b64email "$b64_email" \
  --arg jwtmin "$jwt_min" 'map(
    if .description == "LONG_DESCRIPTION_PLACEHOLDER" then .description = $long else . end
    | if (.description | type) == "string" then
        .description |= (gsub("JWT_PLACEHOLDER"; $jwt) | gsub("BACKSLASH"; $bs) | gsub("B64IP_PLACEHOLDER"; $b64ip))
      else . end
    | if (.client_name | type) == "string" then .client_name |= gsub("B64EMAIL_PLACEHOLDER"; $b64email) else . end
    | if (.connection | type) == "string" then
        .connection |= (gsub("JWTMIN_PLACEHOLDER"; $jwtmin) | gsub("LINESEP"; [8232] | implode))
      else . end
    | if (.user_id | type) == "string" then
        .user_id |= (gsub("BACKSLASH"; $bs) | gsub("FULLWIDTH_AT"; [65312] | implode))
      else . end)' \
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
  '.L19.payload.custom_details.description == "Leak seen from [redacted-ip] and [redacted-ip] at 12:30:45 via MAC [redacted-ip]"'
check "description: empty -> null" '.L03.payload.custom_details.description == null'
check "description: capped at 500 characters" '(.L18.payload.custom_details.description | length) == 500 and (.L18.payload.custom_details.description | endswith("..."))'
check "description: quoted credential values -> redacted to end of field (P1, R4)" '.L25.payload.custom_details.description == "Rejected password: [redacted]"'
check "description: token: across CRLF redacted to end of field (R4 b)" '.L33.payload.custom_details.description == "Login token: [redacted]"'
check "client_name: session: across LF redacted to end of field (R4 b)" '.L33.payload.custom_details.client_name == "Web session: [redacted]"'
check "connection: password: across U+2028 redacted to end of field (R4 b)" '.L33.payload.custom_details.connection == "Conn password: [redacted]"'
check "multi-segment enterprise user_id -> samlp|[withheld] (R4 a)" '.L33.payload.custom_details.user_id == "samlp|[withheld]"'
check "description: Authorization value redacted to end of line" \
  '.L22.payload.custom_details.description == "[redacted-email] from IP:[redacted-ip] sent Authorization: [redacted]"'
check "description: unquoted credential with spaces redacted to end of line (R3 P1)" \
  '.L28.payload.custom_details.description == "Rejected password: [redacted]"'
check "description: unquoted credential with comma redacted to end of line (R3 P1)" \
  '.L29.payload.custom_details.description == "Login with password=[redacted]"'
check "description: Base64 of an IP -> withheld (R3 P1)" '.L30.payload.custom_details.description == "[withheld]"'
check "client_name: Base64 of an email -> withheld (R3 P1)" '.L30.payload.custom_details.client_name == "[withheld]"'
check "connection: non-eyJ unsigned JWT -> withheld (R3 P1)" '.L30.payload.custom_details.connection == "[withheld]"'
check "user_id: fullwidth @ (U+FF20) in an enterprise ID -> samlp|[withheld] (R3 P1, R4)" '.L31.payload.custom_details.user_id == "samlp|[withheld]"'
check "user_id object, numeric client_name, array connection -> all withheld (R3 P1)" \
  '.L32.payload.custom_details | .user_id == "[withheld]" and .client_name == "[withheld]" and .connection == "[withheld]"'
check "ordinary client_name kept" '.L10.payload.custom_details.client_name == "All Applications"'
check "every forwarded custom_details string is printable ASCII" \
  '[.[] | select(. != null) | .payload.custom_details[] | strings] | all(test("^[ -~]*$"))'
check "description: escaped/encoded emails and IPs decoded then redacted (P1)" \
  '.L26.payload.custom_details.description == "[redacted-email] from [redacted-ip] and [redacted-email] and [redacted-email] via [redacted-ip]"'
check "description: provider|id user IDs redacted; text after oauth2 (contains auth) redacted (P2, R5)" \
  '.L27.payload.custom_details.description == "Blocked [redacted-user-id] [redacted]"'
check "user_id kept in custom_details" '.L01.payload.custom_details.user_id == "auth0|5f7c8ec7c33c6c004bbafe82"'
check "enterprise user_id with an email -> samlp|[withheld] (R4)" '.L04.payload.custom_details.user_id == "samlp|[withheld]"'
check "enterprise user_id with an escaped email -> samlp|[withheld] (R4)" '.L26.payload.custom_details.user_id == "samlp|[withheld]"'
check "user_id key present on every alert (R4 a)" '[.[] | select(. != null) | .payload.custom_details | has("user_id")] | all'

# No fixture email, IP, credential, encoded form or user ID from a description
# may appear anywhere in any alert.
leaks=""
for needle in '@' 'alice' 'bob' 'carol' 'dave' 'john' 'sample' '203.0.113' '198.51.100' '192.0.2' \
  '2001:db8' '2001:0db8' '::1' 'ffff' 'eyJ' 'abc123' 'c2lnbmF0dXJl' 'SYNTHETIC' '%40' '%3A' '%2E' \
  'u0040' '109876543210' '5f7c8ec7c33c6c004bbafe99' 'google-oauth2' 'FIRST' 'SECOND' 'TAIL' \
  "$b64_email" "$b64_ip" 'ewog' 'eyB9' 'nested'; do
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
token=sekrit; next	token=[redacted]
password: hunter2	password: [redacted]
password: SYNTHETIC FIRST SECOND	password: [redacted]
password: SYNTHETIC,TAIL	password: [redacted]
password=SYNTHETIC FIRST;TAIL	password=[redacted]
"password":"SYNTHETIC FIRST SECOND"	"password":[redacted]
'password' = 'SYNTHETIC FIRST'	'password' = [redacted]
secret: SYNTHETIC TAIL	secret: [redacted]
client_secret=SYNTHETIC,TAIL	client_secret=[redacted]
api_key: SYNTHETIC TAIL	api_key: [redacted]
token=SYNTHETIC;TAIL	token=[redacted]
Authorization: SYNTHETIC TAIL	Authorization: [redacted]
password: "SYNTHETIC FIRST" kept	password: [redacted]
Wrong email or password.	Wrong email or password.
GET /cb?code=abc&state=x	GET /cb?code=[redacted]
Basic dXNlcjpwYXNz	Basic [redacted]
password: "SYNTHETIC FIRST SECOND"	password: [redacted]
{"client_secret":"SYNTHETIC,TAIL"}	{"client_secret":[redacted]
secret: "SYNTH\"ETIC TAIL;MORE" next	secret: [redacted]
token='SYNTHETIC;TAIL' next	token=[redacted]
password: "SYNTHETIC OPEN TAIL	password: [redacted]
Bearer SYNTHETIC SYNTHETIC-TAIL	Bearer [redacted]
Cookie: sid=SYNTHETIC; other=SYNTHETIC-TAIL	Cookie: [redacted]
set-cookie: SYNTHETIC	set-cookie: [redacted]
otp 123456 then SYNTHETIC-TAIL	otp [redacted]
session=SYNTHETIC tail	session=[redacted]
Leaked password from 203.0.113.5	Leaked password [redacted]
Wrong code entered	Wrong code [redacted]
Login with a leaked password	Login with a leaked password
"sample\"local"@example.com tried	[redacted-email] tried
john.doe%40example.com tried	[redacted-email] tried
user%2540example.com tried	[redacted-email] tried
user&#64;example.com tried	[redacted-email] tried
user&#x40;example.com tried	[redacted-email] tried
user&commat;example.com tried	[redacted-email] tried
from 2001%3Adb8%3A%3A1 now	from [redacted-ip] now
from 192%2E0%2E2%2E1 now	from [redacted-ip] now
user auth0|5f7c8ec7c33c6c004bbafe82 blocked	user [redacted-user-id] [redacted]
google-oauth2|109876543210 failed	[redacted-user-id] [redacted]
samlp|corp|bob@example.org failed	[redacted-user-id] failed
CASES

# Backslash escapes, built at runtime: input|expected pairs.
for pair in \
  "user${bs}u0040example.com tried|[redacted-email] tried" \
  "user${bs}x40example.com tried|[redacted-email] tried" \
  "ip 192${bs}u002e0${bs}u002e2${bs}u002e1 x|ip [redacted-ip] x" \
  "2001${bs}u003adb8${bs}u003a${bs}u003a1|[redacted-ip]" \
  "auth0${bs}u007c5f7c8ec7c33c6c004bbafe82 x|[redacted-user-id] [redacted]"; do
  input="${pair%%|*}"
  expected="${pair#*|}"
  # shellcheck disable=SC2016 # $s is a jq variable, not a shell one
  got="$(jqf '$s | redact_text' --arg s "$input")"
  if [ "$got" = "$expected" ]; then ok "redact_text (escaped): $expected"; else not_ok "redact_text: escaped input gave '$got', expected '$expected'"; fi
done

echo "== secrets are redacted to the END OF THE FIELD, across line separators (R4 b)"
# Line separators, built at runtime from bytes: LF, CR, CRLF, U+2028, U+2029, U+0085.
LF="$(printf '\n.')"
LF="${LF%.}"
CR="$(printf '\r')"
LS="$(printf '\342\200\250')"
PS="$(printf '\342\200\251')"
NEL="$(printf '\302\205')"
# The reviewer's repro, exactly.
# shellcheck disable=SC2016 # $s is a jq variable, not a shell one
got="$(jqf '$s | redact_text | @json' --arg s "password: SYNTHETIC${LF}SYNTHETIC-TAIL")"
if [ "$got" = '"password: [redacted]"' ]; then
  ok "repro: password: SYNTHETIC<LF>SYNTHETIC-TAIL -> password: [redacted]"
else
  not_ok "repro: password: SYNTHETIC<LF>SYNTHETIC-TAIL gave $got"
fi
for kw in 'password:' 'token:' 'Bearer' 'client_name:' 'connection:'; do
  for sep in LF CR CRLF U+2028 U+2029 U+0085; do
    case "$sep" in
      LF) s="$LF" ;;
      CR) s="$CR" ;;
      CRLF) s="$CR$LF" ;;
      U+2028) s="$LS" ;;
      U+2029) s="$PS" ;;
      U+0085) s="$NEL" ;;
    esac
    # shellcheck disable=SC2016 # $s is a jq variable, not a shell one
    got="$(jqf '$s | redact_text' --arg s "Login $kw SYNTHETIC${s}SYNTHETIC-TAIL more")"
    if [ "$got" = "Login $kw [redacted]" ]; then
      ok "$kw SYNTHETIC<$sep>SYNTHETIC-TAIL -> nothing after the keyword survives"
    else
      not_ok "$kw with $sep gave '$got', expected 'Login $kw [redacted]'"
    fi
  done
done
# A keyword directly followed by a line separator still starts redaction.
# shellcheck disable=SC2016 # $s is a jq variable, not a shell one
got="$(jqf '$s | redact_text' --arg s "x token${LS}SYNTHETIC")"
if [ "$got" = "x token [redacted]" ]; then ok "token<U+2028>SYNTHETIC -> token [redacted]"; else not_ok "token<U+2028>SYNTHETIC gave '$got'"; fi
# Line separators are normalized to one space before redaction, even with no keyword.
# shellcheck disable=SC2016 # $s is a jq variable, not a shell one
got="$(jqf '$s | redact_text | @json' --arg s "Login${LS}failed${CR}${LF}again${NEL}now${PS}end")"
if [ "$got" = '"Login failed again now end"' ]; then
  ok "CR/LF/CRLF/U+2028/U+2029/U+0085 normalized to single spaces before redaction"
else
  not_ok "separator normalization gave $got"
fi

echo "== secret keys: separators, spacing and look-alikes cannot hide a key (R5 P1)"
# input<TAB>expected (redact_text). Every value here is synthetic.
while IFS='	' read -r input expected; do
  # shellcheck disable=SC2016 # $s is a jq variable, not a shell one
  got="$(jqf '$s | redact_text' --arg s "$input")"
  if [ "$got" = "$expected" ]; then ok "key: $input"; else not_ok "key: '$input' gave '$got', expected '$expected'"; fi
done <<'CASES'
api-key: SYNTHETIC TAIL	api-key: [redacted]
api_key: SYNTHETIC TAIL	api_key: [redacted]
api.key: SYNTHETIC TAIL	api.key: [redacted]
api key: SYNTHETIC TAIL	api key: [redacted]
user_password: SYNTHETIC TAIL	user_password: [redacted]
pass_word: SYNTHETIC TAIL	pass_word: [redacted]
pass-word: SYNTHETIC TAIL	pass-word: [redacted]
pass.word: SYNTHETIC TAIL	pass.word: [redacted]
pass word: SYNTHETIC TAIL	pass [redacted]
p a s s w o r d = SYNTHETIC TAIL	p a s s [redacted]
P@ssword: SYNTHETIC TAIL	P@ssword: [redacted]
P@ssw0rd: SYNTHETIC TAIL	P@ssw0rd: [redacted]
p4ss: SYNTHETIC TAIL	p4ss: [redacted]
$ecret: SYNTHETIC TAIL	$ecret: [redacted]
s3cret: SYNTHETIC TAIL	s3cret: [redacted]
5ecret: SYNTHETIC TAIL	5ecret: [redacted]
t0ken: SYNTHETIC TAIL	t0ken: [redacted]
0tp: SYNTHETIC TAIL	0tp: [redacted]
c0de: SYNTHETIC TAIL	c0de: [redacted]
s!g: SYNTHETIC TAIL	s!g: [redacted]
client-name: SYNTHETIC TAIL	client-name: [redacted]
client_name: SYNTHETIC TAIL	client_name: [redacted]
client name: SYNTHETIC TAIL	client name: [redacted]
clientName: SYNTHETIC TAIL	clientName: [redacted]
client.name=SYNTHETIC TAIL	client.name=[redacted]
connection-id: SYNTHETIC TAIL	connection-id: [redacted]
conn-ection: SYNTHETIC TAIL	conn-ection: [redacted]
Conn ection: SYNTHETIC TAIL	Conn ection: [redacted]
CONNECTION=SYNTHETIC TAIL	CONNECTION=[redacted]
Login user_password: SYNTHETIC	Login user_password: [redacted]
CASES

# Key detection runs before email redaction: an email-shaped key keeps its
# value redacted even though the key itself then looks like an email.
for key in 'P@ss.word' 's3cret@corp.example' 't0ken@x.y'; do
  # shellcheck disable=SC2016 # $s is a jq variable, not a shell one
  got="$(jqf '$s | redact_text' --arg s "$key: SYNTHETIC TAIL")"
  case "$got" in
    *SYNTHETIC* | *TAIL*) not_ok "email-shaped key '$key' leaked its value: '$got'" ;;
    *'[redacted]') ok "email-shaped key '$key': value redacted ($got) (R5 P1b)" ;;
    *) not_ok "email-shaped key '$key' gave '$got'" ;;
  esac
done

echo "== query parameters: value redacted to the next & or end of field, after decoding (R5 P2)"
# shellcheck disable=SC2016 # $s is a jq variable, not a shell one
got="$(jqf '$s | redact_text' --arg s 'GET /x?key=SYNTHETIC%20TAIL')"
if [ "$got" = 'GET /x?key=[redacted]' ]; then ok "repro: ?key=X%20TAIL -> ?key=[redacted]"; else not_ok "repro: ?key=X%20TAIL gave '$got'"; fi
# A ;-separated secret parameter is not split out by the query rule, but the
# key scan still redacts it end to end.
# shellcheck disable=SC2016 # $s is a jq variable, not a shell one
got="$(jqf '$s | redact_text' --arg s 'GET /x?a=1;P@ssword=SYNTHETIC%20TAIL&b=2')"
if [ "$got" = 'GET /x?a=1;P@ssword=[redacted]' ]; then ok "end to end: ;P@ssword=X%20TAIL -> redacted"; else not_ok "end to end ;P@ssword gave '$got'"; fi
# input<TAB>expected (redact_query_params on already-decoded text)
while IFS='	' read -r input expected; do
  # shellcheck disable=SC2016 # $s is a jq variable, not a shell one
  got="$(jqf '$s | redact_query_params' --arg s "$input")"
  if [ "$got" = "$expected" ]; then ok "query: $input"; else not_ok "query: '$input' gave '$got', expected '$expected'"; fi
done <<'CASES'
GET /x?key=SYNTHETIC TAIL	GET /x?key=[redacted]
GET /x?sig=SYNTHETIC TAIL&state=ok	GET /x?sig=[redacted]&state=ok
GET /x?signature=SYNTHETIC TAIL&a=b	GET /x?signature=[redacted]&a=b
GET /x?api-key=SYNTHETIC TAIL&a=b	GET /x?api-key=[redacted]&a=b
GET /x?state=ok&t0ken=SYNTHETIC TAIL	GET /x?state=ok&t0ken=[redacted]
GET /x?a=1&P@ssword=SYNTHETIC TAIL&b=2	GET /x?a=1&P@ssword=[redacted]&b=2
GET /x?state=ok&lang=en	GET /x?state=ok&lang=en
CASES

echo "== over-redaction, documented: ordinary words that now start redaction (R5)"
# These contain a secret fragment (key, auth, code, sig, pass, otp, cred,
# token, session, connection, basic) and are redacted on purpose; the keyword
# list is not weakened to hide them.
for w in keyboard author authority authenticated monkey turkey codec designation signal significant \
  passenger compass password-less signup Auth0 oauth incredible footprint tokenize obsession \
  disconnection basically decode unicode hotpot; do
  # shellcheck disable=SC2016 # $s is a jq variable, not a shell one
  got="$(jqf '$s | redact_text' --arg s "$w then more")"
  if [ "$got" = "$w [redacted]" ]; then ok "over-redaction (documented): '$w then more' -> '$w [redacted]'"; else not_ok "over-redaction list: '$w' gave '$got'"; fi
done
for kept in 'Wrong email or password.' 'Login with a leaked password' 'Multi-factor tenant settings updated' \
  'All Applications' 'Lava Labs Web' 'Too many failed login attempts'; do
  # shellcheck disable=SC2016 # $s is a jq variable, not a shell one
  got="$(jqf '$s | redact_text' --arg s "$kept")"
  if [ "$got" = "$kept" ]; then ok "kept unchanged: '$kept'"; else not_ok "'$kept' gave '$got'"; fi
done

echo "== user_id strict allowlist (R4 a)"
hex24="5f7c8ec7c33c6c004bbafe82"
# input => expected
for row in \
  "samlp|corp|$(b64 'sample@example.com') => samlp|[withheld]" \
  "auth0|$(b64 'sample@example.com' | tr -d '=') => auth0|[withheld]" \
  "google-oauth2|$b64_ip => google-oauth2|[withheld]" \
  "auth0|c0000201 => auth0|[withheld]" \
  "github|0xc0000201 => github|[withheld]" \
  "auth0|3221225985 => auth0|[withheld]" \
  "facebook|192.0.2.1 => facebook|[withheld]" \
  "auth0|$(b64 'SYNTHETIC-PASSWORD' | tr -d '=') => auth0|[withheld]" \
  "sms|SYNTHETICPASSWORD => sms|[withheld]" \
  "auth0|$jwt_min => auth0|[withheld]" \
  "oidc|$jwt_ws => oidc|[withheld]" \
  "evilcorp|123 => [withheld]" \
  "Auth0|$hex24 => [withheld]" \
  "auth0|$hex24 => auth0|$hex24" \
  "email|$hex24 => email|$hex24" \
  "sms|$hex24 => sms|$hex24" \
  "google-oauth2|109876543210987654321 => google-oauth2|109876543210987654321" \
  "github|1234567 => github|1234567" \
  "auth0|$(printf '%s' "$hex24" | tr 'a-f' 'A-F') => auth0|[withheld]" \
  "google-oauth2|$(printf '1%.0s' $(seq 1 33)) => google-oauth2|[withheld]" \
  "auth0|$hex24|extra => auth0|[withheld]" \
  "samlp|corp|bob@example.org => samlp|[withheld]" \
  "waad|tenant|abc => waad|[withheld]" \
  "oidc|conn|123 => oidc|[withheld]" \
  "ad|corp|jdoe => ad|[withheld]" \
  "adfs|corp|jdoe => adfs|[withheld]" \
  "okta|conn|00u1 => okta|[withheld]" \
  "pingfederate|conn|x => pingfederate|[withheld]" \
  "no-pipe-at-all => [withheld]"; do
  input="${row%% => *}"
  expected="${row##* => }"
  # shellcheck disable=SC2016 # $s is a jq variable, not a shell one
  got="$(jqf '$s | safe_user_id' --arg s "$input")"
  if [ "$got" = "$expected" ]; then ok "user_id -> $expected"; else not_ok "user_id gave '$got', expected '$expected'"; fi
done

echo "== Base64 / JWT / per-field checks (values built at runtime)"
# label|filter|input|expected
for row in \
  "Base64 email in description|safe_text|login $b64_email|[withheld]" \
  "Base64 IP in description|safe_text|from $b64_ip|[withheld]" \
  "short Base64 IP in description|safe_text|from $b64_ip_short|[withheld]" \
  "Base64 password in description|safe_text|pw $b64_password|[withheld]" \
  "unpadded base64url in description|safe_text|x $b64url_plain|[withheld]" \
  "non-eyJ JWT (ewog...) in description|safe_text|jwt $jwt_ws|[withheld]" \
  "unsigned short JWT (eyB9.e30.) in description|safe_text|jwt $jwt_min|[withheld]" \
  "Base64 email as client_name|safe_name|$b64_email|[withheld]" \
  "non-eyJ JWT as connection|safe_name|$jwt_ws|[withheld]" \
  "unsigned short JWT as connection|safe_name|$jwt_min|[withheld]" \
  "overlong client_name|safe_name|$(printf 'Lava %.0s' $(seq 1 40))|[withheld]" \
  "ordinary client_name|safe_name|Lava Labs Web|Lava Labs Web" \
  "ordinary description|safe_text|Wrong email or password.|Wrong email or password."; do
  label="${row%%|*}"
  rest="${row#*|}"
  filter="${rest%%|*}"
  rest="${rest#*|}"
  input="${rest%|*}"
  expected="${rest##*|}"
  got="$(jqf "\$s | $filter" --arg s "$input")"
  if [ "$got" = "$expected" ]; then ok "$label -> $expected (R3 P1)"; else not_ok "$label gave '$got', expected '$expected'"; fi
done

echo "== fail closed"
# filter<TAB>expected
while IFS='	' read -r filter expected; do
  got="$(jqf "$filter")"
  if [ "$got" = "$expected" ]; then ok "$filter"; else not_ok "$filter gave '$got', expected '$expected'"; fi
done <<'CASES'
"password: \"SYNTHETIC FIRST SECOND\"" | safe_text	password: [redacted]
"{\"client_secret\":\"SYNTHETIC,TAIL\"}" | safe_text	[withheld]
"x%2525252540example.com" | safe_text	[withheld]
"auth0|x%2525252540example.com" | safe_user_id	auth0|[withheld]
"Wrong email or password." | safe_text	Wrong email or password.
"Café login" | safe_text	[withheld]
"Café" | safe_name	[withheld]
12345 | safe_name	[withheld]
{"a":1} | safe_text	[withheld]
"   " | safe_text	null
null | safe_text	null
null | safe_name	null
null | redact	null
null | safe_user_id	null
"auth0|5f7c8ec7c33c6c004bbafe82" | safe_user_id	auth0|5f7c8ec7c33c6c004bbafe82
"samlp|corp|bob@example.org" | safe_user_id	samlp|[withheld]
("samlp|corp|sample" + ([65312] | implode) + "example.com") | safe_user_id	samlp|[withheld]
("auth0|" + ([65301] | implode) + "f7c8ec7c33c6c004bbafe82") | safe_user_id	auth0|[withheld]
"{\"a\":\"b\"}" | safe_user_id	[withheld]
" [1,2]" | safe_user_id	[withheld]
12345 | safe_user_id	[withheld]
{"id":"auth0|x"} | safe_user_id	[withheld]
("auth0|" + ("a" * 200)) | safe_user_id	auth0|[withheld]
"auth0|abc def" | safe_user_id	auth0|[withheld]
("x" * 5000) | raw_cap | length	2048
("auth0|5f7c8ec7c33c6c004bbafe82" + "\n") | safe_user_id	auth0|[withheld]
("auth0|5f7c8ec7c33c6c004bbafe82" + "\r") | safe_user_id	auth0|[withheld]
("auth0|5f7c8ec7c33c6c004bbafe82" + "\r\n") | safe_user_id	auth0|[withheld]
("auth0|5f7c8ec7c33c6c004bbafe82" + "\t") | safe_user_id	auth0|[withheld]
("auth0|5f7c8ec7c33c6c004bbafe82" + ([0] | implode)) | safe_user_id	auth0|[withheld]
("auth0|5f7c8ec7c33c6c" + ([0] | implode) + "004bbafe82") | safe_user_id	auth0|[withheld]
("google-oauth2|1234567" + "\n") | safe_user_id	google-oauth2|[withheld]
{"log_id": "L01\n"} | valid_log_id	null
"2026-11-28T08:00:01.000Z\n" | iso_date	false
"2026-11-28T08:00:01.000Z" | iso_date	true
CASES

# ---------------------------------------------------------------------------
echo "== timing: huge entries are capped before decoding (R3 P2)"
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
    '[{log_id: "H01", type: "limit_wc", date: "2026-11-28T08:00:00.000Z", description: ($s * $n),
       client_name: ($s * $n), connection: ($s * $n), user_id: ($s * $n)}]' >"$1"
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
    && cut -d' ' -f3- "$tmp/$c.out" | jq -e '.payload.custom_details | [.description, .client_name, .connection, .user_id] == ["[withheld]", "[withheld]", "[withheld]", "[withheld]"]' >/dev/null; then
    ok "$c entry: filtered in ${secs}s (< 5s), every field withheld"
  else
    not_ok "$c entry: rc=$rc after ${secs}s (limit 20s, must be < 5s with every field withheld)"
  fi
done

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
