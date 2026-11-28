# Auth0 log -> PagerDuty event for auth0-log-watch.sh (LAV-258).
#
# STRUCTURED FIELDS ONLY (decision: Kadeem, 2026-11-28). No free text from an
# Auth0 log ever reaches PagerDuty: no description, client or connection name,
# user agent, request/response details or unknown keys. Every alert is BUILT
# FROM SCRATCH with explicit object constructors (see to_alert). Each value is
# either a constant from a fixed table, or the output of a validator below
# that returns:
#   - the value, only if it matches a strict ASCII pattern anchored with \A..\z
#     (or a constant looked up in a fixed table), or
#   - the constant "[withheld]" if the field is present but fails validation, or
#   - null if an OPTIONAL field is absent (user_id, client_id, connection_id,
#     ip_class, method, status).
# Required fields (log_id, date) are "[withheld]" when absent or invalid.
# Responders open the full log in the Auth0 Dashboard by log_id.
#
# A jq module: definitions only. Use it with
#   jq -r -L .github/scripts --arg source <domain> \
#     'include "auth0-log-filter"; alert_lines($source)' page.json
#
# alert_lines takes one page from GET /api/v2/logs (a JSON array) and prints
# one line per log, in input order:
#   ok <log_id> <PagerDuty Events API v2 trigger event as JSON, or null>
#   noid - <event or null>      (log without a valid log_id)
# The event has no routing_key; the caller adds it from the environment.

def withheld: "[withheld]";

# --- Input cap -----------------------------------------------------------------
# Every field the filter reads is capped before any regex work, so one huge
# log entry cannot stall a page. Objects and arrays where a scalar is expected
# become a small marker (they always fail validation).
def raw_cap:
  if type == "string" then .[0:256]
  elif type == "object" or type == "array" then {non_scalar: true}
  else . end;

# Keeps only the fields the filter reads, each capped. Nothing else from the
# input entry is ever looked at.
def trim_entry:
  (if type == "object" then . else {} end) as $e
  | (try $e.details.request.method catch null) as $method
  | (try $e.details.response.statusCode catch null) as $status
  | {
      log_id: ($e.log_id | raw_cap),
      type: ($e.type | raw_cap),
      date: ($e.date | raw_cap),
      user_id: ($e.user_id | raw_cap),
      client_id: ($e.client_id | raw_cap),
      connection_id: ($e.connection_id | raw_cap),
      ip: ($e.ip | raw_cap),
      method: ($method | raw_cap),
      status: ($status | raw_cap),
      # Read ONLY to decide is_dashboard; never forwarded.
      client_name: ($e.client_name | raw_cap),
      connection: ($e.connection | raw_cap)
    };

# --- Event type table ----------------------------------------------------------
# Codes and labels from https://auth0.com/docs/deploy-monitor/logs/log-event-type-codes.
# kind "management" adds method and status to custom_details.
def event_types:
  {
    "limit_wc": {label: "IP blocked after reaching the maximum failed logins into one account", category: "brute-force", severity: "critical", outcome: "blocked", kind: "auth"},
    "limit_mu": {label: "IP blocked after too many failed logins or sign-ups", category: "brute-force", severity: "critical", outcome: "blocked", kind: "auth"},
    "limit_sul": {label: "User temporarily blocked after the maximum logins per time period from one IP", category: "brute-force", severity: "critical", outcome: "blocked", kind: "auth"},
    "pwd_leak": {label: "Login attempted with a leaked password", category: "breached-password", severity: "error", outcome: "leaked-password", kind: "auth"},
    "signup_pwd_leak": {label: "Signup attempted with a leaked password", category: "breached-password", severity: "error", outcome: "leaked-password", kind: "auth"},
    "reset_pwd_leak": {label: "Password reset attempted with a leaked password", category: "breached-password", severity: "error", outcome: "leaked-password", kind: "auth"},
    "fapi": {label: "Failed Management API operation", category: "management-api-failure", severity: "error", outcome: "failed", kind: "management"},
    "sapi": {label: "Management API operation with a failure status", category: "management-api-failure", severity: "error", outcome: "failed", kind: "management"},
    "gd_tenant_update": {label: "Multi-factor tenant settings updated", category: "mfa-settings-change", severity: "error", outcome: "config-change", kind: "auth"},
    "f": {label: "Failed login", category: "admin-dashboard-failure", severity: "error", outcome: "failed", kind: "auth"},
    "fp": {label: "Failed login due to invalid password", category: "admin-dashboard-failure", severity: "error", outcome: "failed", kind: "auth"},
    "fu": {label: "Failed login due to invalid username", category: "admin-dashboard-failure", severity: "error", outcome: "failed", kind: "auth"},
    "fs": {label: "Failed signup", category: "admin-dashboard-failure", severity: "error", outcome: "failed", kind: "auth"}
  };

# The table's own key for this type, or null. The OUTPUT is the table
# constant, never the input string.
def v_type:
  . as $t
  | if type != "string" then null
    else first(event_types | keys[] | select(. == $t)) // null
    end;

# --- Validators ------------------------------------------------------------------

# Auth0 log ids are long decimal strings (the docs show 56 digits).
def v_log_id:
  if type == "string" and test("\\A[0-9]{20,64}\\z") then . else withheld end;

def days_in_month($y; $m):
  if $m == 2 then (if ($y % 4 == 0 and $y % 100 != 0) or $y % 400 == 0 then 29 else 28 end)
  elif ($m | IN(4, 6, 9, 11)) then 30
  else 31
  end;

# UTC ISO 8601 with Z, optional milliseconds, and real calendar values.
def v_date:
  if type == "string"
     and test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,3})?Z\\z") then
    (.[0:4] | tonumber) as $y | (.[5:7] | tonumber) as $mo | (.[8:10] | tonumber) as $d
    | (.[11:13] | tonumber) as $h | (.[14:16] | tonumber) as $mi | (.[17:19] | tonumber) as $s
    | if $y >= 2000 and $y <= 2099 and $mo >= 1 and $mo <= 12 and $d >= 1 and $d <= days_in_month($y; $mo)
         and $h <= 23 and $mi <= 59 and $s <= 59
      then . else withheld end
  else withheld
  end;

# user_id: a strict allowlist. Passes unchanged ONLY as <provider>|<id> with
# exactly two segments, printable ASCII, at most 128 characters, and:
#   auth0, email, sms                                    id ^[0-9a-f]{24}$
#   google-oauth2, github, apple, windowslive,
#   facebook, twitter, linkedin                          id ^[0-9]{1,32}$ AND its
#     value (ignoring leading zeros) is above 4294967295, so it cannot be a
#     decimal-encoded IPv4 address (google-oauth2|3221225985 = 192.0.2.1).
#     Real Google (21 digits), Facebook (15-17) and current Twitter IDs pass;
#     GitHub IDs and pre-2010 Twitter IDs (10 digits or fewer) are withheld.
# Anything else is "<provider>|[withheld]" when the provider is one of those
# or an enterprise strategy (samlp, oidc, waad, ad, adfs, pingfederate, okta);
# the provider in the output is the table constant. Otherwise "[withheld]".
def hex_id_providers: ["auth0", "email", "sms"];
def numeric_id_providers: ["google-oauth2", "github", "apple", "windowslive", "facebook", "twitter", "linkedin"];
def enterprise_strategies: ["samlp", "oidc", "waad", "ad", "adfs", "pingfederate", "okta"];

def above_ipv4_range:
  sub("\\A0+"; "") as $v
  | ($v | length) > 10 or (($v | length) == 10 and $v > "4294967295");

def v_user_id:
  if . == null then null
  elif type != "string" then withheld
  else . as $raw
  | ($raw | split("|")) as $parts
  | $parts[0] as $p
  | (first((hex_id_providers + numeric_id_providers + enterprise_strategies)[] | select(. == $p)) // null) as $known
  | if ($parts | length) == 2
        and ($raw | length) <= 128
        and ($raw | test("\\A[ -~]+\\z"))
        and ((($known | IN(hex_id_providers[])) and ($parts[1] | test("\\A[0-9a-f]{24}\\z")))
          or (($known | IN(numeric_id_providers[])) and ($parts[1] | test("\\A[0-9]{1,32}\\z")) and ($parts[1] | above_ipv4_range)))
      then $raw
    elif $known != null then "\($known)|[withheld]"
    else withheld
    end
  end;

# Auth0 client ids are 32 alphanumeric characters.
def v_client_id:
  if . == null then null
  elif type == "string" and test("\\A[A-Za-z0-9]{32}\\z") then .
  else withheld
  end;

# Auth0 connection ids are con_ plus 16 alphanumeric characters.
def v_connection_id:
  if . == null then null
  elif type == "string" and test("\\Acon_[A-Za-z0-9]{16}\\z") then .
  else withheld
  end;

# HTTP method: the OUTPUT is the table constant.
def v_method:
  if . == null then null
  elif type != "string" then withheld
  else {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE"}[ascii_downcase] // withheld
  end;

# HTTP status: an integer 100..599 (number, or a 3-digit string), output as a
# freshly built number.
def v_status:
  if . == null then null
  elif type == "number" then (if . == floor and . >= 100 and . <= 599 then floor else withheld end)
  elif type == "string" and test("\\A[1-5][0-9]{2}\\z") then tonumber
  else withheld
  end;

# --- ip_class: the class only, never the address ----------------------------------
def hexval:
  ascii_downcase | explode
  | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));

def ipv4_octets:
  if test("\\A(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\\z")
  then split(".") | map(tonumber)
  else null
  end;

def ipv4_class:
  .[0] as $a | .[1] as $b | .[2] as $c
  | if $a == 127 then "loopback"
    elif $a == 169 and $b == 254 then "link-local"
    elif $a == 10 or ($a == 172 and $b >= 16 and $b <= 31) or ($a == 192 and $b == 168)
      or ($a == 100 and $b >= 64 and $b <= 127) then "private"
    elif $a == 0 or $a >= 224
      or ($a == 192 and $b == 0 and $c == 2) or ($a == 198 and $b == 51 and $c == 100)
      or ($a == 203 and $b == 0 and $c == 113) or ($a == 198 and ($b == 18 or $b == 19)) then "other"
    else "public"
    end;

# Eight 16-bit groups, or null. Plain hex groups with at most one "::".
def ipv6_groups:
  if test("\\A[0-9A-Fa-f:]{2,39}\\z") | not then null
  else split("::") as $halves
  | if ($halves | length) > 2 then null
    else ($halves | map(if . == "" then [] else split(":") end)) as $parts
    | if ($parts | flatten | any(test("\\A[0-9A-Fa-f]{1,4}\\z") | not)) then null
      elif ($halves | length) == 1 then (if ($parts[0] | length) == 8 then $parts[0] | map(hexval) else null end)
      else (($parts[0] | length) + ($parts[1] | length)) as $n
      | if $n > 7 then null else ($parts[0] + [range(8 - $n) | "0"] + $parts[1]) | map(hexval) end
      end
    end
  end;

def ipv6_class:
  .[0] as $g0 | .[1] as $g1
  | if all(.[]; . == 0) then "other"
    elif (.[0:7] | all(.[]; . == 0)) and (.[7] == 1) then "loopback"
    elif $g0 >= 65152 and $g0 <= 65215 then "link-local"
    elif $g0 >= 64512 and $g0 <= 65023 then "private"
    elif $g0 >= 65280 then "other"
    elif $g0 == 8193 and $g1 == 3512 then "other"
    elif $g0 >= 8192 and $g0 <= 16383 then "public"
    else "other"
    end;

# "ipv4-public", "ipv6-link-local", ... (fixed set), "[withheld]" if
# unparseable, null if absent. IPv4-mapped IPv6 (::ffff:a.b.c.d) counts as IPv4.
def v_ip_class:
  if . == null then null
  elif type != "string" then withheld
  else ipv4_octets as $v4
  | if $v4 != null then "ipv4-" + ($v4 | ipv4_class)
    elif test("\\A::[fF]{4}:") then ((.[7:] | ipv4_octets) as $m | if $m != null then "ipv4-" + ($m | ipv4_class) else withheld end)
    else ipv6_groups as $v6 | if $v6 != null then "ipv6-" + ($v6 | ipv6_class) else withheld end
    end
  end;

# --- Classification (reads input, outputs booleans and table keys only) ------------

# True when client_name or connection names the Auth0 Dashboard (examples
# from LAV-258: "All Applications", "Auth0 Dashboard", anything containing
# manage.auth0.com). Only the boolean is forwarded, never the names.
def is_dashboard:
  [.client_name, .connection]
  | map(if type == "string" then ascii_downcase | gsub("\\A\\s+|\\s+\\z"; "") else "" end)
  | if any(.[]; . == "all applications" or . == "auth0 dashboard" or test("manage\\.auth0\\.com")) then true else false end;

# The event_types key for a log that should page, or null.
#   - sapi pages only with a failure status (>= 400); Auth0 documents sapi as
#     a success, so this is defensive.
#   - f, fp, fu, fs page only for the Auth0 Dashboard (is_dashboard).
def classify:
  (.type | v_type) as $k
  | (.status | v_status) as $status
  | if $k == null then null
    elif $k == "sapi" then (if ($status | type) == "number" and $status >= 400 then $k else null end)
    elif ($k | IN("f", "fp", "fu", "fs")) then (if is_dashboard then $k else null end)
    else $k
    end;

# --- PagerDuty event, built from scratch --------------------------------------------

def lookup_hint: "Open Auth0 Dashboard > Monitoring > Logs and search for this log_id";

# The event source is the configured Auth0 domain (not log data), validated.
def v_source:
  if type == "string" and test("\\A[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\\z") then . else "auth0" end;

def to_alert($source):
  . as $e
  | classify as $k
  | if $k == null then null
    else event_types[$k] as $m
    | ($e.log_id | v_log_id) as $log_id
    | ($e.date | v_date) as $date
    | ($e.user_id | v_user_id) as $user_id
    | ($e.client_id | v_client_id) as $client_id
    | ($e.connection_id | v_connection_id) as $connection_id
    | ($e | is_dashboard) as $dashboard
    | ($e.ip | v_ip_class) as $ip_class
    | (if $date == withheld then "unknown date" else $date end) as $when
    | (if $log_id != withheld then "auth0-\($log_id)"
       else "auth0-noid-\($k)-\(if $date != withheld then ($date | gsub("[^0-9]"; "")) else "nodate" end)"
       end) as $dedup
    | (if $m.kind == "management" then
         {log_id: $log_id, type: $k, type_description: $m.label, category: $m.category, outcome: $m.outcome,
          date: $date, user_id: $user_id, client_id: $client_id, connection_id: $connection_id,
          is_dashboard: $dashboard, ip_class: $ip_class, method: ($e.method | v_method), status: ($e.status | v_status),
          lookup: lookup_hint}
       else
         {log_id: $log_id, type: $k, type_description: $m.label, category: $m.category, outcome: $m.outcome,
          date: $date, user_id: $user_id, client_id: $client_id, connection_id: $connection_id,
          is_dashboard: $dashboard, ip_class: $ip_class,
          lookup: lookup_hint}
       end) as $details
    | "Auth0 \($k): \($m.label) (\($when))" as $summary
    | ($source | v_source) as $src
    | {
        event_action: "trigger",
        dedup_key: $dedup,
        payload: (if $date != withheld then
                    {summary: $summary, source: $src, severity: $m.severity, component: "auth0",
                     group: "auth0-log-watch", class: $m.category, timestamp: $date, custom_details: $details}
                  else
                    {summary: $summary, source: $src, severity: $m.severity, component: "auth0",
                     group: "auth0-log-watch", class: $m.category, custom_details: $details}
                  end),
        client: "LavaLabsAI/.github auth0-log-watch"
      }
    end;

# The checkpoint id for the caller (same rule as log_id), or null.
def checkpoint_id:
  .log_id | if type == "string" and test("\\A[0-9]{20,64}\\z") then . else null end;

def alert_lines($source):
  if type != "array" then error("expected a JSON array of Auth0 log events") else . end
  | .[]
  | trim_entry
  | checkpoint_id as $id
  | (if $id != null then "ok \($id)" else "noid -" end) + " " + (to_alert($source) | tojson);
