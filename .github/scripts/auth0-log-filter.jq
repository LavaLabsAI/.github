# Auth0 log classification and redaction for auth0-log-watch.sh (LAV-258).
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
#
# Event codes and labels come from Auth0's log event type codes page:
#   https://auth0.com/docs/deploy-monitor/logs/log-event-type-codes
# The admin (Dashboard) matching is a heuristic; see is_dashboard below and
# the LAV-258 pull request for which parts the docs define and which they don't.

# --- Redaction --------------------------------------------------------------
# Over-redacting is acceptable; leaking an email, IP, user ID or credential
# into PagerDuty is not. Free text is decoded first, then redacted, then
# checked; anything that still looks encoded is withheld (fail closed).

def hexval:
  ascii_downcase | explode
  | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));

# NUL, surrogates and out-of-range values become U+FFFD instead of erroring.
def safe_codepoint:
  if . <= 0 or . > 1114111 or (. >= 55296 and . <= 57343) then 65533 else . end;

# Common escapes that can hide "@", ":" or ".": \uXXXX, \xXX, %XX,
# &#NN; / &#xNN; and a few named HTML entities.
def decode_once:
  gsub("\\\\u(?<h>[0-9A-Fa-f]{4})"; [.h | hexval | safe_codepoint] | implode)
  | gsub("\\\\x(?<h>[0-9A-Fa-f]{2})"; [.h | hexval | safe_codepoint] | implode)
  | gsub("%(?<h>[0-9A-Fa-f]{2})"; [.h | hexval | safe_codepoint] | implode)
  | gsub("&#[xX](?<h>[0-9A-Fa-f]{1,6});?"; [.h | hexval | safe_codepoint] | implode)
  | gsub("&#(?<d>[0-9]{1,7});?"; [.d | tonumber | safe_codepoint] | implode)
  | gsub("(?i)&commat;"; "@") | gsub("(?i)&period;"; ".") | gsub("(?i)&colon;"; ":")
  | gsub("(?i)&quot;"; "\"") | gsub("(?i)&amp;"; "&");

# Three passes, so double and triple encoding (%2540) is undone too.
def decode_escapes: decode_once | decode_once | decode_once;

# Line separators become one space BEFORE any redaction, so nothing can hide
# behind a line break and no later whitespace step can splice text back:
# CR, LF (so CRLF too), tab, vertical tab, form feed, NEL (U+0085), and the
# Unicode line and paragraph separators (U+2028, U+2029).
def normalize_separators:
  ([133, 8232, 8233] | implode) as $unicode
  | gsub("[\\r\\n\\t\\f\\x0b" + $unicode + "]+"; " ");

# --- Secret keys in free text --------------------------------------------------
# Text is a secret key when its NORMALIZED form contains one of these
# fragments. Normalizing lowercases, maps look-alikes (@ and 4 -> a, 0 -> o,
# 1 and ! -> i, $ and 5 -> s, 3 -> e) and drops every character that is not a
# letter or digit, so separators, spacing and leetspeak cannot hide a key:
# api-key, user_password, pass word, p a s s w o r d, P@ssw0rd, t0ken,
# client name and clientName all match.
def secret_fragments:
  ["pass", "pwd", "secret", "token", "key", "auth", "cred", "sig", "session",
   "cookie", "otp", "code", "bearer", "basic", "clientname", "connection"];

def leet_map: {"@": "a", "4": "a", "0": "o", "1": "i", "!": "i", "$": "s", "5": "s", "3": "e"};

# {n: normalized text, idx: index in the original text of each kept character}.
def normalize_with_index:
  leet_map as $leet
  | [explode | to_entries[]
     | ([.value] | implode | ascii_downcase) as $c
     | ($leet[$c] // $c) as $m
     | select($m | test("\\A[a-z0-9]\\z"))
     | {c: $m, i: .key}]
  | {n: (map(.c) | join("")), idx: map(.i)};

def is_secret_name:
  normalize_with_index.n as $n | [secret_fragments[] as $f | $n | contains($f)] | any;

# Query parameters, measured after decoding: when a parameter NAME is a secret
# key, its value is redacted up to the next & or the end of the field,
# whichever comes first. Spaces do not end it: ?key=X%20TAIL -> ?key=[redacted].
def redact_query_params:
  gsub("(?<p>[?&;])(?<n>[^=&?#;\\s]{1,64})=(?<v>[^&]*)";
       if (.n | is_secret_name) then "\(.p)\(.n)=[redacted]" else "\(.p)\(.n)=\(.v // "")" end);

# Finds the FIRST secret fragment anywhere in the normalized field, extends it
# to the end of the word it sits in (up to whitespace, : or =), and redacts
# everything after that word to the end of the field, keeping only the
# separator: `P@ssw0rd: A B` -> `P@ssw0rd: [redacted]`. Line separators were
# normalized to spaces first, so this crosses what were line breaks. If
# nothing follows the key word, there is nothing to redact.
def redact_secret_keys:
  . as $t
  | normalize_with_index as $x
  | [secret_fragments[] as $f | ($x.n | index($f)) as $p | select($p != null)
     | {p: $p, e: ($p + ($f | length) - 1)}]
  | if length == 0 then $t
    else (min_by(.p) | $x.idx[.e] + 1) as $e
    | ($e + ($t[$e:] | [match("\\A[^\\s:=]*")][0].length)) as $k
    | $t[$k:] as $rest
    | if ($rest | test("\\A\\s*\\z")) then $t
      else $t[0:$k] + ($rest | [match("\\A[\"']?\\s*[:=]?\\s*")][0].string) + "[redacted]"
      end
    end;

# Secret keys run BEFORE email redaction, so an email-shaped key such as
# P@ss.word cannot be turned into [redacted-email] and lose its value's
# redaction. Bare JWTs (eyJ...) are redacted last.
def redact_secrets:
  redact_query_params
  | redact_secret_keys
  | gsub("eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*"; "[redacted-token]");

# Emails need a dot in the domain and never contain : or =, so a key such as
# P@ssword: is not mistaken for one. Anything with @ that is left fails the
# output character checks and is withheld.
def redact_emails:
  # Quoted local parts, including escaped quotes ("sample\"local"@example.com) ...
  gsub("\"(?:[^\"\\\\]|\\\\.)*\"@[^\\s@<>()\"',;|:=]+"; "[redacted-email]")
  # ... then everything else around an @, including a bare @domain.
  | gsub("[^\\s@<>()\\[\\]\"',;|:=]*@[^\\s@<>()\"',;|:=]*\\.[^\\s@<>()\"',;|:=]+"; "[redacted-email]");

# Auth0 user IDs in free text: <provider>|<id>, e.g. auth0|5f7c...,
# google-oauth2|1234, samlp|corp|user@example.com.
def redact_user_ids:
  gsub("[A-Za-z0-9][A-Za-z0-9_.-]*\\|[^\\s\"'<>()\\[\\]{},;]+"; "[redacted-user-id]");

# No lookbehind, so an address glued to a word or a colon (from2001:db8::1,
# IP:2001:db8::1) is still caught. The price is that a hex word before "::"
# (std::vector -> st[redacted-ip]vector) is over-redacted, which is fine.
def redact_ipv6:
  # Compressed forms: hex before "::" (2001:db8::1, fe80::) or after it
  # (::1, ::ffff:1.2.3.4) ...
  gsub("(?:[0-9A-Fa-f]{1,4}:){1,7}:[0-9A-Fa-f:.]*|::[0-9A-Fa-f]{1,4}[0-9A-Fa-f:.]*"; "[redacted-ip]")
  # ... and full forms with 4 to 8 groups. Times like 12:30:45 have only
  # 3 groups and are left alone.
  | gsub("[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){3,7}(?:\\.[0-9]{1,3}){0,3}"; "[redacted-ip]");

def redact_ipv4:
  gsub("(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])"; "[redacted-ip]");

# Decode, normalize line separators, then redact credentials, emails and IPs.
def redact:
  if . == null then null
  else tostring | decode_escapes | normalize_separators | redact_secrets | redact_emails | redact_ipv6 | redact_ipv4
  end;

# For free text (description, client_name, connection): also redacts user IDs.
def redact_text:
  if . == null then null
  else tostring | decode_escapes | normalize_separators | redact_secrets | redact_user_ids | redact_emails | redact_ipv6 | redact_ipv4
  end;

# --- Strict output checks (fail closed) --------------------------------------
# Every forwarded field must be a string, pure ASCII, match a strict per-field
# character set, be length-capped, and not look Base64- or JWT-encoded.
# Anything else becomes the fixed placeholder "[withheld]".

# Hard cap on any raw string BEFORE decoding or regex work, so one huge log
# entry cannot stall the filter (decoding 1 MiB of %2540 took over 60 s).
# Objects and arrays are replaced by a small marker; they are never forwarded.
def raw_cap:
  if type == "string" then .[0:2048]
  elif type == "object" or type == "array" then {non_string: true}
  else . end;

# Our own placeholders (with any `key=` / `key: ` in front of them), removed
# before the encoded-text checks below.
def strip_placeholders:
  gsub("[A-Za-z0-9_]+[\"']?\\s*[:=]\\s*[\"']?\\[redacted\\][\"']?"; " ")
  | gsub("\\[(redacted|redacted-token|redacted-email|redacted-ip|redacted-user-id)\\]"; " ");

# Looks like Base64 or base64url (an encoded email, IP or password): a run of
# 16+ alphabet characters, a padded Base64 token (4-character groups ending in
# = or ==), a run of 8+ that mixes letters and digits, or a run of 8+ with a
# lowercase letter directly before an uppercase one. Ordinary words rarely
# match; when they do, the text is withheld.
def looks_base64:
  strip_placeholders
  | test("[A-Za-z0-9+/_-]{16,}")
    or test("(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{4})+(?:[A-Za-z0-9+/_-]{2}==|[A-Za-z0-9+/_-]{3}=)(?![A-Za-z0-9+/=_-])")
    or test("(?=[A-Za-z0-9+/_-]*[0-9])(?=[A-Za-z0-9+/_-]*[A-Za-z])[A-Za-z0-9+/_-]{8,}")
    or test("(?=[A-Za-z0-9+/_-]*[a-z][A-Z])[A-Za-z0-9+/_-]{8,}");

# Three dot-separated base64url segments: a JWT whatever its prefix (not only
# eyJ), including an unsigned one with an empty signature (eyB9.e30.). It also
# matches dotted host names such as manage.auth0.com, which are withheld too.
def looks_jwt:
  strip_placeholders
  | test("[A-Za-z0-9_-]{2,}\\.[A-Za-z0-9_-]{2,}\\.[A-Za-z0-9_-]*");

def looks_encoded: looks_base64 or looks_jwt;

# Collapses whitespace after redaction. Line separators were already turned
# into spaces before redaction, so this cannot join a redacted value to text.
def squash: gsub("\\s+"; " ") | gsub("^ | $"; "");

# Description: decoded, redacted, then allowlisted ASCII, not encoded-looking,
# at most 500 characters (longer text is cut, with "...").
def safe_text:
  if . == null then null
  elif type != "string" then "[withheld]"
  else (raw_cap | redact_text | squash) as $t
  | if $t == "" then null
    elif ($t | test("\\A[A-Za-z0-9 .,:;!?'()\\[\\]/_+=#*-]*\\z") | not) or ($t | looks_encoded) then "[withheld]"
    elif ($t | length) > 500 then $t[0:497] + "..."
    else $t
    end
  end;

# client_name and connection: same pipeline, a narrower character set, and
# at most 128 characters (longer values are withheld, not cut).
def safe_name:
  if . == null then null
  elif type != "string" then "[withheld]"
  else (raw_cap | redact_text | squash) as $t
  | if $t == "" then null
    elif ($t | length) > 128
      or ($t | test("\\A[A-Za-z0-9 ._:/()'\\[\\]-]*\\z") | not)
      or ($t | looks_encoded) then "[withheld]"
    else $t
    end
  end;

# user_id: a strict allowlist, no pattern-based redaction. A value passes
# unchanged ONLY when it is exactly <provider>|<id> (two segments, printable
# ASCII, at most 128 characters) and the id has the provider's known shape:
#   auth0, email, sms                              ^[0-9a-f]{24}$
#   google-oauth2, github, apple, windowslive,
#   facebook, twitter, linkedin                    ^[0-9]{1,32}$
# Anything else becomes "<provider>|[withheld]" if the provider is one of
# those or a known enterprise strategy (samlp, oidc, waad, ad, adfs,
# pingfederate, okta), so every multi-segment enterprise ID is withheld.
# Otherwise it becomes "[withheld]": an unrecognised provider string is never
# echoed. Non-strings are "[withheld]"; null stays null.
def hex_id_providers: ["auth0", "email", "sms"];
def numeric_id_providers: ["google-oauth2", "github", "apple", "windowslive", "facebook", "twitter", "linkedin"];
def enterprise_strategies: ["samlp", "oidc", "waad", "ad", "adfs", "pingfederate", "okta"];

def safe_user_id:
  if . == null then null
  elif type != "string" then "[withheld]"
  else raw_cap as $raw
  | ($raw | split("|")) as $parts
  | $parts[0] as $provider
  | if ($parts | length) == 2
        and ($raw | length) <= 128
        and ($raw | test("[\\x00-\\x1f\\x7f]") | not)
        and ($raw | test("\\A[ -~]+\\z"))
        and ((($provider | IN(hex_id_providers[])) and ($parts[1] | test("\\A[0-9a-f]{24}\\z")))
          or (($provider | IN(numeric_id_providers[])) and ($parts[1] | test("\\A[0-9]{1,32}\\z"))))
      then $raw
    elif $provider | IN(hex_id_providers[], numeric_id_providers[], enterprise_strategies[]) then "\($provider)|[withheld]"
    else "[withheld]"
    end
  end;

# --- Classification ---------------------------------------------------------

# Short labels based on the descriptions in Auth0's event code table.
def type_label:
  {
    "limit_wc": "IP blocked after reaching the maximum failed logins into one account",
    "limit_mu": "IP blocked after too many failed logins or sign-ups",
    "limit_sul": "User temporarily blocked after the maximum logins per time period from one IP",
    "pwd_leak": "Login attempted with a leaked password",
    "signup_pwd_leak": "Signup attempted with a leaked password",
    "reset_pwd_leak": "Password reset attempted with a leaked password",
    "fapi": "Failed Management API operation",
    "sapi": "Management API operation with a failure status",
    "gd_tenant_update": "Multi-factor tenant settings updated",
    "f": "Failed login",
    "fp": "Failed login due to invalid password",
    "fu": "Failed login due to invalid username",
    "fs": "Failed signup"
  }[(.type // "") | tostring] // "Auth0 log event";

# True when client_name or connection names the Auth0 Dashboard. Auth0's docs
# do not define a Dashboard value for these fields, so this matches the
# examples named in LAV-258, exactly (case-insensitive, trimmed):
# "All Applications" or "Auth0 Dashboard", or any value containing
# manage.auth0.com. It does not match the bare word "dashboard": apps such as
# "Dev Dashboard" would otherwise page on every failed login.
def is_dashboard:
  [.client_name, .connection]
  | map((. // "") | tostring | ascii_downcase | gsub("^\\s+|\\s+$"; ""))
  | any(. == "all applications" or . == "auth0 dashboard" or test("manage\\.auth0\\.com"));

# Auth0 documents sapi as "Successful API Operation", so a sapi log should
# never be a failure, and failed operations are fapi. As a defensive extra,
# a sapi log whose details.response.statusCode is 400 or more counts as a
# failure. That field is not in Auth0's schema docs; when it is missing, the
# log does not page.
def sapi_failed:
  (try .details.response.statusCode catch null) as $status
  | ($status | if type == "number" then .
               elif type == "string" then (tonumber? // null)
               else null end) as $code
  | $code != null and $code >= 400;

# {category, severity} for logs that should page, otherwise null.
def classify:
  ((.type // "") | tostring) as $t
  | if $t | IN("limit_wc", "limit_mu", "limit_sul") then
      {category: "brute-force", severity: "critical"}
    elif $t | IN("pwd_leak", "signup_pwd_leak", "reset_pwd_leak") then
      {category: "breached-password", severity: "error"}
    elif $t == "fapi" or ($t == "sapi" and sapi_failed) then
      {category: "management-api-failure", severity: "error"}
    elif $t == "gd_tenant_update" then
      {category: "mfa-settings-change", severity: "error"}
    elif ($t | IN("f", "fp", "fu", "fs")) and is_dashboard then
      {category: "admin-dashboard-failure", severity: "error"}
    else
      null
    end;

# --- PagerDuty event ----------------------------------------------------------

def iso_date:
  type == "string"
  and test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})\\z");

# "Auth0 <type>: <fixed label> (<date>)". Built only from fixed vocabulary:
# the type (stripped to [A-Za-z0-9_]), the label from type_label, and the date
# only if it is a valid ISO timestamp. No free text from the log ever reaches
# the summary, which PagerDuty fans out to SMS, push, email and chat. The
# redacted description goes to custom_details.description instead.
def summary_text:
  . as $log
  | (if ($log.date | iso_date) then $log.date else "unknown date" end) as $date
  | (($log.type // "unknown") | tostring | gsub("[^A-Za-z0-9_]"; "") | .[0:40]) as $type
  | "Auth0 \($type): \($log | type_label) (\($date))";

# A log_id usable as a checkpoint and in a URL, or null.
def valid_log_id:
  (.log_id // null)
  | if type == "string" and test("\\A[A-Za-z0-9]{1,128}\\z") then . else null end;

# The trigger event for one log, or null if the log should not page.
# Only these fields leave the log: type, date and log_id; and, in
# custom_details only, the sanitized description (safe_text), client_name and
# connection (safe_name) and the redacted user_id (safe_user_id). The raw log
# is never included.
# Auth0's schema requires log_id; if one is ever missing or malformed, the
# dedup_key falls back to the log's date and type so retries still dedupe.
def to_alert($source):
  . as $log
  | classify as $class
  | ($log | valid_log_id) as $id
  | if $class == null then null
    else {
      event_action: "trigger",
      dedup_key: (if $id != null then "auth0-\($id)"
                  else "auth0-noid-" + ((($log.date // "") | tostring) + "-" + (($log.type // "") | tostring) | gsub("[^A-Za-z0-9_-]"; "") | .[0:200])
                  end),
      payload: ({
        summary: ($log | summary_text),
        source: $source,
        severity: $class.severity,
        component: "auth0",
        group: "auth0-log-watch",
        class: $class.category,
        custom_details: {
          log_id: $id,
          type: (($log.type // "") | tostring),
          type_description: ($log | type_label),
          category: $class.category,
          description: ($log.description | safe_text),
          user_id: ($log.user_id | safe_user_id),
          client_name: ($log.client_name | safe_name),
          connection: ($log.connection | safe_name)
        }
      }
      + (if ($log.date | iso_date) then {timestamp: $log.date} else {} end)),
      client: "LavaLabsAI/.github auth0-log-watch"
    }
    end;

# One line per log: "ok <log_id> <alert JSON|null>", or "noid - <alert
# JSON|null>" when the log_id is missing or malformed (the caller sends the
# alert but cannot checkpoint at that log). The first two words are never
# empty, so `read kind id alert` cannot shift fields.
# Keeps only the fields the filter reads, each capped by raw_cap before any
# regex work, so per-entry time is bounded however large the raw entry is.
def trim_entry:
  (if type == "object" then . else {} end) as $e
  | {
      log_id: ($e.log_id | raw_cap),
      type: ($e.type | raw_cap),
      date: ($e.date | raw_cap),
      description: ($e.description | raw_cap),
      user_id: ($e.user_id | raw_cap),
      client_name: ($e.client_name | raw_cap),
      connection: ($e.connection | raw_cap),
      details: {response: {statusCode: ((try $e.details.response.statusCode catch null) | raw_cap)}}
    };

def alert_lines($source):
  if type != "array" then error("expected a JSON array of Auth0 log events") else . end
  | .[]
  | trim_entry
  | valid_log_id as $id
  | (if $id != null then "ok \($id)" else "noid -" end) + " " + (to_alert($source) | tojson);
