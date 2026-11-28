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

def credential_keys:
  "password|passwd|pwd|secret|client_secret|api_key|apikey|token|access_token|refresh_token|id_token|authorization";

# Bearer/Basic credentials, JWTs, credential query parameters, and
# credential key/value pairs. A quoted value is redacted whole, including
# spaces, commas, semicolons and escaped quotes, in both `key: "..."` and
# JSON `"key":"..."` forms; an unterminated quote is redacted to the end.
def redact_secrets:
  credential_keys as $keys
  | gsub("(?i)(?<k>bearer|basic)\\s+[A-Za-z0-9._~+/=-]+"; "\(.k) [redacted-token]")
  | gsub("eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*"; "[redacted-token]")
  | gsub("(?i)(?<k>[?&;](access_token|id_token|refresh_token|token|code|client_secret|secret|password|pwd|api_key|apikey|key|sig|signature)=)[^&\\s\"']+"; "\(.k)[redacted]")
  | gsub("(?i)(?<k>\\b(" + $keys + ")\\b[\"']?\\s*[:=]\\s*)\"(?:[^\"\\\\]|\\\\.)*\""; "\(.k)\"[redacted]\"")
  | gsub("(?i)(?<k>\\b(" + $keys + ")\\b[\"']?\\s*[:=]\\s*)'(?:[^'\\\\]|\\\\.)*'"; "\(.k)'[redacted]'")
  | gsub("(?i)(?<k>\\b(" + $keys + ")\\b[\"']?\\s*[:=]\\s*)[\"'][^\"']*$"; "\(.k)[redacted]")
  | gsub("(?i)(?<k>\\b(" + $keys + ")\\b[\"']?\\s*[:=]\\s*)[^\\s\"',;&]+"; "\(.k)[redacted]");

def redact_emails:
  # Quoted local parts, including escaped quotes ("sample\"local"@example.com) ...
  gsub("\"(?:[^\"\\\\]|\\\\.)*\"@[^\\s@<>()\"',;|]+"; "[redacted-email]")
  # ... then everything else around an @, including a bare @domain.
  | gsub("[^\\s@<>()\\[\\]\"',;|]*@[^\\s@<>()\"',;|]+"; "[redacted-email]");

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

# For the user_id field: decode, then redact credentials, emails and IPs. The
# user ID itself is kept (it is the point of the field).
def redact:
  if . == null then null
  else tostring | decode_escapes | redact_secrets | redact_emails | redact_ipv6 | redact_ipv4
  end;

# For free text (description, client_name, connection): also redacts user IDs.
def redact_text:
  if . == null then null
  else tostring | decode_escapes | redact_secrets | redact_user_ids | redact_emails | redact_ipv6 | redact_ipv4
  end;

# True if something that could still hide an email, IP or credential is left
# after decoding and redaction.
def residual_risk:
  test("@|%[0-9A-Fa-f]{2}|\\\\[uUxX]|&#|&[A-Za-z]+;");

# Free text that is safe to forward, or null if empty. After redaction the
# text must be plain ASCII from a short allowlist (no @ % \ & | " < > { } or
# control characters); otherwise it is withheld. Capped at 500 characters.
def safe_text:
  if . == null then null
  else (redact_text | gsub("\\s+"; " ") | gsub("^ | $"; "")) as $t
  | if $t == "" then null
    elif ($t | test("^[A-Za-z0-9 .,:;!?'()\\[\\]/_+=#*-]*$")) then
      (if ($t | length) > 500 then $t[0:497] + "..." else $t end)
    else "[withheld: could not be safely redacted]"
    end
  end;

# user_id after redaction, or "[withheld]" if anything encoded is left.
def safe_user_id:
  if . == null then null
  else redact as $u | if ($u | residual_risk) then "[withheld]" else $u end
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
  and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$");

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
  | if type == "string" and test("^[A-Za-z0-9]{1,128}$") then . else null end;

# The trigger event for one log, or null if the log should not page.
# Only these fields leave the log: type, date and log_id; and, in
# custom_details only, the sanitized description, client_name and connection
# (safe_text) and the redacted user_id (safe_user_id). The raw log is never
# included.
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
          client_name: ($log.client_name | safe_text),
          connection: ($log.connection | safe_text)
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
def alert_lines($source):
  if type != "array" then error("expected a JSON array of Auth0 log events") else . end
  | .[]
  | (if type == "object" then . else {} end)
  | valid_log_id as $id
  | (if $id != null then "ok \($id)" else "noid -" end) + " " + (to_alert($source) | tojson);
