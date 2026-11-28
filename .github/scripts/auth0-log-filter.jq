# Auth0 log classification and redaction for auth0-log-watch.sh (LAV-258).
#
# A jq module: definitions only. Use it with
#   jq -r -L .github/scripts --arg source <domain> \
#     'include "auth0-log-filter"; alert_lines($source)' page.json
#
# alert_lines takes one page from GET /api/v2/logs (a JSON array) and prints
# one line per log, in input order:
#   <log_id> <PagerDuty Events API v2 trigger event as JSON, or null>
# The event has no routing_key; the caller adds it from the environment.
#
# Event codes and labels come from Auth0's log event type codes page:
#   https://auth0.com/docs/deploy-monitor/logs/log-event-type-codes
# The admin (Dashboard) matching is a heuristic; see is_dashboard below and
# the LAV-258 pull request for which parts the docs define and which they don't.

# --- Redaction --------------------------------------------------------------
# Over-redacting is acceptable; leaking an email or IP into PagerDuty is not.

# Bearer/Basic credentials, JWTs, and credential-looking query parameters or
# key=value pairs. Auth0 descriptions should not contain these, but nothing
# forwarded to PagerDuty may carry one if they ever do.
def redact_secrets:
  gsub("(?i)(?<k>bearer|basic)\\s+[A-Za-z0-9._~+/=-]+"; "\(.k) [redacted-token]")
  | gsub("eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*"; "[redacted-token]")
  | gsub("(?i)(?<k>[?&;](access_token|id_token|refresh_token|token|code|client_secret|secret|password|pwd|api_key|apikey|key|sig|signature)=)[^&\\s\"']+"; "\(.k)[redacted]")
  | gsub("(?i)(?<k>\\b(password|passwd|pwd|secret|client_secret|api_key|apikey|token|access_token|refresh_token|authorization)\\b[\"']?\\s*[:=]\\s*[\"']?)[^\\s\"',;&]+"; "\(.k)[redacted]");

def redact_emails:
  # Quoted local parts ("john doe"@example.com) ...
  gsub("\"[^\"]*\"@[^\\s@<>()\"',;|]+"; "[redacted-email]")
  # ... URL-encoded @ (john.doe%40example.com) ...
  | gsub("(?i)[^\\s@<>()\\[\\]\"',;|]*%40[^\\s@<>()\"',;|]+"; "[redacted-email]")
  # ... then everything else around an @, including a bare @domain.
  | gsub("[^\\s@<>()\\[\\]\"',;|]*@[^\\s@<>()\"',;|]+"; "[redacted-email]");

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

def redact:
  if . == null then null
  else tostring | redact_secrets | redact_emails | redact_ipv6 | redact_ipv4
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
  }[(.type // "") | tostring] // ((.type // "unknown") | tostring);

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

# "Auth0 <type>: <description> (<date>)", emails and IPs redacted, at most
# 1024 characters (the PagerDuty summary limit).
def summary_text:
  . as $log
  | (($log.description // "") | redact) as $description
  | (if $description == "" then ($log | type_label) else $description end) as $text
  | "Auth0 \(($log.type // "unknown") | tostring): \($text) (\(($log.date // "unknown date") | tostring))"
  | if length > 1024 then .[0:1021] + "..." else . end;

# A log_id usable as a checkpoint and in a URL, or null.
def valid_log_id:
  (.log_id // null)
  | if type == "string" and test("^[A-Za-z0-9]{1,128}$") then . else null end;

# The trigger event for one log, or null if the log should not page.
# Only these fields leave the log: type, the redacted description, date,
# log_id, and the redacted user_id, client_name and connection (in
# custom_details). The raw log is never included.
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
          user_id: ($log.user_id | redact),
          client_name: ($log.client_name | redact),
          connection: ($log.connection | redact)
        }
      }
      + (if ($log.date | type) == "string"
            and ($log.date | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$"))
         then {timestamp: $log.date} else {} end)),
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
