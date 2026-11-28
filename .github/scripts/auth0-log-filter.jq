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

def redact_emails:
  gsub("[^\\s@<>()\\[\\]\"',;|]+@[^\\s@<>()\"',;|]+"; "[redacted-email]");

def redact_ipv6:
  # Anything with "::" (compressed form, ::1, ::ffff:1.2.3.4) ...
  gsub("(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){1,7}:[0-9A-Fa-f:.]*"; "[redacted-ip]")
  # ... and full forms with 4 to 8 groups. Times like 12:30:45 have only
  # 3 groups and are left alone.
  | gsub("(?<![0-9A-Za-z:.])[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){3,7}(?:\\.[0-9]{1,3}){0,3}"; "[redacted-ip]");

def redact_ipv4:
  gsub("(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])"; "[redacted-ip]");

def redact:
  if . == null then null
  else tostring | redact_emails | redact_ipv6 | redact_ipv4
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
    "gd_tenant_update": "Multi-factor tenant settings updated",
    "f": "Failed login",
    "fp": "Failed login due to invalid password",
    "fu": "Failed login due to invalid username",
    "fs": "Failed signup"
  }[(.type // "") | tostring] // ((.type // "unknown") | tostring);

# True when client_name or connection names the Auth0 Dashboard. Auth0's docs
# do not define a Dashboard value for these fields, so this matches the values
# named in LAV-258: client_name "All Applications", or a client_name or
# connection that mentions the Dashboard ("dashboard" as a word, or
# manage.auth0.com).
def is_dashboard:
  ((.client_name // "") | tostring | ascii_downcase) as $client
  | ((.connection // "") | tostring | ascii_downcase) as $connection
  | $client == "all applications"
    or ([$client, $connection] | any(test("\\bdashboard\\b|manage\\.auth0\\.com")));

# {category, severity} for logs that should page, otherwise null.
def classify:
  ((.type // "") | tostring) as $t
  | if $t | IN("limit_wc", "limit_mu", "limit_sul") then
      {category: "brute-force", severity: "critical"}
    elif $t | IN("pwd_leak", "signup_pwd_leak", "reset_pwd_leak") then
      {category: "breached-password", severity: "error"}
    elif $t == "fapi" then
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

# The trigger event for one log, or null if the log should not page.
# Only these fields leave the log: type, the redacted description, date,
# log_id, and the redacted user_id, client_name and connection (in
# custom_details). The raw log is never included.
def to_alert($source):
  . as $log
  | classify as $class
  | if $class == null then null
    else {
      event_action: "trigger",
      dedup_key: "auth0-\($log.log_id)",
      payload: ({
        summary: ($log | summary_text),
        source: $source,
        severity: $class.severity,
        component: "auth0",
        group: "auth0-log-watch",
        class: $class.category,
        custom_details: {
          log_id: $log.log_id,
          type: $log.type,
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

def alert_lines($source):
  if type != "array" then error("expected a JSON array of Auth0 log events") else . end
  | .[]
  | "\((.log_id // "") | tostring) \(to_alert($source) | tojson)";
