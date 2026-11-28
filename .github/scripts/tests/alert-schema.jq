# Independent schema for Auth0 alert events (LAV-258 tests only).
# Written separately from auth0-log-filter.jq on purpose: it restates the
# allowed shape instead of reusing the filter's validators, so a bug in a
# validator cannot also hide in the test.
#
# alert_problems($with_routing_key): [] when the event matches the schema,
# otherwise a list of short problem names. With $with_routing_key true the
# top level must also carry routing_key (the event as sent by the watcher).

def W: "[withheld]";
def re($r): type == "string" and test($r);
def date_re: "\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,3})?Z\\z";
def known_types: ["f", "fapi", "fp", "fs", "fu", "gd_tenant_update", "limit_mu", "limit_sul", "limit_wc",
                  "pwd_leak", "reset_pwd_leak", "sapi", "signup_pwd_leak"];
def common_keys: ["category", "client_id", "connection_id", "date", "ip_class", "is_dashboard", "log_id",
                  "lookup", "outcome", "type", "type_description", "user_id"];
def management_keys: (common_keys + ["method", "status"]) | sort;
def ip_classes: ["ipv4-public", "ipv4-private", "ipv4-loopback", "ipv4-link-local", "ipv4-other",
                 "ipv6-public", "ipv6-private", "ipv6-loopback", "ipv6-link-local", "ipv6-other"];
def user_id_ok:
  . == null or . == W
  or re("\\A(auth0|email|sms)\\|[0-9a-f]{24}\\z")
  or re("\\A(google-oauth2|github|apple|windowslive|facebook|twitter|linkedin)\\|[0-9]{10,32}\\z")
  or re("\\A(auth0|email|sms|google-oauth2|github|apple|windowslive|facebook|twitter|linkedin|samlp|oidc|waad|ad|adfs|pingfederate|okta)\\|\\[withheld\\]\\z");

def detail_problems:
  . as $d
  | [
      (if ($d | type) != "object" then "custom_details not an object" else empty end),
      (if ($d.type | IN(known_types[])) then empty else "type" end),
      (if ($d | keys) == (if ($d.type | IN("fapi", "sapi")) then management_keys else common_keys end) then empty else "custom_details keys" end),
      (if ($d.log_id | . == W or re("\\A[0-9]{20,64}\\z")) then empty else "log_id" end),
      (if ($d.date | . == W or re(date_re)) then empty else "date" end),
      (if ($d.user_id | user_id_ok) then empty else "user_id" end),
      (if ($d.client_id | . == null or . == W or re("\\A[A-Za-z0-9]{32}\\z")) then empty else "client_id" end),
      (if ($d.connection_id | . == null or . == W or re("\\Acon_[A-Za-z0-9]{16}\\z")) then empty else "connection_id" end),
      (if ($d.is_dashboard | type) == "boolean" then empty else "is_dashboard" end),
      (if ($d.ip_class | . == null or . == W or IN(ip_classes[])) then empty else "ip_class" end),
      (if ($d.category | IN("brute-force", "breached-password", "management-api-failure", "mfa-settings-change", "admin-dashboard-failure")) then empty else "category" end),
      (if ($d.outcome | IN("blocked", "leaked-password", "failed", "config-change")) then empty else "outcome" end),
      (if ($d.type_description | re("\\A[A-Za-z ,()-]{1,100}\\z")) then empty else "type_description" end),
      (if $d.lookup == "Open Auth0 Dashboard > Monitoring > Logs and search for this log_id" then empty else "lookup" end),
      (if ($d | has("method")) and ($d.method | (. == null or . == W or IN("GET", "POST", "PUT", "PATCH", "DELETE")) | not) then "method" else empty end),
      (if ($d | has("status")) and ($d.status | (. == null or . == W or (type == "number" and . == floor and . >= 100 and . <= 599)) | not) then "status" else empty end)
    ];

def alert_problems($with_routing_key):
  . as $a
  | if ($a | type) != "object" then ["not an object"]
    else [
      (if ($a | keys) == ((["client", "dedup_key", "event_action", "payload"] + (if $with_routing_key then ["routing_key"] else [] end)) | sort) then empty else "top-level keys" end),
      (if $a.event_action == "trigger" then empty else "event_action" end),
      (if $a.client == "LavaLabsAI/.github auth0-log-watch" then empty else "client" end),
      (if ($a.dedup_key | re("\\Aauth0-([0-9]{20,64}|noid-[a-z_]+-([0-9]{14,17}|nodate))\\z")) then empty else "dedup_key" end),
      (if ($a.payload | type) == "object" and (($a.payload | keys) - ["timestamp"]) == ["class", "component", "custom_details", "group", "severity", "source", "summary"] then empty else "payload keys" end),
      (if ($a.payload.timestamp | . == null or re(date_re)) then empty else "timestamp" end),
      (if ($a.payload.severity | IN("critical", "error")) then empty else "severity" end),
      (if $a.payload.component == "auth0" and $a.payload.group == "auth0-log-watch" then empty else "component/group" end),
      (if $a.payload.class == $a.payload.custom_details.category then empty else "class" end),
      (if ($a.payload.summary | re("\\AAuth0 [a-z_]+: [A-Za-z ,()-]+ \\((unknown date|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z)\\)\\z")) then empty else "summary" end),
      (if ($a.payload.source | re("\\A[A-Za-z0-9.-]{1,253}\\z")) then empty else "source" end)
    ] + ($a.payload.custom_details | detail_problems)
    end;
