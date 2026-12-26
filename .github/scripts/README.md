# Monitoring scripts (LAV-258)

Scripts behind the two scheduled workflows in `.github/workflows/`. Both run
locally on macOS `/bin/bash` 3.2 and on the Actions runner's bash 5.

| Script | Workflow | What it does |
| --- | --- | --- |
| `site-health.sh` | `site-health.yml` (every 5 min) | Checks the public sites and COrE HQ. Sends a Grafana IRM `trigger` when a site is down and `resolve` only when a site recovers from a recorded failure (a healthy site that was not down sends nothing). |
| `auth0-log-watch.sh` | `auth0-log-watch.yml` (every 10 min) | Reads new Auth0 tenant logs from a checkpoint and sends Grafana IRM `trigger` events for security-relevant logs. |
| `auth0-log-filter.jq` | (used by the watcher) | Decides which logs page, and builds each alert event from validated structured fields only. |
| `lib/clock.sh` | (used by the watcher) | Time-budget clock that never fires early on bash 3.2. |

## Alert delivery: Grafana Cloud IRM

Both scripts POST Events API v2 JSON to a Grafana Cloud IRM integration
webhook. Grafana IRM accepts that shape directly and ignores `routing_key`.

| Workflow | Repo secret (the webhook URL) |
| --- | --- |
| `site-health.yml` | `GRAFANA_IRM_SITE_HEALTH_URL`, one webhook for every site |
| `auth0-log-watch.yml` | `GRAFANA_IRM_AUTH0_URL` |

- **Missing secret:** `site-health.sh` logs a notice and skips alerts (the
  site check and the job's exit status are unchanged). `auth0-log-watch.sh`
  logs a notice and succeeds without reading logs.
- **COrE HQ (`core-hq`)** is checked only when the repo secret
  `SITE_HEALTH_HQ_URL` holds its address. Use the exact sign-in page, which
  answers 2xx when signed out. Unlike the public sites, a redirect (3xx) counts
  as down: HQ redirects signed-out visitors before any page renders, so a
  redirect does not show that its pages work. This repo and its Actions logs are
  public, so the log and job summary show `private address` and the value is
  masked; the alert in Grafana IRM carries the real address. The site id, its
  state and the HTTP status are still public. Missing secret: a notice, and only
  the three public sites are checked; an HQ outage already recorded stays
  recorded, so its alert is resolved once HQ is checked again and is up. A
  malformed address (no full host name, a bad port, or a `user:password@` part)
  is skipped the same way, with a warning, and is never reported as an outage. HQ
  alerts use the same Site Health webhook.
- **https only:** a URL that is not `https://`, or that contains whitespace, a
  control character, a double quote or a backslash, is refused. `site-health.sh`
  warns and skips alerts; `auth0-log-watch.sh` fails the run before reading logs.
- **The URL is a secret.** It is masked in Actions logs with `::add-mask::`,
  never printed, and never on a command line: curl reads it from a config on
  stdin (`--config -`), so it is not visible in `ps`. The event body is written to
  a private (`umask 077`) temp file and sent with `--data-binary @file`.
- **`routing_key`** stays in the payload for Events API v2 shape
  compatibility, but is the constant `grafana-irm`. It is not a secret and does
  not depend on any secret.
- **Success is HTTP 200 or 202** (Grafana IRM answers 200 `Ok.`). A network
  error, 429 or 5xx is retried once after 3 seconds; any other status fails.
- **Site health only resolves on recovery.** Grafana IRM turns a `resolve` with
  no open alert group into a new alert group, so `site-health.sh` never sends
  one for a healthy site that was not down. It keeps the ids of the sites it
  last triggered in `.site-health-state/down` (one id per line, never a URL),
  stored with `actions/cache` like the Auth0 checkpoint (restore the newest
  `site-health-state-` entry, save a new one only when the list changed, also
  when the check step exited 1). The workflow does not cancel a run in progress.
  A `down` entry that is a symlink or not a regular file is never followed or
  read; on write it is renamed to `down.bad.<random>` (not deleted) and replaced
  by a regular file. Only the default branch sends live alerts and uses the
  cache; `workflow_dispatch` on another branch is a dry run with no secret.

  | Before | Now | Sends | State afterwards |
  | --- | --- | --- | --- |
  | healthy or no state | healthy | nothing | unchanged |
  | healthy or no state | down | `trigger` | site recorded down |
  | down | down | `trigger` (deduped by `dedup_key`) | unchanged |
  | down | healthy | `resolve` | site cleared only if the resolve was accepted (HTTP 200/202); else kept, retried next run |

  Missing, empty or corrupt state counts as "nothing was down". With no usable
  webhook, or on a dry run, nothing is sent and the state is not changed.
  A trigger that failed is still recorded (it may have been delivered). If the
  cache is lost while a site is down, that alert is not auto-resolved: close it
  in Grafana IRM by hand.
- The old `PD_KEY_*` secrets are no longer read. They can be deleted on GitHub
  at any time.

## Decision record: Auth0 alerts carry structured fields only

- **Decided by:** Kadeem, 2026-11-28.
- **Decision:** no free text from an Auth0 log reaches the alerting service. Alerts
  contain only fields that are checked against a strict shape, or looked up
  in a fixed table.
- **Replaces:** the earlier approach, which decoded and redacted free text
  (descriptions, client and connection names). Five review rounds each found
  a new way past pattern-based redaction:
  - quoted and unquoted credential values
  - `token/…` and `password.…`
  - emails with `=` or `'` in the local part
  - `%40`, `\uXXXX` and `&#64;` encodings, Base64, JWTs with any prefix
  - look-alike keys (`P@ssw0rd`), line separators
- **Why this is safe by construction:** with no free text in the output,
  there is nothing left to redact.

How alerts are built (`to_alert` in `auth0-log-filter.jq`):
- **From scratch.** Every alert uses explicit object constructors. Input
  objects are never passed through, merged or filtered.
- **Every value** is a constant from a fixed table, or the output of a
  validator that returns one of:
  - the value, only if it matches a strict ASCII pattern anchored with
    `\A…\z` (an enum lookup returns the table's constant, not the input)
  - `"[withheld]"`, if the field is present but invalid
  - `null`, if an *optional* field is absent
- **Required fields** (`log_id`, `date`) are `"[withheld]"` when absent or
  invalid.

## Alert shape

Top level (Events API v2 JSON): `event_action`, `dedup_key`, `payload`
and `client`. The watcher adds `routing_key`, the constant placeholder `grafana-irm`.

| Field | Value |
| --- | --- |
| `event_action` | `"trigger"` (constant) |
| `dedup_key` | `auth0-<log_id>`. If `log_id` is invalid: `auth0-noid-<type>-<date digits>`, or `auth0-noid-<type>-nodate` |
| `client` | `"LavaLabsAI/.github auth0-log-watch"` (constant) |
| `payload.summary` | `Auth0 <type>: <fixed label> (<date>)`, or `(unknown date)` |
| `payload.source` | the configured `AUTH0_DOMAIN` (config, not log data), validated as a host name |
| `payload.severity` | `critical` or `error`, from the type table |
| `payload.component` / `group` | `"auth0"` / `"auth0-log-watch"` (constants) |
| `payload.class` | the category, from the type table |
| `payload.timestamp` | the validated `date`; left out when the date is invalid |
| `payload.custom_details` | see below |

### `custom_details`

The key set is exactly the fields below. `method` and `status` appear only
for `fapi` and `sapi`.

| Field | Type | Validation | Absent | Invalid | Example |
| --- | --- | --- | --- | --- | --- |
| `log_id` | string | `\A[0-9]{20,64}\z` (Auth0 log ids are long decimal strings; the docs show 56 digits) | `"[withheld]"` | `"[withheld]"` | `90020211201185132572079310688835925971249535794074878050` |
| `type` | string | key of the fixed event-type table (the output is the table key) | (no alert) | (no alert) | `limit_wc` |
| `type_description` | string | from the type table | | | `IP blocked after reaching the maximum failed logins into one account` |
| `category` | string | from the type table | | | `brute-force` |
| `outcome` | string | from the type table: `blocked`, `leaked-password`, `failed`, `config-change` | | | `blocked` |
| `date` | string | `\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z\z`; year 2000–2099, a real calendar day, hour ≤ 23, minute and second ≤ 59 | `"[withheld]"` | `"[withheld]"` | `2026-11-28T08:00:01.123Z` |
| `user_id` | string or null | strict allowlist, see below | `null` | `"<provider>|[withheld]"` or `"[withheld]"` | `auth0|5f7c8ec7c33c6c004bbafe82` |
| `client_id` | string or null | `\A[A-Za-z0-9]{32}\z` | `null` | `"[withheld]"` | `AbCdEfGhIjKlMnOpQrStUvWxYz012345` |
| `connection_id` | string or null | `\Acon_[A-Za-z0-9]{16}\z` | `null` | `"[withheld]"` | `con_AbCdEfGhIjKlMnOp` |
| `is_dashboard` | boolean | computed by the filter (see below); only the boolean is sent | `false` | `false` | `true` |
| `ip_class` | string or null | the IP is parsed; only its class is sent, never the address | `null` | `"[withheld]"` | `ipv4-public` |
| `method` | string or null | `GET`/`POST`/`PUT`/`PATCH`/`DELETE`, from an enum table (`fapi`/`sapi` only) | `null` | `"[withheld]"` | `PATCH` |
| `status` | integer or null | 100–599; a number or a 3-digit string, output as a new number (`fapi`/`sapi` only) | `null` | `"[withheld]"` | `403` |
| `lookup` | string | constant: `Open Auth0 Dashboard > Monitoring > Logs and search for this log_id` | | | |

**`ip_class`** values:
- `ipv4-` or `ipv6-`, then one of:
  - `public`
  - `private`: 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7
  - `loopback`
  - `link-local`
  - `other`: unspecified, multicast, reserved and documentation ranges
- IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is classed as IPv4.

**`user_id`** passes unchanged only as `<provider>|<id>`: exactly two
segments, printable ASCII, at most 128 characters.

| Provider | Id shape |
| --- | --- |
| `auth0`, `email`, `sms` | `^[0-9a-f]{24}$` |
| `google-oauth2`, `github`, `apple`, `windowslive`, `facebook`, `twitter`, `linkedin` | `^[0-9]{1,32}$` **and** a value (ignoring leading zeros) above 4294967295 |

The second rule stops a decimal-encoded IPv4 address from passing as an ID:
`google-oauth2|3221225985` is 192.0.2.1.

Anything else becomes `<provider>|[withheld]` when the provider is one of
those or an enterprise strategy (`samlp`, `oidc`, `waad`, `ad`, `adfs`,
`pingfederate`, `okta`); the provider in the output is the table's constant.
Otherwise it becomes `[withheld]`, so an unrecognised provider string is
never echoed.

**`is_dashboard`** is `true` when `client_name` or `connection` names the
Auth0 Dashboard: `All Applications`, `Auth0 Dashboard`, or anything
containing `manage.auth0.com`. The names are read only to compute this
boolean. It also decides whether `f`/`fp`/`fu`/`fs` page.

## What was dropped, and why

These fields are no longer sent at all:
- `description`
- `client_name` and `connection` (the names)
- `user_name`
- `user_agent`
- `hostname`
- the IP address (only `ip_class` remains)
- `details.*` (except the HTTP method and status, through their enums)
- any unknown key

Each of them is free text an attacker can influence through a login form,
a user agent or an API request. Free text cannot be redacted reliably, and
the alerting service sends alerts on to SMS, push, email and chat.

## How responders look things up

Every alert carries `log_id` and a fixed `lookup` hint. Responders:
1. Open **Auth0 Dashboard > Monitoring > Logs**, search for the `log_id`,
   and read the full event there, behind Dashboard authentication. That
   includes the description, client and connection names, the IP and the
   request details.
2. Use `user_id`, `client_id` and `connection_id` to open the user,
   application and connection pages in the Dashboard.

## Trade-offs and limits

- **Identifier fields** (`log_id`, `client_id`, `connection_id`, `user_id`)
  pass any value of the right shape. Auth0 generates these, not end users.
- **GitHub and older Twitter user IDs** (10 digits or fewer) and Apple,
  Windows Live and LinkedIn IDs (not numeric) appear as
  `<provider>|[withheld]`.
- **A 21-digit number** could in theory encode an IPv6 address. It can't be
  told apart from a real Google ID, so it passes.
- **Non-numeric log ids:** the watcher uses the same `log_id` shape for its
  checkpoint. A log with a non-numeric id is alerted with a `noid` dedup
  key, and the checkpoint moves past it. If Auth0 ever returned non-numeric
  ids on the first run, that run fails visibly rather than guessing.
- **Size cap:** every field is capped at 256 characters before any regex
  work, so a 1 MiB entry is processed in well under a second.

## Tests

```sh
bash .github/scripts/tests/test-auth0-log-filter.sh   # validators, alert schema, plant corpus, timing, no-network script paths
bash .github/scripts/tests/test-auth0-log-watch.sh    # watcher: paging, checkpoint, errors, schema and plant via Grafana IRM, HTTP 200/202 vs failures, kill mid-run, clock
bash .github/scripts/tests/test-site-health.sh        # site check: trigger/resolve events, resolve-only-on-recovery state transitions, single webhook, skip, 200/202, failures, URL never printed
```

- **No network:** all suites put `tests/curl-stub.sh` first on `PATH` as
  `curl`, and refuse to run unless `curl` resolves to it.
- **Independent schema:** `tests/alert-schema.jq` restates the allowed alert
  shape without reusing the filter's code.
- **Plant corpus:** `tests/plant-corpus.sh` builds hostile values from every
  review round at runtime. The suites plant them in every field and nested
  location, then check that none appears anywhere in the output.
