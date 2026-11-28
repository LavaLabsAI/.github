# Monitoring scripts (LAV-258)

Scripts behind the two scheduled workflows in `.github/workflows/`. Both run
locally on macOS `/bin/bash` 3.2 and on the Actions runner's bash 5.

| Script | Workflow | What it does |
| --- | --- | --- |
| `site-health.sh` | `site-health.yml` (every 5 min) | Checks the public sites. Sends PagerDuty `trigger` when a site is down and `resolve` when it is up. |
| `auth0-log-watch.sh` | `auth0-log-watch.yml` (every 10 min) | Reads new Auth0 tenant logs from a checkpoint and sends PagerDuty `trigger` events for security-relevant logs. |
| `auth0-log-filter.jq` | (used by the watcher) | Decides which logs page, and builds the PagerDuty event. It decodes, redacts and fail-closes every forwarded field. |

## PagerDuty summary: fixed vocabulary only (deliberate deviation)

The LAV-258 contract asked for an Auth0 alert summary made of the log's
*type, description and date*. **The summary contains no description.** It is:

```
Auth0 <type>: <fixed per-type label> (<ISO date, or "unknown date">)
```

- `<type>` is one of the paged event codes, stripped to `[A-Za-z0-9_]`.
- The label comes from a fixed table in `auth0-log-filter.jq`.
- The date is used only if it is a valid ISO timestamp.

Why: the description is attacker-influenced free text (usernames, emails,
IPs and request fragments can all end up in it). The summary is the most
widely distributed PagerDuty field: SMS, push, email and chat integrations
all get it. Every review round of this filter found another way free text
could carry PII past redaction: quoted and unquoted credential values,
escaped quotes, `%40`, `\uXXXX` and `&#64;` encodings, Base64, and JWTs
without the usual `eyJ` prefix. A summary built only from fixed words cannot
leak, whatever the encoding. **No attacker-controlled text reaches the
summary.**

The description is still available to responders in
`custom_details.description`, on the incident page, under strict rules.

## What reaches PagerDuty from an Auth0 log

Each forwarded string first gets a hard cap of 2,048 characters **before**
any decoding or regex work, so one huge log entry cannot stall a run. Then:

1. **Decode** common escapes: `\uXXXX`, `\xXX`, `%XX` (three passes, so
   `%2540` is undone too), `&#NN;`, `&#xNN;` and a few named entities.
2. **Normalize line separators** (CR, LF, CRLF, tab, VT, FF, U+0085,
   U+2028, U+2029) to single spaces, **before** any redaction.
3. **Redact:**
   - **secrets, to the END OF THE FIELD.** The keywords are password,
     passwd, pwd, token, access_token, refresh_token, id_token, secret,
     client_secret, api_key, apikey, authorization, bearer, basic, cookie,
     set-cookie, session, client_name, connection, otp and code. They match
     case-insensitively, as whole words. Once one appears followed by `:`,
     `=` or whitespace, everything after it is redacted
     (`password: A` + newline + `B` → `password: [redacted]`). There is no
     attempt to find where a value ends. Bare JWTs are redacted too.
   - Auth0 user IDs (`provider|id`) in free text
   - emails
   - IPv6 and IPv4
4. **Check, and fail closed.** The result must be a string of printable
   ASCII from a per-field character set, within a per-field length. It must
   not look Base64- or JWT-encoded:
   - a run of 16+ Base64 characters
   - a padded Base64 token
   - 8+ characters mixing letters and digits, or with a lowercase letter
     directly before an uppercase one
   - three dot-separated base64url segments

   Anything else becomes `[withheld]`.

| Field | Character set | Length |
| --- | --- | --- |
| `custom_details.description` | letters, digits, space, `.,:;!?'()[]/_+=#*-` | cut at 500 |
| `custom_details.client_name`, `connection` | letters, digits, space, `._:/()'[]-` | withheld over 128 |
These rules over-withhold on purpose. For example:
- host names such as `manage.auth0.com` and long identifiers such as
  `Username-Password-Authentication` are withheld
- `Wrong code entered` becomes `Wrong code [redacted]`
- `Leaked password from …` becomes `Leaked password [redacted]`

Non-string values (numbers, objects, arrays) are always withheld. The raw
log is never forwarded.

### `custom_details.user_id`: strict allowlist

`user_id` gets no pattern-based redaction. It passes **unchanged only** when
it is exactly `<provider>|<id>`: two segments, printable ASCII, at most 128
characters, with an id of the provider's known shape.

| Provider | Id shape |
| --- | --- |
| `auth0`, `email`, `sms` | `^[0-9a-f]{24}$` |
| `google-oauth2`, `github`, `apple`, `windowslive`, `facebook`, `twitter`, `linkedin` | `^[0-9]{1,32}$` |

Anything else becomes `<provider>|[withheld]` when the provider is one of
those or a known enterprise strategy (`samlp`, `oidc`, `waad`, `ad`, `adfs`,
`pingfederate`, `okta`). That includes every multi-segment enterprise ID such
as `samlp|conn|…`. Otherwise it becomes `[withheld]`: an unrecognised provider
string is never echoed. A non-string is `[withheld]`.

Trade-offs:
- Apple, Windows Live and LinkedIn IDs are usually not numeric, so they
  normally appear as `<provider>|[withheld]`.
- A decimal number under a numeric provider passes, because it can't be
  told apart from a real social ID (for example a decimal-encoded IPv4,
  `google-oauth2|3221225985`).

## Tests

```sh
bash .github/scripts/tests/test-auth0-log-filter.sh   # filter, summary, redaction, timing, no-network script paths
bash .github/scripts/tests/test-auth0-log-watch.sh    # watcher integration: paging, checkpoint, errors, kill mid-run
```

Both suites put `tests/curl-stub.sh` first on `PATH` as `curl`, and refuse to
run unless `curl` resolves to it, so they never touch the network. Fixtures
use documentation-reserved emails and IPs. Credential values are obviously
synthetic (`SYNTHETIC…`), and token-shaped or encoded values are built at
runtime.
