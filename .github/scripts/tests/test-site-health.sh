#!/usr/bin/env bash
# Offline tests for site-health.sh (LAV-258, Grafana IRM).
#
# The shared stub "curl" (tests/curl-stub.sh), first on PATH, answers every
# request from local files. Nothing reaches the network: the stub never calls
# the real curl, and the test stops if "curl" does not resolve to it.
# Checks the trigger and resolve events, that every event goes to the single
# webhook URL from GRAFANA_IRM_SITE_HEALTH_URL, the missing/invalid-URL skip,
# that HTTP 200 and 202 are success and other statuses are failures, retries,
# and that the webhook URL never appears in the log, in curl's argv or in an
# event body.
#
# Run: bash .github/scripts/tests/test-site-health.sh   (bash 3.2+, jq)

# shellcheck disable=SC2016 # bash -c bodies are single-quoted on purpose: $1, $2 are their own args
set -uo pipefail

tests_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$(cd "$tests_dir/.." && pwd)/site-health.sh"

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
expect() { # <name> <command...>
  local name="$1"
  shift
  if "$@" >/dev/null 2>&1; then ok "$name"; else not_ok "$name"; fi
}

# The webhook URL is a secret: its path carries a token.
readonly IRM_TOKEN="test-site-webhook-token-3c1e"
readonly IRM_URL="https://irm.grafana.test/integrations/v1/formatted_webhook/$IRM_TOKEN/"

UP=lavalabs=https://up.sites.test
UP2=t2do=https://redirect.sites.test
DOWN=dev-dashboard=https://down.sites.test

# run_case <name> [extra env assignments...] -- <site args...>
# Sets case_dir, out and rc. The default env has the webhook URL set; pass
# GRAFANA_IRM_SITE_HEALTH_URL= (or another value) to override it.
run_case() {
  local name="$1"
  shift
  local envs=()
  while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
    envs+=("$1")
    shift
  done
  shift
  case_dir="$tmp/$name"
  mkdir -p "$case_dir/stub"
  : >"$case_dir/summary.md"
  out="$(env -u GITHUB_ACTIONS -u GITHUB_RUN_ID -u GITHUB_REPOSITORY \
    PATH="$stub_dir:$PATH" STUB_STATE="$case_dir/stub" \
    GRAFANA_IRM_SITE_HEALTH_URL="$IRM_URL" SITE_HEALTH_RETRY_DELAY=0 \
    GITHUB_STEP_SUMMARY="$case_dir/summary.md" \
    ${envs[@]+"${envs[@]}"} "$BASH" "$script" "$@" 2>&1 </dev/null)"
  rc=$?
}

irm_count() { cat "$case_dir/stub/irm-count" 2>/dev/null || echo 0; }
irm_count_is() { [ "$(irm_count)" = "$1" ]; }
irm_event() { cat "$case_dir/stub/irm-$1.json"; } # 1-based, in send order
# Every event the stub received, one JSON object per line.
irm_events() {
  local i=1 n
  n="$(irm_count)"
  while [ "$i" -le "$n" ]; do
    cat "$case_dir/stub/irm-$i.json"
    echo
    i=$((i + 1))
  done
}
event_for() { # <dedup_key> -> the first event with that dedup_key
  irm_events | jq -c --arg d "$1" 'select(.dedup_key == $d)' | head -n 1
}
out_has() { printf '%s' "$out" | grep -q -- "$1"; }
out_lacks() { ! printf '%s' "$out" | grep -F -q -- "$1"; }
# Number of requests the stub saw for the webhook (any irm.grafana.test URL).
irm_requests() { grep -c -F -- 'irm.grafana.test' "$case_dir/stub/requests.log" 2>/dev/null || true; }
only_the_webhook_url() { # every irm request used exactly $IRM_URL
  [ "$(grep -F -- 'irm.grafana.test' "$case_dir/stub/requests.log" | sort -u)" = "$IRM_URL" ]
}
# Every webhook send started with --disable (first argument) and passed
# --globoff: the stub logs a violation and refuses the request otherwise.
sends_hardened() {
  [ ! -e "$case_dir/stub/irm-argv-violations" ] \
    && [ "$(wc -l <"$case_dir/stub/irm-argv-ok" 2>/dev/null | tr -d ' ')" = "$(irm_count)" ] \
    && [ "$(irm_count)" -gt 0 ] \
    && ! grep -F -- '--config -' "$case_dir/stub/argv.log" | grep -v -q '^--disable ' \
    && grep -F -- '--config -' "$case_dir/stub/argv.log" | grep -q -- '--globoff'
}
# The URL (and its token) is nowhere in the log, curl's argv, a body, the summary.
no_url_leaks() {
  local f
  for f in "$case_dir/stub/argv.log" "$case_dir/summary.md" "$case_dir"/stub/irm-*.json; do
    [ -f "$f" ] || continue
    if grep -F -q -e "$IRM_TOKEN" -e "irm.grafana.test" "$f"; then return 1; fi
  done
  ! printf '%s' "$out" | grep -v '^::add-mask::' | grep -F -q -e "$IRM_TOKEN" -e "irm.grafana.test"
}

# ---------------------------------------------------------------------------
echo "== one site down, one up: trigger and resolve to the single webhook"
run_case mixed -- "$DOWN" "$UP"
expect "exit 1 (a site is down)" [ "$rc" -eq 1 ]
expect "two events sent, one per site" irm_count_is 2
expect "all requests to the webhook used the one URL from the secret" only_the_webhook_url
expect "trigger for the down site: event_action, dedup_key, severity" \
  jq -e '.event_action == "trigger" and .dedup_key == "site-down-dev-dashboard" and .payload.severity == "critical"' <<<"$(event_for site-down-dev-dashboard)"
expect "trigger payload: summary, source, component, group, class, client" \
  jq -e '.payload.summary == "dev-dashboard (https://down.sites.test) is down: HTTP 503"
         and .payload.source == "https://down.sites.test" and .payload.component == "dev-dashboard"
         and .payload.group == "site-health" and .payload.class == "site-down"
         and .client == "LavaLabsAI/.github site-health"
         and (.payload.timestamp | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$"))' <<<"$(event_for site-down-dev-dashboard)"
expect "trigger custom_details: site, url, reason" \
  jq -e '.payload.custom_details == {site: "dev-dashboard", url: "https://down.sites.test", reason: "HTTP 503"}' <<<"$(event_for site-down-dev-dashboard)"
expect "trigger top-level keys are the Events API v2 shape (with routing_key)" \
  jq -e 'keys == ["client", "dedup_key", "event_action", "payload", "routing_key"]' <<<"$(event_for site-down-dev-dashboard)"
expect "resolve for the up site: same dedup_key scheme, no payload" \
  jq -e '.event_action == "resolve" and .dedup_key == "site-down-lavalabs" and (has("payload") | not)' <<<"$(event_for site-down-lavalabs)"
expect "routing_key is the constant placeholder in every event" \
  [ "$(irm_events | jq -r -s 'map(.routing_key) | unique | join(",")')" = "grafana-irm" ]
expect "the down site's error annotation is logged" out_has '::error title=Site down::dev-dashboard (https://down.sites.test) is down: HTTP 503'
expect "the webhook URL is nowhere in the log, argv, bodies or summary" no_url_leaks
expect "every webhook send passes --disable as its first argument and --globoff" sends_hardened

echo "== every site up: resolves only, exit 0, 3xx counts as up"
run_case allup -- "$UP" "$UP2"
expect "exit 0" [ "$rc" -eq 0 ]
expect "two resolve events" irm_count_is 2
expect "only resolve events" \
  [ "$(irm_events | jq -r -s 'map(.event_action) | unique | join(",")')" = "resolve" ]
expect "log says all sites up" out_has 'All 2 site(s) up\.'
expect "job summary column is Grafana IRM" grep -q '| Site | URL | State | Detail | Grafana IRM |' "$case_dir/summary.md"
expect "job summary has no PagerDuty wording" bash -c '! grep -q -i pagerduty "$1"' _ "$case_dir/summary.md"

echo "== every site id shares the one webhook (no per-site keys)"
run_case onekey -- "$UP" "lavalabs2=https://up.sites.test" "dev-dashboard=https://up.sites.test"
expect "every site sent an event" irm_count_is 3
expect "all events went to the same URL" only_the_webhook_url
expect "old per-site PD_KEY_* secrets are not read by the script" \
  bash -c '! grep -q "PD_KEY" "$1"' _ "$script"

echo "== missing GRAFANA_IRM_SITE_HEALTH_URL: notice, no alerts, same exit status"
run_case nourl GRAFANA_IRM_SITE_HEALTH_URL= -- "$DOWN" "$UP"
expect "down site still fails the job (exit 1)" [ "$rc" -eq 1 ]
expect "skip notice names the missing secret" out_has '::notice title=Grafana IRM alerts skipped::GRAFANA_IRM_SITE_HEALTH_URL is empty or unset'
expect "nothing was sent to the webhook" irm_count_is 0
expect "no request to any irm host" [ "$(irm_requests)" = "0" ]
expect "summary says skipped" grep -q 'skipped (no webhook)' "$case_dir/summary.md"
run_case nourl-up GRAFANA_IRM_SITE_HEALTH_URL= -- "$UP"
expect "all up and no URL: exit 0" [ "$rc" -eq 0 ]

echo "== the webhook URL must be https"
for bad in "http://irm.grafana.test/hook" "ftp://irm.grafana.test/hook" "https://" 'https://irm.grafana.test/a"b' 'https://irm.grafana.test/a\b' "https://irm.grafana.test/a b" "https://irm.grafana.test/a'b" "https://irm.grafana.test/'"; do
  run_case badurl GRAFANA_IRM_SITE_HEALTH_URL="$bad" -- "$DOWN"
  expect "rejected '$bad': warning, no request" [ "$(irm_requests)" = "0" ]
  expect "rejected '$bad': warning names the variable" out_has '::warning title=Grafana IRM alerts skipped::GRAFANA_IRM_SITE_HEALTH_URL is not a usable https URL'
  expect "rejected '$bad': exit status still from the site check (1)" [ "$rc" -eq 1 ]
  expect "rejected '$bad': value not echoed" out_lacks "irm.grafana.test"
done

echo "== brace/bracket URLs are sent as one transfer (--globoff), apostrophes are not accepted"
run_case braces GRAFANA_IRM_SITE_HEALTH_URL='https://irm.grafana.test/h/{a,b}/[1-2]/' -- "$DOWN"
expect "a URL with { } , [ ] is accepted and sent exactly once" irm_count_is 1
expect "brace URL: hardened send (--disable first, --globoff)" sends_hardened
run_case apos GRAFANA_IRM_SITE_HEALTH_URL="https://irm.grafana.test/it's" -- "$DOWN"
expect "apostrophe URL: nothing sent" irm_count_is 0
expect "apostrophe URL: warning, exit status from the site check" bash -c '[ "$2" -eq 1 ] && printf "%s" "$1" | grep -q "Grafana IRM alerts skipped::GRAFANA_IRM_SITE_HEALTH_URL is not a usable https URL"' _ "$out" "$rc"

echo "== HTTP 200 and 202 are success; other statuses are failures"
for st in 200 202; do
  run_case "ok$st" STUB_IRM_STATUS="$st" -- "$DOWN"
  expect "HTTP $st: accepted message, no warning" bash -c 'printf "%s" "$1" | grep -q "Grafana IRM trigger for dev-dashboard: accepted (HTTP $2" && ! printf "%s" "$1" | grep -q "::warning"' _ "$out" "$st"
  expect "HTTP $st: one attempt (no retry)" irm_count_is 1
  expect "HTTP $st: summary says trigger sent" grep -q 'trigger sent' "$case_dir/summary.md"
done
run_case okdefault -- "$UP"
expect "default answer (HTTP 200, body Ok.) is accepted" out_has 'Grafana IRM resolve for lavalabs: accepted (HTTP 200)'
for st in 400 401 404; do
  run_case "bad$st" STUB_IRM_STATUS="$st" -- "$UP"
  expect "HTTP $st: warning with the status" out_has "::warning title=Grafana IRM resolve failed::lavalabs: HTTP $st"
  expect "HTTP $st: not retried (one attempt)" irm_count_is 1
  expect "HTTP $st: an alert failure never changes the exit status (site up -> 0)" [ "$rc" -eq 0 ]
  expect "HTTP $st: summary says FAILED" grep -q 'resolve FAILED' "$case_dir/summary.md"
  expect "HTTP $st: no URL in the log" no_url_leaks
done
for st in 429 500 503; do
  run_case "retry$st" STUB_IRM_STATUS="$st" -- "$UP"
  expect "HTTP $st: retried once (two attempts), then a warning" bash -c '[ "$1" = 2 ]' _ "$(irm_count)"
  expect "HTTP $st: warning with the status" out_has "::warning title=Grafana IRM resolve failed::lavalabs: HTTP $st"
  expect "HTTP $st: exit status unchanged (0)" [ "$rc" -eq 0 ]
done
run_case failtrigger STUB_IRM_FAIL_DEDUP=site-down-dev-dashboard -- "$DOWN" "$UP"
expect "one event failing does not stop the next: both sent (trigger twice + resolve)" irm_count_is 3
expect "the other site's resolve is still accepted" out_has 'Grafana IRM resolve for lavalabs: accepted'
expect "failed trigger is warned about and the job still fails for the down site" bash -c '[ "$1" -eq 1 ]' _ "$rc"

echo "== the webhook URL is secret: masked on Actions, never printed, not in argv"
run_case mask GITHUB_ACTIONS=true -- "$DOWN" "$UP"
expect "::add-mask:: is emitted for the webhook URL" out_has "^::add-mask::$IRM_URL\$"
expect "outside ::add-mask:: the URL and its token are nowhere in the log" no_url_leaks
expect "the URL reached curl through a stdin config, not argv (argv has no url)" \
  bash -c '! grep -F -q -e "irm.grafana.test" -e "$2" "$1"' _ "$case_dir/stub/argv.log" "$IRM_TOKEN"
expect "curl was given --config -" grep -q -e '--config -' "$case_dir/stub/argv.log"
run_case nomask -- "$UP"
expect "no ::add-mask:: outside Actions" bash -c '! printf "%s" "$1" | grep -q "^::add-mask::"' _ "$out"
run_case allfail STUB_IRM_STATUS=500 -- "$DOWN"
expect "even on failure the URL is not printed" no_url_leaks

echo "== dry run: prints the event, sends nothing, never prints the URL"
run_case dry SITE_HEALTH_DRY_RUN=1 -- "$DOWN"
event="$(printf '%s\n' "$out" | sed -n '/^DRY RUN/{n;p;}')"
expect "dry run prints the trigger event with the placeholder routing_key" \
  jq -e '.routing_key == "grafana-irm" and .event_action == "trigger" and .dedup_key == "site-down-dev-dashboard"' <<<"$event"
expect "dry run sends nothing to the webhook" irm_count_is 0
expect "dry run does not print the URL" no_url_leaks

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
