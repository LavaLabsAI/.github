#!/usr/bin/env bash
# Offline tests for site-health.sh (LAV-258, Grafana IRM).
#
# The shared stub "curl" (tests/curl-stub.sh), first on PATH, answers every
# request from local files. Nothing reaches the network: the stub never calls
# the real curl, and the test stops if "curl" does not resolve to it.
# Checks the trigger and resolve events, that resolve is sent ONLY when a site
# recovers from a recorded failure (never for a healthy site that was not
# down), the down-state transitions and file (healthy->healthy, ->down, still
# down, recovery, failed resolve retried, cold start, corrupt state), that
# every event goes to the single webhook URL from GRAFANA_IRM_SITE_HEALTH_URL,
# the missing/invalid-URL skip, that HTTP 200 and 202 are success and other
# statuses are failures, retries, and that the webhook URL never appears in
# the log, in curl's argv, in an event body or in the state file. Also checks the
# COrE HQ site: only with its secret, and its address never in the log or summary.
#
# Run: bash .github/scripts/tests/test-site-health.sh   (bash 3.2+, jq)

# shellcheck disable=SC2016 # bash -c bodies are single-quoted on purpose: $1, $2 are their own args
set -uo pipefail

tests_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$(cd "$tests_dir/.." && pwd)/site-health.sh"

tmp="$(mktemp -d)" || exit 2
cleanup() {
  # Some cases chmod a directory read-only; make everything removable first.
  find "$tmp" -type d -exec chmod u+rwx {} + 2>/dev/null
  # Symlinks are unlinked, never followed (find does not descend into them).
  find "$tmp" -type l -exec rm -f -- {} + 2>/dev/null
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

# Like expect, but evaluates a shell snippet in this shell (so it can call the
# helper functions and read $out, $rc, $cur_state).
expect_sh() { # <name> <snippet>
  if (eval "$2") >/dev/null 2>&1; then ok "$1"; else not_ok "$1"; fi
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
# State: the down-state dir is "$case_dir/state" unless STATE_DIR is set (to
# chain runs). SEED (space-separated site ids) pre-writes the "down" file; the
# default is no state at all (cold start).
STATE_DIR=""
SEED=""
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
  : >"$case_dir/github-output"
  cur_state="${STATE_DIR:-$case_dir/state}"
  if [ -n "$SEED" ]; then
    mkdir -p "$cur_state"
    # shellcheck disable=SC2086 # word splitting of the id list is the point
    printf '%s\n' $SEED >"$cur_state/down"
  fi
  out="$(env -u GITHUB_ACTIONS -u GITHUB_RUN_ID -u GITHUB_REPOSITORY \
    PATH="$stub_dir:$PATH" STUB_STATE="$case_dir/stub" \
    GRAFANA_IRM_SITE_HEALTH_URL="$IRM_URL" SITE_HEALTH_RETRY_DELAY=0 \
    GITHUB_STEP_SUMMARY="$case_dir/summary.md" GITHUB_OUTPUT="$case_dir/github-output" \
    SITE_HEALTH_STATE_DIR="$cur_state" \
    ${envs[@]+"${envs[@]}"} "$BASH" "$script" "$@" 2>&1 </dev/null)"
  rc=$?
}

state_ids() { sort "$cur_state/down" 2>/dev/null | tr '\n' ' ' | sed 's/ $//'; } # "" if none
state_is() { [ "$(state_ids)" = "$1" ]; }
state_changed_output() { grep -q '^state_changed=true$' "$case_dir/github-output"; }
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
SEED="lavalabs" run_case mixed -- "$DOWN" "$UP"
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

echo "== every site up after being down: resolves only, exit 0, 3xx counts as up"
SEED="lavalabs t2do" run_case allup -- "$UP" "$UP2"
expect "exit 0" [ "$rc" -eq 0 ]
expect "two resolve events" irm_count_is 2
expect "both sites cleared from the state" state_is ""
expect "only resolve events" \
  [ "$(irm_events | jq -r -s 'map(.event_action) | unique | join(",")')" = "resolve" ]
expect "log says all sites up" out_has 'All 2 site(s) up\.'
expect "job summary column is Grafana IRM" grep -q '| Site | URL | State | Detail | Grafana IRM |' "$case_dir/summary.md"
expect "job summary has no PagerDuty wording" bash -c '! grep -q -i pagerduty "$1"' _ "$case_dir/summary.md"

echo "== every site id shares the one webhook (no per-site keys)"
SEED="lavalabs lavalabs2 dev-dashboard" run_case onekey -- "$UP" "lavalabs2=https://up.sites.test" "dev-dashboard=https://up.sites.test"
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
SEED=lavalabs run_case okdefault -- "$UP"
expect "default answer (HTTP 200, body Ok.) is accepted" out_has 'Grafana IRM resolve for lavalabs: accepted (HTTP 200)'
for st in 400 401 404; do
  SEED=lavalabs run_case "bad$st" STUB_IRM_STATUS="$st" -- "$UP"
  expect "HTTP $st: warning with the status" out_has "::warning title=Grafana IRM resolve failed::lavalabs: HTTP $st"
  expect "HTTP $st: not retried (one attempt)" irm_count_is 1
  expect "HTTP $st: an alert failure never changes the exit status (site up -> 0)" [ "$rc" -eq 0 ]
  expect "HTTP $st: summary says FAILED" grep -q 'resolve FAILED' "$case_dir/summary.md"
  expect "HTTP $st: no URL in the log" no_url_leaks
done
for st in 429 500 503; do
  SEED=lavalabs run_case "retry$st" STUB_IRM_STATUS="$st" -- "$UP"
  expect "HTTP $st: retried once (two attempts), then a warning" bash -c '[ "$1" = 2 ]' _ "$(irm_count)"
  expect "HTTP $st: warning with the status" out_has "::warning title=Grafana IRM resolve failed::lavalabs: HTTP $st"
  expect "HTTP $st: exit status unchanged (0)" [ "$rc" -eq 0 ]
done
SEED=lavalabs run_case failtrigger STUB_IRM_FAIL_DEDUP=site-down-dev-dashboard -- "$DOWN" "$UP"
expect "one event failing does not stop the next: both sent (trigger twice + resolve)" irm_count_is 3
expect "the other site's resolve is still accepted" out_has 'Grafana IRM resolve for lavalabs: accepted'
expect "failed trigger is warned about and the job still fails for the down site" bash -c '[ "$1" -eq 1 ]' _ "$rc"

echo "== resolve only on recovery: no state (cold start), healthy -> healthy"
run_case cold -- "$UP" "$UP2"
expect "exit 0" [ "$rc" -eq 0 ]
expect "zero IRM requests" [ "$(irm_requests)" = "0" ]
expect "no event sent" irm_count_is 0
expect_sh "state not rewritten (nothing changed)" '! [ -e "$cur_state/down" ]'
expect_sh "no state_changed output" '! state_changed_output'
expect "job summary says no change" grep -q 'no change' "$case_dir/summary.md"
expect "log says all up" out_has 'All 2 site(s) up\.'
run_case healthy2 SEED="" -- "$UP"
expect "a second healthy run is also silent" irm_count_is 0

echo "== healthy -> down -> still down -> recovery (one state dir across runs)"
STATE_DIR="$tmp/chain-state"
run_case chain1 -- "$DOWN" "$UP"
expect "down: exit 1" [ "$rc" -eq 1 ]
expect_sh "healthy -> down: exactly one event, a trigger" '[ "$(irm_count)" = 1 ] && irm_event 1 | jq -e ".event_action == \"trigger\" and .dedup_key == \"site-down-dev-dashboard\""'
expect "state records the down site only" state_is "dev-dashboard"
expect "state_changed=true written for the workflow" state_changed_output
run_case chain2 -- "$DOWN" "$UP"
expect_sh "still down: a trigger again (IRM dedups by dedup_key)" '[ "$(irm_count)" = 1 ] && irm_event 1 | jq -e ".event_action == \"trigger\""'
expect_sh "still down: state unchanged and not re-saved" 'state_is "dev-dashboard" && ! state_changed_output'
run_case chain3 -- "dev-dashboard=https://up.sites.test" "$UP"
expect "recovery: exit 0" [ "$rc" -eq 0 ]
expect_sh "recovery: exactly one resolve for the recovered site" '[ "$(irm_count)" = 1 ] && irm_event 1 | jq -e ".event_action == \"resolve\" and .dedup_key == \"site-down-dev-dashboard\""'
expect_sh "recovery: site cleared from state, state_changed=true" 'state_is "" && state_changed_output'
run_case chain4 -- "dev-dashboard=https://up.sites.test" "$UP"
expect "after recovery: healthy runs send nothing again" irm_count_is 0
STATE_DIR=""

echo "== failed resolve keeps the state, so the next run retries it"
STATE_DIR="$tmp/retry-state"
SEED="lavalabs" run_case rfail STUB_IRM_STATUS=500 -- "$UP"
expect "resolve rejected: warning" out_has '::warning title=Grafana IRM resolve failed::lavalabs: HTTP 500'
expect "site still recorded as down" state_is "lavalabs"
expect_sh "state not changed, nothing to save" '! state_changed_output'
run_case rretry -- "$UP"
expect_sh "next run retries: one resolve, accepted" '[ "$(irm_count)" = 1 ] && irm_event 1 | jq -e ".event_action == \"resolve\""'
expect "now cleared" state_is ""
STATE_DIR=""

echo "== a failed trigger still records the site (a missed resolve would strand an alert)"
run_case tfail STUB_IRM_STATUS=400 -- "$DOWN"
expect "trigger failed: warning" out_has '::warning title=Grafana IRM trigger failed'
expect "site recorded as down anyway" state_is "dev-dashboard"

echo "== several sites: only the one that recovered resolves; others untouched"
SEED="lavalabs t2do" run_case multi -- "$UP" "$DOWN" "$UP2"
expect_sh "events: a resolve for lavalabs, a trigger for dev-dashboard, a resolve for t2do" '[ "$(irm_count)" = 3 ] && [ "$(irm_events | jq -r -s "map(.event_action + \":\" + .dedup_key) | sort | join(\",\")")" = "resolve:site-down-lavalabs,resolve:site-down-t2do,trigger:site-down-dev-dashboard" ]'
expect "state is now just the down site" state_is "dev-dashboard"

echo "== missing, empty and corrupt state count as nothing was down"
SEED="" run_case corrupt1 -- "$UP"
mkdir -p "$case_dir/state"
printf 'garbage\n\000\377\n  lavalabs \nLAVALABS\nhttps://up.sites.test\n' >"$case_dir/state/down"
STATE_DIR="$case_dir/state" run_case corrupt2 -- "$UP"
expect "corrupt file: no resolve (inexact lines don't match)" irm_count_is 0
STATE_DIR=""
mkdir -p "$tmp/dirstate/down"
STATE_DIR="$tmp/dirstate" run_case dirstate -- "$UP"
expect_sh "state path is a directory (unreadable): no request, exit 0" '[ "$(irm_count)" = 0 ] && [ "$rc" -eq 0 ]'
STATE_DIR=""
run_case fresh -- "$DOWN"
expect "a down site writes its state in a fresh directory" state_is "dev-dashboard"
mkdir -p "$tmp/blocked"
: >"$tmp/blocked/notadir"
STATE_DIR="$tmp/blocked/notadir" run_case unwritable -- "$DOWN"
expect_sh "unwritable state dir: warning, trigger still sent, exit 1" 'printf "%s" "$out" | grep -q "::warning title=Site health state not saved" && [ "$(irm_count)" = 1 ] && [ "$rc" -eq 1 ]'
STATE_DIR=""

echo "== no webhook / invalid webhook / dry run never change the state"
SEED="lavalabs" run_case nourl-state GRAFANA_IRM_SITE_HEALTH_URL= -- "$UP" "$DOWN"
expect "nothing sent, existing record kept, down site NOT recorded" state_is "lavalabs"
expect_sh "no state_changed output" '! state_changed_output'
SEED="lavalabs" run_case badurl-state GRAFANA_IRM_SITE_HEALTH_URL="http://irm.grafana.test/x" -- "$UP" "$DOWN"
expect "invalid URL: state untouched too" state_is "lavalabs"
SEED="lavalabs" run_case dry-state SITE_HEALTH_DRY_RUN=1 -- "$UP" "$DOWN"
expect "dry run: state untouched" state_is "lavalabs"
expect_sh "dry run: prints the would-be resolve, sends nothing" 'printf "%s" "$out" | grep -q "DRY RUN: would send this resolve for lavalabs" && [ "$(irm_count)" = 0 ]'
run_case dry-cold SITE_HEALTH_DRY_RUN=1 -- "$UP"
expect "dry run with no state and healthy: no event printed" out_lacks 'DRY RUN: would send'
expect_sh "dry run never creates a state file" '! [ -e "$cur_state/down" ]'
# the first recovery after a webhook outage still resolves what IRM knows about
STATE_DIR="$tmp/outage-state"
run_case outage1 -- "$DOWN"
run_case outage2 GRAFANA_IRM_SITE_HEALTH_URL= -- "dev-dashboard=https://up.sites.test"
expect_sh "recovery while the webhook is unusable: no resolve, still recorded" 'state_is "dev-dashboard" && [ "$(irm_count)" = 0 ]'
run_case outage3 -- "dev-dashboard=https://up.sites.test"
expect_sh "webhook back: the pending resolve goes out" '[ "$(irm_count)" = 1 ] && irm_event 1 | jq -e ".event_action == \"resolve\""'
STATE_DIR=""

echo "== a state path that is not a regular file is never followed"
# directory at "down": read as no state, replaced by a file, recovery resolves
STATE_DIR="$tmp/dirdown-state"
mkdir -p "$STATE_DIR/down/inner"
run_case dd1 -- "$DOWN"
expect_sh "dir at down: trigger sent, exit 1" '[ "$(irm_count)" = 1 ] && [ "$rc" -eq 1 ]'
expect_sh "dir at down: now a regular file listing the site" '[ -f "$cur_state/down" ] && [ ! -L "$cur_state/down" ] && state_is "dev-dashboard"'
expect_sh "dir at down: state_changed=true only after a regular file exists" 'state_changed_output'
expect_sh "dir at down: the old directory was moved aside, not deleted" '[ -d "$(ls -d "$cur_state"/down.bad.* | head -n 1)/inner" ]'
run_case dd2 -- "dev-dashboard=https://up.sites.test"
expect_sh "dir at down: recovery sends the resolve" '[ "$(irm_count)" = 1 ] && irm_event 1 | jq -e ".event_action == \"resolve\" and .dedup_key == \"site-down-dev-dashboard\""'
STATE_DIR=""
# symlink to a directory
mkdir -p "$tmp/linkdir"
: >"$tmp/linkdir/keep"
STATE_DIR="$tmp/lnkdir-state"
mkdir -p "$STATE_DIR"
ln -s "$tmp/linkdir" "$STATE_DIR/down"
run_case sl1 -- "$DOWN"
expect_sh "symlink to dir: replaced by a regular file, state_changed=true" '[ -f "$cur_state/down" ] && [ ! -L "$cur_state/down" ] && state_is "dev-dashboard" && state_changed_output'
expect_sh "symlink to dir: target untouched (only its original file)" '[ "$(ls "$tmp/linkdir")" = "keep" ]'
expect_sh "symlink to dir: the link itself was moved aside" '[ -L "$(ls -d "$cur_state"/down.bad.* | head -n 1)" ]'
run_case sl2 -- "dev-dashboard=https://up.sites.test"
expect_sh "symlink to dir: recovery resolves" '[ "$(irm_count)" = 1 ]'
STATE_DIR=""
# symlink to a file that says lavalabs is down: ignored when reading, never written through
printf 'lavalabs\n' >"$tmp/linkfile"
STATE_DIR="$tmp/lnkfile-state"
mkdir -p "$STATE_DIR"
ln -s "$tmp/linkfile" "$STATE_DIR/down"
run_case sf1 -- "$UP"
expect_sh "symlink to file: ignored on read, so no resolve" 'irm_count_is 0'
run_case sf2 -- "$DOWN"
expect_sh "symlink to file: target file never written through" '[ "$(cat "$tmp/linkfile")" = "lavalabs" ]'
expect_sh "symlink to file: down is now a regular file with the site" '[ ! -L "$cur_state/down" ] && state_is "dev-dashboard"'
STATE_DIR=""
# the write cannot produce a regular file: warn, no state_changed
mkdir -p "$tmp/ro-state"
ln -s "$tmp/linkfile" "$tmp/ro-state/down"
chmod 500 "$tmp/ro-state"
STATE_DIR="$tmp/ro-state" run_case rodir -- "$DOWN"
chmod 700 "$tmp/ro-state"
expect_sh "unwritable dir with a symlink: warning, trigger still sent" 'printf "%s" "$out" | grep -q "::warning title=Site health state not saved" && [ "$(irm_count)" = 1 ]'
expect_sh "unwritable dir: state_changed is NOT emitted" '! state_changed_output'
expect_sh "unwritable dir: the symlink is still there, target untouched" '[ -L "$tmp/ro-state/down" ] && [ "$(cat "$tmp/linkfile")" = "lavalabs" ]'
STATE_DIR=""

echo "== the state file holds site ids only, never the webhook URL"
SEED="lavalabs" run_case stateleak GITHUB_ACTIONS=true -- "$DOWN" "$UP"
expect_sh "state file has no URL or token" '! grep -r -F -q -e "$IRM_TOKEN" -e irm.grafana.test -e https:// "$cur_state"'
expect "state file is just the site id" state_is "dev-dashboard"
expect "no URL anywhere else either" no_url_leaks

echo "== the webhook URL is secret: masked on Actions, never printed, not in argv"
SEED=lavalabs run_case mask GITHUB_ACTIONS=true -- "$DOWN" "$UP"
expect "::add-mask:: is emitted for the webhook URL" out_has "^::add-mask::$IRM_URL\$"
expect "outside ::add-mask:: the URL and its token are nowhere in the log" no_url_leaks
expect "the URL reached curl through a stdin config, not argv (argv has no url)" \
  bash -c '! grep -F -q -e "irm.grafana.test" -e "$2" "$1"' _ "$case_dir/stub/argv.log" "$IRM_TOKEN"
expect "curl was given --config -" grep -q -e '--config -' "$case_dir/stub/argv.log"
SEED=lavalabs run_case nomask -- "$UP"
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

echo "== COrE HQ (core-hq): checked from the secret SITE_HEALTH_HQ_URL, address never public"
# No site arguments, so these use the built-in list. The stub refuses the three
# public sites, so they are down in every case here.
hq_path="signed-out-page-7b2d"
HQ_DOWN="https://down.sites.test/$hq_path"
HQ_UP="https://up.sites.test/$hq_path"
hq_checked() { grep -F -q -- "$hq_path" "$case_dir/stub/requests.log"; }
hq_private() { # the address is nowhere public: log (but for add-mask), summary, state
  ! printf '%s\n' "$out" | grep -v '^::add-mask::' | grep -F -e "$hq_path" -e sites.test >/dev/null \
    && ! grep -F -q -e "$hq_path" -e sites.test "$case_dir/summary.md" \
    && { [ ! -e "$cur_state/down" ] || ! grep -F -q -e "$hq_path" "$cur_state/down"; }
}
run_case hq-down GITHUB_ACTIONS=true SITE_HEALTH_HQ_URL="$HQ_DOWN" --
expect "HQ down: the job fails" [ "$rc" -eq 1 ]
expect "HQ down: one trigger for each of the four sites" irm_count_is 4
expect "HQ down: trigger for core-hq carries the real address to Grafana IRM" \
  jq -e --arg u "$HQ_DOWN" '.event_action == "trigger" and .payload.severity == "critical" and .payload.component == "core-hq"
         and .payload.source == $u and .payload.custom_details == {site: "core-hq", url: $u, reason: "HTTP 503"}
         and .payload.summary == "core-hq (\($u)) is down: HTTP 503"' <<<"$(event_for site-down-core-hq)"
expect "HQ down: recorded in the state by id" state_is "core-hq dev-dashboard lavalabs t2do"
expect "HQ down: error annotation without the address" out_has '::error title=Site down::core-hq (private address) is down: HTTP 503'
expect "HQ down: summary row without the address" grep -F -q '| core-hq | private address | DOWN | HTTP 503 | trigger sent |' "$case_dir/summary.md"
expect "HQ down: the address is masked on Actions" out_has "^::add-mask::$HQ_DOWN\$"
expect "HQ down: the address is nowhere public" hq_private
expect "HQ down: the webhook URL is still nowhere public" no_url_leaks
expect "public sites still show their address" out_has 'lavalabs  https://lavalabs\.ai'
SEED="core-hq" run_case hq-up SITE_HEALTH_HQ_URL="$HQ_UP" --
expect "HQ recovered: resolve for core-hq" jq -e '.event_action == "resolve"' <<<"$(event_for site-down-core-hq)"
expect "HQ recovered: forgotten in the state" state_is "dev-dashboard lavalabs t2do"
expect "HQ recovered: the address is nowhere public" hq_private
run_case hq-healthy SITE_HEALTH_HQ_URL="$HQ_UP" --
expect "HQ healthy and not down before: checked" hq_checked
expect "HQ healthy and not down before: nothing sent for it" [ -z "$(event_for site-down-core-hq)" ]
run_case hq-dry SITE_HEALTH_DRY_RUN=1 SITE_HEALTH_HQ_URL="$HQ_DOWN" --
expect "HQ dry run: would send the trigger" out_has 'DRY RUN: would send this trigger for core-hq'
expect "HQ dry run: nothing sent" irm_count_is 0
expect "HQ dry run: the address is nowhere public" hq_private
run_case hq-unset SITE_HEALTH_HQ_URL= --
expect "no HQ secret: notice names it" out_has '::notice title=COrE HQ not checked::SITE_HEALTH_HQ_URL is empty or unset'
expect "no HQ secret: only the three public sites are checked" out_has 'Checking 3 site(s)'
expect "no HQ secret: nothing sent for core-hq" [ -z "$(event_for site-down-core-hq)" ]
label63="$(printf 'a%.0s' {1..63})"
for bad in "https://a$label63.sites.test/$hq_path" "https://$label63.$label63.$label63.$label63/$hq_path" \
  "https://down.sites.test:000000/$hq_path" "https://down.sites.test:0065536/$hq_path" "https://down.sites.test../$hq_path" \
  "http://down.sites.test/$hq_path" "https://" "https://down.sites.test/$hq_path a" "https://down.sites.test/$hq_path\"x" "$hq_path" \
  "https://?$hq_path" "https:///$hq_path" "https://#$hq_path" "https://:443/$hq_path" "https://localhost/$hq_path" \
  "https://down..test/$hq_path" "https://-down.sites.test/$hq_path" "https://down.sites.test:/$hq_path" \
  "https://down.sites.test:0/$hq_path" "https://down.sites.test:65536/$hq_path" "https://down.sites.test:44x/$hq_path" \
  "https://user:pw@down.sites.test/$hq_path"; do
  run_case hq-bad GITHUB_ACTIONS=true SITE_HEALTH_HQ_URL="$bad" --
  expect "unusable HQ address is refused with a warning" out_has '::warning title=COrE HQ not checked::'
  expect "unusable HQ address is not checked" bash -c '! grep -F -q -- "$2" "$1"' _ "$case_dir/stub/requests.log" "$hq_path"
  expect "unusable HQ address is not printed" out_lacks "$hq_path"
  expect "unusable HQ address: no alert for core-hq" [ -z "$(event_for site-down-core-hq)" ]
  expect_sh "unusable HQ address: core-hq not recorded as down" '! grep -q core-hq "$cur_state/down"'
  rm -f -- "$case_dir/stub/requests.log"
done
run_case hq-redirect SITE_HEALTH_HQ_URL="https://redirect.sites.test/$hq_path" --
expect "HQ redirect: counts as down" grep -F -q '| core-hq | private address | DOWN | HTTP 301 (redirect, expected 2xx) | trigger sent |' "$case_dir/summary.md"
expect "HQ redirect: trigger sent with the reason" jq -e '.event_action == "trigger" and .payload.custom_details.reason == "HTTP 301 (redirect, expected 2xx)"' <<<"$(event_for site-down-core-hq)"
expect "HQ redirect: the address is nowhere public" hq_private
# HQ down, then its secret is removed or broken while other sites change state,
# then HQ is back: the outage must still be recorded, so the resolve is sent.
hq_n=0
for bad in "" "http://down.sites.test/$hq_path"; do
  hq_n=$((hq_n + 1))
  STATE_DIR="$tmp/hq-kept-state-$hq_n"
  SEED="core-hq" run_case "hq-kept-$hq_n" SITE_HEALTH_HQ_URL="$bad" --
  expect "HQ skipped while down: outage kept when other sites change" state_is "core-hq dev-dashboard lavalabs t2do"
  expect "HQ skipped while down: nothing sent for it" [ -z "$(event_for site-down-core-hq)" ]
  run_case "hq-kept-again-$hq_n" SITE_HEALTH_HQ_URL="$bad" --
  expect "HQ still skipped: outage kept" state_is "core-hq dev-dashboard lavalabs t2do"
  expect_sh "HQ still skipped: no state change" '! state_changed_output'
  run_case "hq-kept-back-$hq_n" SITE_HEALTH_HQ_URL="$HQ_UP" --
  expect "HQ checked again and up: resolve sent" jq -e '.event_action == "resolve"' <<<"$(event_for site-down-core-hq)"
  expect "HQ checked again and up: forgotten in the state" state_is "dev-dashboard lavalabs t2do"
  STATE_DIR=""
done
run_case hq-skipped-up SITE_HEALTH_HQ_URL= --
expect "HQ skipped and not down before: not recorded" state_is "dev-dashboard lavalabs t2do"
run_case hq-glob SITE_HEALTH_HQ_URL="$HQ_UP?a={x,y}&b[c]=1" --
expect "HQ address with {} and []: checked with --globoff" \
  bash -c 'grep -F -- "$2" "$1" | grep -q -- "--globoff"' _ "$case_dir/stub/argv.log" "$hq_path"
expect "every request passes --globoff" bash -c '! grep -v -q -- "--globoff" "$1"' _ "$case_dir/stub/argv.log"
hq_n=0
for good in "https://up.sites.test" "https://up.sites.test:443/$hq_path" "https://up.sites.test:65535/$hq_path" "https://up.sites.test?$hq_path" \
  "https://up.sites.test./$hq_path" "https://up.sites.test:000443/$hq_path"; do
  hq_n=$((hq_n + 1))
  run_case "hq-good-$hq_n" SITE_HEALTH_HQ_URL="$good" --
  expect "well-formed HQ address is checked and up" out_has 'up    core-hq  private address  HTTP 200'
done
run_case hq-long-label SITE_HEALTH_HQ_URL="https://$label63.sites.test/$hq_path" --
expect "HQ address with a 63-character label (the limit) is checked" hq_checked
run_case hq-args SITE_HEALTH_HQ_URL="$HQ_DOWN" -- "$UP"
expect "id=url arguments replace the built-in list, HQ included" bash -c '! grep -F -q -- "$2" "$1"' _ "$case_dir/stub/requests.log" "$hq_path"

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
