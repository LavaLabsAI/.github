# shellcheck shell=bash
# Time-budget clock for the LAV-258 scripts (bash 3.2+, no subprocesses).
#
# SECONDS counts whole wall-clock seconds, so "SECONDS - start >= budget" can
# become true up to one second early: start just before a second boundary and
# the next tick arrives almost immediately. budget_expired therefore adds one
# second of slack. It never reports expiry before <budget> real seconds have
# passed, and reports it at most about two seconds late. A budget of 0 means
# "no time" and is expired at once.
#
# Usage:
#   clock_start                        # record the start
#   budget_expired 150 && echo stop    # true once 150 real seconds have passed

clock_start() {
  CLOCK_START=$SECONDS
}

budget_expired() {
  [ "$1" -eq 0 ] || [ "$SECONDS" -ge $((CLOCK_START + $1 + 1)) ]
}
