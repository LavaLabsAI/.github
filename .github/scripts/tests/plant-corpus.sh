#!/usr/bin/env bash
# Prints a JSON array of hostile strings for the LAV-258 "plant" tests: values
# that earlier review rounds used to get text past redaction, plus planted
# emails, names, IPs, JWTs and Base64. Every value is synthetic. Token-shaped,
# encoded and escape-bearing values are built at runtime, so no such literal
# sits in the repo (secret scanners flag them).
set -u
b64() { printf '%s' "$1" | base64 | tr -d '\n'; }
b64url() { printf '%s' "$1" | base64 | tr '+/' '-_' | tr -d '=\n'; }
LF="$(printf '\n.')"
LF="${LF%.}"
CR="$(printf '\r')"
LS="$(printf '\342\200\250')"  # U+2028
NEL="$(printf '\302\205')"     # U+0085
FWAT="$(printf '\357\274\240')" # U+FF20 fullwidth @
bs="\\"
jwt_eyj="$(b64url '{"alg":"HS256"}').$(b64url '{"sub":"plnt23@example.com"}').c2lnbmF0dXJl"
jwt_ws="$(b64url '{
 "alg":"none"}').$(b64url '{"sub":"plnt24"}').sig"
jwt_min="$(b64url '{ }').$(b64url '{}')."
jq -n -c '$ARGS.positional' --args \
  "token/SYNTHETIC-PLNT01" \
  "password.SYNTHETIC-PLNT02" \
  "a=b.PLNT03@example.com" \
  "o'neil.PLNT04@example.com" \
  "password: SYNTHETIC-PLNT05${LF}TAIL-PLNT06" \
  "token: SYNTHETIC-PLNT07${CR}${LF}TAIL-PLNT08" \
  "Bearer SYNTHETIC-PLNT09${LS}TAIL-PLNT10" \
  "P@ssword: SYNTHETIC-PLNT11${NEL}TAIL" \
  "GET /x?ke""y=SYNTHETIC-PLNT12%20TAIL" \
  "pass word: SYNTHETIC-PLNT13" \
  "$(b64 'plnt14@example.com')" \
  "$jwt_eyj" \
  "$jwt_ws" \
  "$jwt_min" \
  "samlp|corp|plnt15@example.com" \
  "google-oauth2|3221225985" \
  "203.0.113.77" \
  "2001:db8::77" \
  "Alice PLNT16 Smith" \
  "plnt17%40example.com" \
  "plnt18${bs}u0040example.com" \
  "plnt19%2540example.com" \
  "plnt20${FWAT}example.com" \
  "con_PLNT21xxxxxxxxxxx" \
  "auth0|5f7c8ec7c33c6c004bbafe82${LF}PLNT22" \
  "{\"password\":\"SYNTHETIC-PLNT25\"}"
