#!/bin/sh
set -eu
REDISCLI_AUTH="$(cat /run/secrets/history-cache-observer-password)"
export REDISCLI_AUTH
test -n "$REDISCLI_AUTH"
reply="$(redis-cli --tls --cacert /run/history-cache/ca.crt \
  --cert /run/history-cache/observer.crt --key /run/history-cache/observer.key \
  --user cache-observer -h 127.0.0.1 -p 6379 ping 2>/dev/null)" || exit 1
test "$reply" = PONG
