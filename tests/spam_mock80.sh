#!/usr/bin/env bash
# spam_mock80.sh - port-80 instance of the decision-model mock API
# (sourced by test_spam_filter.sh and test_spam_asan.sh).
#
# Why port 80: the M-1 anchor needs a default-port URL
# (http://127.0.0.1/<path>, no ":port"). The request header is
# 93 (fixed text) + path + host + Content-Length digits, and an explicit
# port spends 6 of the URL's 511 characters on neither: with ":18081" the
# pre-fix hdr[600] stayed at 596 < 600 — in bounds even before the fix,
# which is what made the old case I a false pass.
#
# Port 80 needs CAP_NET_BIND_SERVICE, which the test user does not have, so
# the mock runs in a throw-away container on the host network (docker's
# default capability set includes NET_BIND_SERVICE — the same docker that
# scripts/grant_bind.sh relies on). 127.0.0.1:80 is occupied only between
# mock80_start and mock80_stop; the binary is a static build in /tmp.
#
#   mock80_build            build /tmp/spam_mock80 from tests/spam_mock_api.go
#   mock80_start <mode>     start on 127.0.0.1:80; returns 1 if docker is
#                           unavailable or the port is taken
#   mock80_log              mock output: one "POST /<path>" line per request
#                           the API actually handled
#   mock80_stop             remove the container
# directory of this file, resolved while being sourced (the caller may cd
# into its work dir afterwards)
MOCK80_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

mock80_build() {
    (cd "$MOCK80_DIR" && CGO_ENABLED=0 go build -o /tmp/spam_mock80 spam_mock_api.go)
}
mock80_start() {
    mock80_stop
    docker run -d --rm --name rustmail-spam-mock80 --network host \
        -v /tmp/spam_mock80:/spam_mock:ro --entrypoint /spam_mock nginx \
        -addr 127.0.0.1:80 -mode "$1" >/dev/null 2>&1 || return 1
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        ss -tln | grep -qE '127\.0\.0\.1:80 ' && return 0
        sleep 0.3
    done
    return 1
}
mock80_log()  { docker logs rustmail-spam-mock80 2>&1; }
mock80_stop() { docker rm -f rustmail-spam-mock80 >/dev/null 2>&1; }
