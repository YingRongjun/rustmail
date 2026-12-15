#!/usr/bin/env bash
# one-shot: the cleanup helper kills test instances and nothing else. The
# production daemon forks a child per connection; while one such child is
# serving a connection held open here (POP3S, no login), a test daemon is
# started and kill_test_daemons.sh runs - first in its dry run, and for
# real only once the dry run has named the production child as one to
# keep. The production daemon and that child must still be there after
# it, the test daemon must not.
#
# CMAIL=<dir> overrides the rustmaild/rustmailctl the test daemon is taken from
# (default: the installed ~/rustmail), as CMAILD_BIN does in test_spam_filter.sh.
# Needs the production unit running; leaves it alone.
set -u
umask 077                  # the instance's config and keys stay private
W=/tmp/rustmail-sparing
CMAIL=${CMAIL:-$HOME/rustmail}
HERE=$(cd "$(dirname "$0")" && pwd)
S=2465                     # SMTPS for the test daemon

passed=0; failed=0
check()    { if [ "$2" = "$3" ]; then passed=$((passed+1)); echo "  ok    $1";
             else failed=$((failed+1)); echo "  FAIL  $1  (got: ${2:-} want: ${3:-} ${4:-})"; fi; }
wait_port() { for i in $(seq 30); do ss -tln | grep -q ":$1 " && return 0; sleep 0.2; done; return 1; }
# the connection children of the production daemon right now
prod_children() { local p; for p in $(pgrep -x rustmaild); do
                       [ "$(sed 's/.*) //' /proc/$p/stat 2>/dev/null | awk '{print $2}')" = "$MAIN" ] && echo "$p"
                   done; }

MAIN=$(systemctl --user show rustmail -p MainPID --value 2>/dev/null)
[ -n "$MAIN" ] && [ -d "/proc/$MAIN" ] || { echo "the production unit is not running here - nothing to compare against"; exit 2; }

TDPID=; HOLDER=
cleanup() { [ -n "$TDPID" ] && kill "$TDPID" 2>/dev/null; [ -n "$HOLDER" ] && kill "$HOLDER" 2>/dev/null
            cd / || true; rm -rf "$W"; }
trap cleanup EXIT

rm -rf "$W"; mkdir -p "$W/certs" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "$W/certs/server.key" -out "$W/certs/server.crt" \
    -subj "/CN=sparing.test" > /dev/null 2>&1
cd "$W" || exit 1
cat > config.json <<JSON
{
    "hostname": "sparing.test", "domain": "sparing.test",
    "data_dir": "./data", "users_file": "./data/users.txt",
    "smtp_port": 0, "smtps_port": $S, "pop3s_port": 0, "imaps_port": 0,
    "pop3_port": 0, "imap_port": 0,
    "tls_cert": "./certs/server.crt", "tls_key": "./certs/server.key",
    "greylist": 0, "spam_filter": 0, "mailbox_quota": 0, "verbose": 0
}
JSON
"$CMAIL/rustmailctl" -c config.json adduser alice alicepw1 > /dev/null || exit 1
nohup "$CMAIL/rustmaild" -c config.json > d.log 2>&1 < /dev/null &
TDPID=$!
wait_port "$S" || { echo "the test daemon never listened on $S"; tail -3 d.log; exit 1; }

# one connection to the production daemon, held open for the length of the run
python3 -c "
import socket, ssl, time
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
s = ctx.wrap_socket(socket.create_connection(('127.0.0.1', 995), timeout=5), server_hostname='x')
s.recv(200)
time.sleep(12)
s.close()" &
HOLDER=$!
KIDS=
for i in $(seq 20); do KIDS=$(prod_children); [ -n "$KIDS" ] && break; sleep 0.2; done
# a short real session may come and go while this runs: judge the children that stay
sleep 0.5
STAY=
for k in $KIDS; do [ "$(prod_children | grep -cx "$k")" = "1" ] && STAY="$STAY $k"; done
KIDS=${STAY# }
check "the production daemon has a connection child to spare (POP3S held open)" \
      "$([ -n "$KIDS" ] && echo yes || echo no)" "yes" "children: [${KIDS:-none}]"

# the dry run says what it would do and does nothing
OUT=$(KILL_TEST_DRYRUN=1 bash "$HERE/kill_test_daemons.sh")
check "the dry run keeps the production daemon" "$(echo "$OUT" | grep -c "production, kept $MAIN ")" "1" "$(echo "$OUT" | cut -c1-120 | tr '\n' ';')"
KEEP_KIDS=0
for k in $KIDS; do echo "$OUT" | grep -q "production, kept $k " && KEEP_KIDS=$((KEEP_KIDS + 1)); done
check "and every connection child of it" "$KEEP_KIDS" "$(echo $KIDS | wc -w)"
check "and names the test daemon as one to kill" "$(echo "$OUT" | grep -c "would kill $TDPID ")" "1"
check "and killed nothing: the test daemon still listens" "$(ss -tln | grep -c ":$S ")" "1"

# for real - only on the dry run's word
if [ "$KEEP_KIDS" = "$(echo $KIDS | wc -w)" ] && [ -n "$KIDS" ] && echo "$OUT" | grep -q "would kill $TDPID "; then
    bash "$HERE/kill_test_daemons.sh" > /dev/null
    sleep 0.5
else
    echo "  FAIL  the dry run did not name everything as expected - the helper was not run for real"
    failed=$((failed + 1))
    kill "$TDPID" 2>/dev/null
fi
check "the test daemon is gone" "$([ -d /proc/$TDPID ] && echo there || echo gone)" "gone"
check "the production daemon is the same process as before" "$(systemctl --user show rustmail -p MainPID --value)" "$MAIN"
ALIVE=0
for k in $KIDS; do [ -d /proc/$k ] && ALIVE=$((ALIVE + 1)); done
check "and its serving child is still there" "$ALIVE" "$(echo $KIDS | wc -w)"

kill "$HOLDER" 2>/dev/null; HOLDER=
kill "$TDPID" 2>/dev/null; TDPID=
cd / || exit 0
rm -rf "$W"
echo "$passed passed, $failed failed"
[ "$failed" = "0" ]
