#!/usr/bin/env bash
# stress_run.sh - build the isolated 1000-user instance stress_1000.py
# expects (domain newdomain.test on 1465/1995/1993, user alice/alicepw1),
# run the stress phases against it, then clean up. The stress script
# itself never starts a daemon — somebody has to.
#
# The herd phase opens 600 simultaneous connections from one address, so
# the instance runs with the per-IP and total connection limits at their
# maxima (rustmaild clamps them to 1024 / 2048).
# usage: tests/stress_run.sh [dir] [poll_seconds]
set -u
umask 077
DIR="${1:-$HOME/rustmail}"
POLL="${2:-30}"
W=/tmp/rustmail-stress

P=$(ss -tlnp | grep -E ':(1465|1995|1993) ' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "$P" ] && { kill "$P"; sleep 0.5; }

rm -rf "$W"; mkdir -p "$W/certs"; cd "$W" || exit 1
python3 -c "
import json
cfg = json.load(open('$DIR/config.json'))
cfg.update({'hostname': 'mail.newdomain.test', 'domain': 'newdomain.test',
            'data_dir': './data', 'users_file': './data/users.txt',
            'smtp_port': 0, 'pop3_port': 0, 'imap_port': 0,
            'smtps_port': 1465, 'pop3s_port': 1995, 'imaps_port': 1993,
            'tls_cert': './certs/server.crt', 'tls_key': './certs/server.key',
            'greylist': 0, 'spam_filter': 0, 'verbose': 0,
            'max_conn_per_ip': 1024, 'max_conns_total': 2048})
json.dump(cfg, open('config.json', 'w'))"
"$DIR/rustmailctl" -c config.json adduser alice alicepw1 >/dev/null 2>&1
"$DIR/rustmailctl" gencert certs 127.0.0.1 >/dev/null 2>&1

"$DIR/rustmaild" -c config.json > d.log 2>&1 &
DPID=$!
cleanup() { kill "$DPID" 2>/dev/null; cd / || true; rm -rf "$W"; }
trap cleanup EXIT

# wait for the listener (up to 5s)
for _ in 1 2 3 4 5 6 7 8 9 10; do
    ss -tln | grep -q ':1993 ' && break
    sleep 0.5
done

python3 "$DIR/tests/stress_1000.py" "$POLL"
rc=$?
tail -3 d.log
exit $rc