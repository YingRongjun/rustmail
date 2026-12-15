#!/usr/bin/env bash
# r5_run.sh - build the scratch web instance r5_web_save_test.py expects
# (/tmp/rustmail-web + rustmailweb on 127.0.0.1:18090, plain HTTP), run the
# R-5 regression against it, then clean up. verify_config_ui.sh tears its
# own instance down, so the two cannot share one.
# usage: tests/r5_run.sh [dir]     (default: $HOME/rustmail)
set -u
umask 077
DIR="${1:-$HOME/rustmail}"
W=/tmp/rustmail-web

P=$(ss -tlnp | grep ':18090' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "$P" ] && { kill "$P"; sleep 0.5; }

rm -rf "$W"; mkdir -p "$W"; cd "$W" || exit 1
python3 -c "
import json
cfg = json.load(open('$DIR/config.json'))
cfg['tls_cert'] = '/nonexistent.crt'; cfg['tls_key'] = '/nonexistent.key'
json.dump(cfg, open('config.json','w'))"
CRED=$("$DIR/rustmailctl" -c config.json webadmin 2>/dev/null)
printf '%s\n%s\n' "$(echo "$CRED" | sed -n 's/^username:[[:space:]]*//p')" \
                  "$(echo "$CRED" | sed -n 's/^password:[[:space:]]*//p')" > .cred
nohup "$DIR/rustmailweb" -root "$W" -addr 127.0.0.1:18090 \
    > w.log 2>&1 < /dev/null &
sleep 1.5

WU=$(sed -n 1p .cred)
WP=$(sed -n 2p .cred)
python3 "$DIR/tests/r5_web_save_test.py" "$WU" "$WP"
rc=$?

P=$(ss -tlnp | grep ':18090' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "$P" ] && kill "$P"
cd / || true
rm -rf "$W"
exit $rc