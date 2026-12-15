#!/usr/bin/env bash
# one-shot: the deployment shape without POP3. pop3s_port 0 is what the
# console may now save ("0=关闭"), and the daemon must then serve everything
# else — SMTPS still delivers, IMAPS still lists folders, and nothing
# listens where a POP3S port would have been. The production unit (ports
# 25/465/995/993, web console 8090) is never touched.
#
# CMAIL=<dir> overrides the rustmaild/rustmailctl under test (default: the
# installed ~/rustmail), as CMAILD_BIN does in test_spam_filter.sh.
set -u
umask 077                  # the instance's config and keys stay private
W=/tmp/rustmail-pop3off
CMAIL=${CMAIL:-$HOME/rustmail}
S=2465                     # SMTPS for this instance
I=2993                     # IMAPS for this instance
P=2995                     # where a POP3S listener would sit

passed=0; failed=0
check()    { if [ "$2" = "$3" ]; then passed=$((passed+1)); echo "  ok    $1";
             else failed=$((failed+1)); echo "  FAIL  $1  (got: ${2:-} want: ${3:-} ${4:-})"; fi; }
wait_port() { for i in $(seq 30); do ss -tln | grep -q ":$1 " && return 0; sleep 0.2; done; return 1; }
# the TCP ports something listens on, one a line
ports_now() { ss -ltnH | awk '{print $4}' | grep -oE '[0-9]+$' | sort -u; }

rm -rf "$W"; mkdir -p "$W/certs" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "$W/certs/server.key" -out "$W/certs/server.crt" \
    -subj "/CN=pop3off.test" > /dev/null 2>&1
cd "$W" || exit 1
cat > config.json <<JSON
{
    "hostname": "pop3off.test",
    "domain":   "pop3off.test",
    "data_dir": "./data",
    "users_file": "./data/users.txt",
    "smtp_port": 0,
    "smtps_port": $S,
    "pop3s_port": 0,
    "imaps_port": $I,
    "pop3_port": 0,
    "imap_port": 0,
    "tls_cert": "./certs/server.crt",
    "tls_key":  "./certs/server.key",
    "greylist": 0,
    "spam_filter": 0,
    "mailbox_quota": 0,
    "verbose": 0
}
JSON
BEFORE=$(ports_now)
"$CMAIL/rustmailctl" -c config.json adduser alice alicepw1 > /dev/null || exit 1
nohup "$CMAIL/rustmaild" -c config.json > d.log 2>&1 < /dev/null &
echo $! > daemon.pid
wait_port "$S" || { echo "daemon never listening on $S"; tail -3 d.log; exit 1; }
sleep 0.5

# the listeners this daemon holds: SMTPS and IMAPS, and no POP3S. Told
# apart by what appeared when it started, not by ss -p: a binary with file
# capabilities (the installed rustmaild) runs non-dumpable and its sockets
# carry no process for ss
LISTENERS=$(comm -13 <(echo "$BEFORE") <(ports_now) | tr '\n' ' ')
check "the daemon listens on SMTPS $S and IMAPS $I only" "${LISTENERS% }" "$S $I" "[$LISTENERS]"
check "nothing listens on the POP3S port $P" "$(ss -tln | grep -c ":$P ")" "0"

python3 - <<'PYINNER'
import imaplib, smtplib, ssl, sys
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
try:
    s = smtplib.SMTP_SSL("127.0.0.1", 2465, context=ctx, timeout=10)
    s.ehlo("tester")
    s.sendmail("outsider@example.org", ["alice@pop3off.test"],
               "From: outsider@example.org\r\nTo: alice@pop3off.test\r\n"
               "Subject: delivered without pop3\r\n\r\nbody\r\n")
    s.quit()
    i = imaplib.IMAP4_SSL("127.0.0.1", 2993, timeout=10)
    i.login("alice", "alicepw1")
    typ, _ = i.list("INBOX")          # the folder list answers too
    typ, data = i.select("INBOX")
    n = int(data[0]) if data and data[0] else -1
    typ, sub = i.search(None, "ALL")
    got = bool(sub and sub[0])
    i.logout()
except Exception as e:
    print("  FAIL  SMTPS delivery and IMAPS login over TLS: %r" % e)
    sys.exit(1)
if n != 1 or not got:
    print("  FAIL  IMAPS sees the delivered message: INBOX has %d message(s), search %s"
          % (n, typ))
    sys.exit(1)
print("  ok    SMTPS delivers into the INBOX and IMAPS lists it over TLS")
PYINNER
RC=$?
# the message lies in alice's Maildir — in new/ until a client reads it, in
# cur/ once one has (the IMAPS login above selected INBOX, which moved it);
# count both, so the check does not depend on who read it
N=$(find data/users/alice/new data/users/alice/cur -maxdepth 1 -type f 2>/dev/null | wc -l)
check "the delivered message lies in the Maildir" "$N" "1"
check "the daemon logged the delivery" "$(grep -ac 'delivered id=' d.log)" "1"
kill "$(cat daemon.pid)" 2>/dev/null || true
cd / || exit 0
rm -rf "$W"
echo "$passed passed, $failed failed"
[ "$failed" = "0" ]
