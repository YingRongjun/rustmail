#!/usr/bin/env bash
# Spam-filter E2E (steps 1-3 of the decision-model plan):
# instance with spam_filter=1 pointing at the mock API; verifies the
# three-way routing and every fail-open path, plus the chunked-response
# de-chunk path (case G, cf. DeepSeek) and the M-1 anchor (case I).
# Cases J-O check what lands in the mail text the API receives: encoded
# words and bodies decoded, markup stripped, attachments left out
# (src/spamtext.c); the mock audits its input via -want / -notwant.
# Cases P-AD run the same routing and fail-open rules over the
# Jev-compatible protocol (spam_api_protocol=jev): the structured state and
# the two questions as written, the decision from the two answers, 503 and
# 529 retried, 401/422 and unusable answers failing open, a long body cut to
# what the state has room for. Cases AE-AH set the filter level
# (spam_filter_level): the score from which a mail is filed as junk.
# Cases AI-AL leave the API key empty: the Jev-compatible protocol sends
# its default key, the OpenAI-compatible one no Authorization at all.
# Cases AM-AP set spam_junk_delivery: where junk and spam go. POP3 has no
# folders and is served the INBOX alone, so a client on it never sees the
# Junk mailbox (the mail filed in AL is not listed over POP3); "inbox"
# keeps the classified mail in the INBOX, the X-Spam headers the only mark.
#
# check() convention: check <name> <actual> <expected> <detail>
# Every case measures its own delivery delta against a per-case baseline.
#
# CMAILD_BIN=<path> overrides the daemon under test (default: the installed
# ~/rustmail/rustmaild). To prove case I kills the M-1 mutant, point it at a
# scratch build with the fix reverted (char hdr[600]; range check removed):
# every other case passes, case I fails.
set -u
umask 077                  # the instance's config is a copy of the live one
W=/tmp/rustmail-spam
CMAILD_BIN=${CMAILD_BIN:-$HOME/rustmail/rustmaild}
export PATH="$HOME/toolchain/go1.22.5/bin:$PATH"
# resolved here: the work dir below is cd'ed into before the mock is built
TESTS_DIR=$(cd "$(dirname "$0")" && pwd)
. "$TESTS_DIR/spam_mock80.sh"       # port-80 mock for case I

passed=0; failed=0
check()    { if [ "$2" = "$3" ]; then passed=$((passed+1)); echo "  ok    $1";
             else failed=$((failed+1)); echo "  FAIL  $1  (got: ${2:-} want: ${3:-} ${4:-})"; fi; }
check_le() { if [ "${2:-99999}" -le "$3" ]; then passed=$((passed+1)); echo "  ok    $1";
             else failed=$((failed+1)); echo "  FAIL  $1  (took ${2:-?}s, limit ${3}s)"; fi; }

# 0. clean slate: no strays on the ports we need. The helper leaves the
# production daemon alone with every connection it is serving; sparing its
# main pid alone, as this did, killed a session that was open right then
bash "$TESTS_DIR/kill_test_daemons.sh" > /dev/null
P18081=$(ss -tlnp | grep ':18081' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "$P18081" ] && { kill "$P18081"; sleep 0.5; }
mock80_stop
rm -rf "$W"; mkdir -p "$W"; cd "$W" || exit 1

# mock API mode switched per case via start_mock
# start_mock <mode> [further mock flags: -delay / -want / -notwant]
start_mock() { local mode=$1; shift
               nohup /tmp/spam_mock -addr 127.0.0.1:18081 -mode "$mode" "$@" \
               > mock.log 2>&1 < /dev/null & echo $! > mock.pid; sleep 0.6; }
stop_mock()  { [ -f mock.pid ] && kill "$(cat mock.pid)" 2>/dev/null; rm -f mock.pid; sleep 0.3; }
# wait until the instance SMTPS port is free again after killing a daemon
# (avoid bind races between consecutive restarts) */
wait_1465_free() { for i in 1 2 3 4 5 6 7 8 9 10; do \
    ss -tln | grep -q ':1465 ' || return 0; sleep 0.3; done; return 1; }

# instance: greylist off (independent coverage), spam filter ON → mock.
# The protocol, the filter level and the junk delivery are pinned to their
# defaults: the live config may be on the Jev-compatible protocol or keep
# junk in the INBOX, and cases A-O are the OpenAI-compatible one with the
# mail filed in the Junk mailbox (the Jev cases P-AD and AM-AP set both)
python3 -c "
import json
cfg = json.load(open('$HOME/rustmail/config.json'))
cfg.update({'smtp_port':0,'pop3_port':0,'imap_port':0,
            'smtps_port':1465,'pop3s_port':1995,'imaps_port':1993,
            'tls_cert':'$HOME/rustmail/certs/server.crt',
            'tls_key':'$HOME/rustmail/certs/server.key',
            'greylist':0,'spam_filter':1,'mailbox_quota':0,
            'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions',
            'spam_api_key':'testkey123','spam_api_model':'mock-model',
            'spam_api_protocol':'openai','spam_filter_level':'balanced',
            'spam_junk_delivery':'folder',
            'spam_api_timeout':5,'verbose':0})
json.dump(cfg, open('config.json','w'))"
(cd "$TESTS_DIR" && go build -o /tmp/spam_mock spam_mock_api.go) || exit 1
mock80_build || exit 1
~/rustmail/rustmailctl -c config.json adduser alice alicepw1 >/dev/null
nohup "$CMAILD_BIN" -c config.json > d.log 2>&1 < /dev/null &
echo $! > daemon.pid
sleep 1

# send_mail <label> [pad the body to this many bytes] [client timeout, s]
send_mail() {
python3 - "$1" "${2:-0}" "${3:-10}" <<'PYINNER'
import ssl, smtplib, sys, json, traceback
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
try:
    dom = json.load(open("config.json")).get("domain", "example.com")
    # optional 2nd arg pads the body to >= that many bytes, in 1000-byte
    # lines: rustmaild drops a DATA line longer than 64 KiB (smtp.c), so one
    # giant line never reaches the spam hook
    pad = (b"x" * 1000 + b"\r\n") * ((int(sys.argv[2]) + 1001) // 1002)
    s = smtplib.SMTP_SSL("127.0.0.1", 1465, context=ctx, timeout=int(sys.argv[3]))
    s.ehlo("tester")
    s.sendmail("outsider@example.org", ["alice@" + dom],
               ("From: outsider@example.org\r\nTo: alice@%s\r\n"
                "Subject: case %s\r\n\r\nbody\r\n" % (dom, sys.argv[1])
                ).encode() + pad)
    s.quit()
except Exception:
    traceback.print_exc()
    sys.exit(1)
PYINNER
}
# send_raw <file holding the raw message> [client timeout, s]
send_raw() {
python3 - "$1" "${2:-10}" <<'PYINNER'
import ssl, smtplib, sys, json, traceback
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
try:
    dom = json.load(open("config.json")).get("domain", "example.com")
    s = smtplib.SMTP_SSL("127.0.0.1", 1465, context=ctx, timeout=int(sys.argv[2]))
    s.ehlo("tester")
    s.sendmail("outsider@example.org", ["alice@" + dom], open(sys.argv[1], "rb").read())
    s.quit()
except Exception:
    traceback.print_exc()
    sys.exit(1)
PYINNER
}
inbox_count()    { ls "$W/data/users/alice/new/" 2>/dev/null | wc -l; }
junk_count()     { ls "$W/data/users/alice/.垃圾邮件/new/" 2>/dev/null | wc -l; }
JUNKDIR="$W/data/users/alice/.垃圾邮件/new"
# the mail send_mail labelled this way, where it lies in the INBOX
inbox_file()     { grep -alF "Subject: case $1" "$W/data/users/alice/new/"* 2>/dev/null | head -1; }

# ---- case A: mock says spam → Junk mailbox with X-Spam-Flag ----
start_mock spam
send_mail A
sleep 0.5
N=$(junk_count)
check "A: spam decision delivered to 垃圾邮件 folder" "$N" "1" "junk=$N"
F=$(ls "$JUNKDIR" 2>/dev/null | head -1)
check "A: X-Spam-Flag header present" \
      "$(grep -ac 'X-Spam-Flag: YES' "$JUNKDIR/$F" 2>/dev/null)" "1" "$F"
stop_mock

# ---- case B: mock says clean → INBOX ----
B_IN_BEFORE=$(inbox_count)
start_mock clean
send_mail B
sleep 0.5
N=$(( $(inbox_count) - B_IN_BEFORE ))
check "B: clean decision delivered to INBOX" "$N" "1" "inbox delta=$N"
# every classified mail is marked, a clean one too: NO with its score. So
# in the INBOX (cases AM-AP) junk and clean differ by the score alone
F=$(inbox_file B)
check "B: a classified clean mail is marked too (X-Spam-Flag NO, X-Spam-Score 0.05)" \
      "$(grep -ac -e 'X-Spam-Flag: NO' -e 'X-Spam-Score: 0.05' "$F")" "2" "$F"
stop_mock

# ---- case C: garbage content → parse failure → fail open INBOX ----
C_IN_BEFORE=$(inbox_count)
start_mock garbage
send_mail C
sleep 0.5
N=$(( $(inbox_count) - C_IN_BEFORE ))
check "C: garbage API output fails open to INBOX" "$N" "1" "inbox delta=$N"
F=$(inbox_file C)
check "C: an unclassified mail carries no X-Spam header" "$(grep -ac 'X-Spam' "$F")" "0" "$F"
stop_mock

# ---- case D: slow API (6s) > timeout (5s) → fail open INBOX ----
D_IN_BEFORE=$(inbox_count)
start_mock delay
send_mail D
sleep 0.5
N=$(( $(inbox_count) - D_IN_BEFORE ))
check "D: slow API times out and fails open to INBOX" "$N" "1" "inbox delta=$N"
# a timeout used to be logged as an unparseable response
check "D: the timeout is logged as a timeout, with its limit" \
      "$(grep -ac 'API response timed out after .* (limit 5s,' d.log)" "1" \
      "$(grep -a 'timed out' d.log | tail -1)"
stop_mock

# ---- case E: API down entirely → fail open INBOX (and quick) ----
E_IN_BEFORE=$(inbox_count)
T0=$(date +%s%N)
send_mail E
T1=$(date +%s%N)
sleep 0.5
N=$(( $(inbox_count) - E_IN_BEFORE ))
check "E: API down fails open to INBOX" "$N" "1" "inbox delta=$N"
check_le "E: API down returns quickly (<=2s)" "$(( (T1 - T0) / 1000000000 ))" 2

# ---- case F: config spam_filter=0 → API is never consulted ----
python3 -c "
import json
cfg = json.load(open('config.json')); cfg['spam_filter']=0
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "F: port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > d2.log 2>&1 < /dev/null &
echo $! > daemon.pid
sleep 1
F_IN_BEFORE=$(inbox_count)
start_mock spam
send_mail F
sleep 0.5
N=$(( $(inbox_count) - F_IN_BEFORE ))
check "F: filter off → mail to INBOX even with spam verdict" "$N" "1" "inbox delta=$N"
stop_mock

# ---- case G: chunked response (real cloud APIs answer chunked even with
#      Connection: close, cf. DeepSeek) → de-chunked → Junk ----
python3 -c "
import json
cfg = json.load(open('config.json')); cfg['spam_filter']=1
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "G: port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > d3.log 2>&1 < /dev/null &
echo $! > daemon.pid
sleep 1
G_JUNK_BEFORE=$(junk_count)
start_mock chunk
send_mail G
sleep 0.5
N=$(( $(junk_count) - G_JUNK_BEFORE ))
check "G: chunked API response de-chunked → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
stop_mock

# ---- case H: spam_api_timeout=0 is clamped to the built-in default (20s,
#      L-2) — a hung API still times out and fails open instead of wedging
#      the connection child forever ----
python3 -c "
import json
cfg = json.load(open('config.json'))
cfg.update({'spam_filter':1,'spam_api_timeout':0,
            'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions'})
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "H: port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > d4.log 2>&1 < /dev/null &
echo $! > daemon.pid
sleep 1
H_IN_BEFORE=$(inbox_count)
start_mock delay -delay 90s
send_mail H 0 40          # the client has to outwait the server-side timeout
# the daemon gives up at the clamped limit, then delivers
for _ in $(seq 1 30); do [ "$(inbox_count)" -gt "$H_IN_BEFORE" ] && break; sleep 1; done
N=$(( $(inbox_count) - H_IN_BEFORE ))
check "H: timeout=0 clamped → hung API fails open to INBOX" "$N" "1" "inbox delta=$N"
check "H: the clamp is the built-in default, logged as a timeout" \
      "$(grep -ac 'API response timed out after .* (limit 20s,' d4.log)" "1" \
      "$(grep -a 'timed out' d4.log | tail -1)"
stop_mock

# ---- case I: 511-char spam_api_url on the default port → request header
#      stays in bounds, classification still works (M-1 anchor) ----
# The request line carries the whole URL path and the Host: line the host,
# so the header length is 93 (fixed text) + path + host + Content-Length
# digits = 86 + len(url) + d when the URL has no ":port". With the URL at
# the config field's 511-char cap and d = 5 (spam.c caps the mail text at
# SPAM_CONTENT_LIMIT, 16 KiB, so any mail >= 10 KB gives a 5-digit length):
# 93 + 495 (path) + 9 (host) + 5 = 602. The pre-fix code built this in
# hdr[600] and wrote 602 bytes from it — 2 bytes past the buffer, and a
# truncated header (see test_spam_asan.sh for the ASan proof). The fix
# (hdr[1024] + the hl range check) sends it complete.
# The URL must use the default port: an explicit ":18081" would keep the
# pre-fix header at 596 < 600, in bounds even before the fix — the false
# pass the review's T-1 flagged. Hence the port-80 mock (spam_mock80.sh).
# Body lines stay <= 1000 bytes: smtp.c drops a DATA line > 64 KiB, so a
# single 102400-byte line never reached the spam hook at all.
LONGPATH=$(python3 -c "print('a'*494)")
python3 -c "
import json
cfg = json.load(open('config.json'))
cfg['spam_api_url'] = 'http://127.0.0.1/' + '$LONGPATH'
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "I: port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > d5.log 2>&1 < /dev/null &
echo $! > daemon.pid
# wait until d5 actually LISTENS on 1465 (bind race caused the I-mail to
# hit the dead previous daemon and vanish)
for _ in 1 2 3 4 5 6 7 8 9 10; do
    ss -tln | grep -q ':1465 ' && break
    sleep 0.3
done
ss -tln | grep -q ':1465 ' || { echo "I: d5 never listening"; exit 1; }
I_JUNK_BEFORE=$(junk_count)
mock80_start spam || { echo "  FAIL  I: port-80 mock did not start (docker unavailable, or port 80 in use?)";
                      failed=$((failed+1)); }
send_mail I 102400
sleep 0.5
N=$(( $(junk_count) - I_JUNK_BEFORE ))
check "I: 511-char spam_api_url classified → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
# the mock logs the request line of every request it handles: exactly
# 494 a's means the header reached the API complete — neither truncated
# nor read past the buffer
check "I: request line reached the API with the full 495-char path" \
      "$(mock80_log | grep -cE "POST /a{494}$")" "1"
mock80_stop

# ---- what the API is given (src/spamtext.c). The mock audits the "user"
#      message of every request: -want strings must occur in it, -notwant
#      strings must not ----
python3 -c "
import json
cfg = json.load(open('config.json'))
cfg.update({'spam_filter':1,'spam_api_timeout':5,
            'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions'})
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "J: port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > d6.log 2>&1 < /dev/null &
echo $! > daemon.pid
for _ in 1 2 3 4 5 6 7 8 9 10; do
    ss -tln | grep -q ':1465 ' && break
    sleep 0.3
done
ss -tln | grep -q ':1465 ' || { echo "J: daemon never listening"; exit 1; }

DOM=$(python3 -c "import json; print(json.load(open('config.json'))['domain'])")
mkdir -p mails
python3 - "$DOM" <<'PYMAILS'
import base64, quopri, sys
CRLF = "\r\n"
dom = sys.argv[1]
to = "To: alice@" + dom + CRLF
b64 = lambda s, enc="utf-8": base64.b64encode(s.encode(enc)).decode()
ewb = lambda s, enc="utf-8": "=?%s?B?%s?=" % (enc, b64(s, enc))
def put(name, data):
    open("mails/" + name, "wb").write(data.encode() if isinstance(data, str) else data)

# J: a Chinese plain-text mail the way Outlook/Foxmail send it — encoded
#   words in gb2312, base64 body in gb2312
put("J.eml",
    "From: " + ewb("李四", "gb2312") + " <lisi@example.cn>" + CRLF + to +
    "Subject: " + ewb("cmail测试", "gb2312") + CRLF +
    "Date: Tue, 8 Dec 2026 12:00:00 +0800" + CRLF +
    "MIME-Version: 1.0" + CRLF +
    'Content-Type: text/plain; charset="gb2312"' + CRLF +
    "Content-Transfer-Encoding: base64" + CRLF + CRLF +
    b64("张工您好，请查收附件。\r\n\r\n此致", "gb2312") + CRLF)

# K: a 20 KB picture ahead of the text part
pic = bytes((i * 7919 + 13) % 256 for i in range(15000))
pic64 = base64.b64encode(pic).decode()
open("mails/K.ban", "w").write(pic64[:40])
put("K.eml",
    "From: wangli@example-corp.cn" + CRLF + to + "Subject: weekly notes" + CRLF +
    "MIME-Version: 1.0" + CRLF +
    'Content-Type: multipart/mixed; boundary="----k"' + CRLF + CRLF +
    "------k" + CRLF + 'Content-Type: image/png; name="logo.png"' + CRLF +
    "Content-Transfer-Encoding: base64" + CRLF +
    'Content-Disposition: attachment; filename="logo.png"' + CRLF + CRLF +
    CRLF.join(pic64[i:i + 76] for i in range(0, len(pic64), 76)) + CRLF +
    "------k" + CRLF + 'Content-Type: text/plain; charset="utf-8"' + CRLF +
    "Content-Transfer-Encoding: base64" + CRLF + CRLF +
    b64("这是正文的中文内容，请审阅。") + CRLF +
    "------k--" + CRLF)

# L: HTML only, quoted-printable, with style, script and entities
html = ('<html><head><style>p { color: red }</style><script>alert(1)</script></head>'
        '<body>\r\n<div style="margin:0">\r\n<p>尊敬的用户&amp;&nbsp;您已中奖&#65292;点击'
        '<a href="http://x.example/c">这里</a>领取<br>限时优惠</p>\r\n</div>\r\n</body></html>')
put("L.eml",
    "From: promo@deals.example" + CRLF + to +
    "Subject: " + ewb("恭喜您中奖") + CRLF +
    "MIME-Version: 1.0" + CRLF + 'Content-Type: text/html; charset="utf-8"' + CRLF +
    "Content-Transfer-Encoding: quoted-printable" + CRLF + CRLF +
    # quopri ends a soft line break with CRLF and a source line with LF:
    # one CRLF for both
    quopri.encodestring(html.encode()).decode().replace("\r\n", "\n").replace("\n", CRLF) + CRLF)

# M: Q-encoded words and an 8-bit UTF-8 body
put("M.eml",
    "From: =?UTF-8?Q?Zhang_San?= <zsan@example.org>" + CRLF +
    "Reply-To: other@example.net" + CRLF + to +
    "Subject: =?UTF-8?Q?rustmail=20=E6=B5=8B=E8=AF=95?= =?UTF-8?Q?_report?=" + CRLF +
    'Content-Type: text/plain; charset="utf-8"' + CRLF + CRLF +
    "8位正文，不需要编码。" + CRLF)

# N: 8-bit bodies labelled ISO-8859-1 — one really is, the other is UTF-8
#   under the wrong label
latin = ("From: a@example.org" + CRLF + "Subject: case N" + CRLF + to +
         'Content-Type: text/plain; charset="iso-8859-1"' + CRLF + CRLF)
put("N1.eml", latin + "标签写的是 latin1，实际是 UTF-8。" + CRLF)
put("N2.eml", latin.encode() + "Café Français".encode("iso-8859-1") + b"\r\n")

# O: nothing but a PDF attachment
pdf = base64.b64encode(b"%PDF-1.4 pretend invoice " * 300).decode()
open("mails/O.ban", "w").write(pdf[:40])
put("O.eml",
    "From: billing@example-vendor.com" + CRLF + to + "Subject: case O invoice" + CRLF +
    "MIME-Version: 1.0" + CRLF +
    'Content-Type: multipart/mixed; boundary="----o"' + CRLF + CRLF +
    "------o" + CRLF + 'Content-Type: application/pdf; name="invoice.pdf"' + CRLF +
    "Content-Transfer-Encoding: base64" + CRLF +
    'Content-Disposition: attachment; filename="invoice.pdf"' + CRLF + CRLF +
    pdf + CRLF + "------o--" + CRLF)
PYMAILS

# the mock's report on the last request: "content bytes=N want=.. banned=.."
last_content() { grep -a '^content ' mock.log | tail -1; }
text_ok()     { last_content | grep -cE 'bytes=[0-9]+ want=OK banned=OK$'; }
text_bytes()  { last_content | sed -E 's/.*bytes=([0-9]+).*/\1/'; }

start_mock clean -want "Subject: cmail测试,李四 <lisi@example.cn>,张工您好，请查收附件。" \
                 -notwant "=?gb2312?B?,Content-Transfer-Encoding"
J_IN_BEFORE=$(inbox_count)
send_raw mails/J.eml
sleep 0.5
N=$(( $(inbox_count) - J_IN_BEFORE ))
check "J: Outlook-style mail (encoded words + base64 gb2312) → INBOX" "$N" "1" "inbox delta=$N"
check "J: the API got the decoded subject, sender and body" "$(text_ok)" "1" "$(last_content)"
stop_mock

start_mock junk -want "这是正文的中文内容，请审阅。,[attachments not shown: image/png logo.png" \
                 -notwant "$(cat mails/K.ban)"
K_JUNK_BEFORE=$(junk_count)
send_raw mails/K.eml
sleep 0.5
N=$(( $(junk_count) - K_JUNK_BEFORE ))
check "K: text part after a 20 KB picture, junk verdict → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
check "K: the API got the text; the picture's base64 stayed home" "$(text_ok)" "1" "$(last_content)"
check "K: mail text bounded (<= 16384 bytes)" \
      "$( [ "$(text_bytes)" -le 16384 ] && echo 1 )" "1" "$(last_content)"
stop_mock

start_mock spam -want "Subject: 恭喜您中奖,尊敬的用户& 您已中奖，点击这里领取,限时优惠" \
                 -notwant "<div,alert(1),color: red,&nbsp;,&#65292;"
L_JUNK_BEFORE=$(junk_count)
send_raw mails/L.eml
sleep 0.5
N=$(( $(junk_count) - L_JUNK_BEFORE ))
check "L: HTML-only mail, spam verdict → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
check "L: the API got the visible text, not the markup" "$(text_ok)" "1" "$(last_content)"
stop_mock

start_mock clean -want "Subject: rustmail 测试 report,Reply-To: other@example.net,8位正文，不需要编码。" \
                 -notwant "=?UTF-8?Q?"
M_IN_BEFORE=$(inbox_count)
send_raw mails/M.eml
sleep 0.5
N=$(( $(inbox_count) - M_IN_BEFORE ))
check "M: Q-encoded words + 8-bit UTF-8 → INBOX" "$N" "1" "inbox delta=$N"
check "M: the API got the decoded subject and the body" "$(text_ok)" "1" "$(last_content)"
stop_mock

start_mock clean -want "标签写的是 latin1，实际是 UTF-8。"
N_IN_BEFORE=$(inbox_count)
send_raw mails/N1.eml
sleep 0.5
check "N1: 8-bit UTF-8 labelled ISO-8859-1 reaches the API intact" "$(text_ok)" "1" "$(last_content)"
stop_mock
start_mock clean -want "Café Français"
send_raw mails/N2.eml
sleep 0.5
check "N2: real Latin-1 is converted to UTF-8" "$(text_ok)" "1" "$(last_content)"
check "N1+N2: both mails delivered to INBOX" "$(( $(inbox_count) - N_IN_BEFORE ))" "2"
stop_mock

start_mock clean -want "Subject: case O invoice,[attachments not shown: application/pdf invoice.pdf" \
                 -notwant "$(cat mails/O.ban)"
O_IN_BEFORE=$(inbox_count)
send_raw mails/O.eml
sleep 0.5
N=$(( $(inbox_count) - O_IN_BEFORE ))
check "O: attachment-only mail → INBOX" "$N" "1" "inbox delta=$N"
check "O: headers and the attachment's name, no attachment bytes" "$(text_ok)" "1" "$(last_content)"
stop_mock

# ---- P-AD: the Jev-compatible protocol (spam_api_protocol=jev). The same
#      routing and fail-open rules over POST /v1/systemone, where the mail
#      goes as a structured state and the task as typed questions.
#      The mock's report on such a request, audited against the whole
#      request body: "state bytes=N model=M questions=a,b want=.. banned=.."
#      (-wantfile takes the expected JSON a line a line: it has commas) ----
# restart_jev <python dict of config overrides> <daemon log>
restart_jev() {
python3 -c "
import json
cfg = json.load(open('config.json'))
cfg.update($1)
json.dump(cfg, open('config.json','w'))"
kill "$(cat daemon.pid)" 2>/dev/null || true
wait_1465_free || { echo "port 1465 never freed"; exit 1; }
nohup "$CMAILD_BIN" -c config.json > "$2" 2>&1 < /dev/null &
echo $! > daemon.pid
for _ in 1 2 3 4 5 6 7 8 9 10; do ss -tln | grep -q ':1465 ' && break; sleep 0.3; done
ss -tln | grep -q ':1465 ' || { echo "daemon never listening"; exit 1; }
}
last_state()  { grep -a '^state ' mock.log | tail -1; }
state_ok()    { last_state | grep -cE 'want=OK banned=OK$'; }
state_bytes() { last_state | sed -E 's/.*bytes=([0-9]+).*/\1/'; }

python3 - "$DOM" <<'PYJ'
import base64, sys
CRLF = "\r\n"
dom = sys.argv[1]
to = "To: alice@" + dom + CRLF
b64 = lambda s: base64.b64encode(s.encode()).decode()
def put(name, data):
    open("mails/" + name, "wb").write(data.encode() if isinstance(data, str) else data)

put("P.eml", "From: outsider@example.org" + CRLF + to + "Subject: case P" + CRLF + CRLF + "body" + CRLF)
# long bodies: 42000 characters of Chinese, 40000 bytes of English. The
# base64 goes in lines of 76: smtp.c drops a DATA line longer than 64 KiB
zh = base64.b64encode(("这是正文的中文内容，请审阅。" * 3000).encode()).decode()
put("T1.eml", "From: outsider@example.org" + CRLF + to + "Subject: =?UTF-8?B?" + b64("很长的一封正常邮件") + "?=" + CRLF +
    'Content-Type: text/plain; charset="utf-8"' + CRLF + "Content-Transfer-Encoding: base64" + CRLF + CRLF +
    CRLF.join(zh[i:i + 76] for i in range(0, len(zh), 76)) + CRLF)
put("T2.eml", "From: outsider@example.org" + CRLF + to + "Subject: long english mail" + CRLF + CRLF +
    "word " * 8000 + CRLF)
PYJ
# the request as rustmail must send it for mails/P.eml: the state, then the
# prompt (the two questions, verbatim), then the model
cat > jev.q <<'Q'
"state":{"subject":"case P","from":"outsider@example.org","body":"body"}
"is_spam":{"type":"noul","instructions":"Is this email unsolicited spam or bulk marketing?"}
"kind":{"type":"choice","instructions":"What kind of email is `body`?","criteria":{"conversation":"people writing to each other","own_notice":"an automated notice about the recipient's own account, order, bill or booking","promotion":"an advertisement or newsletter","fraud":"a scam or phishing"}}
"model":"mock-jev"
Q

restart_jev "{'spam_filter':1,'spam_api_timeout':5,'spam_api_protocol':'jev',
              'spam_api_url':'http://127.0.0.1:18081/v1/systemone',
              'spam_api_model':'mock-jev','spam_api_key':'testkey123'}" d7.log

# ---- P: spam (P(spam) 0.97, no own-account notice) → Junk ----
start_mock spam -key testkey123 -wantfile jev.q -notwant '"messages"'
P_JUNK_BEFORE=$(junk_count)
send_raw mails/P.eml
sleep 0.5
N=$(( $(junk_count) - P_JUNK_BEFORE ))
check "P: Jev spam answer → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
check "P: bearer key accepted; state, both questions and model as written" \
      "$(state_ok)" "1" "$(last_state)"
check "P: the request went to /v1/systemone" "$(grep -ac 'POST /v1/systemone' mock.log)" "1"
F=$(ls -t "$JUNKDIR" | head -1)
check "P: X-Spam-Flag YES and X-Spam-Score 0.97" \
      "$(grep -ac -e 'X-Spam-Flag: YES' -e 'X-Spam-Score: 0.97' "$JUNKDIR/$F")" "2"
stop_mock

# ---- Q: the recipient's own bill: the spam question says 1.00, the kind
#      question says own notice 0.97 → clean → INBOX ----
Q_IN_BEFORE=$(inbox_count)
start_mock own
send_mail Q
sleep 0.5
N=$(( $(inbox_count) - Q_IN_BEFORE ))
check "Q: own-account notice is not spam, however bulk it looks → INBOX" "$N" "1" "inbox delta=$N"
check "Q: its score is the smaller of the two answers" "$(grep -ac 'API decision 0 (score 0.03)' d7.log)" "1"
stop_mock

# ---- R: between the two thresholds → junk → Junk mailbox, flag NO ----
start_mock junk
R_JUNK_BEFORE=$(junk_count)
send_mail R
sleep 0.5
N=$(( $(junk_count) - R_JUNK_BEFORE ))
check "R: 0.80 is junk → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
F=$(ls -t "$JUNKDIR" | head -1)
check "R: X-Spam-Flag NO and X-Spam-Score 0.80" \
      "$(grep -ac -e 'X-Spam-Flag: NO' -e 'X-Spam-Score: 0.80' "$JUNKDIR/$F")" "2"
stop_mock

# ---- S: the fields are what the OpenAI path's text is: decoded, markup
#      stripped, attachments named ----
cat > jev.s1 <<'Q'
"subject":"cmail测试"
"from":"李四 <lisi@example.cn>"
"body":"张工您好，请查收附件。\n\n此致"
Q
start_mock clean -wantfile jev.s1 -notwant "=?gb2312?B?,Content-Transfer-Encoding"
send_raw mails/J.eml
sleep 0.5
check "S1: gb2312 encoded words and base64 body arrive decoded, each in its field" \
      "$(state_ok)" "1" "$(last_state)"
stop_mock
cat > jev.s2 <<'Q'
"subject":"恭喜您中奖"
"body":"尊敬的用户& 您已中奖，点击这里领取
Q
start_mock clean -wantfile jev.s2 -notwant "<div,alert(1),&nbsp;"
send_raw mails/L.eml
sleep 0.5
check "S2: an HTML-only mail arrives as its visible text" "$(state_ok)" "1" "$(last_state)"
stop_mock
cat > jev.s3 <<'Q'
"subject":"case O invoice"
"body":"","attachments":"[attachments not shown: application/pdf invoice.pdf
Q
start_mock clean -wantfile jev.s3 -notwant "$(cat mails/O.ban)"
send_raw mails/O.eml
sleep 0.5
check "S3: attachment-only mail: empty body, the attachment named" "$(state_ok)" "1" "$(last_state)"
stop_mock

# ---- T: a long body is cut to the tokens the state has room for ----
start_mock clean
send_raw mails/T1.eml
sleep 0.5
B=$(state_bytes)
check "T1: 42000 characters of Chinese → a state of 2500-2800 bytes" \
      "$( [ "$B" -ge 2500 ] && [ "$B" -le 2800 ] && echo 1 )" "1" "state bytes=$B"
send_raw mails/T2.eml
sleep 0.5
B=$(state_bytes)
check "T2: 40000 bytes of English → a state of 3000-3250 bytes" \
      "$( [ "$B" -ge 3000 ] && [ "$B" -le 3250 ] && echo 1 )" "1" "state bytes=$B"
stop_mock

# ---- U: refused as busy twice (laya: more than 16 requests at once), then
#      answered → retried → still classified ----
start_mock spam -busy 2
U_JUNK_BEFORE=$(junk_count)
send_mail U
sleep 0.5
N=$(( $(junk_count) - U_JUNK_BEFORE ))
check "U: HTTP 503 twice, then the answer → retried → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
check "U: both retries are logged" \
      "$(grep -ac -e 'API busy (HTTP 503), retry 1 of 3 in 1.0s' -e 'API busy (HTTP 503), retry 2 of 3 in 1.0s' d7.log)" "2" \
      "$(grep -a 'API busy' d7.log | tail -2 | tr '\n' ';')"
check "U: three requests reached the API: two refused, the third answered" \
      "$(grep -ac 'POST /v1/systemone' mock.log)" "3" "$(grep -ac 'POST /v1/systemone' mock.log)"
stop_mock

# ---- V: busy for good → the retries run out inside the timeout → fail open ----
V_IN_BEFORE=$(inbox_count)
start_mock spam -busy 99
T0=$(date +%s%N)
send_mail V
T1=$(date +%s%N)
sleep 0.5
N=$(( $(inbox_count) - V_IN_BEFORE ))
check "V: busy for good → INBOX (fail open)" "$N" "1" "inbox delta=$N"
check "V: the status and the server's reason are logged" \
      "$(grep -ac 'API answered HTTP 503, failing open (mock refuses: Service Unavailable)' d7.log)" "1" \
      "$(grep -a 'HTTP 503' d7.log | tail -1)"
check_le "V: it gave up inside the 5s timeout" "$(( (T1 - T0) / 1000000000 ))" "5"
check "V: four requests in all (the first and three retries), then it gave up" \
      "$(grep -ac 'POST /v1/systemone' mock.log)" "4"
stop_mock

# ---- W: wrong key → 401 → fail open, the reason logged ----
W_IN_BEFORE=$(inbox_count)
start_mock spam -key otherkey
send_mail W
sleep 0.5
N=$(( $(inbox_count) - W_IN_BEFORE ))
check "W: HTTP 401 → INBOX (fail open)" "$N" "1" "inbox delta=$N"
check "W: logged with the server's reason" \
      "$(grep -ac 'API answered HTTP 401, failing open (invalid or missing bearer token)' d7.log)" "1" \
      "$(grep -a 'HTTP 401' d7.log | tail -1)"
stop_mock

# ---- X: 422 (FastAPI-style detail array) → fail open ----
X_IN_BEFORE=$(inbox_count)
start_mock reject
send_mail X
sleep 0.5
N=$(( $(inbox_count) - X_IN_BEFORE ))
check "X: HTTP 422 → INBOX (fail open)" "$N" "1" "inbox delta=$N"
check "X: logged with the status" "$(grep -ac 'API answered HTTP 422, failing open (body:' d7.log)" "1"
stop_mock

# ---- Y: answers that cannot be used → fail open ----
Y_IN_BEFORE=$(inbox_count)
start_mock garbage
send_mail Y1
sleep 0.4
stop_mock
start_mock noanswers
send_mail Y2
sleep 0.4
stop_mock
start_mock nan
send_mail Y3
sleep 0.5
N=$(( $(inbox_count) - Y_IN_BEFORE ))
check "Y: garbage, no answer, out-of-range probability → INBOX (fail open)" "$N" "3" "inbox delta=$N"
check "Y: each is logged as unusable" \
      "$(grep -ac -e 'API response unparseable' -e 'API decision unparseable' d7.log)" "3" \
      "$(grep -a -e 'unparseable' d7.log | tail -3 | tr '\n' ';')"
stop_mock

# ---- Z: only the spam question answered → that one decides. The count is
#      taken before and after: P and U logged the same decision line ----
Z_JUNK_BEFORE=$(junk_count)
Z_LINES=$(grep -ac 'API decision 2 (score 0.97)' d7.log)
start_mock partial
send_mail Z
sleep 0.5
N=$(( $(junk_count) - Z_JUNK_BEFORE ))
check "Z: a missing kind answer leaves the spam question to decide → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
check "Z: at the spam question's probability" "$(grep -ac 'API decision 2 (score 0.97)' d7.log)" "$((Z_LINES + 1))"
stop_mock

# ---- AA: 529 (Jev: overloaded), no Retry-After → the doubling pause ----
start_mock spam -busy 1 -refuse 529
AA_JUNK_BEFORE=$(junk_count)
send_mail AA
sleep 0.5
N=$(( $(junk_count) - AA_JUNK_BEFORE ))
check "AA: HTTP 529 once, then answered → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
check "AA: retried after the built-in first pause" "$(grep -ac 'API busy (HTTP 529), retry 1 of 3 in 0.2s' d7.log)" "1" \
      "$(grep -a 'HTTP 529' d7.log | tail -1)"
stop_mock

# ---- AB: a hung API → timeout → fail open ----
AB_IN_BEFORE=$(inbox_count)
start_mock delay -delay 90s
T0=$(date +%s%N)
send_mail AB
T1=$(date +%s%N)
sleep 0.5
N=$(( $(inbox_count) - AB_IN_BEFORE ))
check "AB: hung API times out → INBOX (fail open)" "$N" "1" "inbox delta=$N"
check_le "AB: at the 5s timeout, not later" "$(( (T1 - T0) / 1000000000 ))" "6"
# the first attempt waits the whole timeout (a retry's share is rounded up,
# not down: it used to give up a second early)
check "AB: logged as a timeout, after the full 5s" "$(grep -ac 'API response timed out after 5\.[0-9]s (limit 5s,' d7.log)" "1" \
      "$(grep -a 'timed out' d7.log | tail -1)"
stop_mock

# ---- AC: the built-in model default "laya" is not sent (it would pin
#      laya's English checkpoint) ----
restart_jev "{'spam_api_model':'laya'}" d8.log
start_mock spam
send_mail AC
sleep 0.5
check "AC: model \"laya\" is left out: the server picks its checkpoint" \
      "$(last_state | grep -c 'model=- ')" "1" "$(last_state)"
stop_mock

# ---- AD: any other protocol name means the OpenAI-compatible one ----
restart_jev "{'spam_api_protocol':'nonsense',
              'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions'}" d9.log
start_mock spam
send_mail AD
sleep 0.5
check "AD: an unknown protocol name → the OpenAI-compatible request" \
      "$(grep -ac -e 'POST /v1/chat/completions' -e '^content bytes=' mock.log)" "2" "$(cat mock.log | tail -2 | tr '\n' ';')"
stop_mock

# ---- AE-AH: the filter level (spam_filter_level) is the score from which
#      a mail is filed as junk. The mock's -score answers that probability
#      for the spam question and 0 for "own notice", so the mail's score is
#      exactly what was asked for ----
L_JUNK_BEFORE=$(junk_count); L_IN_BEFORE=$(inbox_count)
restart_jev "{'spam_filter_level':'strict','spam_api_protocol':'jev',
              'spam_api_url':'http://127.0.0.1:18081/v1/systemone'}" d10.log
start_mock clean -score 0.40
send_mail AE
sleep 0.4
check "AE: strict (0.3): a score of 0.40 → 垃圾邮件 folder" "$(junk_count)" "$((L_JUNK_BEFORE + 1))" "junk=$(junk_count)"
F=$(ls -t "$JUNKDIR" | head -1)
check "AE: as junk, not spam (X-Spam-Flag NO)" "$(grep -ac 'X-Spam-Flag: NO' "$JUNKDIR/$F")" "1"
stop_mock
restart_jev "{'spam_filter_level':'balanced'}" d11.log
start_mock clean -score 0.40
send_mail AF1
sleep 0.4
check "AF: balanced (0.5): a score of 0.40 stays in the INBOX" "$(inbox_count)" "$((L_IN_BEFORE + 1))" "inbox=$(inbox_count)"
stop_mock
start_mock clean -score 0.60
send_mail AF2
sleep 0.4
check "AF: balanced (0.5): a score of 0.60 → 垃圾邮件 folder" "$(junk_count)" "$((L_JUNK_BEFORE + 2))" "junk=$(junk_count)"
stop_mock
restart_jev "{'spam_filter_level':'lenient'}" d12.log
start_mock clean -score 0.60
send_mail AG1
sleep 0.4
check "AG: lenient (0.7): a score of 0.60 stays in the INBOX" "$(inbox_count)" "$((L_IN_BEFORE + 2))" "inbox=$(inbox_count)"
stop_mock
start_mock clean -score 0.80
send_mail AG2
sleep 0.4
check "AG: lenient (0.7): a score of 0.80 is junk at every level → 垃圾邮件 folder" \
      "$(junk_count)" "$((L_JUNK_BEFORE + 3))" "junk=$(junk_count)"
stop_mock
restart_jev "{'spam_filter_level':'nonsense'}" d13.log
start_mock clean -score 0.40
send_mail AH1
sleep 0.4
stop_mock
start_mock clean -score 0.60
send_mail AH2
sleep 0.5
check "AH: an unknown level means balanced (0.40 in the INBOX, 0.60 out)" \
      "$(inbox_count) $(junk_count)" "$((L_IN_BEFORE + 3)) $((L_JUNK_BEFORE + 4))" "inbox=$(inbox_count) junk=$(junk_count)"
stop_mock

# ---- AI-AL: the API key left empty (the console says it may be). Under the
#      Jev-compatible protocol the default key SPAM_JEV_DEFAULT_KEY goes out:
#      a model server served with it classifies as usual, one served with
#      another key answers 401 — the mail fails open, and the log says which
#      key went. Under the OpenAI-compatible protocol an empty key means no
#      Authorization header at all ----
restart_jev "{'spam_api_key':'', 'spam_filter_level':'balanced'}" d14.log
start_mock spam -key 123456
AI_JUNK_BEFORE=$(junk_count)
send_mail AI
sleep 0.5
N=$(( $(junk_count) - AI_JUNK_BEFORE ))
check "AI: Jev, no key set: the default key goes — a server served with it classifies → 垃圾邮件 folder" \
      "$N" "1" "junk delta=$N"
check "AI: no word of a missing key in the log" "$(grep -ac 'no API key is set' d14.log)" "0"
stop_mock
start_mock spam -key testkey123
AJ_IN_BEFORE=$(inbox_count)
send_mail AJ
sleep 0.5
N=$(( $(inbox_count) - AJ_IN_BEFORE ))
check "AJ: Jev, no key set, the server wants another key: 401 fails open → INBOX" "$N" "1" "inbox delta=$N"
check "AJ: the log says the default key went, and what to do about it" \
      "$(grep -ac 'no API key is set, so the default one was sent' d14.log)" "1" "$(grep -a 'no API key' d14.log | tail -1)"
stop_mock
restart_jev "{'spam_api_protocol':'openai',
              'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions',
              'spam_api_key':''}" d15.log
start_mock spam -key 123456
AK_IN_BEFORE=$(inbox_count)
send_mail AK
sleep 0.5
N=$(( $(inbox_count) - AK_IN_BEFORE ))
check "AK: OpenAI, no key set: no Authorization header goes — a server that wants one answers 401 → INBOX" \
      "$N" "1" "inbox delta=$N"
check "AK: it was the refusal (an error body, fail-open)" "$(grep -ac 'API returned error' d15.log)" "1"
stop_mock
restart_jev "{'spam_api_key':'123456'}" d16.log
start_mock spam -key 123456
AL_JUNK_BEFORE=$(junk_count)
send_mail AL
sleep 0.5
N=$(( $(junk_count) - AL_JUNK_BEFORE ))
check "AL: OpenAI, key set: it goes as the bearer → classified → 垃圾邮件 folder" "$N" "1" "junk delta=$N"
# POP3 has no folders: the mail that failed open into the INBOX (AK) is
# listed, the one in the Junk mailbox (AL) is not — what spam_junk_delivery
# is for
pop3_subjects() {
python3 - <<'PYINNER'
import poplib, ssl, sys, traceback
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
try:
    p = poplib.POP3_SSL("127.0.0.1", 1995, context=ctx, timeout=10)
    p.user("alice"); p.pass_("alicepw1")
    n, _ = p.stat()
    for i in range(1, n + 1):
        for l in p.top(i, 0)[1]:
            if l.lower().startswith(b"subject:"):
                print(l.decode("utf-8", "replace").strip()); break
    p.quit()
except Exception:
    traceback.print_exc()
    sys.exit(1)
PYINNER
}
check "AL: POP3 lists the mail that failed open into the INBOX (AK)" "$(pop3_subjects | grep -c 'case AK')" "1"
check "AL: POP3 has no folders: the mail in the 垃圾邮件 folder (AL) is not listed" "$(pop3_subjects | grep -c 'case AL')" "0"
stop_mock

# ---- AM-AP: where junk and spam go (spam_junk_delivery). "inbox" keeps a
#      classified mail in the INBOX, the X-Spam headers the only mark as in
#      the Junk mailbox, and POP3 lists it; anything else, the key left out
#      included, means the Junk mailbox ----
restart_jev "{'spam_junk_delivery':'inbox'}" d17.log
AM_IN_BEFORE=$(inbox_count); AM_JUNK_BEFORE=$(junk_count)
start_mock spam -key 123456
send_mail AM
sleep 0.5
check "AM: OpenAI, inbox: a spam verdict stays in the INBOX" "$(inbox_count) $(junk_count)" \
      "$((AM_IN_BEFORE + 1)) $AM_JUNK_BEFORE" "inbox=$(inbox_count) junk=$(junk_count)"
F=$(inbox_file AM)
check "AM: marked as in the Junk mailbox (X-Spam-Flag YES, X-Spam-Score 0.97)" \
      "$(grep -ac -e 'X-Spam-Flag: YES' -e 'X-Spam-Score: 0.97' "$F")" "2" "$F"
check "AM: the log says where it went" "$(grep -ac 'delivered id=.* \[junk, kept in INBOX\]' d17.log)" "1"
check "AM: POP3 lists it" "$(pop3_subjects | grep -c 'case AM')" "1"
stop_mock
restart_jev "{'spam_junk_delivery':'inbox','spam_api_protocol':'jev',
              'spam_filter_level':'balanced','spam_api_key':'',
              'spam_api_url':'http://127.0.0.1:18081/v1/systemone'}" d18.log
AN_IN_BEFORE=$(inbox_count)
start_mock clean -score 0.80
send_mail AN1
sleep 0.4
check "AN: Jev, inbox: a junk verdict (0.80) stays in the INBOX" "$(inbox_count) $(junk_count)" \
      "$((AN_IN_BEFORE + 1)) $AM_JUNK_BEFORE" "inbox=$(inbox_count) junk=$(junk_count)"
F=$(inbox_file AN1)
check "AN: marked X-Spam-Flag NO, X-Spam-Score 0.80" \
      "$(grep -ac -e 'X-Spam-Flag: NO' -e 'X-Spam-Score: 0.80' "$F")" "2" "$F"
stop_mock
start_mock clean -score 0.10
send_mail AN2
sleep 0.4
F=$(inbox_file AN2)
check "AN: a clean verdict carries X-Spam-Flag NO with its low score, as in case B" \
      "$(grep -ac -e 'X-Spam-Flag: NO' -e 'X-Spam-Score: 0.10' "$F")" "2" "$F"
stop_mock
check "AN: POP3 lists both" "$(pop3_subjects | grep -c -e 'case AN1' -e 'case AN2')" "2"
restart_jev "{'spam_api_protocol':'openai',
              'spam_api_url':'http://127.0.0.1:18081/v1/chat/completions',
              'spam_api_key':'testkey123','spam_junk_delivery':'nonsense'}" d19.log
start_mock spam
AO_JUNK_BEFORE=$(junk_count); AO_IN_BEFORE=$(inbox_count)
send_mail AO
sleep 0.5
check "AO: an unknown name means the Junk mailbox" "$(junk_count) $(inbox_count)" \
      "$((AO_JUNK_BEFORE + 1)) $AO_IN_BEFORE" "junk=$(junk_count) inbox=$(inbox_count)"
stop_mock
python3 -c "
import json
cfg = json.load(open('config.json'))
del cfg['spam_junk_delivery']
json.dump(cfg, open('config.json','w'))"
restart_jev "{}" d20.log
start_mock spam
AP_JUNK_BEFORE=$(junk_count); AP_IN_BEFORE=$(inbox_count)
send_mail AP
sleep 0.5
check "AP: the key left out of config.json means the Junk mailbox too" "$(junk_count) $(inbox_count)" \
      "$((AP_JUNK_BEFORE + 1)) $AP_IN_BEFORE" "junk=$(junk_count) inbox=$(inbox_count)"
check "AP: the log says [junk] only" "$(grep -ac 'delivered id=.* \[junk\]' d20.log)" "1"
stop_mock

# ---- log evidence ----
echo "---- daemon log (spam decisions, timeouts):"
grep -haE "spam filter decision|failing open|timed out|greylist" d.log d2.log d3.log d4.log d5.log d6.log d7.log d8.log d9.log d10.log d11.log d12.log d13.log d14.log d15.log d16.log d17.log d18.log d19.log d20.log 2>/dev/null | tail -8

kill "$(cat daemon.pid)" 2>/dev/null || true
cd / || exit 0
rm -rf "$W" /tmp/spam_mock /tmp/spam_mock80
echo "$passed passed, $failed failed"
[ "$failed" = "0" ]
