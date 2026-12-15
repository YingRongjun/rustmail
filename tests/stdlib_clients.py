#!/usr/bin/env python3
"""Cross-validation using Python stdlib clients (smtplib/poplib/imaplib),
which are independent protocol implementations used by real software.
usage: python3 stdlib_clients.py <host> <smtp_port> <pop3_port> <imap_port> [tls]
With the trailing "tls" argument the implicit-TLS client classes are used.
"""
import imaplib
import poplib
import smtplib
import ssl
import sys
import time
from email.message import EmailMessage

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
SMTP_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 2525
POP3_PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 1110
IMAP_PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 1143
TLS_MODE = len(sys.argv) > 5 and sys.argv[5] == "tls"

if TLS_MODE:
    _ctx = ssl.create_default_context()
    _ctx.check_hostname = False
    _ctx.verify_mode = ssl.CERT_NONE  # self-signed lab certificate
    SMTP_CLS = lambda: smtplib.SMTP_SSL(HOST, SMTP_PORT, context=_ctx, timeout=10)
    POP3_CLS = lambda: poplib.POP3_SSL(HOST, POP3_PORT, context=_ctx, timeout=10)
    IMAP_CLS = lambda: imaplib.IMAP4_SSL(HOST, IMAP_PORT, ssl_context=_ctx, timeout=10)
else:
    SMTP_CLS = lambda: smtplib.SMTP(HOST, SMTP_PORT, timeout=10)
    POP3_CLS = lambda: poplib.POP3(HOST, POP3_PORT, timeout=10)
    IMAP_CLS = lambda: imaplib.IMAP4(HOST, IMAP_PORT)

USER, PASS = "alice", "alicepw1"
ok = bad = 0

def check(name, cond, detail=""):
    global ok, bad
    if cond:
        ok += 1
        print("  ok    %s" % name)
    else:
        bad += 1
        print("  FAIL  %s  %s" % (name, detail))

token = "stdlib-%d" % int(time.time())

# ---- SMTP via smtplib -------------------------------------------------
msg = EmailMessage()
msg["From"] = "Mailer <mailer@example.org>"
msg["To"] = "alice@rj103"
msg["Subject"] = "stdlib test %s" % token
msg.set_content("stdlib body with\ndot stuffing check\n.next line")
with SMTP_CLS() as s:
    code, resp = s.ehlo()
    check("smtplib EHLO", code == 250, str(resp))
    s.send_message(msg)
    check("smtplib send_message", True)

# ---- POP3 via poplib --------------------------------------------------
p = POP3_CLS()
check("poplib greeting", p.getwelcome().startswith(b"+OK"),
      str(p.getwelcome()))
p.user(USER)
p.pass_(PASS)
count, size = p.stat()
check("poplib STAT >= 1", count >= 1, str((count, size)))
raw = b"\n".join(p.retr(count)[1]) + b"\n"
check("poplib RETR subject", ("Subject: stdlib test %s" % token).encode() in raw)
check("poplib RETR dot-unstuffed", b"\n.next line" in raw, raw[-120:])
uids = p.uidl()[1]
check("poplib UIDL", len(uids) == count)
top = p.top(count, 2)[1]
check("poplib TOP", any(l.lower().startswith(b"subject:") for l in top))
p.quit()

# ---- IMAP via imaplib -------------------------------------------------
m = IMAP_CLS()
check("imaplib capability",
      any("IMAP4REV1" in c.upper() for c in m.capabilities), str(m.capabilities))
m.login(USER, PASS)
typ, boxes = m.list()
check("imaplib LIST", typ == "OK" and any(b"INBOX" in b for b in boxes), str(boxes))
typ, data = m.select("INBOX")
check("imaplib SELECT", typ == "OK" and int(data[0]) >= 1, str(data))
typ, data = m.uid("search", None, 'SUBJECT "%s"' % token)
check("imaplib UID SEARCH", typ == "OK" and data[0].split(), str(data))
uid = data[0].split()[-1]
typ, data = m.uid("fetch", uid, "(FLAGS RFC822.SIZE ENVELOPE BODY.PEEK[])")
check("imaplib UID FETCH", typ == "OK" and len(data) >= 2, str(data)[:200])
body = b"".join(x[1] for x in data if isinstance(x, tuple))
check("imaplib fetch body", b"stdlib body" in body, body[:120])
typ, data = m.uid("fetch", uid, "(BODYSTRUCTURE)")
check("imaplib BODYSTRUCTURE uppercase",
      b'"TEXT"' in data[0] and b'"PLAIN"' in data[0], data[0])
typ, data = m.uid("store", uid, "+FLAGS", "(\\Flagged)")
check("imaplib STORE", typ == "OK", str(data))
typ, data = m.status("INBOX", "(MESSAGES UNSEEN UIDNEXT UIDVALIDITY)")
check("imaplib STATUS", typ == "OK", str(data))
typ, data = m.uid("copy", uid, "StdlibBox")
check("imaplib UID COPY (auto TRYCREATE check)", typ in ("OK", "NO"), str(data))
if typ == "NO":  # folder missing -> create then copy
    m.create("StdlibBox")
    typ, data = m.uid("copy", uid, "StdlibBox")
check("imaplib UID COPY", typ == "OK", str(data))
typ, data = m.select("StdlibBox")
check("imaplib copied message present", typ == "OK" and int(data[0]) == 1, str(data))
typ, data = m.store("1", "+FLAGS", "(\\Deleted)")
typ, data = m.expunge()
check("imaplib EXPUNGE", typ == "OK", str(data))
m.select("StdlibBox")
m.delete("StdlibBox")  # DELETE requires deselect in some servers; ours allows
m.logout()

print("\n%d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
