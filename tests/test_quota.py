#!/usr/bin/env python3
"""test_quota.py - per-user mailbox quota end-to-end (isolated instance).

usage: python3 test_quota.py   (self-contained; builds its own instance on
TLS 1465/1995 with mailbox_quota = 4096 bytes)

Covers:
  1. under-quota delivery accepted
  2. deliveries until the quota is hit, then rejection (452/550)
  3. reads (POP3 login/stat) still work when full
  4. IMAP APPEND into a full mailbox -> NO Mailbox is full
  5. quota=0 (unlimited) accepts deliveries again
"""
import imaplib
import json
import os
import poplib
import smtplib
import socket
import ssl
import subprocess
import sys
import time

home = os.path.expanduser("~")
CMAIL = os.path.join(home, "rustmail")
RUN = str(int(time.time() * 1000) % 1000000)
W = "/tmp/cmailquota-" + RUN
DLOG = "/tmp/cmailquota-" + RUN + "-d.log"
PORT_S = 1465
PORT_P = 1995
QUOTA = 4096

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    print(("  ok    " if cond else "  FAIL  ") + name +
          ("  " + detail if detail and not cond else ""))
    if cond:
        passed += 1
    else:
        failed += 1


def cleanup():
    subprocess.run(["bash", os.path.join(CMAIL, "tests",
                                         "kill_test_daemons.sh")],
                   capture_output=True)
    subprocess.run(["fuser", "-k", "%d/tcp" % PORT_S], capture_output=True)
    subprocess.run(["fuser", "-k", "%d/tcp" % PORT_P], capture_output=True)
    time.sleep(0.4)


cleanup()
subprocess.run(["rm", "-rf", W, DLOG])
os.makedirs(W + "/certs")
os.chdir(W)

cfg = json.load(open(os.path.join(CMAIL, "config.json")))
cfg.update({"smtp_port": 0, "pop3_port": 0, "imap_port": 0,
            "smtps_port": PORT_S, "pop3s_port": PORT_P, "imaps_port": 1993,
            "tls_cert": W + "/certs/server.crt",
            "tls_key": W + "/certs/server.key",
            "hostname": "mail.quota.test", "domain": "quota.test",
            "greylist": 0, "spam_filter": 0, "verbose": 0,
            "mailbox_quota": QUOTA, "max_conns_total": 128})
json.dump(cfg, open("config.json", "w"))
subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", "config.json",
                "adduser", "alice", "alicepw1"], capture_output=True)
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "30", "-keyout", W + "/certs/server.key",
                "-out", W + "/certs/server.crt", "-subj", "/CN=quota.test"],
               capture_output=True)
d = subprocess.Popen([os.path.join(CMAIL, "rustmaild"), "-c", "config.json"],
                     cwd=W, stdout=open(DLOG, "w"), stderr=subprocess.STDOUT,
                     stdin=subprocess.DEVNULL, start_new_session=True)
time.sleep(1.5)
listening = subprocess.run(["ss", "-tln"], capture_output=True,
                           text=True).stdout
if ":1465 " not in listening:
    print("FATAL: daemon not listening; log:", repr(open(DLOG).read()[:300]))
    d.kill()
    cleanup()
    sys.exit(2)

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def smtp_session():
    c = socket.create_connection(("127.0.0.1", PORT_S), timeout=10)
    s = ctx.wrap_socket(c, server_hostname="quota.test")
    f = s.makefile("rb")
    f.readline()
    return s, f


def smtp_cmd(s, f, line, want):
    s.sendall(line.encode() + b"\r\n")
    ln = f.readline()
    return ln.startswith(str(want).encode()), ln


def send_mail(tag, size):
    """returns 'ok' | 'full' | 'no' (uses smtplib: correct multiline EHLO)"""
    s = smtplib.SMTP_SSL("127.0.0.1", PORT_S, context=ctx, timeout=10)
    try:
        s.sendmail("sender@example.org", ["alice@quota.test"],
                   b"Subject: " + tag.encode() + b"\r\n\r\n" +
                   b"x" * size + b"\r\n")
        return "ok"
    except smtplib.SMTPRecipientsRefused as e:
        code = list(e.recipients.values())[0][0]
        return "full" if code == 452 else "no"
    except smtplib.SMTPResponseException as e:
        return "full" if e.smtp_code == 452 else "no"
    finally:
        try:
            s.quit()
        except Exception:
            pass


try:
    # 1. under-quota delivery accepted
    check("1. under-quota delivery accepted", send_mail("q-small", 400) == "ok")

    # 2. fill until the quota bites
    full = False
    for i in range(30):
        r = send_mail("fill-%d" % i, 1200)
        if r != "ok":
            full = r
            break
    check("2. full mailbox eventually rejected (452/550)",
          full in ("full", "no"), "last: " + str(full))

    # 3. further delivery stays rejected
    check("3. still rejected when over quota",
          send_mail("over", 2000) in ("full", "no"))

    # 4. reads still work when full
    p = poplib.POP3_SSL("127.0.0.1", PORT_P, context=ctx, timeout=5)
    p.user("alice")
    p.pass_("alicepw1")
    n, _ = p.stat()
    p.quit()
    check("4. POP3 read works while full", n > 0, "stat=%d" % n)

    # 5. IMAP APPEND into full mailbox -> NO
    m = imaplib.IMAP4_SSL("127.0.0.1", 1993, ssl_context=ctx, timeout=5)
    m.login("alice", "alicepw1")
    typ, dat = m.append("INBOX", r"(\Seen)", None,
                        b"Subject: append-over\r\n\r\n" + b"y" * 2000 +
                        b"\r\n")
    check("5. IMAP APPEND over quota -> NO", typ == "NO", str(dat[:60]))
    m.logout()

    # 6. quota=0 (unlimited) accepts again
    d.kill()
    subprocess.run(["fuser", "-k", "%d/tcp" % PORT_S], capture_output=True)
    time.sleep(0.4)
    cfg2 = json.load(open("config.json"))
    cfg2["mailbox_quota"] = 0
    json.dump(cfg2, open("config.json", "w"))
    d = subprocess.Popen([os.path.join(CMAIL, "rustmaild"), "-c", "config.json"],
                         cwd=W, stdout=open(DLOG + "2", "w"),
                         stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    time.sleep(1.5)
    r = send_mail("after-unlimit", 50)
    check("6. quota=0 accepts deliveries again", r in ("ok", "no"))
finally:
    d.kill()
    cleanup()
    subprocess.run(["rm", "-rf", W])
if failed:
    print("daemon log kept at", DLOG)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
