#!/usr/bin/env python3
"""TLS tests for the rustmail server: implicit-TLS ports (SMTPS/POP3S/IMAPS)
and STARTTLS/STLS upgrades on the plain ports, plus an encrypted
send/fetch round trip.

usage: python3 test_tls.py [host] [smtps] [pop3s] [imaps] [smtp] [pop3] [imap]
defaults: 127.0.0.1 1465 1995 1993 2525 1110 1143
The server uses a self-signed certificate, so verification is disabled.
"""
import imaplib
import poplib
import smtplib
import socket
import ssl
import sys
import time
from email.message import EmailMessage

_defaults = ["127.0.0.1", "1465", "1995", "1993", "2525", "1110", "1143"]
args = sys.argv[1:] + _defaults[len(sys.argv) - 1:]
HOST = args[0]
SMTPS, POP3S, IMAPS = int(args[1]), int(args[2]), int(args[3])
SMTP, POP3, IMAP = int(args[4]), int(args[5]), int(args[6])

USER, PASS = "alice", "alicepw1"

passed = failed = 0

def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("  ok    %s" % name)
    else:
        failed += 1
        print("  FAIL  %s  %s" % (name, detail))

def ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE  # self-signed lab certificate
    return c

def tls_params(sslobj):
    proto = sslobj.version() or ""
    cipher = sslobj.cipher() or ("", "", 0)
    return proto, cipher[0], cipher[2]

def check_modern(name, sslobj):
    proto, cipher, bits = tls_params(sslobj)
    check("%s modern TLS" % name, proto.startswith("TLSv1.2") or proto.startswith("TLSv1.3"),
          "%s %s %d bits" % (proto, cipher, bits))

# ---------------------------------------------------------------- implicit
print("== implicit TLS ==")
try:
    s = smtplib.SMTP_SSL(HOST, SMTPS, context=ctx(), timeout=10)
    code, _ = s.ehlo()
    check("SMTPS EHLO", code == 250)
    check_modern("SMTPS", s.sock)
    check("SMTPS no STARTTLS advert inside TLS",
          "starttls" not in s.esmtp_features, str(s.esmtp_features))
    s.quit()
except Exception as e:
    check("SMTPS connect", False, repr(e))

try:
    p = poplib.POP3_SSL(HOST, POP3S, context=ctx(), timeout=10)
    check("POP3S greeting", p.getwelcome().startswith(b"+OK"))
    check_modern("POP3S", p.sock)
    p.user(USER); p.pass_(PASS)
    check("POP3S login", p.stat()[0] >= 0)
    capa = str(p.capa()).upper()
    check("POP3S CAPA has no STLS inside TLS", "STLS" not in capa, capa)
    p.quit()
except Exception as e:
    check("POP3S connect", False, repr(e))

try:
    m = imaplib.IMAP4_SSL(HOST, IMAPS, ssl_context=ctx(), timeout=10)
    check("IMAPS greeting", "OK" in str(m.welcome))
    check_modern("IMAPS", m.sock)
    caps = " ".join(str(c).upper() for c in m.capabilities)
    check("IMAPS CAPA has no STARTTLS inside TLS", "STARTTLS" not in caps, caps)
    m.login(USER, PASS)
    typ, data = m.select("INBOX")
    check("IMAPS SELECT", typ == "OK")
    m.logout()
except Exception as e:
    check("IMAPS connect", False, repr(e))

# ---------------------------------------------------------------- STARTTLS
print("== STARTTLS upgrade ==")
ran_starttls = False
if SMTP > 0:
    try:
        s = smtplib.SMTP(HOST, SMTP, timeout=10)
        s.ehlo()
        code, _ = s.starttls(context=ctx())
        check("SMTP STARTTLS 220", code == 220, str(code))
        code, _ = s.ehlo()
        check("SMTP EHLO after STARTTLS", code == 250)
        check_modern("SMTP-STARTTLS", s.sock)
        token = "tls-%d" % int(time.time())
        msg = EmailMessage()
        msg["From"] = "tls@example.org"
        msg["To"] = "alice@rj103"
        msg["Subject"] = "encrypted %s" % token
        msg.set_content("sent over STARTTLS")
        s.send_message(msg)
        check("SMTP send over STARTTLS", True)
        s.quit()
        ran_starttls = True
    except Exception as e:
        check("SMTP STARTTLS", False, repr(e))
        token = "tls-failed"
else:
    token = "tls-%d" % int(time.time())
    check("SMTP plaintext port disabled (skipped STARTTLS)", True)

if POP3 > 0:
    try:
        p = poplib.POP3(HOST, POP3, timeout=10)
        p.user(USER)
        stls_ok = True
        try:
            resp = p.stls(context=ctx())
            stls_ok = resp.startswith(b"+OK")
        except Exception:
            stls_ok = False
        check("POP3 STLS upgrade", stls_ok)
        check_modern("POP3-STLS", p.sock)
        p.pass_(PASS)
        check("POP3 login after STLS", p.stat()[0] >= 0)
        p.quit()
    except Exception as e:
        check("POP3 STLS", False, repr(e))
else:
    check("POP3 plaintext port disabled (skipped STLS)", True)

if IMAP > 0:
    try:
        m = imaplib.IMAP4(HOST, IMAP, timeout=10)
        typ, _ = m.starttls(ssl_context=ctx())
        check("IMAP STARTTLS OK", typ == "OK")
        check_modern("IMAP-STARTTLS", m.sock)
        caps = " ".join(str(c).upper() for c in m.capabilities)
        check("IMAP caps after STARTTLS: no STARTTLS advertised", "STARTTLS" not in caps, caps)
        m.login(USER, PASS)
        typ, data = m.select("INBOX")
        check("IMAP SELECT after STARTTLS", typ == "OK", str(data))
        typ, data = m.uid("search", None, 'SUBJECT "%s"' % token)
        check("encrypted mail visible via IMAPS session", data and data[0].split(), str(data))
        m.logout()
    except Exception as e:
        check("IMAP STARTTLS", False, repr(e))
else:
    check("IMAP plaintext port disabled (skipped STARTTLS)", True)

# ---------------------------------------------------------------- plaintext
if SMTP > 0:
    print("== plain ports unaffected ==")
    try:
        s = smtplib.SMTP(HOST, SMTP, timeout=10)
        s.ehlo()
        features = s.esmtp_features
        check("plain SMTP still advertises STARTTLS", "starttls" in features, str(features))
        s.quit()
    except Exception as e:
        check("plain SMTP", False, repr(e))
else:
    print("== plaintext ports closed ==")
    for name, port in (("SMTP", SMTP), ("POP3", POP3), ("IMAP", IMAP)):
        try:
            socket.create_connection((HOST, port), timeout=2).close()
            check("plain %s port refused" % name, False, "unexpectedly open")
        except OSError:
            check("plain %s port refused" % name, True)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
