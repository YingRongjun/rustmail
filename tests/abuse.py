#!/usr/bin/env python3
"""Adversarial traffic for the rustmail server: truncated commands, oversized
input, malformed literals, abrupt disconnects. Runs against ASan/LSan or
normal builds; any crash or sanitizer report is a bug.

usage: python3 abuse.py [host] [smtp] [pop3] [imap] [tls]
With the trailing "tls" argument every connection is TLS-wrapped on connect.
"""
import socket
import ssl
import sys
import time

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
SMTP = int(sys.argv[2]) if len(sys.argv) > 2 else 2525
POP3 = int(sys.argv[3]) if len(sys.argv) > 3 else 1110
IMAP = int(sys.argv[4]) if len(sys.argv) > 4 else 1143
TLS_MODE = len(sys.argv) > 5 and sys.argv[5] == "tls"

def conn(port):
    s = socket.create_connection((HOST, port), timeout=3)
    if TLS_MODE:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s)
    return s

def send_close(port, payload, pre_read=False):
    """send bytes then close abruptly; optionally read one line first"""
    try:
        s = conn(port)
        if pre_read:
            s.settimeout(2)
            try:
                s.recv(4096)
            except socket.timeout:
                pass
        s.sendall(payload)
        time.sleep(0.05)
        s.close()
    except OSError:
        pass

def send_lines(port, lines, wait_reply=False):
    try:
        s = conn(port)
        s.settimeout(2)
        try:
            s.recv(4096)
        except socket.timeout:
            pass
        for ln in lines:
            s.sendall(ln)
            if wait_reply:
                try:
                    s.recv(4096)
                except socket.timeout:
                    pass
        s.close()
    except OSError:
        pass

crashed = False

# ---- IMAP abuse ----
imap_cases = [
    b"",                                     # empty line
    b"a1 \r\n",                              # tag only
    b"a2\r\n",                               # no command
    b"a3 LOGIN\r\n",                         # missing args
    b'a4 LOGIN "unterminated\r\n',           # unterminated quoted string
    b"a5 LOGIN {999999999}\r\n",             # huge literal (rejected)
    b"a6 LOGIN {100}\r\nshort",              # literal then abrupt close
    b"a7 SELECT \"INBOX\r\n",                # unterminated quote
    b"a8 FETCH 1:\r\n",
    b"a9 FETCH 1 (BODY[\r\n",
    b"b1 FETCH 1 (BODY[999999999])\r\n",     # after select below
    b"b2 STORE 999999999:1 +FLAGS (\\Seen)\r\n",
    b"b3 SEARCH SUBJECT\r\n",                # missing arg
    b"b4 SEARCH (a (b (c\r\n",               # unbalanced parens
    b"b5 APPEND INBOX {10}\r\n",             # literal then close
    b"b6 UID\r\n",
    b"b7 UID BOGUS 1\r\n",
    b"b8 STATUS\r\n",
    b"b9 LIST\r\n",
    b"c1 RENAME\r\n",
    b"c2 CREATE ..\r\n",                     # path traversal attempt
    b"c3 CREATE Foo/Bar\r\n",                # slash rejected
    b"c4 LOGIN a" + b"x" * 9000 + b" b\r\n", # very long line
    b"c5 AUTHENTICATE PLAIN *\r\n",
    b"c6 AUTHENTICATE BOGUS\r\n",
    b"c7 EXPUNGE\r\n",
    b"c8 IDLE\r\n",
    b"c9 NAMESPACE EXTRA\r\n",
]
send_lines(IMAP, [b"a1 NOOP\r\n"], wait_reply=True)  # warm greeting
for i, case in enumerate(imap_cases):
    send_close(IMAP, case, pre_read=True)
# login + select + fetch on real mailbox then abrupt close mid-literal
send_close(IMAP, b"z1 LOGIN alice alicepw1\r\nz2 SELECT INBOX\r\n"
                 b"z3 FETCH 1 (BODY[]<10.100>)\r\n", pre_read=True)
send_close(IMAP, b"z4 LOGIN alice alicepw1\r\nz5 APPEND INBOX {8}\r\nshort", pre_read=True)

# ---- POP3 abuse ----
pop3_cases = [
    b"", b"USER\r\n", b"PASS\r\n", b"RETR\r\n", b"RETR x\r\n",
    b"RETR -1\r\n", b"RETR 999999\r\n", b"TOP 1\r\n", b"TOP 1 -5\r\n",
    b"DELE 0\r\n", b"UIDL 999\r\n", b"LIST abc\r\n",
    b"USER " + b"x" * 9000 + b"\r\n",
    b"PASS " + b"y" * 9000 + b"\r\n",
    b"BOGUS\r\n", b"user alice\r\nPASS alicepw1\r\nRETR 1\r\n"[:20],
]
for case in pop3_cases:
    send_close(POP3, case, pre_read=True)
# login then abrupt close mid-RETR
try:
    s = conn(POP3); s.settimeout(2)
    s.recv(4096)
    s.sendall(b"USER alice\r\nPASS alicepw1\r\n")
    time.sleep(0.1)
    s.recv(4096)
    s.sendall(b"RETR 1\r\n")
    time.sleep(0.1)
    s.recv(4096)  # read a bit then drop
    s.close()
except OSError:
    pass

# ---- SMTP abuse ----
smtp_cases = [
    b"", b"EHLO\r\n", b"MAIL\r\n", b"RCPT\r\n", b"DATA\r\n",
    b"MAIL FROM:<a@b>\r\nDATA\r\n",               # DATA without RCPT
    b"RCPT TO:<alice>\r\n",                        # RCPT without MAIL
    b"MAIL FROM:<" + b"x" * 9000 + b">\r\n",
    b"EHLO " + b"h" * 9000 + b"\r\n",
    b"BOGUS\r\n",
    b"MAIL FROM:<a@b>\r\nRCPT TO:<alice>\r\nDATA\r\nbody-without-dot",
]
for case in smtp_cases:
    send_lines(SMTP, [case], wait_reply=True)
# DATA then drop mid-message
try:
    s = conn(SMTP); s.settimeout(2)
    s.recv(4096)
    s.sendall(b"EHLO abuse\r\n")
    time.sleep(0.1); s.recv(4096)
    s.sendall(b"MAIL FROM:<abuse@x>\r\nRCPT TO:<alice>\r\n")
    time.sleep(0.1); s.recv(4096)
    s.sendall(b"DATA\r\n")
    time.sleep(0.1); s.recv(4096)
    s.sendall(b"Subject: dropped\r\n\r\nhalf a message")
    s.close()
except OSError:
    pass
# message exactly at boundary sizes
try:
    s = conn(SMTP); s.settimeout(5)
    s.recv(4096)
    s.sendall(b"EHLO abuse\r\n"); time.sleep(0.1); s.recv(65536)
    s.sendall(b"MAIL FROM:<abuse@x>\r\n"); time.sleep(0.1); s.recv(4096)
    s.sendall(b"RCPT TO:<bob>\r\n"); time.sleep(0.1); s.recv(4096)
    s.sendall(b"DATA\r\n"); time.sleep(0.1); s.recv(4096)
    s.sendall(b"Subject: dots\r\n\r\n" + b"." * 50 + b"\r\n" + b"line\r\n.\r\n")
    s.recv(4096)
    s.sendall(b"QUIT\r\n")
    s.close()
except OSError:
    pass

time.sleep(0.5)

# server must still be alive and functional on all three ports
ok = 0
def probe(name, port, payload, marker):
    global ok
    try:
        s = conn(port); s.settimeout(5)
        s.sendall(payload)
        acc = b""
        while marker not in acc:
            chunk = s.recv(4096)
            if not chunk:
                break
            acc += chunk
        if marker in acc:
            ok += 1
        else:
            print("  (probe %s: marker missing, got %r)" % (name, acc[:60]))
        s.close()
    except OSError as e:
        print("  (probe %s failed: %s)" % (name, e))

probe("IMAP", IMAP, b"x1 NOOP\r\nx2 LOGOUT\r\n", b"OK NOOP")
probe("POP3", POP3, b"QUIT\r\n", b"+OK")
probe("SMTP", SMTP, b"QUIT\r\n", b"221")

print("alive after abuse: %d/3 protocol endpoints responded" % ok)
sys.exit(0 if ok == 3 else 1)
