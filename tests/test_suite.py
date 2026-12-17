#!/usr/bin/env python3
"""End-to-end test suite for the rustmail server (SMTP/POP3/IMAP).

usage: python3 test_suite.py <host> <smtp_port> <pop3_port> <imap_port> [tls]
With the trailing "tls" argument every connection is wrapped in TLS right
after connect (implicit-TLS mode, for when the plaintext ports are off).
Tests are sequential and share a fresh pair of test users.  Requires the
server to be running with the users already created by rustmailctl
(the deploy script does this).
"""
import base64
import json
import os
import shutil
import socket
import ssl
import sys
import time
import re

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
SMTP_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 2525
POP3_PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 1110
IMAP_PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 1143
TLS_MODE = len(sys.argv) > 5 and sys.argv[5] == "tls"
# Deliberately wrong passwords come from ANOTHER loopback address when
# running on the server itself, so repeated suite runs never accumulate
# failures for 127.0.0.1 and trip the daemon's login throttling.
SRC_ALT = "127.0.0.2" if HOST in ("127.0.0.1", "localhost") else None

def _wrap(sock):
    if not TLS_MODE:
        return sock
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # self-signed lab certificate
    return ctx.wrap_socket(sock)

USER_A = "alice"
USER_B = "bob"
PASS_A = "alicepw1"
PASS_B = "bobpw2222"

# recipient domain: read the deployment's config.json so the suite follows
# the configured mail domain instead of a hardcoded one (run from the
# deployment dir; falls back to the hostname when run elsewhere)
try:
    with open("config.json", encoding="utf-8") as _f:
        DOMAIN = json.load(_f).get("domain") or "rj103"
except Exception:
    DOMAIN = "rj103"

def read_max_mail_size():
    """the C-1 flood test must exceed whatever max_mail_size is configured
    (plain bytes, or a K/M/G/T suffixed string - cf. cfg_size in config.c)"""
    try:
        import json
        import re
        with open("config.json") as f:
            v = json.load(f).get("max_mail_size", 10485760)
        if isinstance(v, str):
            m = re.match(r"\s*(\d+)\s*([KMGT])?B?\s*$", v, re.I)
            if not m:
                return 10485760
            v = int(m.group(1)) * {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3,
                                   "T": 1024 ** 4}.get((m.group(2) or "").upper(), 1)
        return int(v)
    except Exception:
        return 10485760

passed = failed = 0
current = ""

def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("  ok    %s" % name)
    else:
        failed += 1
        print("  FAIL  %s  %s" % (name, detail))

def section(name):
    global current
    current = name
    print("== %s ==" % name)

class Cli:
    """Line-oriented client with a read timeout."""
    def __init__(self, port, timeout=10, source=None):
        self.sock = _wrap(socket.create_connection(
            (HOST, port), timeout=timeout,
            source_address=(source, 0) if source else None))
        self.sock.settimeout(timeout)
        self.buf = b""

    def readline(self):
        while b"\n" not in self.buf:
            d = self.sock.recv(65536)
            if not d:
                raise ConnectionError("EOF")
            self.buf += d
        line, self.buf = self.buf.split(b"\n", 1)
        return line.rstrip(b"\r").decode("utf-8", "replace")

    def send(self, s):
        self.sock.sendall(s.encode() if isinstance(s, str) else s)

    def sendline(self, s=""):
        self.send(s + "\r\n")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

# ------------------------------------------------------------------ SMTP
class SmtpCli(Cli):
    def reply(self):
        """Read a (possibly multiline) SMTP reply; returns (code, text)."""
        code = None
        lines = []
        while True:
            ln = self.readline()
            if code is None:
                code = int(ln[:3])
            lines.append(ln[4:] if len(ln) > 3 else "")
            if len(ln) < 4 or ln[3] != "-":
                return code, "\n".join(lines)

    def cmd(self, c, expect=None):
        self.sendline(c)
        code, text = self.reply()
        if expect is not None:
            check("%s -> %d" % (c.split()[0], code), code == expect,
                  "(got %d: %s)" % (code, text[:120]))
        return code, text

def smtp_send(msg_lines, rcpts, sender="tester@example.org"):
    c = SmtpCli(SMTP_PORT)
    c.reply()  # banner
    c.cmd("EHLO test.suite", 250)
    c.cmd("MAIL FROM:<%s>" % sender, 250)
    for r in rcpts:
        c.cmd("RCPT TO:<%s>" % r, 250)
    c.cmd("DATA", 354)
    for ln in msg_lines:
        if ln.startswith("."):
            ln = "." + ln  # dot-stuffing
        c.sendline(ln)
    c.sendline(".")
    code, text = c.reply()
    check("DATA accepted", code == 250, "(got %d %s)" % (code, text))
    c.cmd("QUIT", 221)
    c.close()

def test_smtp():
    section("SMTP")
    c = SmtpCli(SMTP_PORT)
    banner = c.readline()
    check("greeting 220", banner.startswith("220 "), banner)
    code, text = c.cmd("EHLO test.suite")
    check("EHLO capabilities", code == 250 and "PIPELINING" in text and
          "SIZE" in text, text)
    c.cmd("NOOP", 250)
    c.cmd("RSET", 250)
    # unknown user rejected
    c.cmd("MAIL FROM:<x@y.z>", 250)
    c.cmd("RCPT TO:<nosuchuser@anywhere>", 550)
    c.cmd("RSET", 250)
    # DATA without MAIL is a sequence error
    c.cmd("DATA", 503)
    # dot-stuffing round trip + header test
    body_token = "rustmail-body-token-%d" % int(time.time() * 1000)
    msg = [
        "From: Sender One <sender@example.org>",
        "To: alice@" + DOMAIN + ", Bob <bob@" + DOMAIN + ">",
        "Subject: SMTP test %s" % body_token,
        "Date: Thu, 22 Nov 2026 10:00:00 +0800",
        "Message-ID: <suite-%s@example.org>" % body_token,
        "",
        "hello world",
        ".leading dot line",
        "..double dot line",
        "last line",
    ]
    c.cmd("MAIL FROM:<sender@example.org>", 250)
    c.cmd("RCPT TO:<%s>" % USER_A, 250)      # bare name = local domain
    c.cmd("RCPT TO:<%s>" % USER_B, 250)
    c.cmd("DATA", 354)
    for ln in msg:
        c.sendline(("." + ln) if ln.startswith(".") else ln)
    c.sendline(".")
    code, text = c.reply()
    check("multi-rcpt DATA accepted", code == 250, text)

    # C-5: CR inside MAIL FROM must be sanitized away (header injection)
    c.send("MAIL FROM:<inj@example.org>\rX-Evil: yes\r\n")
    code, text = c.reply()
    check("MAIL FROM with embedded CR accepted (sanitized)", code == 250,
          "%d %s" % (code, text[:80]))
    c.cmd("RSET", 250)

    # C-1: DATA over max_mail_size gets 552 and the connection stays usable
    max_size = read_max_mail_size()
    target = max_size + 2000000
    nlines = (target - 30) // 81 + 1
    c.cmd("MAIL FROM:<flood@example.org>", 250)
    c.cmd("RCPT TO:<%s>" % USER_A, 250)      # bare name = local domain
    c.cmd("DATA", 354)
    flood = b"Subject: flood\r\n\r\n" + (b"x" * 79 + b"\r\n") * nlines
    c.send(flood)
    c.sendline(".")
    code, text = c.reply()
    check("oversized DATA rejected with 552", code == 552,
          "%d %s" % (code, text[:80]))
    c.cmd("RSET", 250)   # C-1: connection stays usable after the rejection

    # a second, separate message for bob (POP3 section expects 2 messages)
    c.cmd("MAIL FROM:<second@example.org>", 250)
    c.cmd("RCPT TO:<%s>" % USER_B, 250)
    c.cmd("DATA", 354)
    for ln in ["From: Second Sender <second@example.org>",
               "To: " + USER_B + "@" + DOMAIN,
               "Subject: SMTP second %s" % body_token,
               "",
               "second message body"]:
        c.sendline(ln)
    c.sendline(".")
    code, text = c.reply()
    check("second DATA accepted", code == 250, text)
    c.cmd("QUIT", 221)
    c.close()
    return body_token

def test_pop3(body_token):
    section("POP3")
    # auth failures first
    c = Cli(POP3_PORT, source=SRC_ALT)
    check("greeting +OK", c.readline().startswith("+OK"))
    c.sendline("USER %s" % USER_B)
    check("USER ok", c.readline().startswith("+OK"))
    c.sendline("PASS wrongpass")
    check("bad password rejected", c.readline().startswith("-ERR"))
    c.sendline("QUIT")
    c.readline()
    c.close()

    c = Cli(POP3_PORT)
    c.readline()
    c.sendline("USER %s" % USER_B)
    c.readline()
    c.sendline("PASS %s" % PASS_B)
    check("PASS ok", c.readline().startswith("+OK"))

    c.sendline("STAT")
    st = c.readline()
    m = re.match(r"\+OK (\d+) (\d+)", st)
    check("STAT 2 messages", m and m.group(1) == "2", st)
    total = int(m.group(2))

    c.sendline("LIST")
    check("LIST header", c.readline().startswith("+OK"))
    entries = []
    while True:
        ln = c.readline()
        if ln == ".":
            break
        entries.append(ln)
    check("LIST 2 entries", len(entries) == 2, str(entries))
    sizes = [int(e.split()[1]) for e in entries]
    check("LIST sizes sum == STAT", sum(sizes) == total)

    c.sendline("UIDL")
    check("UIDL header", c.readline().startswith("+OK"))
    uidls = []
    while True:
        ln = c.readline()
        if ln == ".":
            break
        uidls.append(ln.split()[1])
    check("UIDL unique", len(set(uidls)) == 2)

    # RETR 1 must match what SMTP stored, after un-stuffing
    c.sendline("RETR 1")
    head = c.readline()
    m = re.match(r"\+OK (\d+) octets", head)
    check("RETR 1 accepted", bool(m), head)
    body = []
    while True:
        ln = c.readline()
        if ln == ".":
            break
        if ln.startswith(".."):
            ln = ln[1:]  # un-stuff
        body.append(ln)
    text = "\n".join(body)
    check("RETR subject round trip", "Subject: SMTP test %s" % body_token in text)
    check("RETR leading-dot round trip", "\n.leading dot line" in text or
          text.split("\n")[0] == ".leading dot line" or ".leading dot line" in text)
    check("RETR double-dot round trip", "..double dot line" in text)
    check("RETR Received header added", any(l.startswith("Received:") for l in body))

    # TOP
    c.sendline("TOP 1 1")
    check("TOP accepted", c.readline().startswith("+OK"))
    lines = []
    while True:
        ln = c.readline()
        if ln == ".":
            break
        lines.append(ln)
    check("TOP includes headers", any(l.lower().startswith("subject:") for l in lines))

    # L-5: the line count must be a clean number ("2abc" is not 2)
    c.sendline("TOP 1 2abc")
    check("TOP with trailing garbage rejected", c.readline().startswith("-ERR"))

    # DELE + RSET
    c.sendline("DELE 2")
    check("DELE 2", c.readline().startswith("+OK"))
    c.sendline("LIST 2")
    check("LIST deleted -> -ERR", c.readline().startswith("-ERR"))
    c.sendline("RSET")
    check("RSET restores", c.readline().startswith("+OK"))
    c.sendline("STAT")
    check("STAT still 2 after RSET", c.readline().startswith("+OK 2"))

    # NOOP + QUIT
    c.sendline("NOOP")
    check("NOOP", c.readline().startswith("+OK"))
    c.sendline("QUIT")
    check("QUIT", c.readline().startswith("+OK"))
    c.close()

    # delete for real: remove one message permanently
    c = Cli(POP3_PORT)
    c.readline()
    c.sendline("USER %s" % USER_B)
    c.readline()
    c.sendline("PASS %s" % PASS_B)
    c.readline()
    c.sendline("DELE 1")
    c.readline()
    c.sendline("QUIT")
    c.readline()
    c.close()
    c = Cli(POP3_PORT)
    c.readline()
    c.sendline("USER %s" % USER_B)
    c.readline()
    c.sendline("PASS %s" % PASS_B)
    c.readline()
    c.sendline("STAT")
    st = c.readline()
    check("message really deleted", st.startswith("+OK 1 "), st)
    c.sendline("QUIT")
    c.readline()
    c.close()

# ------------------------------------------------------------------ IMAP
class ImapCli(Cli):
    def __init__(self, source=None):
        super().__init__(IMAP_PORT, source=source)
        self.n = 0
        self.greeting = self.readline()

    def cmd(self, line, timeout=10):
        self.n += 1
        tag = "T%d" % self.n
        self.sendline("%s %s" % (tag, line))
        return self.wait(tag, timeout)

    def wait(self, tag, timeout=10):
        self.sock.settimeout(timeout)
        lines = []
        deadline = time.time() + timeout
        while time.time() < deadline:
            ln = self.readline()
            lines.append(ln)
            if ln.startswith(tag + " "):
                return lines
        raise TimeoutError("no tagged response for %s" % tag)

    def literal(self, data):
        return b"{%d}\r\n%s" % (len(data), data.encode() if isinstance(data, str) else data)

def imap_login(user, pw):
    c = ImapCli()
    r = c.cmd("LOGIN %s %s" % (user, pw))
    return c, r[-1]

def test_imap(body_token):
    section("IMAP")
    # bad login
    c = ImapCli(source=SRC_ALT)
    r = c.cmd("LOGIN %s wrongpw" % USER_A)
    check("bad login -> NO", " NO " in r[-1], r[-1])
    # capability
    r = c.cmd("CAPABILITY")
    check("CAPABILITY has IMAP4rev1",
          any("IMAP4rev1" in l for l in r[:-1]), str(r))
    r = c.cmd("LOGIN %s %s" % (USER_A, PASS_A))
    check("LOGIN ok", " OK " in r[-1], r[-1])
    check("LOGIN includes CAPABILITY code", "[CAPABILITY" in r[-1], r[-1])

    # N-2: a huge seq range must be clamped to the mailbox size and return
    # in milliseconds, not spin ~9.2e18 iterations (no socket I/O in that
    # loop, so the connection timeouts would never fire)
    c.cmd("SELECT INBOX")        # N-2 exercises FETCH, which needs selected state
    t0 = time.monotonic()
    c.n += 1
    tag = "T%d" % c.n
    c.sendline("%s FETCH 1:9223372036854775807 (FLAGS)" % tag)
    lines = []
    while True:
        ln = c.readline()
        lines.append(ln)
        if ln.startswith(tag + " "):
            break
    elapsed = time.monotonic() - t0
    ok_line = any(" OK " in l for l in lines)
    check("N-2 huge seq range returns fast with tagged OK (%.3fs)" % elapsed,
          ok_line and elapsed < 2.0, "%.3fs ok=%s" % (elapsed, ok_line))
    c.cmd("SELECT INBOX")

    # C-2: consecutive literals must not grow the command buffer unboundedly.
    # Literals use the RFC 7888 non-synchronising form "{n+}" (plus INSIDE
    # the braces). An earlier version of this test sent "{n}+", which is not
    # a literal at all: the server rejected the line as a malformed command
    # and the size cap was never exercised although the test passed.
    ctl = ImapCli()
    ctl.send(b"a1 LOGIN {%d+}\r\n%s {%d+}\r\n%s\r\n" % (
        len(USER_A), USER_A.encode(), len(PASS_A), PASS_A.encode()))
    r = ctl.wait("a1")
    check("(control) a small {n+} literal command is parsed and works",
          " OK " in r[-1], r[-1])
    ctl.close()
    # Three literals of just over half the limit each: the second one
    # already crosses the assembled-total cap -> the server must say BYE.
    cap_total = read_max_mail_size()
    lit = cap_total // 2 + 1
    payload = (b"a1 LOGIN {%d+}\r\n" % lit + b"A" * lit +
               b" {%d+}\r\n" % lit + b"B" * lit +
               b" {%d+}\r\n" % lit + b"C" * lit + b"\r\n")
    c2 = ImapCli()
    try:
        c2.sock.settimeout(30)
        c2.send(payload)           # may fail once the server has hung up
    except OSError:
        pass
    resp = b""
    try:
        while True:
            chunk = c2.sock.recv(65536)
            if not chunk:
                break
            resp += chunk
            if b"* BYE" in resp:
                break
    except OSError:
        pass                       # disconnect is an acceptable outcome too
    # strictly BYE / disconnect: a plain "BAD" would be a parse error, not
    # the size cap doing its job
    check("literal flood rejected (BYE or disconnect)", 
          resp == b"" or b"* BYE Message too large" in resp, resp[:80])
    c2.close()
    c, r = imap_login(USER_A, PASS_A)
    check("fresh session after literal flood", " OK " in r, r)

    r = c.cmd('LIST "" "*"')
    check("LIST shows INBOX", any("INBOX" in l for l in r[:-1]), str(r))
    r = c.cmd('LIST "" ""')
    check("LIST root delimiter", any("\\Noselect" in l for l in r[:-1]), str(r))

    # folder management
    r = c.cmd("CREATE SuiteFolder")
    check("CREATE folder", " OK " in r[-1], r[-1])
    r = c.cmd('LIST "" "Suite%"')
    check("LIST shows new folder", any("SuiteFolder" in l for l in r[:-1]), str(r))
    r = c.cmd("CREATE SuiteFolder")
    check("CREATE duplicate -> NO", " NO " in r[-1], r[-1])

    # SELECT INBOX: alice received one SMTP mail
    r = c.cmd("SELECT INBOX")
    exists = [l for l in r if "EXISTS" in l]
    check("SELECT INBOX ok", " OK " in r[-1] and "[READ-WRITE]" in r[-1], r[-1])
    check("SELECT EXISTS 1", exists and exists[0].split()[1] == "1", str(exists))
    check("SELECT has FLAGS line", any(l.startswith("* FLAGS") for l in r))
    check("SELECT has UIDVALIDITY", any("UIDVALIDITY" in l for l in r))
    check("SELECT has UIDNEXT", any("UIDNEXT" in l for l in r))

    # FETCH envelope etc.
    r = c.cmd("FETCH 1 (UID RFC822.SIZE FLAGS INTERNALDATE ENVELOPE)")
    check("FETCH basic", " OK " in r[-1], r[-1])
    check("FETCH ENVELOPE subject", any("SMTP test %s" % body_token in l for l in r[:-1]))
    check("FETCH ENVELOPE from", any('"sender" "example.org"' in l and "Sender One" in l
                                     for l in r[:-1]), str(r)[:200])

    r = c.cmd("FETCH 1 (BODYSTRUCTURE BODY)")
    check("FETCH BODYSTRUCTURE", any("TEXT" in l and "PLAIN" in l for l in r[:-1]), str(r)[:200])

    r = c.cmd("FETCH 1 BODY.PEEK[HEADER.FIELDS (SUBJECT FROM)]")
    joined = "\n".join(r[:-1])
    check("FETCH HEADER.FIELDS subject",
          re.search(r"Subject:\s*SMTP test", joined, re.I) is not None, joined[:200])
    check("FETCH HEADER.FIELDS from",
          re.search(r"From:\s*Sender", joined, re.I) is not None)
    check("peek did not set Seen", not any("\\Seen" in l for l in r[:-1]))

    r = c.cmd("FETCH 1 (BODY[TEXT])")
    joined = "\n".join(r[:-1])
    check("FETCH BODY[TEXT] content", "hello world" in joined, joined[:200])
    r2 = c.cmd("FETCH 1 (FLAGS)")
    check("non-peek set \\Seen", any("\\Seen" in l for l in r2[:-1]), str(r2))

    # dot-stuffed round trip via IMAP too
    r = c.cmd("FETCH 1 (BODY.PEEK[TEXT])")
    joined = "\n".join(r[:-1])
    check("IMAP sees stored dot lines", ".leading dot line" in joined, joined[:300])

    # partial fetch
    r = c.cmd("FETCH 1 (BODY.PEEK[TEXT]<0.5>)")
    check("FETCH partial", any("<0>" in l for l in r[:-1]), str(r)[:150])

    # STORE flags
    r = c.cmd("STORE 1 +FLAGS (\\Flagged SuiteKw)")
    check("STORE +FLAGS", any("\\Flagged" in l for l in r[:-1]), str(r))
    r = c.cmd("STORE 1 -FLAGS (\\Flagged)")
    check("STORE -FLAGS", not any("\\Flagged" in l for l in r[:-1] if "FETCH" in l), str(r))
    r = c.cmd("STORE 1 +FLAGS.SILENT (\\Deleted)")
    check("STORE .SILENT has no untagged FETCH", len(r) == 1, str(r))
    r = c.cmd("STORE 1 -FLAGS.SILENT (\\Deleted)")
    check("STORE -FLAGS.SILENT ok", " OK " in r[-1], r[-1])

    # SEARCH
    r = c.cmd('SEARCH SUBJECT "SMTP test"')
    check("SEARCH SUBJECT", "* SEARCH 1" in r[-2] if len(r) >= 2 else False, str(r))
    r = c.cmd("SEARCH UNSEEN")
    check("SEARCH UNSEEN empty (msg is seen)",
          "* SEARCH " in r[-2] and r[-2].strip() == "* SEARCH", str(r))
    r = c.cmd("SEARCH FROM \"sender@example.org\"")
    check("SEARCH FROM", "1" in r[-2], str(r))
    r = c.cmd('SEARCH BODY "hello world"')
    check("SEARCH BODY", "1" in r[-2], str(r))
    # C-4: the message Date is +0800; SENTON must resolve to the correct day
    # (a broken timezone parser would shift it to the 21st)
    r = c.cmd("SEARCH SENTON 22-Nov-2026")
    check("SEARCH SENTON with +0800 date hits the right day",
          "SEARCH" in r[-2] and "1" in r[-2], str(r))
    r = c.cmd("SEARCH SENTBEFORE 21-Nov-2026")
    check("SEARCH SENTBEFORE day before does not match",
          r[-2].strip() == "* SEARCH", str(r))
    r = c.cmd("SEARCH SENTSINCE 22-Nov-2026")
    check("SEARCH SENTSINCE message day matches",
          "SEARCH" in r[-2] and "1" in r[-2], str(r))
    r = c.cmd("UID SEARCH ALL")
    check("UID SEARCH", "* SEARCH 1" in r[-2] or "* SEARCH" in r[-2], str(r))

    # UID FETCH
    r = c.cmd("UID FETCH 1:* (UID FLAGS)")
    check("UID FETCH", any("UID 1" in l for l in r[:-1]), str(r))

    # APPEND with literal and flags
    append_msg = ("From: Appender <app@example.org>\r\n"
                  "To: alice@" + DOMAIN + "\r\n"
                  "Subject: appended message\r\n"
                  "\r\n"
                  "appended body line\r\n")
    c.n += 1
    tag = "T%d" % c.n
    c.sendline("%s APPEND INBOX (\\Seen) {%d}" % (tag, len(append_msg)))
    cont = c.readline()
    check("APPEND continuation", cont.startswith("+"), cont)
    c.sendline(append_msg)
    r = c.wait(tag)
    check("APPEND ok", " OK " in r[-1] and "APPENDUID" in r[-1], r[-1])
    r = c.cmd("SELECT INBOX")
    exists = [l for l in r if "EXISTS" in l]
    check("EXISTS 2 after APPEND", exists and exists[0].split()[1] == "2", str(exists))
    r = c.cmd("FETCH 2 (FLAGS BODY.PEEK[TEXT])")
    check("APPEND flags preserved", any("\\Seen" in l for l in r[:-1]), str(r))
    check("APPEND body round trip", "appended body line" in "\n".join(r[:-1]))

    # COPY to SuiteFolder
    r = c.cmd("COPY 1 SuiteFolder")
    check("COPY with COPYUID", "COPYUID" in r[-1], r[-1])
    r = c.cmd("SELECT SuiteFolder")
    exists = [l for l in r if "EXISTS" in l]
    check("COPY target has 1", exists and exists[0].split()[1] == "1", str(exists))
    r = c.cmd("EXAMINE SuiteFolder")
    check("EXAMINE read-only", "[READ-ONLY]" in r[-1], r[-1])
    r = c.cmd("STORE 1 +FLAGS (\\Deleted)")
    check("STORE in read-only -> NO", " NO " in r[-1], r[-1])
    r = c.cmd("CLOSE")
    check("CLOSE after EXAMINE", " OK " in r[-1], r[-1])

    # MOVE
    r = c.cmd("SELECT INBOX")
    r = c.cmd("MOVE 2 SuiteFolder")
    check("MOVE ok", " OK " in r[-1], r[-1])
    check("MOVE expunged", any("EXPUNGE" in l for l in r[:-1]), str(r))
    r = c.cmd("SELECT SuiteFolder")
    exists = [l for l in r if "EXISTS" in l]
    check("MOVE target has 2", exists and exists[0].split()[1] == "2", str(exists))

    # EXPUNGE in SuiteFolder
    r = c.cmd("STORE 1:2 +FLAGS.SILENT (\\Deleted)")
    r = c.cmd("EXPUNGE")
    check("EXPUNGE untagged", sum("EXPUNGE" in l for l in r[:-1]) == 2, str(r))
    r = c.cmd("SELECT SuiteFolder")
    exists = [l for l in r if "EXISTS" in l]
    check("SuiteFolder empty after EXPUNGE", exists and exists[0].split()[1] == "0", str(exists))
    r = c.cmd("DELETE SuiteFolder")
    check("DELETE folder", " OK " in r[-1], r[-1])
    r = c.cmd("SELECT INBOX")
    # STATUS
    r = c.cmd("STATUS INBOX (MESSAGES UNSEEN UIDNEXT UIDVALIDITY RECENT)")
    check("STATUS response", any("STATUS" in l and "MESSAGES" in l for l in r[:-1]), str(r))

    # AUTHENTICATE PLAIN
    r = c.cmd("LOGOUT")
    check("LOGOUT BYE", " BYE " in r[0], r[0])
    c.close()

    # C-6: a deeply nested MIME message must not crash the parser
    c, r = imap_login(USER_A, PASS_A)
    c.cmd("SELECT INBOX")
    nest = "Subject: deep-nest-suite\r\n"
    for _ in range(40):
        nest += "Content-Type: message/rfc822\r\n\r\nSubject: level\r\n"
    nest += "leaf body\r\n"
    c.n += 1
    tag = "T%d" % c.n
    c.sendline("%s APPEND INBOX {%d}" % (tag, len(nest)))
    cont = c.readline()
    if not cont.startswith("+"):
        check("deep-nest APPEND continuation", False, cont)
    else:
        c.sendline(nest)
        r = c.wait(tag)
        check("deep-nest APPEND ok", " OK " in r[-1], r[-1])
        r = c.cmd("FETCH 3 (BODYSTRUCTURE)")
        check("deep-nest FETCH BODYSTRUCTURE survives", " OK " in r[-1], r[-1][-80:])
    r = c.cmd("NOOP")
    check("server alive after deep-nest FETCH", " OK " in str(r), str(r))

    # --- N-3: SEARCH HEADER <field> <string> matches the field VALUE ------
    xmail = ("Subject: header-probe\r\n"
             "From: probe@example.org\r\n"
             "X-Test: hello\r\n"
             "\r\n"
             "probe body\r\n")
    c.n += 1
    tag = "T%d" % c.n
    c.sendline("%s APPEND INBOX {%d}" % (tag, len(xmail)))
    cont = c.readline()
    check("header-probe APPEND continuation", cont.startswith("+"), cont)
    c.sendline(xmail)
    r = c.wait(tag)
    check("header-probe APPEND ok", " OK " in r[-1], r[-1])
    c.cmd("SELECT INBOX")                       # INBOX now holds 4 messages
    c.cmd("NOOP")
    c.cmd("SELECT INBOX")
    r = c.cmd("UID SEARCH HEADER X-Test hello")
    m = re.search(r"\* SEARCH ([0-9 ]*)", r[-2])
    hit_uids = [int(x) for x in (m.group(1).split() if m else [])]
    check("N-3 HEADER: matching value hits (diagnostics: hits=%s, raw=%r)",
          hit_uids == [4], "%s / %r" % (hit_uids, r[-2]))
    r = c.cmd('UID SEARCH HEADER X-Test nope')
    check("N-3 HEADER: non-matching value misses",
          r[-2].strip() == "* SEARCH", str(r))
    r = c.cmd('UID SEARCH HEADER X-Test ""')
    m = re.search(r"\* SEARCH ([0-9 ]*)", r[-2])
    check("N-3 HEADER: empty string = presence test",
          m and [int(x) for x in m.group(1).split()] == [4], str(r))
    if hit_uids:
        r = c.cmd("UID FETCH %d (BODY.PEEK[HEADER.FIELDS (X-TEST)])" % hit_uids[0])
        check("N-3 HEADER: fetched header carries the value",
              any("X-Test: hello" in l for l in r[:-1]), str(r)[:220])

    # --- N-1: long keywords must not overflow the FLAGS buffer ------------
    kwnames = [("kw%02d" % i) + ("x" * (60 - len("kw%02d" % i))) for i in range(10)]
    r = c.cmd("STORE 1 +FLAGS (%s)" % " ".join(kwnames))
    check("N-1 STORE with 10 x 60-char keywords accepted", " OK " in r[-1], r[-1][:120])
    r = c.cmd("FETCH 1 (FLAGS)")
    line = r[-2] if len(r) >= 2 else ""
    check("N-1 FETCH FLAGS survives and is bounded",
          " OK " in r[-1] and len(line) < 700, "%d bytes: %s..." % (len(line), line[:80]))
    check("N-1 FLAGS kept the first keywords (truncated, no crash)",
          "kw00" in line, line[:120])
    r = c.cmd("STORE 1 FLAGS ()")               # clean the keywords off msg 1
    check("N-1 cleanup STORE", " OK " in r[-1], r[-1][:80])

    # --- N-4: absurd part path is refused, no crash ------------------------
    deep_part = ".".join(["1"] * 20)
    r = c.cmd("FETCH 3 BODY.PEEK[%s]" % deep_part)
    check("N-4 20-level part path returns without crash", " OK " in r[-1], r[-1][-80:])
    r = c.cmd("NOOP")
    check("server alive after deep part path", " OK " in str(r), str(r))

    # --- multipart: BODY[part] fetches were mis-offset before the mime
    # absolute-offset fix (body_off used to be stored relative to the node) —
    # this pins that behaviour ------------------------------------------------
    bnd = "rustmail-mp-boundary-42"
    part1 = "plain part content\r\n"
    part2 = "attachment-data-0123456789abcdef\r\n"
    mp = ("Subject: multipart-probe\r\n"
          "Content-Type: multipart/mixed; boundary=\"%s\"\r\n"
          "\r\n"
          "--%s\r\nContent-Type: text/plain\r\n\r\n%s"
          "--%s\r\nContent-Type: application/octet-stream\r\n\r\n%s"
          "--%s--\r\n") % (bnd, bnd, part1, bnd, part2, bnd)
    c.n += 1
    tag = "T%d" % c.n
    c.sendline("%s APPEND INBOX {%d}" % (tag, len(mp)))
    cont = c.readline()
    check("multipart APPEND continuation", cont.startswith("+"), cont)
    c.sendline(mp)
    r = c.wait(tag)
    check("multipart APPEND ok", " OK " in r[-1], r[-1])
    r = c.cmd("SELECT INBOX")
    # L-6-era robustness: find the multipart message's seq by Subject
    # instead of assuming a fixed number (shared mailboxes shift seqs)
    r = c.cmd("SEARCH HEADER Subject multipart-probe")
    parts = r[-2].split()
    mseq = parts[-1] if len(parts) > 2 else "5"
    r = c.cmd("FETCH %s (BODYSTRUCTURE)" % mseq)
    bs = "\n".join(r[:-1])
    check("multipart BODYSTRUCTURE sees both parts",
          '"TEXT"' in bs.upper() and "OCTET-STREAM" in bs.upper(), bs[:200])
    check("multipart BODYSTRUCTURE parens balanced",
          bs.count("(") == bs.count(")"),
          bs[-200:])
    # 2026-12-17 review: an omitted return in bs_node's multipart branch
    # appended a spurious leaf structure (type token "MULTIPART") that all
    # counting/regex assertions missed — pin top-level uniqueness
    check("multipart BODYSTRUCTURE has one top-level structure",
          '"MULTIPART" "MIXED"' not in bs,
          bs[-200:])
    r = c.cmd("FETCH %s (ENVELOPE)" % mseq)
    env = "\n".join(r[:-1])
    check("ENVELOPE carries subject",
          '"multipart-probe"' in env, env[:220])
    check("ENVELOPE fields SP-separated (no adjacent quoted/NIL tokens)",
          re.search(r'"(?=")', env) is None and "NILNIL" not in env,
          env[:220])
    # the extension must carry all seven fields after the params (id desc
    # enc md5 dsp lang loc) — a truncated tail (lang/loc missing) made
    # Outlook mobile reject the structure and stall at "downloading mail"
    check("multipart BODYSTRUCTURE ext complete (RFC 3501: params md5 dsp lang loc, closed)",
          re.search(r'"MIXED" \("BOUNDARY" "rustmail-mp-boundary-42"\) NIL NIL NIL NIL\)', bs) is not None,
          bs[-160:])
    r = c.cmd("FETCH %s BODY.PEEK[1]" % mseq)
    body1 = "\n".join(r[:-1])
    check("multipart BODY[1] exact content", "plain part content" in body1, body1[:200])
    r = c.cmd("FETCH %s BODY.PEEK[2]" % mseq)
    m = re.search(r"BODY\[2\] \{(\d+)\}", "\n".join(r[:-1]))
    check("multipart BODY[2] exact length",
          m and int(m.group(1)) == len(part2),
          "%s (expect %d)" % (m and m.group(1), len(part2)))

    # T-1/T-3 regression: a degenerate multipart (declares a boundary, body
    # never uses it → no parseable parts) must still produce a complete,
    # RFC 3501-balanced BODYSTRUCTURE — a truncated tail (lang/loc missing,
    # paren unclosed) made Outlook mobile reject the structure and stall at
    # "downloading mail"; an unbalanced multipart list paren (T-3) did the
    # same to Outlook-Android
    dg = ("Subject: degenerate-multipart-probe\r\n"
          "Content-Type: multipart/mixed; boundary=\"never-appears\"\r\n"
          "\r\n"
          "plain body, no boundary lines at all\r\n")
    c.n += 1
    tag = "T%d" % c.n
    c.sendline("%s APPEND INBOX {%d}" % (tag, len(dg)))
    cont = c.readline()
    check("degenerate multipart APPEND continuation", cont.startswith("+"), cont)
    c.sendline(dg)
    r = c.wait(tag)
    check("degenerate multipart APPEND ok", " OK " in r[-1], r[-1])
    r = c.cmd("SEARCH HEADER Subject degenerate-multipart-probe")
    dparts = r[-2].split()
    dseq = dparts[-1] if len(dparts) > 2 else None
    check("degenerate multipart found by SEARCH", dseq is not None, str(r[-2:]))
    r = c.cmd("FETCH %s (BODYSTRUCTURE)" % dseq)
    dbs = "\n".join(r[:-1])
    check("degenerate multipart part is complete (RFC 3501, closed)",
          re.search(r'0 0 NIL NIL NIL NIL\) "MIXED"', dbs) is not None,
          dbs[-200:])
    check("degenerate multipart FETCH parens balanced",
          dbs.count("(") == dbs.count(")"),
          dbs[-200:])
    check("degenerate multipart has one top-level structure",
          '"MULTIPART" "MIXED"' not in dbs and dbs.count(")(") == 0,
          dbs[-200:])
    # Outlook-iOS syncs INBOX via a multi-key search: seq-set AND date
    # criterion must combine (this used to return BAD and the client
    # never discovered new mail)
    r = c.cmd("UID SEARCH 1:* SINCE 01-Jan-2020")
    multi = "\n".join(r[:-1])
    multi_ok = " OK " in r[-1]
    r = c.cmd("UID SEARCH UID 1:*")
    ref = "\n".join(r[:-1])
    check("multi-key SEARCH (seq-set AND SINCE) == single-key",
          multi_ok and
          multi.split("* SEARCH")[-1].strip() == ref.split("* SEARCH")[-1].strip(),
          "%s vs %s" % (multi[:120], ref[:120]))
    # T-2 regression: SEARCH SINCE must compare INTERNALDATE, not the
    # Date: header.  A message appended without a Date: header has
    # INTERNALDATE = now, but the misrouted sent-branch finds no Date:
    # header and silently drops it — clients syncing with SINCE would
    # never discover such mail.
    nd = ("Subject: no-date-header-probe\r\n"
          "\r\n"
          "body without any date header\r\n")
    c.n += 1
    tag = "T%d" % c.n
    c.sendline("%s APPEND INBOX {%d}" % (tag, len(nd)))
    cont = c.readline()
    check("no-date APPEND continuation", cont.startswith("+"), cont)
    c.sendline(nd)
    r = c.wait(tag)
    muid = re.search(r"APPENDUID \d+ (\d+)", r[-1])
    check("no-date APPEND ok", muid is not None, r[-1])
    r = c.cmd("UID SEARCH SINCE 01-Jan-2020")
    srch = "\n".join(r[:-1])
    check("SEARCH SINCE uses INTERNALDATE (header-less message found)",
          muid is not None and muid.group(1) in srch.split("* SEARCH")[-1].split(),
          "%s (uid %s)" % (srch[:120], muid.group(1) if muid else "?"))

    r = c.cmd("LOGOUT")
    c.close()

    c = ImapCli()
    b64 = base64.b64encode(b"\0%s\0%s" % (USER_A.encode(), PASS_A.encode())).decode()
    c.n += 1
    tag = "T%d" % c.n
    c.sendline("%s AUTHENTICATE PLAIN %s" % (tag, b64))
    r = c.wait(tag)
    check("AUTHENTICATE PLAIN", " OK " in r[-1], r[-1])
    r = c.cmd("LOGOUT")
    c.close()

# ------------------------------------------------------------------ cross
def test_cross(body_token):
    section("cross-protocol")
    token = "cross-token-%d" % int(time.time() * 1000)
    smtp_send([
        "From: cross@example.org",
        "To: alice@" + DOMAIN + "",
        "Subject: cross %s" % token,
        "",
        "this went through SMTP",
    ], ["%s" % USER_A])
    # POP3 sees it
    c = Cli(POP3_PORT)
    c.readline()
    c.sendline("USER %s" % USER_A)
    c.readline()
    c.sendline("PASS %s" % PASS_A)
    c.readline()
    c.sendline("LIST")
    c.readline()
    entries = []
    while True:
        ln = c.readline()
        if ln == ".":
            break
        entries.append(ln)
    check("POP3 sees SMTP mail", len(entries) >= 2, str(entries))
    c.sendline("QUIT")
    c.readline()
    c.close()
    # IMAP SEARCH finds it
    c, r = imap_login(USER_A, PASS_A)
    r = c.cmd("SELECT INBOX")
    r = c.cmd('SEARCH SUBJECT "%s"' % token)
    check("IMAP SEARCH finds SMTP mail", "SEARCH" in r[-2] and
          r[-2] != "* SEARCH", str(r))
    # IMAP \Seen is reflected in flags on disk
    r = c.cmd("STORE 2 +FLAGS.SILENT (\\Answered)")
    r = c.cmd("FETCH 2 (FLAGS)")
    check("IMAP flag persistence", any("\\Answered" in l for l in r[:-1]), str(r))
    r = c.cmd("LOGOUT")
    c.close()

def main():
    t0 = time.time()
    # reset test mailboxes so the suite is self-contained and re-runnable
    for u in (USER_A, USER_B):
        d = os.path.join("data", "users", u)
        if os.path.isdir(d):
            shutil.rmtree(d)
    tok = test_smtp()
    # give the delivery a moment (it is synchronous, but be safe)
    time.sleep(0.2)
    test_pop3(tok)
    test_imap(tok)
    test_cross(tok)
    print("\n%d passed, %d failed  (%.1fs)" % (passed, failed, time.time() - t0))
    sys.exit(1 if failed else 0)

if __name__ == "__main__":
    main()
