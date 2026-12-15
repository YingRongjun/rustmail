#!/usr/bin/env python3
"""Greylisting regression: strict-tuple mode on inbound MX traffic.

Covers: unknown tuple → 450; pre-aged tuple → 250 promotion; whitelisted
tuple → direct 250; too-early retry stays 450; authenticated sessions
bypass; config greylist=0 bypasses; rustmailctl greylist list/allow/clear.
Self-contained instance on 127.0.0.1 (TLS 1465/1995/1993).
"""
import base64
import json
import os
import socket
import ssl
import subprocess
import sys
import time

HOME = os.path.expanduser("~")
CMAIL = os.path.join(HOME, "rustmail")
WDIR = "/tmp/rustmail-gl"
PIDFILE = os.path.join(WDIR, "pid")

IS_ROOT = (os.geteuid() == 0)   # chmod-based injections are meaningless under root

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

# pre-flight: if something ALREADY listens on the test port, this run would
# talk to a stray daemon (wrong binary/data) — refuse instead of failing
# mysteriously. Standard way to run: tests/run_gl_isolated.sh
_probe = socket.socket()
try:
    _probe.connect(("127.0.0.1", 1465))
    _probe.close()
    print("FATAL: something already listens on 127.0.0.1:1465 (stray test "
          "daemon?). Run tests/run_gl_isolated.sh")
    sys.exit(2)
except OSError:
    _probe.close()

passed = failed = 0

def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("  ok    %s" % name)
    else:
        failed += 1
        print("  FAIL  %s  %s" % (name, detail))

def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)

def alive():
    try:
        os.kill(int(open(PIDFILE).read().strip()), 0)
        return True
    except (OSError, ValueError):
        return False

def smtp_450(rcpt, mailfrom="spam@evil.example", authed=False):
    """returns the RCPT reply code for a fresh session"""
    import smtplib
    c = smtplib.SMTP_SSL("127.0.0.1", 1465, context=CTX, timeout=8)
    c.ehlo("tester")
    if authed:
        c.login("alice", "alicepw1")
    c.docmd("MAIL FROM:<%s>" % mailfrom)
    code = c.docmd("RCPT TO:<%s>" % rcpt)[0]
    c.quit()
    return code

# ---------------------------------------------------------------- setup
sh("rm -rf %s" % WDIR)
os.makedirs(WDIR, exist_ok=True)
os.chdir(WDIR)
cfg = json.load(open(os.path.join(CMAIL, "config.json")))
cfg.update({
    "smtp_port": 0, "pop3_port": 0, "imap_port": 0,
    "smtps_port": 1465, "pop3s_port": 1995, "imaps_port": 1993,
    "tls_cert": os.path.join(CMAIL, "certs/server.crt"),
    "tls_key": os.path.join(CMAIL, "certs/server.key"),
    "verbose": 0,
    "greylist": 1,
    "spam_filter": 0,       # never the real decision API from a test instance
    "max_conn_per_ip": 100,
})
json.dump(cfg, open("config.json", "w"))
sh("%s -c config.json adduser alice alicepw1" % os.path.join(CMAIL, "rustmailctl"))

log = open("d.log", "w")
proc = subprocess.Popen([os.path.join(CMAIL, "rustmaild"), "-c", "config.json"],
                        stdout=log, stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL, start_new_session=True)
open(PIDFILE, "w").write(str(proc.pid))
time.sleep(1.2)

GLTBL = os.path.join(WDIR, "data/greylist.tsv")
now = int(time.time())

try:
    # 1. unknown tuple → 450
    code = smtp_450("alice")
    check("unknown tuple greylisted with 450", code == 450, str(code))
    check("tuple recorded in table", os.path.exists(GLTBL),
          "greylist.tsv missing")

    # 2. too-early retry (< 300s) stays 450
    code = smtp_450("alice")
    check("too-early retry still 450", code == 450, str(code))

    # 3. pre-age the tuple past MIN_INTERVAL → promotion to 250
    time.sleep(0.2)
    lines = open(GLTBL).read().splitlines()
    out = []
    for ln in lines:
        parts = ln.split()
        if len(parts) == 6 and parts[2] == "alice":
            parts[3] = str(now - 400)      # first seen 400s ago
            parts[4] = str(now - 400)
        out.append(" ".join(parts))
    open(GLTBL, "w").write("\n".join(out) + "\n")
    code = smtp_450("alice")
    check("retry after min interval promoted to 250", code == 250, str(code))

    # 4. promoted tuple → direct accept for a NEW message (same tuple)
    code = smtp_450("alice", mailfrom="spam@evil.example")
    check("promoted tuple: same sender/rcpt accepted directly",
          code == 250, str(code))

    # ---- review 8 additions (G-1/G-2/G-3 + null sender) ----
    # 4b. empty MAIL FROM (bounces) is greylisted too, no bypass
    code = smtp_450("alice", mailfrom="")
    check("null sender MAIL FROM is greylisted (450)", code == 450, str(code))

    # 4c. I/O failure on the table → fail open for a NEVER-SEEN tuple:
    # readable table → 450 (unknown tuple gets recorded);
    # unreadable table → 250 (cannot record → fail open, G-1/G-2).
    # An already-whitelisted tuple would 250 either way — no signal.
    # chmod-based injection is meaningless under root: skipped there.
    os.chmod(GLTBL, 0o000)
    code = smtp_450("alice", mailfrom="unreadable-probe@fresh.example")
    if IS_ROOT:
        print("  SKIP  4c unreadable-table fail-open (root ignores chmod)")
    else:
        check("unreadable table: unknown tuple fails open (250)",
              code == 250, str(code))
    os.chmod(GLTBL, 0o644)

    # 4d. whitelist keep-alive: a 59-day-old entry refreshes, not expires
    now2 = int(time.time())
    lines = open(GLTBL).read().splitlines()
    old = now2 - 59 * 86400
    seeded = 0
    for i, ln in enumerate(lines):
        parts = ln.split()
        if len(parts) == 6 and parts[5] == "1":
            parts[4] = str(old)
            lines[i] = " ".join(parts)   # M-2: write back the modified line
            seeded += 1
    open(GLTBL, "w").write("\n".join(lines) + "\n")
    code = smtp_450("alice", mailfrom="spam@evil.example")
    check("59-day-old whitelist entry still accepted", code == 250, str(code))
    refreshed = 0
    for ln in open(GLTBL).read().splitlines():
        parts = ln.split()
        if len(parts) == 6 and parts[5] == "1" and \
                abs(int(parts[4]) - int(time.time())) < 120:
            refreshed += 1
    check("whitelist hits refresh last (keep-alive works)",
          seeded > 0 and refreshed == seeded,
          "seeded %d refreshed %d" % (seeded, refreshed))

    # 4e. 61-day-unused whitelist entry expires → treated as new (450)
    lines = open(GLTBL).read().splitlines()
    dead = int(time.time()) - 61 * 86400
    out = []
    expired_one = 0
    for ln in lines:
        parts = ln.split()
        if len(parts) == 6 and parts[5] == "1":
            parts[4] = str(dead)      # age every whitelist entry to 61d
            expired_one += 1
        out.append(" ".join(parts))   # M-2: every line must survive
    open(GLTBL, "w").write("\n".join(out) + "\n")
    check("aged table written back non-empty", len(out) > 0)
    code = smtp_450("alice", mailfrom="spam@evil.example")
    check("61-day-unused whitelist entry expired → 450 as new tuple",
          expired_one > 0 and code == 450,
          "expired %d code %d" % (expired_one, code))

    # 4f. full-of-whitelist table (2048) → new tuple fail-open 250 (G-1)
    wl = ["10.9.9.0 filler%d@bulk.example alice %d %d 1"
          % (i, now2 - 3600 - i, now2 - 3600) for i in range(2048)]
    open(GLTBL, "w").write("\n".join(wl) + "\n")
    code = smtp_450("alice", mailfrom="new@legit.example")
    check("G-1: full whitelist table fails open (250)", code == 250, str(code))
    check("G-1: daemon alive after full-table probe", alive())

    # 4g. full table with pending from another /24 → eviction records the
    # new tuple (450; table stays bounded at 2048)
    mixed = ["10.1.1.0 old%d@bulk.example alice %d %d 0"
             % (i, now2 - 7200 - i, now2 - 7200 - i) for i in range(2000)]
    mixed += ["10.9.9.0 w%d@bulk.example alice %d %d 1"
              % (i, now2 - 3600, now2 - 3600) for i in range(48)]
    open(GLTBL, "w").write("\n".join(mixed) + "\n")
    code = smtp_450("alice", mailfrom="new2@legit.example")
    check("G-1: full table evicts oldest pending and records (450)",
          code == 450, str(code))
    nlines = len(open(GLTBL).read().splitlines())
    check("G-1: table stays bounded after eviction", nlines == 2048,
          str(nlines))

    # 4h. per-/24 pending cap: 256 pending from our own /24 → new sender
    # fail-open 250 (one /24 cannot greylist-block via the table)
    capped = ["127.0.0.0 cap%d@bulk.example alice %d %d 0"
              % (i, now2 - 30 - i, now2 - 30 - i) for i in range(256)]
    open(GLTBL, "w").write("\n".join(capped) + "\n")
    code = smtp_450("alice", mailfrom="capvictim@legit.example")
    check("G-1: per-/24 pending cap exceeded → fail open (250)",
          code == 250, str(code))

    # 4i. allow into a full whitelist table → rustmailctl reports failure (G-6)
    wl = ["10.9.9.0 w%d@bulk.example alice %d %d 1"
          % (i, now2 - 3600 - i, now2 - 3600) for i in range(2048)]
    open(GLTBL, "w").write("\n".join(wl) + "\n")
    r = sh("%s -c config.json greylist allow 10.20.30.0 "
           "stuck@trusted.example alice" % os.path.join(CMAIL, "rustmailctl"))
    check("G-6: allow into full whitelist table reports failure",
          r.returncode == 1 and "cannot" in (r.stderr + r.stdout),
          "rc=%d out=%s" % (r.returncode, r.stdout[-60:]))

    # 5. different sender → different tuple → 450 again

    # 6. authenticated session bypasses greylisting
    code = smtp_450("alice", mailfrom="authed@cftools.space", authed=True)
    check("authenticated session bypasses greylist", code == 250, str(code))

    # 7. rustmailctl greylist list shows entries
    r = sh("%s -c config.json greylist list" % os.path.join(CMAIL, "rustmailctl"))
    check("rustmailctl greylist list works",
          "alice" in r.stdout and "whitelist" in r.stdout, r.stdout[:80])

    # 8. rustmailctl greylist allow promotes an arbitrary tuple
    # (reset the table first: earlier cases may have filled it, and a full
    # all-whitelist table refuses allow — that is the G-6 behaviour)
    open(GLTBL, "w").write("")
    sh("%s -c config.json greylist allow 10.20.30.0 "
       "manual@trusted.example alice" % os.path.join(CMAIL, "rustmailctl"))
    # simulate delivery from that IP: local socket is 127.0.0.1 though —
    # verify via the table instead (allow writes a whitelist entry)
    tbl = open(GLTBL).read()
    check("rustmailctl greylist allow writes whitelist entry",
          "manual@trusted.example" in tbl and "10.20.30.0" in tbl,
          tbl[:120])

    # 8b. clear with an untakeable lock refuses (does NOT report success)
    os.chmod(os.path.join(WDIR, "data/greylist.lock"), 0o000)
    r = sh("%s -c config.json greylist clear" % os.path.join(CMAIL, "rustmailctl"))
    os.chmod(os.path.join(WDIR, "data/greylist.lock"), 0o600)
    if IS_ROOT:
        print("  SKIP  8b clear-refusal (root ignores chmod)")
    else:
        check("G-5/G-6: clear with unavailable lock reports failure",
              r.returncode == 1 and "NOT cleared" in (r.stderr + r.stdout),
              "rc=%d out=%s" % (r.returncode, (r.stderr + r.stdout)[-80:]))
        check("G-5: table survived the refused clear", os.path.exists(GLTBL))

    # 9. config greylist=0 bypasses
    try:
        os.kill(int(open(PIDFILE).read().strip()), 15)
    except OSError:
        pass
    time.sleep(1)
    cfg["greylist"] = 0
    json.dump(cfg, open("config.json", "w"))
    log2 = open("d2.log", "w")
    proc = subprocess.Popen([os.path.join(CMAIL, "rustmaild"), "-c", "config.json"],
                            stdout=log2, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, start_new_session=True)
    open(PIDFILE, "w").write(str(proc.pid))
    time.sleep(1.2)
    code = smtp_450("alice", mailfrom="offswitch@spam.example")
    check("config greylist=0 bypasses greylisting", code == 250, str(code))
finally:
    try:
        os.kill(proc.pid, 15)
    except OSError:
        pass
    time.sleep(1)
    sh("rm -rf %s" % WDIR)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
