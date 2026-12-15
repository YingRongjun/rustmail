#!/usr/bin/env python3
"""Regression for review round 6 remarks #1 (R-1/R-2):

  R-1: an authenticated session that fires 40 external RCPTs must accept
       exactly SMTP_MAX_RCPT (32) of them and reject the rest with 452,
       and the daemon must stay alive (the pre-fix code wrote past
       rcpts_ext[32] — stack overflow).
  R-2: a config with max_conns_total=4096 (above the 64-slot table) must
       start and serve normally — main.c clamps the value to the table
       capacity instead of overflowing g_child.

Self-contained: builds its own instance dir on 127.0.0.1 (TLS 1465/1995/1993),
adds users, runs, cleans up. Requires the rustmaild binary built in ~/rustmail.
"""
import base64
import json
import os
import socket as sk
import ssl
import subprocess
import sys
import time
from collections import Counter

HOME = os.path.expanduser("~")
CMAIL = os.path.join(HOME, "rustmail")
WDIR = "/tmp/rustmail-relayreg"
PIDFILE = os.path.join(WDIR, "pid")

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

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

def alive(pidfile=PIDFILE):
    try:
        pid = open(pidfile).read().strip()
        os.kill(int(pid), 0)
        return True
    except (OSError, ValueError):
        return False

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
    "spam_filter": 0,                 # never the real decision API from a test instance
    "mailbox_quota": 0,               # bulk deliveries: usage walk would be O(n²)
    "max_conns_total": 4096,          # R-2: far above the 64-slot table
    "max_conn_per_ip": 100,
})
json.dump(cfg, open("config.json", "w"))
r = sh("%s -c config.json adduser alice alicepw1" %
       os.path.join(CMAIL, "rustmailctl"))
daemon = os.path.join(CMAIL, "rustmaild")

log = open("d.log", "w")
proc = subprocess.Popen([daemon, "-c", "config.json"],
                        stdout=log, stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL, start_new_session=True)
open(PIDFILE, "w").write(str(proc.pid))
time.sleep(1.2)

try:
    # ------------------------------------------------ R-2: oversized config
    import smtplib
    try:
        c = smtplib.SMTP_SSL("127.0.0.1", 1465, context=CTX, timeout=8)
        code, _ = c.noop()
        check("R-2: daemon starts and serves with max_conns_total=4096",
              code == 250, str(code))
        c.quit()
    except Exception as e:
        check("R-2: daemon starts and serves with max_conns_total=4096",
              False, repr(e))
    check("R-2: daemon still alive after oversized config start",
          alive(), "daemon exited")

    # ------------------------------------------------ R-1: 40 external RCPTs
    raw = sk.create_connection(("127.0.0.1", 1465), timeout=8)
    s = CTX.wrap_socket(raw)
    s.settimeout(6)
    buf = b""
    def line():
        global buf
        while b"\n" not in buf:
            d = s.recv(4096)
            if not d:
                raise ConnectionError("closed")
            buf += d
        ln, buf = buf.split(b"\n", 1)
        return ln.rstrip(b"\r").decode(errors="replace")
    def reply():
        while True:
            ln = line()
            if len(ln) < 4 or ln[3] != "-":
                return int(ln[:3])
    s.recv(4096)                                        # banner
    s.sendall(b"ehlo regress\r\n"); reply()
    # AUTH LOGIN
    s.sendall(b"AUTH LOGIN\r\n"); reply()
    s.sendall(base64.b64encode(b"alice") + b"\r\n"); reply()
    s.sendall(base64.b64encode(b"alicepw1") + b"\r\n")
    ln = line()
    check("AUTH accepted", ln.startswith("235"), ln)
    s.sendall(b"MAIL FROM:<alice@cftools.space>\r\n"); reply()
    codes = []
    for i in range(40):
        s.sendall(("RCPT TO:<victim%d@gmail.com>\r\n" % i).encode())
        codes.append(reply())
    dist = Counter(codes)
    check("R-1: first 32 external RCPTs accepted (250)",
          dist.get(250, 0) == 32, str(dict(dist)))
    check("R-1: RCPTs beyond the table rejected with 452",
          dist.get(452, 0) == 8, str(dict(dist)))
    check("R-1: daemon survived the flood", alive(), "daemon exited")
    s.sendall(b"QUIT\r\n"); s.close()
finally:
    try:
        os.kill(proc.pid, 15)
    except OSError:
        pass
    time.sleep(1)
    sh("rm -rf %s" % WDIR)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
