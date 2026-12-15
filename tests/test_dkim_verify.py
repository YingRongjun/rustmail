#!/usr/bin/env python3
"""Regression for review round 6 remark #2 (DKIM end-to-end verify):

Signs an outbound message with the production DKIM code path (enqueue →
DKIM-Signature header), then verifies the signature with dkimpy (an
independent implementation) using the local public key. Covers the whole
signing pipeline: relaxed/relaxed canonicalization, header selection,
bh/b computation and RSA-SHA256 — the R-4 class of bugs (anything that
changes the signed bytes between draft and final header) fails here.

Requires dkimpy (pip3 install --user --break-system-packages dkimpy);
skips cleanly when it is missing. Self-contained instance on
127.0.0.1 (TLS 1465/1995/1993).
"""
import base64
import glob
import json
import os
import shutil
import ssl
import subprocess
import sys
import time

HOME = os.path.expanduser("~")
CMAIL = os.path.join(HOME, "rustmail")
WDIR = "/tmp/rustmail-dkimreg"
PIDFILE = os.path.join(WDIR, "pid")

try:
    import dkim
    from dkim.dnsplug import get_txt
except ImportError:
    print("SKIP: dkimpy not installed (pip3 install --user "
          "--break-system-packages dkimpy)")
    sys.exit(0)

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
    "spam_filter": 0,       # never the real decision API from a test instance
    "dkim_selector": "mail",
    "dkim_key": os.path.join(WDIR, "certs/dkim.key"),
    "max_conn_per_ip": 32,
})
json.dump(cfg, open("config.json", "w"))
sh("%s -c config.json adduser alice alicepw1" % os.path.join(CMAIL, "rustmailctl"))
# generate the signing key into the instance (rustmailctl dkim)
r = sh("%s -c config.json dkim" % os.path.join(CMAIL, "rustmailctl"))
check("key generated into instance", os.path.exists(cfg["dkim_key"]),
      r.stderr[-100:])

daemon = os.path.join(CMAIL, "rustmaild")
log = open("d.log", "w")
proc = subprocess.Popen([daemon, "-c", "config.json"],
                        stdout=log, stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL, start_new_session=True)
open(PIDFILE, "w").write(str(proc.pid))
time.sleep(1.2)

try:
    import smtplib
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    c = smtplib.SMTP_SSL("127.0.0.1", 1465, context=ctx, timeout=8)
    c.login("alice", "alicepw1")
    c.sendmail("alice@cftools.space", ["x1@localhost"],
               "From: alice@cftools.space\r\nTo: x1@localhost\r\n"
               "Subject: dkim regress\r\n\r\nsigned body line.\r\n")
    c.quit()
    time.sleep(0.4)
    qfiles = glob.glob(os.path.join(WDIR, "data/outqueue/*.eml"))
    check("outbound message queued (DKIM applied at enqueue)",
          len(qfiles) == 1, str(qfiles))
    if not qfiles:
        sys.exit(1)
    raw = open(qfiles[0], "rb").read()
    shutil.copy(qfiles[0], "/tmp/dkim_regress.eml")
    mail = raw[raw.find(b"\r\n\r\n") + 4:]

    check("message carries DKIM-Signature header",
          mail.startswith(b"DKIM-Signature:"), mail[:40].decode(errors="replace"))

    # public key from the instance key (what the DNS TXT would publish)
    der = subprocess.run(
        ["openssl", "rsa", "-in", cfg["dkim_key"], "-pubout", "-outform", "DER"],
        capture_output=True).stdout
    dnskey = b"v=DKIM1; k=rsa; p=" + base64.b64encode(der).strip()

    def local_txt(name, dnsplug=get_txt, timeout=5):
        return dnskey

    ok = dkim.DKIM(mail).verify(dnsfunc=local_txt)
    check("dkimpy verifies the signature (independent implementation)",
          ok, "verify returned %r" % ok)
finally:
    try:
        os.kill(proc.pid, 15)
    except OSError:
        pass
    time.sleep(1)
    sh("rm -rf %s" % WDIR)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
