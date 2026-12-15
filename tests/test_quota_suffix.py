#!/usr/bin/env python3
"""test_quota_suffix.py - K/M/G/T suffixed size settings.

A. C daemon: config.json with "mailbox_quota": "4K" (string) — the daemon
   loads it as 4096 bytes and enforces (second delivery rejected).
B. Webapp: POST /config/save with mailbox_quota=5G — config.json keeps
   "5G" verbatim.
C. C daemon: "max_mail_size": "4K" (same syntax) — advertised as SIZE 4096,
   a 5000-byte mail is refused with 552; an unparseable value falls back to
   the 10M default.
D. Webapp: max_mail_size=20M is kept verbatim; 5G (over the 1G cap),
   non-numeric text and an empty value are rejected and leave config.json
   untouched.
"""
import http.client
import json
import os
import re
import socket
import ssl
import urllib.parse
import subprocess
import time

home = os.path.expanduser("~")
CMAIL = os.path.join(home, "rustmail")
passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    print(("  ok    " if cond else "  FAIL  ") + name +
          ("  " + detail if detail and not cond else ""))
    if cond:
        passed += 1
    else:
        failed += 1


# ---------- A. C daemon parses "4K" ----------
W = "/tmp/quota-sfx"
subprocess.run(["bash", os.path.join(CMAIL, "tests", "kill_test_daemons.sh")],
               capture_output=True)
subprocess.run(["fuser", "-k", "1465/tcp 1995/tcp"], capture_output=True)
time.sleep(0.5)
subprocess.run(["rm", "-rf", W, "/tmp/quota-sfx-d.log"])
os.makedirs(W + "/certs", exist_ok=True)
os.chdir(W)

cfg = json.load(open(os.path.join(CMAIL, "config.json")))
cfg.update({"smtp_port": 0, "pop3_port": 0, "imap_port": 0,
            "smtps_port": 1465, "pop3s_port": 1995, "imaps_port": 1993,
            "tls_cert": W + "/certs/server.crt",
            "tls_key": W + "/certs/server.key",
            "hostname": "q.test", "domain": "q.test",
            "greylist": 0, "spam_filter": 0, "verbose": 0,
            "mailbox_quota": "4K"})
json.dump(cfg, open("config.json", "w"))
subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", "config.json",
                "adduser", "alice", "alicepw1"], capture_output=True)
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "30", "-keyout", W + "/certs/server.key",
                "-out", W + "/certs/server.crt", "-subj", "/CN=q"],
               capture_output=True)
d = subprocess.Popen([os.path.join(CMAIL, "rustmaild"), "-c", "config.json"],
                     cwd=W, stdout=open("d.log", "w"),
                     stderr=subprocess.STDOUT,
                     stdin=subprocess.DEVNULL, start_new_session=True)
time.sleep(1.5)
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def deliver(size):
    """True = accepted; reads multiline replies properly (EHLO is 5 lines)."""
    c = socket.create_connection(("127.0.0.1", 1465), timeout=10)
    s = ctx.wrap_socket(c, server_hostname="q")
    f = s.makefile("rb")
    f.readline()

    def cmd(line, want):
        s.sendall(line.encode() + b"\r\n")
        ln = f.readline()
        while ln[3:4] == b"-":          # 250- continuation lines
            ln = f.readline()
        return ln.startswith(str(want).encode())

    ok = cmd("EHLO q", 250)
    ok = cmd("MAIL FROM:<s@example.org>", 250) and ok
    ok = cmd("RCPT TO:<alice@q.test>", 250) and ok
    ok = cmd("DATA", 354) and ok
    s.sendall(b"Subject: t\r\n\r\n" + b"x" * size + b"\r\n.\r\n")
    ok = f.readline().startswith(b"250") and ok
    s.sendall(b"QUIT\r\n")
    s.close()
    return ok


check("A1: 2200B accepted within 4K", deliver(2200))
check("A2: 2200B rejected over 4K", not deliver(2200))
d.kill()
subprocess.run(["fuser", "-k", "1465/tcp"], capture_output=True)
time.sleep(0.5)
# subprocess.run(["rm", "-rf", W, "/tmp/quota-sfx-d.log"])

# ---------- C. max_mail_size with a suffix (same syntax as mailbox_quota) ----------
def start_daemon(size_text):
    """fresh data dir + daemon with the given max_mail_size; returns Popen"""
    subprocess.run(["rm", "-rf", W + "/data"])
    cfg["mailbox_quota"] = 0
    cfg["max_mail_size"] = size_text
    json.dump(cfg, open(W + "/config.json", "w"))
    subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", "config.json",
                    "adduser", "alice", "alicepw1"], capture_output=True)
    p = subprocess.Popen([os.path.join(CMAIL, "rustmaild"), "-c", "config.json"],
                         cwd=W, stdout=open("d.log", "w"),
                         stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    time.sleep(1.5)
    return p


def smtp(size):
    """EHLO SIZE advertisement and the reply to a mail of `size` x's"""
    c = socket.create_connection(("127.0.0.1", 1465), timeout=10)
    s = ctx.wrap_socket(c, server_hostname="q")
    f = s.makefile("rb")
    f.readline()
    s.sendall(b"EHLO q\r\n")
    lines = []
    while True:
        ln = f.readline()
        lines.append(ln)
        if ln[3:4] != b"-":
            break
    adv = [ln.split()[1] for ln in lines if b"SIZE" in ln]   # "250-SIZE 4096"
    s.sendall(b"MAIL FROM:<s@example.org>\r\n"); f.readline()
    s.sendall(b"RCPT TO:<alice@q.test>\r\n"); f.readline()
    s.sendall(b"DATA\r\n"); f.readline()
    s.sendall(b"Subject: t\r\n\r\n" + b"x" * size + b"\r\n.\r\n")
    rc = int(f.readline()[:3])
    s.sendall(b"QUIT\r\n")
    s.close()
    return (adv[0].decode() if adv else None), rc


d = start_daemon("4K")
adv, rc_small = smtp(3000)
adv, rc_big = smtp(5000)
check("C1: max_mail_size \"4K\" advertised as SIZE 4096", adv == "4096", adv)
check("C2: 3000B mail accepted under 4K", rc_small == 250, rc_small)
check("C3: 5000B mail refused with 552 over 4K", rc_big == 552, rc_big)
d.kill()
subprocess.run(["fuser", "-k", "1465/tcp"], capture_output=True)
time.sleep(0.5)

d = start_daemon("abc")
adv, _ = smtp(100)
check("C4: unparseable max_mail_size falls back to the 10M default",
      adv == "10485760", adv)
check("C5: the fallback is logged",
      "unparseable, using 10M default" in open(W + "/d.log").read())
d.kill()
subprocess.run(["fuser", "-k", "1465/tcp"], capture_output=True)
time.sleep(0.5)

# ---------- B. webapp keeps the text as typed ----------
W2 = "/tmp/quota-sfx-web"
WEBPORT = 18098
subprocess.run(["fuser", "-k", "%d/tcp" % WEBPORT], capture_output=True)
time.sleep(0.4)
subprocess.run(["rm", "-rf", W2])
os.makedirs(W2)
cfg = json.load(open(os.path.join(CMAIL, "config.json")))
cfg["tls_cert"] = W2 + "/certs/server.crt"
cfg["tls_key"] = W2 + "/certs/server.key"
json.dump(cfg, open(W2 + "/config.json", "w"))
subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", W2 + "/config.json",
                "webadmin"], capture_output=True, cwd=W2)
web = subprocess.Popen([os.path.join(CMAIL, "rustmailweb"), "-root", W2,
                        "-addr", "127.0.0.1:%d" % WEBPORT],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       stdin=subprocess.DEVNULL, start_new_session=True)
time.sleep(1.5)
r = subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", W2 + "/config.json",
                    "webadmin"], capture_output=True, text=True, cwd=W2)
user = re.search(r"username:\s*(\S+)", r.stdout).group(1)
pw = re.search(r"password:\s*(\S+)", r.stdout).group(1)
jar = {}


def req(method, path, form=None):
    c = http.client.HTTPConnection("127.0.0.1", WEBPORT, timeout=10)
    h = {}
    body = None
    if form is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(form)
    if jar:
        h["Cookie"] = "; ".join("%s=%s" % kv for kv in jar.items())
    c.request(method, path, body=body, headers=h)
    resp = c.getresponse()
    data = resp.read().decode(errors="replace")
    loc = resp.getheader("Location")
    for raw in (resp.msg.get_all("Set-Cookie") or []):
        nm, _, rest = raw.partition("=")
        val = rest.split(";", 1)[0]
        if val and "Max-Age=0" not in raw:
            jar[nm.strip()] = val
    c.close()
    return resp.status, data, loc


st, b, l = req("GET", "/login")
tok = re.search(r"_csrf.{1,4}value=\"([0-9a-f]{20,128})\"", b).group(1)
st, b, l = req("POST", "/login/post",
               {"_csrf": tok, "username": user, "password": pw})
st, b, l = req("GET", "/config")
tok = re.search(r"_csrf.{1,4}value=\"([0-9a-f]{20,128})\"", b).group(1)
saved = json.load(open(W2 + "/config.json"))
st, b, l = req("POST", "/config/save",
               {"_csrf": tok, "tab": "basic",
                "hostname": saved["hostname"], "domain": saved["domain"],
                "data_dir": saved["data_dir"],
                "users_file": saved["users_file"],
                "mailbox_quota": "5G", "max_mail_size": "20M",
                "restart_after_save": "0"})
saved = json.load(open(W2 + "/config.json"))
check("B1: 5G preserved verbatim",
      saved.get("mailbox_quota") == "5G",
      repr(saved.get("mailbox_quota")))
check("D1: 20M preserved verbatim for max_mail_size",
      saved.get("max_mail_size") == "20M",
      repr(saved.get("max_mail_size")))
# ---------- D. values the web UI must refuse ----------
for bad in ("5G", "abc", ""):
    st, b, l = req("POST", "/config/save",
                   {"_csrf": tok, "tab": "basic",
                    "hostname": saved["hostname"], "domain": saved["domain"],
                    "data_dir": saved["data_dir"],
                    "users_file": saved["users_file"],
                    "max_mail_size": bad, "restart_after_save": "0"})
    now = json.load(open(W2 + "/config.json")).get("max_mail_size")
    check("D2: max_mail_size %r rejected, stored value untouched" % bad,
          "err=" in (l or "") and now == "20M",
          "%s stored=%r" % (l, now))
web.kill()
subprocess.run(["fuser", "-k", "%d/tcp" % WEBPORT], capture_output=True)
subprocess.run(["rm", "-rf", W2])

print("\n%d passed, %d failed" % (passed, failed))
