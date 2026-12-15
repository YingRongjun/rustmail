#!/usr/bin/env python3
"""debug: raw GET /config/cert response"""
import http.client, json, os, re, subprocess, time, ssl, urllib.parse

home = os.path.expanduser("~")
CMAIL = os.path.join(home, "rustmail")
W = "/tmp/certdbg"
PORT = 18097
subprocess.run(["fuser", "-k", "%d/tcp" % PORT], capture_output=True)
time.sleep(0.6)
subprocess.run(["rm", "-rf", W])
os.makedirs(W + "/certs")
os.chdir(W)
cfg = json.load(open(os.path.join(CMAIL, "config.json")))
cfg["tls_cert"] = W + "/certs/server.crt"
cfg["tls_key"] = W + "/certs/server.key"
cfg["hostname"] = "mail.olddomain.test"
cfg["domain"] = "olddomain.test"
json.dump(cfg, open("config.json", "w"))
subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", "config.json",
                "webadmin"], capture_output=True, text=True, cwd=W)
r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "30", "-keyout", W + "/certs/server.key",
                    "-out", W + "/certs/server.crt",
                    "-subj", "/CN=mail.olddomain.test"], capture_output=True)
assert r.returncode == 0
web = subprocess.Popen([os.path.join(CMAIL, "rustmailweb"), "-root", W,
                        "-addr", "127.0.0.1:%d" % PORT],
                       stdout=open("w.log", "w"), stderr=subprocess.STDOUT,
                       stdin=subprocess.DEVNULL, start_new_session=True)
time.sleep(1.5)
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
r = subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", "config.json",
                    "webadmin"], capture_output=True, text=True, cwd=W)
user = re.search(r"username:\s*(\S+)", r.stdout).group(1)
pw = re.search(r"password:\s*(\S+)", r.stdout).group(1)
jar = {}


def req(method, path, form=None):
    c = http.client.HTTPSConnection("127.0.0.1", PORT, context=ctx, timeout=10)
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
    print("[%s %s] %s loc=%s" % (method, path, resp.status, loc))
    return data


b = req("GET", "/login")
tok = re.search(r"_csrf.{1,4}value=\"([0-9a-f]{20,128})\"", b).group(1)
req("POST", "/login/post", {"_csrf": tok, "username": user, "password": pw})
b = req("GET", "/config/cert")
print("=== RAW /config/cert response (%d bytes) ===" % len(b))
print(repr(b[:300]))
web.kill()
subprocess.run(["fuser", "-k", "%d/tcp" % PORT], capture_output=True)
subprocess.run(["rm", "-rf", W])
