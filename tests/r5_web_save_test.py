#!/usr/bin/env python3
"""R-5 regression: web UI config save must PRESERVE dkim_selector/dkim_key.
Usage: r5_web_save_test.py <webuser> <webpass>"""
import http.client
import json
import re
import sys
import urllib.parse

WU, WP = sys.argv[1], sys.argv[2]
cookie_jar = {}

def req(method, path, form=None):
    c = http.client.HTTPConnection("127.0.0.1", 18090, timeout=8)
    h = {}
    body = None
    if form is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(form)
    if cookie_jar:
        h["Cookie"] = "; ".join("%s=%s" % kv for kv in cookie_jar.items())
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read().decode(errors="replace")
    loc = r.getheader("Location")
    for raw in (r.msg.get_all("Set-Cookie") or []):
        nm, _, rest = raw.partition("=")
        val = rest.split(";", 1)[0]
        if val == "" or "Max-Age=0" in raw or "Max-Age=-1" in raw:
            cookie_jar.pop(nm.strip(), None)
        else:
            cookie_jar[nm.strip()] = val
    c.close()
    return r.status, data, loc

st, b, loc = req("GET", "/login")
tok = re.search(r'_csrf.{1,4}value="([0-9a-f]{20,128})"', b).group(1)
st, b, loc = req("POST", "/login/post",
                 {"_csrf": tok, "username": WU, "password": WP})
print("login:", loc)
assert loc and "/config" in loc, "login failed"

st, b, l = req("GET", "/config")
tok = re.search(r'_csrf.{1,4}value="([0-9a-f]{20,128})"', b).group(1)
def fv(f):
    m = re.search(r'name="%s" value="([^"]*)"' % f, b)
    return m.group(1) if m else None
form = {"_csrf": tok}
for f in ["hostname", "domain", "data_dir", "users_file", "listen_addr",
          "smtp_port", "smtps_port", "pop3s_port", "imaps_port",
          "max_mail_size", "auth_fail_max", "auth_fail_window",
          "web_session_ttl", "max_conn_per_ip", "max_conns_total"]:
    v = fv(f)
    if v is not None:
        form[f] = v
form["verbose"] = "1" if fv("verbose") != "0" else "0"
st, b, loc = req("POST", "/config/save", form)
print("save:", loc)
assert "err=" not in (loc or ""), "config save failed: %s" % loc

after = json.load(open("/tmp/rustmail-web/config.json"))
sel = after.get("dkim_selector")
key = after.get("dkim_key")
ok = sel == "mail" and key
print("R-5:", "PASS - DKIM fields preserved through a web save" if ok
      else "FAIL - DKIM fields were wiped")
sys.exit(0 if ok else 1)
