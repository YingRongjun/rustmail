#!/usr/bin/env python3
"""Functional tests for the rustmailweb management UI.

usage: python3 test_webui.py [host[:port]]  (default 127.0.0.1:8090)

Covers: page rendering, CSRF enforcement, config save (the form value is
read back from the UI afterwards), service restart via the UI, user
add/passwd/delete. Compatibility of web-created users with the C server's
authentication is verified by actually logging in over POP3 (the POP3
server is assumed to run on the same host as the web UI).
"""
import http.client
import poplib
import re
import ssl
import subprocess
import sys
import time
import urllib.parse

_target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:8090"
HOST, PORT = _target.rsplit(":", 1)
PORT = int(PORT)
MAILHOST = HOST                      # mail daemon runs on the same machine
POP3_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 1110
POP3_TLS = len(sys.argv) > 3 and sys.argv[3] == "tls"
WEB_TLS = len(sys.argv) > 4 and sys.argv[4] == "tls"   # C-8: web UI over HTTPS
# deliberately wrong credentials come from another loopback address, so
# repeated runs never trip the login throttling for 127.0.0.1
SRC_ALT = "127.0.0.2" if HOST in ("127.0.0.1", "localhost") else None

def pop3_connect():
    if POP3_TLS:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return poplib.POP3_SSL(MAILHOST, POP3_PORT, context=ctx, timeout=5)
    return poplib.POP3(MAILHOST, POP3_PORT, timeout=5)

passed = failed = 0

def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("  ok    %s" % name)
    else:
        failed += 1
        print("  FAIL  %s  %s" % (name, detail))

class Web:
    """Cookie-aware client that solves the CSRF flow (multi-cookie jar)."""
    def __init__(self, source=None):
        self.cookies = {}
        self.source = source

    def request(self, method, path, form=None):
        src = (self.source, 0) if self.source else None
        if WEB_TLS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # self-signed lab certificate
            c = http.client.HTTPSConnection(HOST, PORT, context=ctx, timeout=10,
                                          source_address=src)
        else:
            c = http.client.HTTPConnection(HOST, PORT, timeout=10, source_address=src)
        headers = {}
        if self.cookies:
            headers["Cookie"] = "; ".join(
                "%s=%s" % (k, v) for k, v in self.cookies.items())
        body = None
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urllib.parse.urlencode(form)
        c.request(method, path, body=body, headers=headers)
        r = c.getresponse()
        # merge every Set-Cookie the server sent (session + auth cookies)
        for raw in (r.msg.get_all("Set-Cookie") or []):
            name, _, rest = raw.partition("=")
            value = rest.split(";", 1)[0]
            if value == "" or "Max-Age=0" in raw or "Max-Age=-1" in raw:
                self.cookies.pop(name.strip(), None)  # deletion
            else:
                self.cookies[name.strip()] = value
        data = r.read().decode(errors="replace")
        loc = r.getheader("Location")
        c.close()
        return r.status, data, loc

    def csrf(self, page="/config"):
        st, body, _ = self.request("GET", page)
        m = re.search(r'name="_csrf" value="([0-9a-f]{64})"', body)
        return m.group(1) if m else None

def pop3_login(user, pw):
    try:
        p = pop3_connect()
        p.user(user)
        r = p.pass_(pw)
        p.quit()
        return r.startswith(b"+OK")
    except Exception:
        return False

# --- login credentials: generate fresh ones via rustmailctl webadmin -------
try:
    out = subprocess.run(
        ["./rustmailctl", "-c", "config.json", "webadmin"],
        capture_output=True, text=True, timeout=15).stdout
    m_u = re.search(r"username:\s*(\S+)", out)
    m_p = re.search(r"password:\s*(\S+)", out)
    ADMIN_U, ADMIN_P = m_u.group(1), m_p.group(1)
except Exception as e:
    print("cannot generate web credentials: %s" % e)
    sys.exit(1)

w = Web()
t0 = time.time()

# --- login flow ---------------------------------------------------------
st, body, loc = w.request("GET", "/")
check("GET / redirects", st in (302, 303), "%s %s" % (st, loc))
st, body, loc = w.request("GET", "/config")
check("unauthenticated /config redirects to /login",
      st in (302, 303) and "/login" in (loc or ""), "%s %s" % (st, loc))
st, body, _ = w.request("GET", "/login")
check("GET /login 200", st == 200, str(st))
check("login page has form", 'name="username"' in body and 'name="password"' in body)

bad = Web(source=SRC_ALT)
# wrong password rejected
tok = bad.csrf("/login")
st, body, loc = bad.request("POST", "/login/post",
                            {"_csrf": tok, "username": ADMIN_U,
                             "password": "totally-wrong"})
check("wrong password rejected", loc and "/login?err=" in (loc or ""), str(loc))
# wrong username rejected
tok = bad.csrf("/login")
st, body, loc = bad.request("POST", "/login/post",
                            {"_csrf": tok, "username": "nosuchadmin",
                             "password": ADMIN_P})
check("wrong username rejected", loc and "/login?err=" in (loc or ""), str(loc))

# correct credentials
tok = w.csrf("/login")
st, body, loc = w.request("POST", "/login/post",
                          {"_csrf": tok, "username": ADMIN_U,
                           "password": ADMIN_P})
check("login succeeds", loc and "/config" in (loc or ""), str(loc))
st, body, _ = w.request("GET", "/config")
check("authenticated /config 200", st == 200, str(st))
for kw in ("守护进程参数", "smtps_port", "服务控制"):
    check("config page has %s" % kw, kw in body)
check("config page offers the MX reception port field", 'name="smtp_port"' in body)
for kw in ("auth_fail_max", "auth_fail_window", "web_session_ttl"):
    check("config page offers %s" % kw, 'name="%s"' % kw in body)
check("config page has NO plaintext pop3_port field", 'name="pop3_port"' not in body)
check("config page has NO plaintext imap_port field", 'name="imap_port"' not in body)
tok = w.csrf("/config")
check("CSRF token present", bool(tok))

# L-3: logout is POST + CSRF — a plain GET must NOT log the admin out
st, body, loc = w.request("GET", "/logout")
check("GET /logout does not log out", st == 303 and loc == "/config", "%s %s" % (st, loc))
check("(control) still logged in after GET /logout",
      w.request("GET", "/config")[0] == 200)
tok = w.csrf("/config")
st, body, loc = w.request("POST", "/logout", {"_csrf": tok})
check("POST /logout clears the session",
      w.request("GET", "/config")[2] == "/login")

# log back in for the remaining tests
tok = w.csrf("/login")
w.request("POST", "/login/post",
          {"_csrf": tok, "username": ADMIN_U, "password": ADMIN_P})
st, body, _ = w.request("GET", "/config")
check("re-login works", st == 200, str(st))

# --- CSRF enforcement ---------------------------------------------------
st, body, loc = w.request("POST", "/config/save",
                          {"hostname": "hacked", "_csrf": "0" * 64})
check("POST without valid CSRF rejected", loc and "/config?err=" in loc, str(loc))

# --- config save round trip ---------------------------------------------
def form_value(page, field):
    st, body, _ = w.request("GET", page)
    m = re.search(r'name="%s" value="([^"]*)"' % field, body)
    return m.group(1) if m else None

cur = form_value("/config", "max_mail_size")
newsize = "20971520" if cur != "20971520" else "10485760"
# build the form from the page's CURRENT values, changing max_mail_size and
# the MX reception port (smtp_port is accepted from the form since the MX
# exception), and inject plaintext CLIENT ports to prove the server strips
# them (pop3/imap stay TLS-only)
tok = w.csrf("/config")
_fields = ["hostname", "domain", "data_dir", "users_file", "listen_addr",
           "smtps_port", "pop3s_port", "imaps_port", "max_mail_size",
           "auth_fail_max", "auth_fail_window", "web_session_ttl"]
form = {"_csrf": tok, "max_mail_size": newsize, "smtp_port": "8025",
        "pop3_port": "110", "imap_port": "143"}  # tampering: must be ignored
for f in _fields:
    if f != "max_mail_size":
        form[f] = form_value("/config", f)
form["verbose"] = "1" if form_value("/config", "verbose") != "0" else "0"
st, body, loc = w.request("POST", "/config/save", form)
check("config save redirects OK", loc and "msg=" in loc, str(loc))
check("config value round-trips through the UI",
      form_value("/config", "max_mail_size") == newsize,
      form_value("/config", "max_mail_size"))
check("MX reception port (smtp_port) round-trips through the UI",
      form_value("/config", "smtp_port") == "8025",
      form_value("/config", "smtp_port"))
check("other settings preserved by the save",
      form_value("/config", "smtps_port") == form["smtps_port"] and
      form_value("/config", "imaps_port") == form["imaps_port"],
      "smtps_port=%s imaps_port=%s" % (form_value("/config", "smtps_port"),
                                       form_value("/config", "imaps_port")))
check("security settings (throttle / session ttl) preserved by the save",
      form_value("/config", "auth_fail_max") == form["auth_fail_max"] and
      form_value("/config", "web_session_ttl") == form["web_session_ttl"],
      "%s/%s" % (form_value("/config", "auth_fail_max"),
                 form_value("/config", "web_session_ttl")))

# --- service restart via UI ---------------------------------------------
# the daemon restarting cleanly also proves the plaintext client ports
# injected during the config save above were stripped: had pop3_port=110
# been saved, rustmaild would refuse to start and the UI would report an error
st, body, loc = w.request("POST", "/service", {"_csrf": tok, "action": "restart"})
check("service restart via UI", loc and "restart" in loc and "err=" not in loc, str(loc))
time.sleep(1.5)
try:
    pop3_connect().close()
    alive = True
except Exception:
    alive = False
check("daemon accepting POP3 after restart (plaintext client ports stripped)",
      alive)

# --- user management ------------------------------------------------------
TESTU, TESTP = "webtest", "webpass9"
tok = w.csrf("/users")
st, body, loc = w.request("POST", "/users/add",
                          {"_csrf": tok, "name": TESTU, "password": TESTP})
check("user added via UI", loc and "msg=" in loc, str(loc))
check("user listed", TESTU in w.request("GET", "/users")[1])

# C daemon accepts the web-created user (hash format compatibility)
time.sleep(0.3)
check("web-created user can POP3-login on the C server", pop3_login(TESTU, TESTP))

tok = w.csrf("/users")
st, body, loc = w.request("POST", "/users/passwd",
                          {"_csrf": tok, "name": TESTU, "password": "newpass77"})
check("password changed via UI", loc and "msg=" in loc, str(loc))
time.sleep(0.3)
check("old password rejected", not pop3_login(TESTU, TESTP))
check("new password accepted", pop3_login(TESTU, "newpass77"))

tok = w.csrf("/users")
st, body, loc = w.request("POST", "/users/del", {"_csrf": tok, "name": TESTU})
check("user deleted via UI", loc and "msg=" in loc, str(loc))
check("user gone from list", TESTU not in w.request("GET", "/users")[1])
check("deleted user cannot login", not pop3_login(TESTU, "newpass77"))

# --- diagnostics ----------------------------------------------------------
st, body, _ = w.request("GET", "/diag")
check("diag shows selftest", "selftest" in body)
check("diag shows journal", "journalctl" in body or "rustmaild" in body)

print("\n%d passed, %d failed  (%.1fs)" % (passed, failed, time.time() - t0))
sys.exit(1 if failed else 0)
