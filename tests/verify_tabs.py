#!/usr/bin/env python3
"""One-shot verification of the tabbed config page (review: tab restructure
+ DNS guide dialog + radio toggle + OpenAI remark + DKIM row).

Builds a scratch instance with dkim key, starts rustmailweb in plain-HTTP
mode (nonexistent cert paths force the HTTP fallback), logs in with the
webadmin credentials it generates, and asserts the rendered /config page
contains everything.

Run on rj103:  python3 ~/rustmail/tests/verify_tabs.py
"""
import http.client
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse

HOME = os.path.expanduser("~")
CMAIL = os.path.join(HOME, "rustmail")
W = "/tmp/rustmail-tabs"
PORT = 18090

passed = failed = 0

def check(name, cond, detail=""):
    global passed, failed
    tag = "  ok    " if cond else "  FAIL  "
    print(tag + name + (("  " + detail) if detail and not cond else ""))
    if cond:
        passed += 1
    else:
        failed += 1

# ---------------------------------------------------------------- setup
os.umask(0o077)            # the instance's config is a copy of the live one
subprocess.run(["pkill", "-f", "rustmailweb -root " + W], capture_output=True)
time.sleep(0.5)
subprocess.run(["rm", "-rf", W], check=False)
os.makedirs(W, exist_ok=True)
os.chdir(W)

cfg = json.load(open(os.path.join(CMAIL, "config.json")))
prod_domain = cfg.get("domain", "")
cfg["tls_cert"] = "/nonexistent.crt"          # force the HTTP fallback
cfg["tls_key"] = "/nonexistent.key"
cfg["greylist"] = 1
cfg["spam_filter"] = 1
cfg["spam_api_url"] = "http://127.0.0.1:18081/v1/chat/completions"
cfg["spam_api_key"] = "testkey"
cfg["spam_api_model"] = "laya"
cfg["spam_api_timeout"] = 5
cfg["dkim_key"] = os.path.join(CMAIL, "certs", "dkim.key")
json.dump(cfg, open("config.json", "w"))

# webadmin 凭据（python 内生成与解析，避免 bash 转义链）
r = subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", "config.json",
                    "webadmin"], capture_output=True, text=True)
m = re.search(r"username:\s*(\S+)", r.stdout + r.stderr)
wuser = m.group(1) if m else ""
m = re.search(r"password:\s*(\S+)", r.stdout + r.stderr)
wpass = m.group(1) if m else ""

# start rustmailweb on this instance
web = subprocess.Popen([os.path.join(CMAIL, "rustmailweb"), "-root", W,
                        "-addr", "127.0.0.1:%d" % PORT],
                       stdout=open("w.log", "w"),
                       stderr=subprocess.STDOUT,
                       stdin=subprocess.DEVNULL,
                       start_new_session=True)
time.sleep(1.2)

# webadmin 凭据（webadmin 输出写 config.json,凭据打印在 stdout/stderr）
r = subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", "config.json",
                    "webadmin"], capture_output=True, text=True, cwd=W)
m = re.search(r"username:\s*(\S+)", r.stdout + r.stderr)
wcred = m.group(1) if m else ""
m = re.search(r"password:\s*(\S+)", r.stdout + r.stderr)
wpwd = m.group(1) if m else ""

# ---------------------------------------------------------------- web
jar = {}

def req(method, path, form=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=8)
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
        if not val or "Max-Age=0" in raw:
            jar.pop(nm.strip(), None)
        else:
            jar[nm.strip()] = val
    c.close()
    return resp.status, data, loc

st, b, loc = req("GET", "/login")
tok = re.search(r"_csrf.{1,4}value=\"([0-9a-f]{20,128})\"", b).group(1)
st, b, loc = req("POST", "/login/post",
                 {"_csrf": tok, "username": wcred, "password": wpwd})
check("login", loc and "/config" in loc, str(loc))

st, b, l = req("GET", "/config")
checks = {
    "四 tab": len(re.findall(r'data-tab="([a-z]+)"', b)) == 4,
    "tab pane": len(re.findall(r'form id="tab-([a-z]+)"', b)) == 4,
    "DNS 按钮": "dnsGuideBtn" in b,
    "DNS 对话框": "dnsOverlay" in b and "域名解析设置指南" in b,
    "MX 行(动态域名)": ("mail." + prod_domain) in b,
    "DKIM 行": "mail._domainkey" in b and "v=DKIM1" in b,
    "switch 控件": "spamSwitch" in b and "spamStateText" in b,
    "radio 选中当前值": "checked" in b,
    "复制按钮": b.count("copybtn") >= 8,
    "复制图标 SVG": b.count("cp-ic") >= 3 and b.count('viewBox="0 0 16 16"') >= 2,
    "帮助图标 SVG(用户提供)": "greylistHelpBtn" in b and 'viewBox="0 0 1024 1024"' in b,
    "OpenAI 备注": "OpenAI" in b,
    "灰名单开关": 'name="greylist"' in b,
    "灰名单 switch": "greylistSwitch" in b and "greylistStateText" in b,
    "灰名单帮助按钮+弹窗": "greylistHelpBtn" in b and "greylistOverlay" in b
                          and "使用原理与限制" in b,
    "server_ip 输入框": 'name="server_ip"' in b,
    "保存询问重启": "restart_after_save" in b and "saveOverlay" in b,
    "spam 字段": 'name="spam_api_url"' in b and 'name="spam_api_model"' in b,
    "垃圾邮件放哪": 'name="spam_junk_delivery"' in b and 'value="inbox"' in b,
}
for k, v in checks.items():
    check(k, v)

print("\n%d passed, %d failed" % (passed, failed))

# ---------------------------------------------------------------- cleanup
try:
    web.kill()
except OSError:
    pass
time.sleep(0.5)
subprocess.run(["rm", "-rf", W], check=False)
sys.exit(1 if failed else 0)
