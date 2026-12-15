#!/usr/bin/env bash
# one-shot: build a test instance with dkim key, run rustmailweb, verify the
# config page renders the 4 tabs + DNS guide + switches + copy buttons.
# The test console listens on 18090. Production (8090) is never touched:
# this used to kill whatever listened on 8090 — the production console.
set -u
umask 077                  # the instance's config is a copy of the live one
W=/tmp/rustmail-web
export PATH="$HOME/toolchain/go1.22.5/bin:$PATH"

P=$(ss -tlnp | grep ':18090' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "$P" ] && { kill "$P"; sleep 0.5; }

rm -rf "$W"; mkdir -p "$W"; cd "$W" || exit 1
python3 -c "
import json
cfg = json.load(open('$HOME/rustmail/config.json'))
cfg['tls_cert'] = '/nonexistent.crt'; cfg['tls_key'] = '/nonexistent.key'
cfg['greylist'] = 1; cfg['spam_filter'] = 1
cfg['spam_api_url'] = 'http://127.0.0.1:18081/v1/chat/completions'
cfg['spam_api_key'] = 'testkey'; cfg['spam_api_model'] = 'laya'
cfg['spam_api_timeout'] = 5
cfg['dkim_key'] = '$HOME/rustmail/certs/dkim.key'
json.dump(cfg, open('config.json','w'))"
CRED=$("$HOME/rustmail/rustmailctl" -c config.json webadmin 2>/dev/null)
printf '%s\n%s\n' "$(echo "$CRED" | sed -n 's/^username:[[:space:]]*//p')" \
                    "$(echo "$CRED" | sed -n 's/^password:[[:space:]]*//p')" > .cred
nohup "$HOME/rustmail/rustmailweb" -root "$W" -addr 127.0.0.1:18090 \
    > w.log 2>&1 < /dev/null &
sleep 1.5

python3 - <<'VERIFY'
import http.client, ssl, re
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
SCHEME = None
jar = {}
def pick_scheme():
    global SCHEME
    import socket as _s
    for sch in ("https", "http"):
        try:
            c = (http.client.HTTPSConnection if sch == "https" else http.client.HTTPConnection)("127.0.0.1", 18090, timeout=3)
            if sch == "https":
                c = http.client.HTTPSConnection("127.0.0.1", 18090, context=ctx, timeout=3)
            c.request("GET", "/login"); r = c.getresponse(); r.read(); c.close()
            SCHEME = sch
            return
        except Exception:
            try: c.close()
            except Exception: pass
    SCHEME = "http"
pick_scheme()
assert SCHEME, "cannot reach web"
def req(method, path, form=None):
    cls = http.client.HTTPSConnection if SCHEME == "https" else http.client.HTTPConnection
    c = cls("127.0.0.1", 18090, timeout=8)
    h = {}
    body = None
    if form is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(form)
    if jar:
        h["Cookie"] = "; ".join("%s=%s" % kv for kv in jar.items())
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read().decode(errors="replace")
    loc = r.getheader("Location")
    for raw in (r.msg.get_all("Set-Cookie") or []):
        nm, _, rest = raw.partition("=")
        val = rest.split(";", 1)[0]
        if val and "Max-Age=0" not in raw:
            jar[nm.strip()] = val
    c.close()
    return r.status, data, loc
import urllib.parse
st, b, loc = req("GET", "/login")
tok = re.search(r"_csrf.{1,4}value=.([0-9a-f]{20,128})", b).group(1)
lines = open("/tmp/rustmail-web/.cred").read().splitlines()
assert len(lines) >= 2, "no web-admin credentials (rustmailctl webadmin failed)"
st, b, loc = req("POST", "/login/post",
                 {"_csrf": tok, "username": lines[0], "password": lines[1]})
assert loc and "/config" in loc, "login failed"
st, b, l = req("GET", "/config")
import json, sys
cfg = json.load(open("/tmp/rustmail-web/config.json"))
mx = cfg.get("hostname") or "mail." + cfg["domain"]      # the DNS guide follows the config
checks = {
    "四 tab": len(re.findall(r"data-tab=.[a-z]+", b)) == 4,
    "DNS 按钮": "dnsGuideBtn" in b,
    "DNS 对话框": "dnsOverlay" in b and "域名解析设置指南" in b,
    "MX 行主机名": mx in b,
    "DKIM 行": "mail._domainkey" in b and "v=DKIM1" in b,
    "决策模型开关": 'id="spamSwitch"' in b and 'name="spam_switch" value="1"' in b
                   and 'name="spam_filter" id="spamFilterVal" value="1"' in b,
    "协议下拉": 'id="spamApiProtocol"' in b and 'value="jev"' in b and "/v1/systemone" in b,
    "密钥留空的占位": 'id="spamApiKey"' in b and '留空 = 默认密钥 123456' in b and "LAYA_API_KEY" in b,
    "垃圾邮件放哪": 'name="spam_junk_delivery"' in b and 'value="inbox"' in b and "POP3 没有文件夹" in b,
    "端口可关": 'name="pop3s_port"' in b and "0=关闭" in b and "smtps_port — SMTP over TLS(标准 465,0=关闭)" in b,
    "复制按钮": b.count("copybtn") >= 8,
    "OpenAI 备注": "OpenAI" in b,
    "灰名单开关": 'name="greylist"' in b,
}
ok = all(checks.values())
for k, v in checks.items():
    print(("  ok    " if v else "  FAIL  ") + k)
print("页面渲染验证:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
VERIFY
RC=$?
P=$(ss -tlnp | grep ':18090' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "$P" ] && kill "$P"
cd / || true; rm -rf "$W"
echo "done RC=$RC"
exit "$RC"
