#!/usr/bin/env bash
# one-shot verification: tab restructure + config round-trip through the
# web UI (login → GET /config → merged save → config.json assertions)
set -u
umask 077                  # the instance's config is a copy of the live one
W=/tmp/rustmail-web
MAINPID=$(systemctl --user show rustmail -p MainPID --value)
export PATH="$HOME/toolchain/go1.22.5/bin:$PATH"

cleanup() {
    P=$(ss -tlnp | grep ':18090' | grep -oP 'pid=\K[0-9]+' | head -1)
    [ -n "$P" ] && kill "$P" 2>/dev/null
    cd / || true
    rm -rf "$W"
}
trap cleanup EXIT

# 0. kill any stray web instance on 18090 (production runs on 8090)
P=$(ss -tlnp | grep ':18090' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "$P" ] && { kill "$P"; sleep 0.5; }

rm -rf "$W"; mkdir -p "$W"; cd "$W" || exit 1
# the protocol, the filter level and the junk delivery at their defaults,
# whatever the live config is on: the round trip below starts from
# openai / balanced / folder
python3 -c "
import json
cfg = json.load(open('$HOME/rustmail/config.json'))
cfg['tls_cert'] = '/nonexistent.crt'; cfg['tls_key'] = '/nonexistent.key'
cfg['greylist'] = 1; cfg['spam_filter'] = 1
cfg['spam_api_url'] = 'http://127.0.0.1:18081/v1/chat/completions'
cfg['spam_api_key'] = 'testkey'; cfg['spam_api_model'] = 'laya'
cfg['spam_api_protocol'] = 'openai'; cfg['spam_filter_level'] = 'balanced'
cfg['spam_junk_delivery'] = 'folder'
cfg['spam_api_timeout'] = 5
json.dump(cfg, open('config.json','w'))"
CRED=$("$HOME/rustmail/rustmailctl" -c config.json webadmin 2>/dev/null)
WU=$(echo "$CRED" | sed -n 's/^username:[[:space:]]*//p')
WP=$(echo "$CRED" | sed -n 's/^password:[[:space:]]*//p')
export WU WP
nohup "$HOME/rustmail/rustmailweb" -root "$W" -addr 127.0.0.1:18090 > w.log 2>&1 < /dev/null &
sleep 1.5
tail -1 w.log

python3 - <<'PYINNER' || exit 1
import os, http.client, re, urllib.parse, json
WU = os.environ["WU"]; WP = os.environ["WP"]
jar = {}
def req(method, path, form=None):
    c = http.client.HTTPConnection("127.0.0.1", 18090, timeout=8)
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

st, b, loc = req("GET", "/login")
tok = re.search(r'_csrf.{1,4}value="([0-9a-f]{20,128})"', b).group(1)
st, b, loc = req("POST", "/login/post",
                 {"_csrf": tok, "username": WU, "password": WP})
print("login:", loc)
assert loc and "/config" in loc, "login failed"

st, b, l = req("GET", "/config")
tabs = re.findall(r'data-tab="([a-z]+)"', b)
panes = re.findall(r'form id="tab-([a-z]+)"', b)
assert tabs == ["basic", "ports", "security", "model"], tabs
assert panes == tabs, panes
tok = re.search(r'_csrf.{1,4}value="([0-9a-f]{20,128})"', b).group(1)

FIELDS = ["hostname", "domain", "listen_addr", "data_dir", "users_file",
          "smtp_port", "smtps_port", "pop3s_port", "imaps_port",
          "max_mail_size", "tls_cert", "tls_key", "greylist",
          "auth_fail_max", "auth_fail_window", "max_conn_per_ip",
          "max_conns_total", "web_session_ttl", "spam_filter",
          "spam_api_protocol", "spam_filter_level", "spam_junk_delivery",
          "spam_api_url", "spam_api_key",
          "spam_api_model", "spam_api_timeout"]
form = {"_csrf": tok, "tab": "model"}

def field_value(name):
    """what the form would post for this field: the selected option of its
    select, else the value of its input. The switches post through a hidden
    input (the checkbox beside it has a name of its own, a decoy)"""
    sel = re.search(r'<select\s[^>]*\bname="%s"[^>]*>(.*?)</select>' % name, b, re.S)
    if sel:
        opt = re.search(r'value="([^"]+)" selected', sel.group(1))
        return opt.group(1) if opt else None
    m = re.search(r'<input\s[^>]*\bname="%s"[^>]*>' % name, b)
    if not m:
        return None
    v = re.search(r'\bvalue="([^"]*)"', m.group(0))
    return v.group(1) if v else ""

missing = []
for f in FIELDS:
    v = field_value(f)
    if v is None:
        missing.append(f)
    else:
        form[f] = v
print("fields scraped:", len(form) - 2, "missing:", missing or "none")
assert not missing, missing

st, b, loc = req("POST", "/config/save", form)
print("save:", urllib.parse.unquote(loc or ""))
assert "msg=" in (loc or "") and "err=" not in (loc or ""), loc
assert "tab=model" in (loc or ""), "tab not echoed back"

after = json.load(open(os.path.join(os.environ.get("W", "/tmp/rustmail-web"),
                                    "config.json")))
bad = []
for k, want in [("greylist", 1), ("spam_filter", 1),
                ("spam_api_protocol", "openai"),
                ("spam_filter_level", "balanced"),
                ("spam_junk_delivery", "folder"),
                ("spam_api_key", "testkey"), ("spam_api_timeout", 5)]:
    if after.get(k) != want:
        bad.append("%s=%r want %r" % (k, after.get(k), want))
print("round-trip:", "PASS" if not bad else "FAIL " + "; ".join(bad))
assert not bad

# the protocol select the other way round, then a forged value: refused, and
# the stored value left as it was
WDIR = os.environ.get("W", "/tmp/rustmail-web")
form["spam_api_protocol"] = "jev"
st, b, loc = req("POST", "/config/save", form)
after = json.load(open(os.path.join(WDIR, "config.json")))
print("jev saved:", "PASS" if after.get("spam_api_protocol") == "jev"
      else "FAIL " + repr(after.get("spam_api_protocol")))
assert after.get("spam_api_protocol") == "jev", after.get("spam_api_protocol")
st, b, l = req("GET", "/config")
sel = re.search(r'<select name="spam_api_protocol"[^>]*>(.*?)</select>', b, re.S)
shown = bool(sel) and 'value="jev" selected' in sel.group(1)
helpok = "systemone" in b and "0.90" in b and "未经请求的垃圾邮件" in b
print("jev shown as selected:", "PASS" if shown else "FAIL", " help text:", "PASS" if helpok else "FAIL")
assert shown and helpok, (sel.group(1) if sel else None)
# the key may be left empty: the field says what goes out then, per protocol
kin = re.search(r'<input\s[^>]*\bname="spam_api_key"[^>]*>', b)
keyhint = bool(kin) and 'id="spamApiKey"' in kin.group(0) \
    and 'placeholder="留空 = 默认密钥 123456"' in kin.group(0) \
    and "keyHint" in b and "不需要密钥的本地服务可留空" in b and "LAYA_API_KEY" in b
print("key left empty: the field says what is sent:", "PASS" if keyhint else "FAIL")
assert keyhint, kin.group(0) if kin else None
form["spam_api_protocol"] = "nonsense"
st, b, loc = req("POST", "/config/save", form)
after = json.load(open(os.path.join(WDIR, "config.json")))
forged = "err=" in (loc or "") and after.get("spam_api_protocol") == "jev"
print("forged protocol value refused:", "PASS" if forged else "FAIL " + repr(loc))
assert forged, loc

# the filter level: three options, the stored one selected, each of the
# others saved when picked, and a forged name refused
def level_selected(page):
    sel = re.search(r'<select\s[^>]*\bname="spam_filter_level"[^>]*>(.*?)</select>', page, re.S)
    if not sel:
        return None, 0
    opt = re.search(r'value="([^"]+)" selected', sel.group(1))
    return (opt.group(1) if opt else None), len(re.findall(r"<option", sel.group(1)))
form["spam_api_protocol"] = "jev"
st, b, l = req("GET", "/config")
shown, n = level_selected(b)
print("filter level select: options %d, shown %r" % (n, shown))
assert n == 3 and shown == "balanced", (n, shown)
for name in ("strict", "lenient"):
    form["spam_filter_level"] = name
    st, b, loc = req("POST", "/config/save", form)
    after = json.load(open(os.path.join(WDIR, "config.json")))
    st, b, l = req("GET", "/config")
    shown, n = level_selected(b)
    ok = after.get("spam_filter_level") == name and shown == name
    print("level %s saved and shown:" % name, "PASS" if ok else "FAIL")
    assert ok, (after.get("spam_filter_level"), shown)
form["spam_filter_level"] = "nonsense"
st, b, loc = req("POST", "/config/save", form)
after = json.load(open(os.path.join(WDIR, "config.json")))
forged = "err=" in (loc or "") and after.get("spam_filter_level") == "lenient"
print("forged filter level refused:", "PASS" if forged else "FAIL " + repr(loc))
assert forged, loc

# where junk goes (spam_junk_delivery): two options, the stored one
# selected, the other saved when picked and back again, a forged name
# refused — and the help text says what a POP3 client cannot see
def delivery_selected(page):
    sel = re.search(r'<select\s[^>]*\bname="spam_junk_delivery"[^>]*>(.*?)</select>', page, re.S)
    if not sel:
        return None, 0
    opt = re.search(r'value="([^"]+)" selected', sel.group(1))
    return (opt.group(1) if opt else None), len(re.findall(r"<option", sel.group(1)))
form["spam_filter_level"] = "lenient"          # the stored value: the forged name above was refused
st, b, l = req("GET", "/config")
shown, n = delivery_selected(b)
print("junk delivery select: options %d, shown %r" % (n, shown))
assert n == 2 and shown == "folder", (n, shown)
popnote = "POP3 没有文件夹" in b and "垃圾邮件放哪" in b and "X-Spam-Flag" in b
print("help text says what a POP3 client cannot see:", "PASS" if popnote else "FAIL")
assert popnote
for name in ("inbox", "folder"):
    form["spam_junk_delivery"] = name
    st, b, loc = req("POST", "/config/save", form)
    after = json.load(open(os.path.join(WDIR, "config.json")))
    st, b, l = req("GET", "/config")
    shown, n = delivery_selected(b)
    ok = "err=" not in (loc or "") and after.get("spam_junk_delivery") == name and shown == name
    print("junk delivery %s saved and shown:" % name, "PASS" if ok else "FAIL")
    assert ok, (after.get("spam_junk_delivery"), shown, loc)
form["spam_junk_delivery"] = "nonsense"
st, b, loc = req("POST", "/config/save", form)
after = json.load(open(os.path.join(WDIR, "config.json")))
forged = "err=" in (loc or "") and after.get("spam_junk_delivery") == "folder"
print("forged junk delivery refused:", "PASS" if forged else "FAIL " + repr(loc))
assert forged, loc
form["spam_junk_delivery"] = "folder"          # what the forged attempt above never posted

# POP3 off: a TLS port may be saved as 0 ("0=关闭"), stored and shown back;
# the live value comes back after that
orig = int(form["pop3s_port"])
form["pop3s_port"] = "0"
st, b, loc = req("POST", "/config/save", form)
after = json.load(open(os.path.join(WDIR, "config.json")))
ok = "err=" not in (loc or "") and after.get("pop3s_port") == 0
print("pop3s_port 0 saved:", "PASS" if ok else "FAIL " + repr(loc))
assert ok, (loc, after.get("pop3s_port"))
st, b, l = req("GET", "/config")
shown = field_value("pop3s_port")
print("and the page shows 0:", "PASS" if shown == "0" else "FAIL " + repr(shown))
assert shown == "0"
form["pop3s_port"] = str(orig)
st, b, loc = req("POST", "/config/save", form)
after = json.load(open(os.path.join(WDIR, "config.json")))
ok = "err=" not in (loc or "") and after.get("pop3s_port") == orig
print("and back to the live value %d:" % orig, "PASS" if ok else "FAIL " + repr(loc))
assert ok, (loc, after.get("pop3s_port"))
print("TAB RESTRUCTURE VERIFIED")
PYINNER
echo "verification complete"
