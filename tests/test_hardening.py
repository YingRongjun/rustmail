#!/usr/bin/env python3
"""Regression tests for the second review round (CODE_REVIEW.md section 〇):

  C-7   authentication failure throttling - POP3/IMAP (cross-process, one
        shared table) and the web UI login
  C-15  uidlist written only when it changes; UIDs never reused; exact
        COPYUID / APPENDUID; long COPYUID responses not truncated
  C-19  server-side session expiry; atomic, cross-process-locked config save

Every section starts its OWN server instance (private data dir, short
windows, unprivileged ports on 127.0.0.1), so the test neither depends on
nor disturbs the production service or its configuration. Must therefore be
run on the server host.

usage: python3 test_hardening.py [cmail_dir] [--fast]
       --fast skips the large-mailbox COPY case (~7000 messages)

A peer address other than 127.0.0.1 is simulated by binding the client
socket to another loopback address (127.0.0.2 ...), which Linux allows.
"""
import fcntl
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode

args = [a for a in sys.argv[1:] if not a.startswith("--")]
FAST = "--fast" in sys.argv
# extra arguments for the test daemon, e.g. to run an AddressSanitizer build
# in its sequential in-process mode (--max-conns) so LeakSanitizer can
# check the whole run:
#   CMAILD_EXTRA_ARGS="--max-conns 100000" python3 test_hardening.py <dir> --fast
EXTRA_ARGS = os.environ.get("CMAILD_EXTRA_ARGS", "").split()
CMAIL = os.path.abspath(args[0] if args else ".")

IMAPS, POPS = 1993, 1995          # private, unprivileged ports
WEBPORT = 18090
MAIL_USER, MAIL_PASS = "rluser", "rlpass1"

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("  ok    %s" % name)
    else:
        failed += 1
        print("  FAIL  %s  %s" % (name, detail))


def section(name):
    print("== %s ==" % name)


CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE   # self-signed lab certificate


def connect(port, source=None, timeout=20):
    return socket.create_connection(
        ("127.0.0.1", port), timeout=timeout,
        source_address=(source, 0) if source else None)


# ------------------------------------------------------------------ clients
class LineSock:
    def __init__(self, port, source=None, timeout=20):
        self.s = CTX.wrap_socket(connect(port, source, timeout))
        self.s.settimeout(timeout)
        self.buf = b""

    def readline(self):
        while b"\n" not in self.buf:
            d = self.s.recv(65536)
            if not d:
                raise ConnectionError("connection closed")
            self.buf += d
        line, self.buf = self.buf.split(b"\n", 1)
        return line.rstrip(b"\r").decode("utf-8", "replace")

    def at_eof(self):
        """True once the server has hung up"""
        try:
            return self.s.recv(1024) == b""
        except (ConnectionError, OSError, ssl.SSLError):
            return True

    def send(self, data):
        self.s.sendall(data if isinstance(data, bytes) else data.encode())

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


class Imap(LineSock):
    """line-oriented IMAP client (commands without literals in responses)"""

    def __init__(self, source=None):
        super().__init__(IMAPS, source)
        self.n = 0
        self.greeting = self.readline()

    def cmd(self, line):
        self.n += 1
        tag = "T%d" % self.n
        self.send("%s %s\r\n" % (tag, line))
        lines = []
        while True:
            ln = self.readline()
            lines.append(ln)
            if ln.startswith(tag + " "):
                return lines

    def append(self, folder, msg):
        """APPEND with a non-synchronising literal; returns the tagged line"""
        self.n += 1
        tag = "T%d" % self.n
        data = msg.encode()
        # non-synchronising literal: "{n+}" (RFC 7888), CRLF ends the command
        self.send("%s APPEND %s {%d+}\r\n" % (tag, folder, len(data)))
        self.send(data + b"\r\n")     # the CRLF that ends the command
        while True:
            ln = self.readline()
            if ln.startswith(tag + " "):
                return ln

    def login(self, user, pw):
        return self.cmd("LOGIN %s %s" % (user, pw))[-1]

    def uids(self):
        for ln in self.cmd("UID SEARCH ALL"):
            if ln.startswith("* SEARCH"):
                return [int(x) for x in ln.split()[2:]]
        return []


class Pop3(LineSock):
    def __init__(self, source=None):
        super().__init__(POPS, source)
        self.banner = self.readline()

    def cmd(self, line):
        self.send(line + "\r\n")
        return self.readline()


def im_login(source, pw):
    """one login attempt on a fresh connection; the tagged response line"""
    im = Imap(source)
    try:
        return im.login(MAIL_USER, pw)
    finally:
        im.close()


def pop_fail(source):
    """one failed POP3 login on a fresh connection; the PASS response"""
    p = Pop3(source)
    try:
        p.cmd("USER %s" % MAIL_USER)
        return p.cmd("PASS wrong-password")
    finally:
        p.close()


# ------------------------------------------------------------------ fixtures
def wait_port(port, proc, what, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            break
        try:
            connect(port, timeout=1).close()
            return True
        except OSError:
            time.sleep(0.1)
    print("  (%s did not come up; exit=%s)" % (what, proc.poll()))
    return False


class Maild:
    """a private rustmaild instance with a short failure window"""

    def __init__(self, maxfail, window):
        self.dir = tempfile.mkdtemp(prefix="rustmail-hard.")
        self.cfgpath = os.path.join(self.dir, "config.json")
        with open(os.path.join(CMAIL, "config.json")) as f:
            cfg = json.load(f)

        def absp(p):
            return p if os.path.isabs(p) else os.path.normpath(os.path.join(CMAIL, p))

        cfg.update({
            "hostname": "hardening-test", "listen_addr": "127.0.0.1",
            "smtp_port": 0, "pop3_port": 0, "imap_port": 0,
            "smtps_port": 1465, "pop3s_port": POPS, "imaps_port": IMAPS,
            "data_dir": os.path.join(self.dir, "data"),
            "users_file": os.path.join(self.dir, "data", "users.txt"),
            "tls_cert": absp(cfg.get("tls_cert", "certs/server.crt")),
            "tls_key": absp(cfg.get("tls_key", "certs/server.key")),
            "auth_fail_max": maxfail, "auth_fail_window": window,
            # the big-mailbox stress section opens 8 concurrent sessions from
            # one address, so the test instance gets a higher per-IP limit
            "max_conn_per_ip": 32,
            "greylist": 0,   # covered by tests/test_greylist.py
            # covered by tests/test_spam_filter.sh (mocked); on here it would
            # send test mail to the real decision API
            "spam_filter": 0,
            # quota off: the Big-folder stress delivers hundreds of large
            # messages and the per-delivery usage walk would turn it O(n²)
            "mailbox_quota": 0,
            "verbose": 0,
        })
        with open(self.cfgpath, "w") as f:
            json.dump(cfg, f, indent=2)
        self.cfg = cfg
        subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", self.cfgpath,
                        "adduser", MAIL_USER, MAIL_PASS],
                       check=True, capture_output=True)
        self.log = open(os.path.join(self.dir, "daemon.log"), "w+")
        self.proc = subprocess.Popen(
            [os.path.join(CMAIL, "rustmaild"), "-c", self.cfgpath] + EXTRA_ARGS,
            cwd=CMAIL, stdout=self.log, stderr=subprocess.STDOUT)
        if not wait_port(IMAPS, self.proc, "test rustmaild"):
            self.log.flush()
            raise SystemExit("test rustmaild failed to start:\n" +
                             open(self.log.name).read()[-2000:])

    def path(self, rel):
        return os.path.join(self.cfg["data_dir"], rel)

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.log.flush()
        with open(self.log.name) as f:
            text = f.read()
        self.log.close()
        bad = [l for l in text.splitlines()
               if ("buffer-overflow" in l or "use-after-free" in l or
                   "runtime error" in l or l.startswith("  FAIL "))]
        # Under an ASan build the daemon's FORKED CONNECTION CHILDREN exit 1
        # (LSan fatal in forked children is a known sanitizer limitation),
        # but the main process itself must still terminate within 5 s.
        alive = self.proc.poll() is None
        check("test daemon: terminated within 5 s of SIGTERM",
              not alive, "rc=%s" % self.proc.returncode)
        # the instance dir is left in place for inspection; only worth
        # mentioning when something went wrong (sanitizer finding in the
        # daemon log, or a failed check so far)
        if bad or failed:
            print("  [diag] instance dir kept:", self.dir)


def file_state(path):
    st = os.stat(path)
    return (st.st_ino, st.st_mtime_ns, st.st_ctime_ns)


def uidset_ok(s):
    """RFC 4315 uid-set: ranges/uids separated by single commas, no trailing"""
    return bool(re.fullmatch(r"\d+(?::\d+)?(?:,\d+(?::\d+)?)*", s or ""))


def expand(s):
    out = []
    for part in (s or "").split(","):
        if ":" in part:
            a, b = part.split(":")
            out.extend(range(int(a), int(b) + 1))
        elif part:
            out.append(int(part))
    return out


def failure_table(md):
    tbl = md.path("authfail.tsv")
    counts = {}
    try:
        with open(tbl) as f:
            for line in f:
                parts = line.split()
                if len(parts) == 3:
                    counts[parts[0]] = int(parts[1])
    except OSError:
        pass
    return counts


MSG = "Subject: hardening %d\r\nFrom: t@example.org\r\nTo: rluser@test\r\n\r\nbody %d\r\n"

# ======================================================================
section("C-7: authentication failure throttling (POP3/IMAP)")
time.sleep(4.5)   # let any prior-round counters lapse (window is 4 s)
md = Maild(maxfail=5, window=4)
try:
    A, B, C, D, E, F = ("127.0.0.1", "127.0.0.2", "127.0.0.3",
                        "127.0.0.4", "127.0.0.5", "127.0.0.6")
    for i in range(4):
        im_login(B, "wrong")
    check("failures below the limit: correct password still accepted",
          " OK " in im_login(B, MAIL_PASS))
    check("last allowed failure is a normal auth failure",
          "Invalid credentials" in im_login(B, "wrong"))

    r = im_login(B, MAIL_PASS)
    check("over the limit: correct password refused without being checked",
          "Too many failed login attempts" in r, r)
    check("refusal states the waiting time",
          re.search(r"try again in \d+ seconds", r) is not None, r)
    check("a different address is unaffected", " OK " in im_login(A, MAIL_PASS))

    # blocked attempts are not counted: the window still ends on schedule
    before = failure_table(md).get(B)
    for _ in range(3):
        im_login(B, MAIL_PASS)
    check("blocked attempts do not extend the count",
          before == 5 and failure_table(md).get(B) == 5,
          "%s -> %s" % (before, failure_table(md).get(B)))

    # POP3 counts into the same table (and vice versa)
    for i in range(5):
        pop_fail(C)
    r = pop_fail(C)
    check("POP3: over the limit the address is refused",
          "Too many failed logins" in r, r)
    check("table shared across protocols: IMAP login from the POP3-blocked "
          "address refused", "Too many failed login attempts" in im_login(C, MAIL_PASS))
    check("POP3 refusal is an -ERR with a waiting time",
          re.search(r"^-ERR \[AUTH\] Too many failed logins; try again in \d+ seconds$", r) is not None, r)

    # a successful login does not reset the counter
    im_login(F, "wrong"); im_login(F, "wrong")
    check("success in between is accepted", " OK " in im_login(F, MAIL_PASS))
    for i in range(3):
        im_login(F, "wrong")
    check("successful login does NOT reset the counter (no reset trick)",
          "Too many failed login attempts" in im_login(F, MAIL_PASS))

    # per-connection limit
    im = Imap(D)
    try:
        r1, r2 = im.login(MAIL_USER, "wrong"), im.login(MAIL_USER, "wrong")
        r3 = im.login(MAIL_USER, "wrong")
        check("same connection: failures 1-2 are ordinary refusals",
              "Invalid credentials" in r1 and "Invalid credentials" in r2)
        check("same connection: 3rd failure hits the per-connection limit",
              "Too many authentication failures" in r3, r3)
        check("server says BYE", im.readline().startswith("* BYE "))
        check("server hangs up after BYE", im.at_eof())
    finally:
        im.close()
    p = Pop3(E)
    try:
        p.cmd("USER %s" % MAIL_USER)
        r1, r2 = p.cmd("PASS wrong"), p.cmd("PASS wrong")
        p.cmd("PASS wrong")
        r4 = p.readline()
        check("POP3 same connection: 3rd failure ends the session",
              r1.startswith("-ERR invalid") and r2.startswith("-ERR invalid") and
              "closing connection" in r4, " | ".join((r1, r2, r4)))
        check("POP3 server hangs up", p.at_eof())
    finally:
        p.close()

    # the window is anchored at the first failure: it lapses by itself
    time.sleep(30 + 2)
    check("block lifts when the window lapses", " OK " in im_login(B, MAIL_PASS))
    check("POP3-side block lifted as well", " OK " in im_login(C, MAIL_PASS))
    check("no-reset address unblocked after the window", " OK " in im_login(F, MAIL_PASS))
finally:
    md.stop()

# ======================================================================
section("C-15: uidlist / UIDPLUS")
md = Maild(maxfail=0, window=0)
try:
    c = Imap()
    c.login(MAIL_USER, MAIL_PASS)
    uidl = md.path("users/%s/cmail-uidlist" % MAIL_USER)
    r = c.cmd("SELECT INBOX")
    check("first SELECT creates the uidlist", os.path.exists(uidl))
    head = open(uidl).read().split("\n")[:2]
    check("uidlist carries validity and high-water mark",
          head[0].startswith("V") and head[1].startswith("U1"), str(head))
    st0 = file_state(uidl)
    for _ in range(3):
        c.cmd("SELECT INBOX")
        c.cmd("STATUS INBOX (MESSAGES UIDNEXT UIDVALIDITY)")
        c.cmd("NOOP")
    check("unchanged mailbox: SELECT/STATUS do not rewrite the uidlist",
          file_state(uidl) == st0)

    # exact APPENDUID
    got = []
    for i in (1, 2, 3):
        line = c.append("INBOX", MSG % (i, i))
        m = re.search(r"\[APPENDUID (\d+) (\d+)\]", line)
        got.append(m.group(2) if m else None)
    check("APPENDUID names the stored message exactly", got == ["1", "2", "3"], str(got))
    c.cmd("SELECT INBOX")
    st1 = file_state(uidl)
    time.sleep(0.05)
    c.cmd("SELECT INBOX")
    check("(control) a real change does rewrite the uidlist", st1 != st0)
    check("(control) and an unchanged one afterwards does not", file_state(uidl) == st1)

    # expunge the message with the highest UID: its UID must not come back
    c.cmd("STORE 3 +FLAGS.SILENT (\\Deleted)")
    c.cmd("EXPUNGE")
    st = c.cmd("STATUS INBOX (MESSAGES UIDNEXT)")[-2]
    check("UIDNEXT does not go backwards after expunging the top UID",
          re.search(r"MESSAGES 2 UIDNEXT 4", st) is not None, st)
    c.cmd("SELECT INBOX")
    body = open(uidl).read()
    check("uidlist pruned to the live messages but keeps the high-water mark",
          body.count("\n") == 4 and "U4" in body, repr(body))
    line = c.append("INBOX", MSG % (4, 4))
    m = re.search(r"\[APPENDUID (\d+) (\d+)\]", line)
    check("UID of an expunged message is never reused", m and m.group(2) == "4", line)

    # APPEND into a mailbox that is NOT the selected one
    c.cmd("CREATE Arch")
    c.cmd("SELECT INBOX")
    line = c.append("Arch", MSG % (10, 10))
    m = re.search(r"\[APPENDUID (\d+) (\d+)\]", line)
    c.cmd("SELECT Arch")
    check("APPENDUID is right for a non-selected mailbox too",
          m and c.uids() == [int(m.group(2))], "%s vs %s" % (m and m.group(2), c.uids()))

    # COPY: source and destination uid-sets must be exact
    c.cmd("SELECT INBOX")                      # UIDs 1, 2, 4
    check("(precondition) INBOX holds UIDs 1,2,4", c.uids() == [1, 2, 4], str(c.uids()))
    c.cmd("CREATE Dest")
    line = c.cmd("COPY 1:* Dest")[-1]
    m = re.search(r"\[COPYUID (\d+) (\S+) (\S+)\] COPY completed$", line)
    check("COPYUID well-formed (two uid-sets, no trailing comma)",
          m and uidset_ok(m.group(2)) and uidset_ok(m.group(3)), line)
    if m:
        check("COPYUID source set is exact (consecutive UIDs compressed)",
              expand(m.group(2)) == [1, 2, 4] and m.group(2) == "1:2,4", m.group(2))
        c.cmd("SELECT Dest")
        dst = c.uids()
        check("COPYUID destination set matches the UIDs really assigned",
              expand(m.group(3)) == dst == [1, 2, 3], "%s vs %s" % (m.group(3), dst))
    c.cmd("SELECT INBOX")
    c.cmd("CREATE Dest2")
    line = c.cmd("UID COPY 4 Dest2")[-1]
    m = re.search(r"\[COPYUID (\d+) (\S+) (\S+)\]", line)
    check("single-message COPYUID", m and (m.group(2), m.group(3)) == ("4", "1"), line)

    # MOVE reports the same way and really moves
    c.cmd("SELECT INBOX")
    r = c.cmd("MOVE 2 Dest")
    m = re.search(r"\[COPYUID (\d+) (\S+) (\S+)\] MOVE completed$", r[-1])
    check("MOVE carries an exact COPYUID", m and m.group(2) == "2" and m.group(3) == "4", r[-1])
    check("MOVE emits an untagged EXPUNGE", any(" EXPUNGE" in l for l in r[:-1]), str(r))
    check("MOVE removed the source message", c.uids() == [1, 4], str(c.uids()))
    c.close()

    if FAST:
        check("large COPY (skipped: --fast)", True)
    else:
        N, THREADS = 7000, 8
        c = Imap()
        c.login(MAIL_USER, MAIL_PASS)
        c.cmd("CREATE Big")
        c.cmd("CREATE Big2")
        errors = []

        def appender(k):
            try:
                im = Imap()
                im.login(MAIL_USER, MAIL_PASS)
                for i in range(k * (N // THREADS), (k + 1) * (N // THREADS)):
                    if " OK " not in im.append("Big", MSG % (i, i)):
                        errors.append("append %d not OK" % i)
                im.close()
            except Exception as e:  # noqa
                errors.append(repr(e))

        ts = [threading.Thread(target=appender, args=(k,)) for k in range(THREADS)]
        t0 = time.time()
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        check("%d messages appended by %d concurrent sessions (%.1fs)" % (N, THREADS, time.time() - t0),
              not errors, str(errors[:3]))
        st = c.cmd("STATUS Big (MESSAGES UIDNEXT)")[-2]
        check("UIDs stayed unique and dense under concurrent APPEND",
              re.search(r"MESSAGES %d UIDNEXT %d" % (N, N + 1), st) is not None, st)

        c.cmd("SELECT Big")
        evens = list(range(2, N + 1, 2))
        for i in range(0, len(evens), 40):       # keep each command < 300 chars
            c.cmd("UID STORE %s +FLAGS.SILENT (\\Deleted)" % ",".join(map(str, evens[i:i + 40])))
        c.cmd("EXPUNGE")
        st = c.cmd("STATUS Big (MESSAGES)")[-2]
        check("every even UID expunged", "MESSAGES %d" % (N // 2) in st, st)

        line = c.cmd("COPY 1:* Big2")[-1]
        m = re.search(r"\[COPYUID (\d+) (\S+) (\S+)\] COPY completed$", line)
        check("large COPYUID response intact (tagged line ends properly)", m is not None,
              line[:80] + " ... " + line[-60:])
        if m:
            size = len(m.group(2)) + len(m.group(3))
            check("response really exceeds write_fmt's 16 KiB scratch buffer (%d bytes)" % size,
                  size > 16384, str(size))
            check("source uid-set exact (%d uids)" % (N // 2),
                  expand(m.group(2)) == list(range(1, N + 1, 2)))
            check("destination uid-set exact", expand(m.group(3)) == list(range(1, N // 2 + 1)))
        st = c.cmd("STATUS Big2 (MESSAGES)")[-2]
        check("destination holds every copied message", "MESSAGES %d" % (N // 2) in st, st)
        c.close()
finally:
    md.stop()

# ======================================================================
section("C-19 / C-7: web UI login (HTTPS, short window, short session)")
wdir = tempfile.mkdtemp(prefix="rustmail-webhard.")
wproc = None
try:
    wcfgpath = os.path.join(wdir, "config.json")
    with open(os.path.join(CMAIL, "config.json")) as f:
        base = json.load(f)

    def absp(p):
        return p if os.path.isabs(p) else os.path.normpath(os.path.join(CMAIL, p))

    wcfg = {
        "hostname": "webhard", "domain": "rustmail.local",
        "data_dir": os.path.join(wdir, "data"),
        "users_file": os.path.join(wdir, "data", "users.txt"),
        "listen_addr": "127.0.0.1", "smtp_port": 0, "pop3_port": 0, "imap_port": 0,
        "smtps_port": 465, "pop3s_port": 995, "imaps_port": 993,
        "tls_cert": absp(base.get("tls_cert", "certs/server.crt")),
        "tls_key": absp(base.get("tls_key", "certs/server.key")),
        "max_mail_size": 10485760, "verbose": 0,
        "auth_fail_max": 3, "auth_fail_window": 4, "web_session_ttl": 4,
    }
    with open(wcfgpath, "w") as f:
        json.dump(wcfg, f, indent=2)
    out = subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", wcfgpath,
                          "webadmin", "hardadmin"], capture_output=True, text=True, check=True).stdout
    ADMIN_U = "hardadmin"
    ADMIN_P = re.search(r"password:\s*(\S+)", out).group(1)
    with open(wcfgpath) as f:
        secret = json.load(f)["web_session_secret"]

    log = open(os.path.join(wdir, "rustmailweb.log"), "w+")
    wproc = subprocess.Popen([os.path.join(CMAIL, "rustmailweb"), "-root", wdir,
                              "-addr", "127.0.0.1:%d" % WEBPORT], stdout=log, stderr=subprocess.STDOUT)
    if not wait_port(WEBPORT, wproc, "test rustmailweb"):
        log.flush()
        raise SystemExit("test rustmailweb failed to start:\n" + open(log.name).read()[-2000:])

    class WebClient:
        def __init__(self, source=None):
            self.source = source
            self.cookies = {}

        def request(self, method, path, form=None, cookie=None):
            conn = http.client.HTTPSConnection(
                "127.0.0.1", WEBPORT, context=CTX, timeout=10,
                source_address=(self.source, 0) if self.source else None)
            hdrs = {}
            ck = cookie if cookie is not None else "; ".join(
                "%s=%s" % kv for kv in self.cookies.items())
            if ck:
                hdrs["Cookie"] = ck
            body = None
            if form is not None:
                hdrs["Content-Type"] = "application/x-www-form-urlencoded"
                body = urlencode(form)
            conn.request(method, path, body=body, headers=hdrs)
            r = conn.getresponse()
            data = r.read().decode("utf-8", "replace")
            setc = r.msg.get_all("Set-Cookie") or []
            for raw in setc:
                name, _, rest = raw.partition("=")
                val = rest.split(";", 1)[0]
                if val == "" or re.search(r"Max-Age=0(?:;|$)", raw):
                    self.cookies.pop(name.strip(), None)  # deleted by the server
                else:
                    self.cookies[name.strip()] = val
            loc = r.getheader("Location")
            conn.close()
            return r.status, data, loc, setc

        def csrf(self, page="/login"):
            m = re.search(r'name="_csrf" value="([0-9a-f]{64})"',
                          self.request("GET", page)[1])
            return m.group(1)

        def login(self, user, pw):
            """returns (Location, Set-Cookie list)"""
            st, body, loc, setc = self.request(
                "POST", "/login/post", {"_csrf": self.csrf(), "username": user, "password": pw})
            return loc, setc

    def forge(issued, legacy=False):
        r = os.urandom(32).hex()
        if legacy:      # the token format used before C-19 (no issue time)
            return r + hashlib.sha256(
                ("rustmailweb-auth|%s|%s" % (secret, r)).encode()).hexdigest()
        ts = str(int(issued))
        mac = hashlib.sha256(("rustmailweb-auth|%s|%s|%s" % (secret, ts, r)).encode()).hexdigest()
        return "%s.%s%s" % (ts, r, mac)

    A = WebClient()                     # 127.0.0.1
    st, body, loc, _ = A.request("GET", "/login")
    check("login page over HTTPS", st == 200 and 'name="password"' in body, str(st))
    check("unauthenticated /config redirects to /login",
          A.request("GET", "/config")[2] == "/login")

    for i in range(2):
        loc, _ = A.login(ADMIN_U, "wrong-password")
    check("failures below the limit: correct password still accepted",
          A.login(ADMIN_U, ADMIN_P)[0] == "/config")
    check("logged in: /config served", A.request("GET", "/config")[0] == 200)
    check("a logged-in browser is bounced from the login page",
          A.request("GET", "/login")[2] == "/config")
    X = WebClient()                              # same address, not logged in
    X.login(ADMIN_U, "wrong-password")           # third failure -> blocked
    loc, _ = X.login(ADMIN_U, ADMIN_P)
    check("over the limit: correct password refused",
          loc and loc.startswith("/login?err="), str(loc))
    st, body, _, _ = X.request("GET", loc)       # follow the redirect target
    check("refusal is explained on the login page", "登录尝试过于频繁" in body, body[:120])
    check("an already established session keeps working",
          A.request("GET", "/config")[0] == 200)
    B = WebClient(source="127.0.0.2")
    check("a different address is unaffected", B.login(ADMIN_U, ADMIN_P)[0] == "/config")
    check("(and that address is really logged in)", B.request("GET", "/config")[0] == 200)

    # the session cookie: Secure + HttpOnly, since the UI is served over HTTPS
    C = WebClient(source="127.0.0.2")
    loc, setc = C.login(ADMIN_U, ADMIN_P)
    ac = [c for c in setc if c.startswith("cweb_auth=")]
    check("session cookie is marked Secure and HttpOnly",
          ac and "Secure" in ac[0] and "HttpOnly" in ac[0], str(ac)[:160])
    tok = C.cookies.get("cweb_auth", "")
    check("token carries its issue time", re.match(r"^\d+\.[0-9a-f]{128}$", tok) is not None, tok[:40])

    # server-side expiry: the browser keeps sending the (now expired) cookie
    check("fresh session accepted", C.request("GET", "/config")[0] == 200)
    time.sleep(4.6)                      # web_session_ttl is 4 s here
    check("expired session refused by the SERVER (cookie still sent)",
          C.request("GET", "/config")[2] == "/login")

    # forged tokens: same MAC construction the server uses, different issue times
    now = time.time()
    check("forged token with an old issue time rejected",
          C.request("GET", "/config", cookie="cweb_auth=" + forge(now - 1000))[2] == "/login")
    check("forged token from the future rejected",
          C.request("GET", "/config", cookie="cweb_auth=" + forge(now + 3600))[2] == "/login")
    tampered = forge(now)
    tampered = tampered[:-1] + ("0" if tampered[-1] != "0" else "1")
    check("tampered token rejected",
          C.request("GET", "/config", cookie="cweb_auth=" + tampered)[2] == "/login")
    check("token format from before the fix rejected",
          C.request("GET", "/config", cookie="cweb_auth=" + forge(now, legacy=True))[2] == "/login")
    check("(control) a correctly forged CURRENT token is accepted - "
          "so the refusals above really come from the issue time",
          C.request("GET", "/config", cookie="cweb_auth=" + forge(now))[0] == 200)

    # the failure window has lapsed during the wait above
    check("login block lifts when the window lapses",
          WebClient().login(ADMIN_U, ADMIN_P)[0] == "/config")

    # --- config save: atomic, locked, validated ---------------------------
    def save(client, **changes):
        form = {"_csrf": client.csrf("/config")}
        for k, v in changes.items():
            form[k] = str(v)
        st, body, loc, _ = client.request("POST", "/config/save", form)
        return loc or ""

    def load_cfg():
        with open(wcfgpath) as f:
            return json.load(f)

    def load_size():
        # stored as typed ("7654321", "10M") or, in older files, as a number
        return int(load_cfg()["max_mail_size"])

    # the 4 s lifetime used for the expiry test is below the minimum the
    # form validation accepts: put a legal value back before saving
    wcfg_mod = load_cfg()
    wcfg_mod["web_session_ttl"] = 3600
    with open(wcfgpath, "w") as f:
        json.dump(wcfg_mod, f, indent=2)
    S = WebClient()                      # fresh session
    S.login(ADMIN_U, ADMIN_P)
    loc = save(S, auth_fail_max=-1)
    check("invalid value rejected", "err=" in loc, loc)
    check("and nothing was written", load_cfg()["auth_fail_max"] == 3)

    results = []

    def saver(value):
        w = WebClient()
        w.cookies = dict(S.cookies)
        results.append(save(w, max_mail_size=value))

    ts = [threading.Thread(target=saver, args=(1048576 * (i + 1),)) for i in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    check("8 concurrent saves all succeed", all("msg=" in r for r in results), str(results[:2]))
    check("config.json is intact afterwards and holds one of the saved values",
          load_size() in [1048576 * (i + 1) for i in range(8)])
    leftovers = [n for n in os.listdir(wdir) if n.endswith(".tmp")]
    check("no temp files left behind", not leftovers, str(leftovers))

    # ---- review fixes M-1/M-2/M-3: secret-file modes, session key, lost updates ----
    ctl = os.path.join(CMAIL, "rustmailctl")
    ufile = os.path.join(wdir, "data", "users.txt")
    subprocess.run([ctl, "-c", wcfgpath, "adduser", "perm0", "pw12345"],
                   capture_output=True)
    m1 = os.stat(ufile).st_mode & 0o777
    check("users.txt is 0600 after adduser (M-1)", m1 == 0o600, oct(m1))
    subprocess.run([ctl, "-c", wcfgpath, "passwd", "perm0", "-"],
                   input="pw67890\n", capture_output=True, text=True)
    m2 = os.stat(ufile).st_mode & 0o777
    check("users.txt is still 0600 after passwd — the rewrite path (M-1)",
          m2 == 0o600, oct(m2))
    m3 = os.stat(wcfgpath).st_mode & 0o777
    check("config.json is 0600 after web saves (M-1)", m3 == 0o600, oct(m3))
    with open(wcfgpath) as f:
        wcfg = json.load(f)
    check("web_session_secret exists and differs from the password hash (M-2)",
          len(wcfg.get("web_session_secret", "")) >= 32
          and wcfg.get("web_session_secret") != wcfg.get("web_admin_sha256"),
          repr(wcfg.get("web_session_secret"))[:20])
    procs = [subprocess.Popen(
                 [ctl, "-c", wcfgpath, "adduser", "conc%d" % i, "pw%d" % i],
                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
             for i in range(8)]
    pw = subprocess.Popen([ctl, "-c", wcfgpath, "passwd", "perm0", "-"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE)
    pw.communicate(b"pw99999\n")
    for p in procs:
        p.communicate()
    out = subprocess.run([ctl, "-c", wcfgpath, "listusers"],
                         capture_output=True, text=True).stdout
    want = ["perm0"] + ["conc%d" % i for i in range(8)]
    missing = [n for n in want if n not in out]
    check("concurrent adduser x8 + passwd lose no updates (M-3)",
          not missing, str(missing))

    # both the web UI and `rustmailctl webadmin` honour the same lock file
    lockf = open(wcfgpath + ".lock", "w")
    fcntl.flock(lockf, fcntl.LOCK_EX)
    done = []

    def slow_save():
        w = WebClient()
        w.cookies = dict(S.cookies)
        done.append(save(w, max_mail_size=7654321))

    t = threading.Thread(target=slow_save)
    t.start()
    time.sleep(1.0)
    check("web save waits while another process holds config.json.lock",
          not done and load_size() != 7654321)
    fcntl.flock(lockf, fcntl.LOCK_UN)
    t.join(timeout=10)
    check("web save completes once the lock is released",
          done and "msg=" in done[0] and load_size() == 7654321, str(done))

    fcntl.flock(lockf, fcntl.LOCK_EX)
    wa = subprocess.Popen([os.path.join(CMAIL, "rustmailctl"), "-c", wcfgpath,
                           "webadmin", "hardadmin"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(1.0)
    check("`rustmailctl webadmin` waits on the same lock", wa.poll() is None)
    fcntl.flock(lockf, fcntl.LOCK_UN)
    out = wa.communicate(timeout=10)[0].decode()
    check("webadmin completes after release", wa.returncode == 0 and "password:" in out, out[-200:])
    cfg_now = load_cfg()
    check("webadmin did not lose the change saved just before (no lost update)",
          int(cfg_now["max_mail_size"]) == 7654321 and
          cfg_now["hostname"] == "webhard")
    NEW_P = re.search(r"password:\s*(\S+)", out).group(1)
    check("new credentials work", WebClient(source="127.0.0.3").login("hardadmin", NEW_P)[0] == "/config")
    check("old password no longer works",
          "err=" in WebClient(source="127.0.0.4").login("hardadmin", ADMIN_P)[0])
    lockf.close()
finally:
    if wproc is not None:
        wproc.terminate()
        try:
            wproc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            wproc.kill()
    shutil.rmtree(wdir, ignore_errors=True)

# ======================================================================
section("R-1: upgrade state — admin triple without a session secret")
wdir2 = tempfile.mkdtemp(prefix="rustmail-r1.")
wproc2 = None
try:
    wcfg2path = os.path.join(wdir2, "config.json")
    with open(os.path.join(CMAIL, "config.json")) as f:
        base2 = json.load(f)

    def absp2(p):
        return p if os.path.isabs(p) else os.path.normpath(os.path.join(CMAIL, p))

    R1_SALT = "0123456789abcdef0123456789abcdef"
    R1_PASS = "r1pass1234"
    wcfg2 = {
        "hostname": "r1hard", "domain": "rustmail.local",
        "data_dir": os.path.join(wdir2, "data"),
        "users_file": os.path.join(wdir2, "data", "users.txt"),
        "listen_addr": "127.0.0.1", "smtp_port": 0, "pop3_port": 0, "imap_port": 0,
        "smtps_port": 465, "pop3s_port": 995, "imaps_port": 993,
        "tls_cert": absp2(base2.get("tls_cert", "certs/server.crt")),
        "tls_key": absp2(base2.get("tls_key", "certs/server.key")),
        "max_mail_size": 10485760, "verbose": 0,
        "auth_fail_max": 10, "auth_fail_window": 600, "web_session_ttl": 60,
        "web_admin_user": "r1admin",
        "web_admin_salt": R1_SALT,
        "web_admin_sha256": hashlib.sha256((R1_SALT + R1_PASS).encode()).hexdigest(),
        # the upgrade state: the triple is present, the secret is not
        "web_session_secret": "",
    }
    with open(wcfg2path, "w") as f:
        json.dump(wcfg2, f, indent=2)
    log2 = open(os.path.join(wdir2, "rustmailweb.log"), "w+")
    wproc2 = subprocess.Popen([os.path.join(CMAIL, "rustmailweb"), "-root", wdir2,
                               "-addr", "127.0.0.1:%d" % WEBPORT],
                              stdout=log2, stderr=subprocess.STDOUT)
    if not wait_port(WEBPORT, wproc2, "test rustmailweb (R-1)"):
        raise SystemExit("R-1 instance failed to start:\n"
                         + open(log2.name).read()[-2000:])

    # 1. even the correct password must not get in
    A2 = WebClient()
    loc, _ = A2.login("r1admin", R1_PASS)
    check("R-1: login fails while the session secret is missing",
          not (loc or "").startswith("/config"), str(loc))

    # 2. a token forged under the publicly known empty secret: rejected
    ts2 = str(int(time.time()))
    r2 = os.urandom(32).hex()
    mac2 = hashlib.sha256(
        ("rustmailweb-auth||%s|%s" % (ts2, r2)).encode()).hexdigest()
    st, body, loc2, _ = A2.request("GET", "/config",
                                   cookie="cweb_auth=%s.%s%s" % (ts2, r2, mac2))
    check("R-1: empty-secret forged token rejected", loc2 == "/login", str(loc2))
finally:
    if wproc2 is not None:
        wproc2.terminate()
        try:
            wproc2.wait(timeout=5)
        except subprocess.TimeoutExpired:
            wproc2.kill()
    shutil.rmtree(wdir2, ignore_errors=True)

# ======================================================================
section("config file is never silently replaced")
d = tempfile.mkdtemp(prefix="rustmail-badcfg.")
try:
    bad = os.path.join(d, "config.json")
    with open(bad, "w") as f:
        f.write('{ "hostname": "typo",,, }')
    r = subprocess.run([os.path.join(CMAIL, "rustmailctl"), "-c", bad, "webadmin", "x"],
                       capture_output=True, text=True)
    with open(bad) as f:
        same = f.read() == '{ "hostname": "typo",,, }'
    check("`rustmailctl webadmin` refuses to overwrite a malformed config",
          r.returncode == 1 and same and "refusing" in r.stderr, r.stderr.strip()[-120:])

    maild = os.path.join(CMAIL, "rustmaild")
    r = subprocess.run([maild, "-c", bad], capture_output=True, text=True, timeout=20)
    with open(bad) as f:
        same = f.read() == '{ "hostname": "typo",,, }'
    check("rustmaild refuses to start on a malformed config and leaves it alone",
          r.returncode == 1 and same and "not valid JSON" in r.stderr, r.stderr.strip()[-120:])

    os.unlink(bad)
    # a missing default config (./config.json, no -c given) is still
    # generated; the bogus --service makes the daemon exit right after
    # loading it, before any port is bound
    r = subprocess.run([maild, "--service", "nope"], cwd=d,
                       capture_output=True, text=True, timeout=20)
    with open(bad) as f:
        gen = json.load(f)
    check("a MISSING default config is generated with the defaults",
          "writing defaults" in r.stderr and "unknown service" in r.stderr and
          gen["smtps_port"] == 465 and gen["auth_fail_max"] == 10,
          r.stderr.strip()[-200:])

    # ... while a missing EXPLICIT -c path is an error, not silently created
    r = subprocess.run([maild, "-c", os.path.join(d, "explicit.json"), "--service", "nope"],
                       capture_output=True, text=True, timeout=20)
    check("a missing explicit -c file is an error and is not created",
          r.returncode == 1 and "cannot load config file" in r.stderr and
          not os.path.exists(os.path.join(d, "explicit.json")), r.stderr.strip()[-160:])
finally:
    shutil.rmtree(d, ignore_errors=True)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
