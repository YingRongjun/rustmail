#!/usr/bin/env python3
"""test_spamtext.py - the text rustmail hands to the decision model
(src/spamtext.c), straight on the message bytes.

Builds tests/spamtext_harness.c around the extraction module with
ASan+UBSan, then runs:

  A. the mail shapes that decide whether the model can read a mail:
     transfer encodings, charsets, RFC 2047 words, markup, attachments,
     forwarded mail, mislabelled and broken input, small caps, big and
     deeply nested input — as one text (spam_text_extract, the
     OpenAI-compatible protocol) and as separate fields (spam_fields_extract,
     the state of the Jev-compatible protocol, kept to a token budget);
  B. what must hold for ANY input, on random and mutated messages, for both:
     no sanitizer report, at most `cap` bytes, valid UTF-8, no NUL byte; for
     the fields also one line a header field and the token budget.

usage: tests/test_spamtext.py [source tree] [batches]   (default: this repo, 20
       batches of 40 messages; a higher count keeps fuzzing with new seeds)
"""
import base64
import os
import quopri
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, ".."))
W = tempfile.mkdtemp(prefix="rustmail-spamtext-")
HARNESS = os.path.join(W, "harness")
passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    print(("  ok    " if cond else "  FAIL  ") + name +
          ("  " + str(detail)[:300] if detail and not cond else ""))
    if cond:
        passed += 1
    else:
        failed += 1


# ---------- build ----------
# the Rust port builds the harness as a cargo bin (the C original compiled
# spamtext_harness.c around the extraction module with cc + sanitizers)
HARNESS = os.path.join(SRC, "target", "release", "spamtext_harness")
r = subprocess.run(
    ["cargo", "build", "--release", "--bin", "spamtext_harness"],
    cwd=SRC, capture_output=True, text=True)
# cargo prints its progress lines (Compiling/Finished) on stderr; the C
# original's cc was silent unless there actually were warnings
_warns = [ln for ln in r.stderr.splitlines()
          if ln.strip()
          and not ln.strip().startswith(("Compiling", "Finished", "Building"))]
check("harness builds, without warnings",
      r.returncode == 0 and not _warns, "\n".join(_warns)[-400:])
if r.returncode != 0:
    print("\n%d passed, %d failed" % (passed, failed))
    sys.exit(1)


def extract(msgs, cap=16384):
    """the harness over a batch: (completed process or None, [text, ...])"""
    paths = []
    for i, m in enumerate(msgs):
        p = os.path.join(W, "m%d" % i)
        with open(p, "wb") as f:
            f.write(m)
        paths.append(p)
    try:
        r = subprocess.run([HARNESS, str(cap)] + paths, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        return None, []
    outs, pos = [], 0
    try:
        for _ in paths:
            n = int(r.stdout[pos:pos + 8])
            outs.append(r.stdout[pos + 8:pos + 8 + n])
            pos += 8 + n
    except ValueError:
        pass
    return r, outs


def text(msg, cap=16384):
    return extract([msg], cap)[1][0].decode("utf-8")


def fields(msgs):
    """the harness in --fields mode over a batch:
    (completed process or None, [(subject, from, body, attachments), ...])"""
    paths = []
    for i, m in enumerate(msgs):
        p = os.path.join(W, "f%d" % i)
        with open(p, "wb") as f:
            f.write(m)
        paths.append(p)
    try:
        r = subprocess.run([HARNESS, "--fields"] + paths, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        return None, []
    outs, pos = [], 0
    try:
        for _ in paths:
            vals = []
            for _k in range(4):
                n = int(r.stdout[pos:pos + 8])
                vals.append(r.stdout[pos + 8:pos + 8 + n])
                pos += 8 + n
            outs.append(vals)
    except ValueError:
        pass
    return r, outs


def is_ascii_alnum(ch):
    return "0" <= ch <= "9" or "a" <= ch <= "z" or "A" <= ch <= "Z"


def is_run(ch):
    return "!" <= ch <= "~"


def char_cost(s, p, end):
    """one character at p, as char_cost100 in spamtext.c charges it where the
    text ends at `end` (nothing after it is looked at)"""
    ch = s[p]
    o = ord(ch)
    if o >= 0x80:
        nbytes = len(ch.encode("utf-8"))
        wide = 0x2E80 <= o <= 0x9FFF or 0xAC00 <= o <= 0xD7AF or 0xF900 <= o <= 0xFAFF \
            or 0xFF00 <= o <= 0xFFEF or 0x20000 <= o <= 0x3FFFF or 0x2000 <= o <= 0x2BFF
        return 1.0 if nbytes == 3 and wide else 0.28 * nbytes
    if "0" <= ch <= "9" or (ch in " \n-:./,%+#()$" and (
            (p > 0 and "0" <= s[p - 1] <= "9") or (p + 1 < end and "0" <= s[p + 1] <= "9"))):
        return 1.0
    if ch == "\n":
        return 2.0 if p + 1 < end and s[p + 1] == "\n" else 1.0
    if ch == "\r":
        return 1.0
    if ch == "\t":
        return 2.0 if p > 0 and s[p - 1] in " \t" else 1.0
    if ch == " ":
        return 1.0 if (p > 0 and s[p - 1] in " \t") or (p + 1 < end and s[p + 1] == "\n") else 0.28
    return 0.56 if ch in '"\\' else 0.28


def run_add(u, s, a, k, end):
    """the character at k added to the run that starts at a, as run_add() in
    spamtext.c does it; u is [length, digits, what the characters cost one by
    one, groups, has a letter, has an '@', the character before was a letter
    or a digit, is a link]"""
    alnum = is_ascii_alnum(s[k])
    u[1] += "0" <= s[k] <= "9"
    u[4] |= "a" <= s[k] <= "z" or "A" <= s[k] <= "Z"
    u[5] |= s[k] == "@"
    u[2] += char_cost(s, k, end)
    u[0] += 1
    u[3] += u[0] == 1 or alnum != u[6]
    u[6] = alnum
    u[7] |= (u[0] >= 3 and s[k - 2:k + 1] == "://") or (u[0] == 4 and s[a:k + 1].lower() == "www.")
    return u


def run_price(u):
    """what a run costs, as run_cost100() in spamtext.c says"""
    if u[5] or u[7]:
        return u[1] + (u[0] - u[1]) * 0.45 + 2.0
    if u[0] >= 12 and u[1] and u[4]:
        return float(u[0])
    return max(u[2], float(u[3]))


def piece(s, i, end):
    """(length, cost) of the next piece at i, as piece_cost100() in spamtext.c
    returns it where the text ends at `end`"""
    if is_run(s[i]) and (i == 0 or not is_run(s[i - 1])):
        j = i
        u = [0, 0, 0.0, 0, False, False, None, False]
        while j < end and is_run(s[j]):
            run_add(u, s, i, j, end)
            j += 1
        return j - i, run_price(u)
    return 1, char_cost(s, i, end)


def est_tokens(s):
    """the estimate spamtext.c keeps the state to, written out again here:
    a CJK character, a symbol of the same width (U+2000-U+2BFF), a digit and
    a separator next to one is one token, a line break one (two when another
    follows), a space beyond the first in a row one; a run of ASCII
    characters without a space is charged as what it is — an address or a
    link a token a digit, 0.45 any other character and two more, a run of 12
    or more that mixes letters and digits a token a character, any other at
    least one a group of letters and digits and one a group of signs; any
    other byte costs 0.28, and the escape a JSON string needs for a quote or
    a backslash adds its byte"""
    t, i = 0.0, 0
    while i < len(s):
        k, c = piece(s, i, len(s))
        t += c
        i += k
    return t


def fit_tokens(s, budget):
    """fit_tokens() of spamtext.c, written out again here: how many
    characters of s are kept. A run that does not fit whole leaves the stump
    of it that does, priced as the end of the text: its last character sees
    nothing after it, the one before it the new last one"""
    eps = 1e-6                         # rustmail counts in hundredths of a token
    end = n = len(s)
    i = 0
    t = 0.0
    while i < n:
        k, c = piece(s, i, end)
        if t + c > budget + eps:
            a = i
            u = [0, 0, 0.0, 0, False, False, None, False]
            while i < n and is_run(s[i]):
                v = u[:]
                if v[0]:
                    v[2] += char_cost(s, i - 1, end) - char_cost(s, i - 1, i)
                run_add(v, s, a, i, i + 1)
                if t + run_price(v) > budget + eps:
                    break
                u = v
                i += 1
            break
        t += c
        i += k
    return i


def c_est(texts, budget):
    """the harness in --est mode over a batch:
    (completed process or None, [(cost in hundredths of a token, bytes kept)])"""
    paths = []
    for i, s in enumerate(texts):
        p = os.path.join(W, "e%d" % i)
        with open(p, "wb") as f:
            f.write(s.encode("utf-8"))
        paths.append(p)
    try:
        r = subprocess.run([HARNESS, "--est", str(int(round(budget * 100)))] + paths, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        return None, []
    outs = []
    try:
        for line in r.stdout.decode("ascii").split("\n")[:len(paths)]:
            a, b = line.split(" ")
            outs.append((int(a), int(b)))
    except ValueError:
        pass
    return r, outs


def agrees(texts, budget):
    """'' when rustmail's estimate and its cut agree with the mirror on every
    text; else the first disagreement"""
    r, outs = c_est(texts, budget)
    if r is None:
        return "harness timed out"
    if r.returncode != 0 or r.stderr or len(outs) != len(texts):
        return "harness: exit %d, stderr %r, %d of %d results" % (r.returncode, r.stderr[-200:], len(outs), len(texts))
    for s, (cost, kept) in zip(texts, outs):
        want = fit_tokens(s, budget)
        if abs(cost / 100.0 - est_tokens(s)) > 0.0051 or kept != len(s[:want].encode("utf-8")):
            return "%r: rustmail %.2f tokens, keeps %d bytes; the mirror %.2f, %d" % (
                s[:60], cost / 100.0, kept, est_tokens(s), len(s[:want].encode("utf-8")))
        if est_tokens(s[:want]) > budget + 1e-6:
            return "%r: keeps %.2f tokens of %.2f" % (s[:60], est_tokens(s[:want]), budget)
    return ""


def fields_broken(f):
    """what must hold for the fields of any message; None when it does"""
    if len(f) != 4:
        return "%d fields" % len(f)
    try:
        sub, frm, body, att = (x.decode("utf-8") for x in f)
    except UnicodeDecodeError:
        return "not UTF-8"
    for x in f:
        if b"\x00" in x:
            return "contains NUL"
        if any(c < 0x20 and c not in (9, 10, 13) for c in x):
            return "control byte"
    if any(c in sub + frm for c in "\r\n\t"):
        return "subject or from is not one line"
    if len(sub) > 240 or len(frm) > 240 or len(att) > 300:
        return "a header field or the attachment line is too long"
    if est_tokens(sub) + est_tokens(frm) + est_tokens(body) + est_tokens(att) + 25 > 900.01:
        return "over the token budget"
    return None


def valid_utf8(out):
    try:
        out.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


# ---------- mail builders ----------
CRLF = b"\r\n"
TOP = "From: a@example.org\r\nTo: b@example.org\r\n"
TXT = "张工您好，请查收附件。"


def b64(data):
    return base64.b64encode(data if isinstance(data, bytes) else data.encode())


def ew(words, enc="utf-8"):
    """RFC 2047 B-words, one per run of characters"""
    return "".join("=?%s?B?%s?=" % (enc, base64.b64encode(w.encode(enc)).decode())
                   for w in words)


def part(ctype, body, extra=b""):
    """a MIME part: its headers, a blank line, its body"""
    return b"Content-Type: " + ctype.encode() + CRLF + extra + CRLF + body + CRLF


def multipart(sub, parts, boundary="b"):
    out = ("MIME-Version: 1.0\r\nContent-Type: multipart/%s; boundary=\"%s\"\r\n\r\n"
           % (sub, boundary)).encode()
    for p in parts:
        out += b"--" + boundary.encode() + CRLF + p
    return out + b"--" + boundary.encode() + b"--" + CRLF


PIC = bytes((i * 7919 + 13) % 256 for i in range(15000))       # a 15 KB picture
PIC64 = base64.b64encode(PIC).decode()
PIC_LINES = CRLF.join(PIC64.encode()[i:i + 76] for i in range(0, len(PIC64), 76))
PDF = base64.b64encode(b"%PDF-1.4 pretend invoice " * 300).decode()
PIC_PART = part('image/png; name="logo.png"', PIC_LINES,
                b"Content-Transfer-Encoding: base64\r\n"
                b'Content-Disposition: attachment; filename="logo.png"\r\n')
TXT_PART = part('text/plain; charset="utf-8"', b64(TXT), b"Content-Transfer-Encoding: base64\r\n")
BIG = (TOP + "Subject: pic\r\n").encode() + multipart("mixed", [PIC_PART, TXT_PART])

INNER = b"From: inner@example.net\r\nSubject: fwd inner\r\n\r\ninner body text\r\n"

CASES = [
    ("plain ASCII mail",
     (TOP + "Subject: plain\r\n\r\nbody line\r\n").encode(),
     ["Subject: plain\nFrom: a@example.org\nTo: b@example.org\n\nbody line"], []),
    ("Outlook-style: B-words + base64 body, gb2312",
     ("From: %s <lisi@example.cn>\r\nTo: b@example.org\r\nSubject: %s\r\nMIME-Version: 1.0\r\n"
      'Content-Type: text/plain; charset="gb2312"\r\nContent-Transfer-Encoding: base64\r\n\r\n'
      "%s\r\n" % (ew(["李四"], "gb2312"), ew(["rustmail ", "测试"], "gb2312"),
                  b64("张工您好，请查收附件。\r\n\r\n此致".encode("gb2312")).decode())).encode(),
     ["Subject: rustmail 测试\nFrom: 李四 <lisi@example.cn>\nTo: b@example.org\n\n张工您好，请查收附件。\n\n此致"],
     ["=?gb2312?"]),
    ("Q-words (space between words dropped) + 8-bit UTF-8 body",
     ("From: =?UTF-8?Q?Zhang_San?= <zsan@example.org>\r\nReply-To: other@example.net\r\n"
      "To: b@example.org\r\n"
      "Subject: =?UTF-8?Q?rustmail=20=E6=B5=8B=E8=AF=95?= =?UTF-8?Q?_report?=\r\n\r\n"
      "8位正文，不需要编码。\r\n").encode(),
     ["Subject: rustmail 测试 report\nFrom: Zhang San <zsan@example.org>\n"
      "Reply-To: other@example.net\nTo: b@example.org\n\n8位正文，不需要编码。"],
     ["=?UTF-8?Q?"]),
    ("encoded word folded before its final ?= (Outlook)",
     ("Subject: %s\r\n %s\r\nFrom: x@y.z\r\n\r\nbody\r\n"
      % (ew(["张工"], "gb2312"), ew(["您好"], "gb2312"))).encode(),
     ["Subject: 张工您好\n"], []),
    ("quoted-printable body with a soft line break",
     (TOP + "Subject: qp\r\n" + 'Content-Type: text/plain; charset="utf-8"\r\n'
      "Content-Transfer-Encoding: quoted-printable\r\n\r\nCaf=C3=A9 =3D ok=\r\nnext\r\n").encode(),
     ["Café = oknext"], []),
    ("HTML only: visible text, no markup, script, style or entities",
     (TOP + "Subject: html\r\n" + 'Content-Type: text/html; charset="utf-8"\r\n'
      "Content-Transfer-Encoding: quoted-printable\r\n\r\n").encode()
     + b'<html><head><style>p{color:red}</style><script>alert(1)</script></head>'
       b'<body>\r\n<div>\r\n<p>Caf=C3=A9 &amp; &lt;b&gt;&#65292;hi<br>second&nbsp;line</p></body></html>',
     ["Café & <b>，hi\nsecond line"],
     ["<div", "<p>", "alert(1)", "color:red", "&nbsp;", "&amp;", "&#65292;", "<style", "<script"]),
    ("multipart/alternative: the plain part, not the HTML",
     (TOP + "Subject: alt\r\n").encode()
     + multipart("alternative", [part('text/plain; charset="utf-8"', b"plain version"),
                                 part('text/html; charset="utf-8"', b"<p>html only words</p>")]),
     ["plain version"], ["html only words"]),
    ("no plain part anywhere: the HTML is used",
     (TOP + "Subject: mix\r\n").encode()
     + multipart("mixed", [part("image/png", b64(bytes(200)), b"Content-ID: <img1@example>\r\n"),
                           part('text/html; charset="utf-8"', b"<div>only html text</div>")]),
     ["only html text"], ["[attachments"]),
    ("a 15 KB picture ahead of the text part",
     BIG,
     [TXT, "[attachments not shown: image/png logo.png (15 KB)]"], [PIC64[:40]]),
    ("nothing but a PDF attachment",
     (TOP + "Subject: pdf\r\n").encode()
     + multipart("mixed", [part('application/pdf; name="invoice.pdf"', PDF.encode(),
                                b"Content-Transfer-Encoding: base64\r\n"
                                b'Content-Disposition: attachment; filename="invoice.pdf"\r\n')]),
     ["[attachments not shown: application/pdf invoice.pdf"], [PDF[:40]]),
    ("forwarded message, with its own attachment",
     (TOP + "Subject: outer\r\n").encode()
     + multipart("mixed", [part("message/rfc822", INNER),
                           part("application/zip", b64(b"PK\x03\x04zip"),
                                b'Content-Disposition: attachment; filename="patch.zip"\r\n'
                                b"Content-Transfer-Encoding: base64\r\n")]),
     ["inner body text", "[attachments not shown: application/zip patch.zip"], []),
    ("8-bit UTF-8 labelled ISO-8859-1 is kept",
     (TOP + "Subject: mis\r\n" + 'Content-Type: text/plain; charset="iso-8859-1"\r\n\r\n'
      "标签是 latin1，其实是 UTF-8。").encode(),
     ["标签是 latin1，其实是 UTF-8。"], []),
    ("real Latin-1 is converted",
     (TOP + "Subject: l1\r\n" + 'Content-Type: text/plain; charset="iso-8859-1"\r\n\r\n').encode()
     + "Café Français".encode("iso-8859-1"),
     ["Café Français"], []),
    ("unknown charset: valid UTF-8 kept, the rest becomes ?",
     (TOP + "Subject: unk\r\n" + 'Content-Type: text/plain; charset="x-no-such-charset"\r\n\r\n').encode()
     + "可读的 UTF-8 ".encode() + "中文".encode("gb2312"),
     ["可读的 UTF-8 ????"], ["中文"]),
    ("NUL and control bytes in the body",
     (TOP + "Subject: nul\r\n\r\n").encode() + b"before\x00after\x01\x07b\r\n",
     ["beforeafterb"], ["\x00", "\x01", "\x07"]),
    ("invalid UTF-8 in a UTF-8 body",
     (TOP + "Subject: bad\r\n" + 'Content-Type: text/plain; charset="utf-8"\r\n\r\n').encode()
     + b"ok \xff\xfe end\r\n",
     ["ok ?? end"], []),
    ("header hygiene: signatures and transport headers out, 2 of 3 Received kept",
     b"DKIM-Signature: v=1; b=secret\r\nReturn-Path: <x@y>\r\nReceived: r1\r\nReceived: r2\r\n"
     b"Received: r3\r\nFrom: a@example.org\r\nSubject: hyg\r\nX-Mailer: MyMailer 1.0\r\n"
     b"Content-Type: text/plain\r\nContent-Transfer-Encoding: 8bit\r\n\r\nbody\r\n",
     ["Received: r1\n", "r2", "X-Mailer: MyMailer 1.0", "\n\nbody"],
     ["DKIM", "secret", "Return-Path", "Content-Transfer-Encoding", "r3"]),
    ("header block only (no blank line)",
     b"Subject: only\r\nFrom: x",
     ["Subject: only\nFrom: x\n\n"], []),
    ("no headers at all: the whole message is the body",
     b"\r\nbody only\r\n",
     ["\nbody only"], []),
    ("lone LF line ends",
     b"Subject: lf\nFrom: x@y.z\n\nline one\nline two\n",
     ["Subject: lf\nFrom: x@y.z\n\nline one\nline two"], []),
    ("no Subject header",
     b"From: x@y.z\r\n\r\nbody\r\n",
     ["From: x@y.z\n\nbody"], ["Subject"]),
    ("plain text: blank runs collapse, no trailing spaces",
     (TOP + "Subject: ws\r\n\r\nl1\r\n\r\n\r\n\r\nl2  \r\n   \r\nl3   x").encode(),
     ["\nl1\n\nl2\n\nl3   x"], []),
    ("a 10000-byte Subject is cut, the body still follows",
     (TOP + "Subject: " + "s" * 10000 + "\r\n\r\nbody\r\n").encode(),
     ["Subject: " + "s" * 500 + "\nFrom: a@example.org\nTo: b@example.org\n\nbody"], []),
    ("base64 without padding",
     (TOP + "Subject: b64\r\nContent-Transfer-Encoding: base64\r\n\r\n").encode()
     + b64("hello world").rstrip(b"="),
     ["hello world"], []),
    ("multipart without the closing boundary",
     (TOP + "Subject: unc\r\n" + 'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="u"\r\n\r\n'
      "--u\r\nContent-Type: text/plain\r\n\r\nstill here\r\n").encode(),
     ["still here"], []),
    ("malformed encoded words stay as written",
     b"Subject: =?utf-8?B?!!!?= =?x?Z?abc?= ok\r\n\r\nbody\r\n",
     ["Subject: =?utf-8?B?!!!?= =?x?Z?abc?= ok\n"], []),
    ("stray < in HTML is text; script content is not",
     (TOP + "Subject: s\r\nContent-Type: text/html\r\n\r\n").encode()
     + b"a <3 b <b>bold</b> <no-close <script>x</script>end",
     ["a <3 b bold <no-close end"], ["<b>", "<script>", "x<"]),
    ("entities: named, numeric, unknown, unterminated",
     (TOP + "Subject: e\r\nContent-Type: text/html\r\n\r\n").encode()
     + "&#20013;&#x6587; &copy; &unknown; &amp".encode(),
     ["中文 © &unknown; &amp"], []),
]

for charset, codec, sample in [
        ("big5", "big5", "繁體中文測試"),
        ("shift_jis", "shift_jis", "日本語テキスト"),
        ("iso-2022-jp", "iso-2022-jp", "日本語の本文"),
        ("euc-kr", "euc_kr", "한국어 텍스트"),
        ("windows-1252", "cp1252", "Smart “quotes” — € 10"),
        ("gb2312", "gbk", "喆"),                # a GBK character under a GB2312 label
        ("GB_2312-80", "gbk", "喆"),
        ("ks_c_5601-1987", "euc_kr", "한국어"),
        ("windows-31j", "cp932", "日本語"),
]:
    CASES.append(("charset %s" % charset,
                  (TOP + "Subject: cs\r\n" + 'Content-Type: text/plain; charset="%s"\r\n'
                   "Content-Transfer-Encoding: base64\r\n\r\n" % charset).encode()
                  + b64(sample.encode(codec)) + CRLF,
                  [sample], []))

print("A. mail shapes")
POOL = []
for name, msg, wants, bans in CASES:
    POOL.append(msg)
    out = text(msg)
    miss = [w for w in wants if w not in out]
    found = [b for b in bans if b in out]
    check("A: " + name, not miss and not found,
          "missing=%r found=%r text=%r" % (miss, found, out[:400]))
check("A: exactly two Received lines are kept",
      text(CASES[16][1]).count("Received:") == 2, text(CASES[16][1])[:200])

print("A. caps, size, depth")
for cap in (0, 1, 3, 10, 63, 64, 65, 100, 1000, 4095, 4096, 4097, 16384):
    r, (out,) = extract([BIG], cap)
    ok = r is not None and r.returncode == 0 and not r.stderr and len(out) <= cap
    if cap >= 64:
        try:
            out.decode("utf-8")
        except UnicodeDecodeError:
            ok = False
        ok = ok and b"\x00" not in out and out.startswith(b"Subject: pic")
    else:
        ok = ok and out == BIG[:cap]           # too small to structure: the raw prefix
    check("A: cap %d" % cap, ok, repr(out[:80]))

r, (out,) = extract([(TOP + "Subject: big\r\n\r\n").encode() + (b"x" * 99 + b"\r\n") * 11000])
check("A: a 1.1 MB body → at most 16384 bytes, subject first",
      len(out) <= 16384 and out.startswith(b"Subject: big"), len(out))

# the MIME parser stops walking 32 levels deep (C-6 hardening); the text of
# a realistic nesting must still be found, a deeper one must not crash
node = part('text/plain; charset="utf-8"', b"deep text")
deep = []
for i in range(60):
    node = part('multipart/mixed; boundary="d%d"' % i,
                b"--d%d\r\n" % i + node + b"--d%d--\r\n" % i)
    if i == 19:
        deep.append(node)
deep.append(node)
r, outs = extract(deep)
check("A: 20 nested multiparts: the innermost text is found",
      r.returncode == 0 and not r.stderr and b"deep text" in outs[0], outs[0][:120])
check("A: 60 nested multiparts: no sanitizer report, valid text",
      len(outs) == 2 and b"\x00" not in outs[1] and valid_utf8(outs[1]),
      outs[1][:120])
del outs

t0 = time.time()
many = (TOP + "Subject: many\r\n").encode() + multipart("mixed", [
    part("application/octet-stream", b64(b"data%d" % i),
         b'Content-Disposition: attachment; filename="f%d.bin"\r\n'
         b"Content-Transfer-Encoding: base64\r\n" % i) for i in range(5000)])
r, (out,) = extract([many])
out = out.decode("utf-8")
check("A: 5000 attachments: five named, the rest counted, in time",
      r.returncode == 0 and out.count(".bin") == 5 and "+4995 more" in out
      and len(out) <= 16384 and time.time() - t0 < 20,
      "%d bytes, %.1fs, %r" % (len(out), time.time() - t0, out[-200:]))

# ---------- A. the message as fields ----------
print("A. the message as fields")
r, outs = fields([c[1] for c in CASES])
bad = [(c[0], fields_broken(f)) for c, f in zip(CASES, outs) if fields_broken(f)]
check("A: fields: every mail shape gives four clean fields inside the budget",
      r is not None and r.returncode == 0 and not r.stderr and len(outs) == len(CASES) and not bad,
      "%s %r %r" % (r.stderr[-200:] if r else "no run", bad[:3], [x[:40] for x in (outs[0] if outs else [])]))


def one_fields(msg):
    return fields([msg])[1][0]


FIELD_CASES = [
    ("Outlook-style mail: the decoded words, each in its field", CASES[1][1],
     ["rustmail 测试", "李四 <lisi@example.cn>", "张工您好，请查收附件。\n\n此致", ""], ["=?"]),
    ("HTML only: the visible text is the body", CASES[5][1],
     ["html", "a@example.org", "Café & <b>，hi\nsecond line", ""], ["<div", "&nbsp;", "<script"]),
    ("multipart/alternative: the plain part", CASES[6][1],
     ["alt", "a@example.org", "plain version", ""], ["html only words"]),
    ("no plain part anywhere: the HTML", CASES[7][1],
     ["mix", "a@example.org", "only html text", ""], ["<div"]),
    ("a picture ahead of the text part", BIG,
     ["pic", "a@example.org", TXT, "[attachments not shown: image/png logo.png (15 KB)]"], [PIC64[:40]]),
    ("nothing but a PDF attachment", CASES[9][1],
     ["pdf", "a@example.org", "", "[attachments not shown: application/pdf invoice.pdf"], [PDF[:40]]),
    ("forwarded message, with its own attachment", CASES[10][1],
     ["outer", "a@example.org", "inner body text", "[attachments not shown: application/zip patch.zip"], []),
    ("a folded encoded word", CASES[3][1], ["张工您好", "x@y.z", "body", ""], ["=?"]),
    ("no Subject header", CASES[20][1], ["", "x@y.z", "body", ""], []),
    ("a header block and nothing else", CASES[17][1], ["only", "x", "", ""], []),
    ("no headers at all: the whole message is the body", b"\r\nbody only\r\n", ["", "", "body only", ""], []),
    ("a 10000-byte Subject is cut to its field", CASES[22][1], ["s" * 240, "a@example.org", "body", ""], []),
    ("NUL and control bytes in the body are dropped", CASES[14][1],
     ["nul", "a@example.org", "beforeafterb", ""], ["\x00"]),
    ("a binary message: the fields are still clean UTF-8", bytes(range(256)) * 20,
     [], ["\x00"]),
]
for name, msg, wants, bans in FIELD_CASES:
    f = one_fields(msg)
    miss = [w for w, x in zip(wants, f) if w.encode() not in x]
    found = [b for b, x in zip(bans, f) if b.encode() in x]
    check("A: fields: " + name, not miss and not found and fields_broken(f) is None,
          "missing=%r found=%r fields=%r" % (miss, found, [x[:80] for x in f]))

# the body loses the blank lines it starts with: what remains is the text and
# nothing else (bytes from before the move must not show up after its end)
lead = one_fields(b"Content-Type: text/plain\r\n\n\r\n\n\r\n\r\nx\r\n")
check("A: fields: blank lines at the start of the body are dropped, nothing stale is left after its end",
      lead == [b"", b"", b"x", b""], lead)


def plain_mail(body, subject):
    return ((TOP + "Subject: " + subject + "\r\n"
             'Content-Type: text/plain; charset="utf-8"\r\n\r\n').encode()
            + (body.encode() if isinstance(body, str) else body))


EW = "=?UTF-8?B?" + b64("很长的主题").decode() + "?="
long_cjk = one_fields(plain_mail("这是正文的中文内容，请审阅。" * 3000, EW))
check("A: fields: 126000 bytes of Chinese → about 860 characters, the budget kept",
      long_cjk[0] == "很长的主题".encode() and 800 <= len(long_cjk[2].decode()) <= 875
      and fields_broken(long_cjk) is None,
      [len(long_cjk[2].decode())] + [x[:30] for x in long_cjk])
long_ascii = one_fields(plain_mail("word " * 8000, "long"))
n = len(long_ascii[2])
check("A: fields: 40000 bytes of English → about 3090 bytes, the budget kept",
      2950 <= n <= 3150 and fields_broken(long_ascii) is None, n)
esc = one_fields(plain_mail('a"\n' * 5000, "esc"))
check("A: fields: quote- and line-break-heavy text counts its JSON escapes: a fragment and a break a token each",
      fields_broken(esc) is None and 800 < len(esc[2]) <= 870 and len(esc[2]) < n, len(esc[2]))
many_f = one_fields(many)
check("A: fields: a full attachment line and the body still fit the budget",
      fields_broken(many_f) is None and b"+4995 more" in many_f[3]
      and len(many_f[2]) < len(long_ascii[2]), [len(x) for x in many_f])
# what costs the server far more than prose: digits and the separators
# between them (about a token each), and long runs mixing letters and digits
# (URLs, order numbers), are charged for it, so a bill of numbers or a page
# of links is not cut by the server
NUMBERS = "13800138000 6222021234567890123 2026-12-10 12:34:56 88.88% "
numbers = one_fields(plain_mail(NUMBERS * 300, "digits"))
check("A: fields: digits and what separates them count as whole tokens: a bill of numbers keeps to the budget",
      fields_broken(numbers) is None and 700 <= len(numbers[2]) <= 1100, len(numbers[2]))
BILL = "交易日期 2026-12-01 12:34:56 卡号 6222021234567890123 金额 88.88% 13800138000\n"
bill = one_fields(plain_mail(BILL * 300, "bill"))
check("A: fields: a bill in Chinese with dates, times and card numbers keeps to the budget",
      fields_broken(bill) is None and 780 <= len(bill[2].decode()) <= 1000, len(bill[2].decode()))
LINK = "https://click.example-track.net/t/u?a=1&b=2 "
links = one_fields(plain_mail(LINK * 150, "links"))
check("A: fields: a long link counts for the many tokens it costs the server, and no more",
      fields_broken(links) is None and 1600 <= len(links[2]) <= 1800, len(links[2]))
KEYRUN = "a1B2c3D4e5F6g7H8i9J0 "
keyrun = one_fields(plain_mail(KEYRUN * 300, "key"))
check("A: fields: a run of letters and digits that is no link counts a token a character",
      fields_broken(keyrun) is None and 780 <= len(keyrun[2]) <= 950, len(keyrun[2]))
short_id = one_fields(plain_mail(("ref ABCDEF-xy " * 400), "short"))
check("A: fields: short pieces without digits are a token each at the least, the rest plain text",
      fields_broken(short_id) is None and 2550 <= len(short_id[2]) <= 2750, len(short_id[2]))

# what a forwarded header line, a page of links or a line of signs costs the
# server more than prose — measured on its tokenizer, and what threw the
# first estimate off on real mail: an address 0.37-0.56 a token a character,
# a line break one token and two before another, the second of two spaces
# one, a fragment between two spaces one however short, "e.g." three
PINNED = [
    ("an address", "yrj@dentalwell.com.cn", 21 * 0.45 + 2),
    ("an address with a number in it", "wu@126.com", 3 + 7 * 0.45 + 2),
    ("a link without digits", "https://www.ccdental.com/patient/about-us", 41 * 0.45 + 2),
    ("a link with numbers in it", "https://click.example-track.net/t/u?a=1&b=2", 2 + 41 * 0.45 + 2),
    ("a long run of letters and digits", "a1B2c3D4e5F6g7H8i9J0", 20),
    ("one break", "\n", 1), ("two breaks", "\n\n", 3), ("three breaks", "\n\n\n", 5),
    ("five breaks", "\n\n\n\n\n", 9), ("a carriage return", "\r", 1),
    ("one space between words", "kth kth", 2.28),
    ("two spaces between words", "kth  kth", 3.28), ("a tab, then a tab", "kth\t\tkth", 5.0),
    ("a space at the end of a line", "kth \nkth", 4.0),
    ("a word", "kth", 1.0), ("three words", "kth kth kth", 3.56),
    ("a sign after a word", "kth,", 2), ("a sign between spaces", "kth > kth", 3.56),
    ("a long line of signs", "-----", 1.4), ("three signs apart", "> > >", 3.56),
    ("dots between letters", "e.g. i.e. etc.", 10.56),
    ("an entity left in the text", "kth &nbsp; kth", 5.56),
    ("a date and a time", "2026-11-26 17:56", 16),
    ("Chinese, and a Latin word in it", "中文Excel表格", 5.4),
]
for name, s, want in PINNED:
    got = est_tokens(s)
    check("A: estimate: " + name, abs(got - want) < 0.011, "%r: %.2f, expected %.2f" % (s, got, want))


def norm(x):
    """the whitespace plain_to_text leaves behind: tabs as spaces, no spaces
    before a line end, one blank line at most"""
    x = x.replace("\t", " ")
    x = re.sub(r" +(?=\n|$)", "", x)
    return re.sub(r"\n{3,}", "\n\n", x)


def cut_matches(body, subject="cut"):
    """of the body rustmail keeps: it is within the budget, rustmail and the mirror
    make the same of it, it is the start of the body, and it uses the budget
    up to less than one piece of it (plain_to_text may have changed the
    body's whitespace on the way, so where exactly the cut falls is the
    mirror's business above, text by text)"""
    f = one_fields(plain_mail(body, subject))
    sub, frm, kept, att = (x.decode() for x in f)
    budget = 900 - 25 - est_tokens(sub) - est_tokens(frm) - est_tokens(att)
    if fields_broken(f) is not None:
        return "%s (%r)" % (fields_broken(f), [x[:30] for x in f])
    a = agrees([x for x in (sub, frm, kept, att) if x], budget)
    if a:
        return a
    if not norm(body).startswith(norm(kept)):
        return "not the start of the body: %r" % kept[-40:]
    if est_tokens(kept) < budget - 6.0:       # the start of an address jumps by two tokens and more
        return "keeps only %.1f of %.1f tokens" % (est_tokens(kept), budget)
    return ""


CUTS = [
    ("Chinese", "这是正文的中文内容，请审阅。" * 3000),
    ("English", "word " * 8000),
    ("quotes and breaks", 'a"\n' * 5000),
    ("a bill of numbers", NUMBERS * 300),
    ("a bill in Chinese", BILL * 300),
    ("tracking links", LINK * 150),
    ("keys", KEYRUN * 300),
    ("short pieces", "ref ABCDEF-xy " * 400),
    ("a forwarded header line, address after address",
     "发件人: yrj@dentalwell.com.cn <mailto:yrj@dentalwell.com.cn> \n"
     "收件人: Ann Zhu <ann.zhu@ccdental.com <mailto:ann.zhu@ccdental.com> >; haochiyuan@sina.com\n" * 200),
    ("links without digits", "https://www.ccdental.com/patient/about-us\nhttps://mail.example-track.net/x\n" * 300),
    ("blank line after line", "第一行内容。\n\n第二行内容。\n\n\n第三行。\n" * 300),
    ("runs of spaces", "a  b   c    d\t\te \n" * 600),
    ("signs and short pieces", "e.g. i.e. etc. OK > > > &nbsp; :-) \n" * 300),
    ("a number with its unit", "128GB 256核 3条 88.88% ￥1,234.56 " * 300),
]
for name, body in CUTS:
    why = cut_matches(body)
    check("A: fields: %s: what is kept is within the budget, and costs what rustmail says" % name, why == "", why or "ok")

# rustmail's own arithmetic against the mirror, text by text and budget by
# budget: what a text costs, and where the cut falls — inside a word, an
# address, a link, right before or after a sign, at every size of budget
SMALL = ["word word", "e.g.", "a@b.c", "www.a.b", "www", "www.", "WWW.EXAMPLE.ORG", "https://",
         "https:/", "ab://", "://x", "mailto:x@y.z", "a1b2c3d4e5f", "a1B2c3D4e5F6g7H8i9J0 a1B2",
         "中文字", "a\n\nb", "x  y", "\t\t", "中文 OK 中文\n\n", "a" * 50, "0" * 30, "-" * 40,
         ">$1,234", "2026.", "(021) 1234", "ü", "😀", "a😀b", "€", "——", "★※→", "kth, kth. kth!",
         'say "hi" \\ bye', "3.5%", "No.7", "U.S. a.m.", "x-y-z", "__init__ (c) 2026",
         "Dear sir,\r\n\r\nThanks.\r\n", "2026-11-26 17:56:32 ", "yrj@dentalwell.com.cn ",
         "<mailto:yrj@dentalwell.com.cn>", "Order 4821 of 2026-12-10: 3 items.", "x" * 3215, "5" * 400]
EST_TEXTS = SMALL + [b.encode("utf-8")[:700].decode("utf-8", "ignore") for _, b in CUTS]
for budget in (0, 1, 3, 99, 100, 101, 333, 1234.5, 866.15):
    why = agrees(EST_TEXTS, budget)
    check("A: estimate: rustmail and the mirror agree on %d texts at a budget of %s tokens" % (len(EST_TEXTS), budget),
          why == "", why or "ok")

# ---------- B. any input ----------
NAMES = [b"Subject: plain value", b"From: x@y.z", b"Received: from somewhere",
         b"Subject: =?utf-8?B?" + b64("测试") + b"?=", b"Subject: =?x?Z?abc?=",
         b"Subject: =?utf-8?B?!!!?=", b":no name", b"no colon", b" leading continuation",
         b"\tcontinuation\tvalue", b"X-Long: " + b"v" * 300, b"X-Null: a\x00b",
         b"Subject: =?gb2312?B?" + b64("测试".encode("gb2312")) + b"?=", b"",
         b"Subject: =?utf-8?Q?rustmail=20=E6=B5=8B=E8=AF=95?=", b"Subject: =?utf-8?B?/w==?=",
         b"DKIM-Signature: v=1; b=" + b64(bytes(300)), b"Content-Type: text/plain"]
CHARSETS = ["utf-8", "UTF-8", "gb2312", "gbk", "gb18030", "big5", "shift_jis", "iso-2022-jp",
            "euc-kr", "windows-1252", "iso-8859-1", "us-ascii", "", "x-no-such", "utf-8*en",
            '"utf-8"', "GB_2312-80", "utf-16", "utf-7", "=?.?="]
ENCODINGS = ["base64", "quoted-printable", "7BIT", "8bit", "binary", "x-uuencode", "", "BASE64"]
TEXTS = ["hello world", "张工您好，请查收附件。", "Café Français", "日本語テキスト", "한국어 텍스트",
         "<b>bold</b> &amp; more <script>x</script>", "a" * 3000, "", "=?utf-8?B?/w==?=",
         "<!-- c --><P>x &nbsp;y</P>", "a\r\n\r\n\r\n \r\nb"]


def rand_headers(rng):
    out = b""
    for _ in range(rng.randint(0, 8)):
        out += rng.choice(NAMES) + rng.choice([b"\r\n", b"\n"])
    return out + rng.choice([b"\r\n", b"\n", b"", b"\r\n\r\n"])


def rand_part(rng, depth):
    kind = rng.choice(["text", "text", "text", "html", "image", "pdf", "calendar", "rfc822",
                       "multipart", "multipart", "junk"])
    if kind == "multipart":
        bnd = rng.choice(["b", "xyz", "=?.?=", "--", "a" * 200, "", "  ", "--b"])
        n = rng.randint(0, 3) if depth < 6 else 0
        body = b"".join(b"--" + bnd.encode() + rng.choice([b"\r\n", b"\n"]) + rand_part(rng, depth + 1)
                        for _ in range(n))
        if rng.random() < 0.7:
            body += b"--" + bnd.encode() + b"--\r\n"
        return (b'Content-Type: multipart/mixed; boundary="' + bnd.encode() + b'"\r\n'
                + rng.choice([b"\r\n", b"\n"]) + body)
    if kind == "rfc822":
        return b"Content-Type: message/rfc822\r\n\r\n" + rand_mail(rng, depth + 1)
    raw = rng.choice(TEXTS)
    try:
        data = raw.encode(rng.choice(["utf-8", "gb2312", "gbk", "big5", "cp1252", "latin-1",
                                      "shift_jis", "euc-kr", "iso-2022-jp"]))
    except UnicodeEncodeError:
        data = raw.encode("utf-8")
    enc = rng.choice(ENCODINGS)
    if enc == "base64":
        body = b64(data) if rng.random() < 0.8 else data          # wrongly labelled, why not
        if rng.random() < 0.3:
            body = body.replace(b"=", b"")
    elif enc == "quoted-printable":
        body = quopri.encodestring(data) if rng.random() < 0.8 else data
    else:
        body = data
    if rng.random() < 0.3:
        body += bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 40)))
    tpl = rng.choice(['text/plain; charset="%s"', 'text/plain; charset=%s', "text/plain",
                      "text/html", "image/png", "application/pdf", "text/calendar", "garbage",
                      "", 'text/html; charset="%s"'])
    ctype = tpl % rng.choice(CHARSETS) if "%s" in tpl else tpl
    head = b"Content-Type: " + ctype.encode() + b"\r\n"
    if rng.random() < 0.8:
        head += b"Content-Transfer-Encoding: " + enc.encode() + b"\r\n"
    if rng.random() < 0.3:
        head += rng.choice([b'Content-Disposition: attachment; filename="f.bin"\r\n',
                            b'Content-Disposition: attachment; filename="?\r\n',
                            b"Content-Disposition: attachment; filename=\"" + b64("文件名".encode("gb2312")) + b"\"\r\n",
                            b"Content-ID: <cid@example>\r\n"])
    return head + rng.choice([b"\r\n", b"\n"]) + body


def rand_mail(rng, depth=0):
    return rand_headers(rng) + rand_part(rng, depth)


def mutate(rng, m):
    """a valid mail with random damage: flipped, deleted, inserted, duplicated bytes"""
    m = bytearray(m)
    for _ in range(rng.randint(1, 30)):
        if not m:
            break
        i, k = rng.randrange(len(m)), rng.random()
        if k < 0.4:
            m[i] = rng.getrandbits(8)
        elif k < 0.6:
            del m[i:i + rng.randint(1, 200)]
        elif k < 0.8:
            m[i:i] = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 50)))
        else:
            j = min(len(m), i + rng.randint(1, 400))
            m[i:i] = m[i:j]
    return bytes(m)


def broken(cap, out):
    if len(out) > cap:
        return "longer than cap"
    if cap < 64:
        return None                          # raw prefix: nothing is promised
    if b"\x00" in out:
        return "contains NUL"
    if not valid_utf8(out):
        return "not UTF-8"
    return None


BATCHES = int(sys.argv[2]) if len(sys.argv) > 2 else 20
print("B. random and damaged input (%d messages)" % (BATCHES * 40))
CAPS = [64, 65, 100, 333, 1000, 4096, 4097, 8192, 16384]
for batch in range(BATCHES):
    cap = CAPS[batch % len(CAPS)]
    msgs = []
    for j in range(40):
        rng = random.Random(1000 * batch + j)
        msgs.append(mutate(rng, rng.choice(POOL)) if j % 2 else rand_mail(rng))
    r, outs = extract(msgs, cap)
    rf, fouts = fields(msgs)
    why = []
    if r is None:
        why.append("harness timed out")
    else:
        if r.returncode != 0 or r.stderr:
            why.append("exit %d, stderr %r" % (r.returncode, r.stderr[-200:]))
        if len(outs) != len(msgs):
            why.append("%d of %d results" % (len(outs), len(msgs)))
        for m, out in zip(msgs, outs):
            b = broken(cap, out)
            if b:
                why.append(b)
                break
    if rf is None:
        why.append("fields harness timed out")
    else:
        if rf.returncode != 0 or rf.stderr:
            why.append("fields: exit %d, stderr %r" % (rf.returncode, rf.stderr[-200:]))
        if len(fouts) != len(msgs):
            why.append("fields: %d of %d results" % (len(fouts), len(msgs)))
        for f in fouts:
            b = fields_broken(f)
            if b:
                why.append("fields: " + b)
                break
        # and what rustmail makes of the fields it kept is what the mirror makes of them
        texts = [x.decode("utf-8") for f in fouts for x in f if x]
        if texts:
            a = agrees(texts, 866.15)
            if a:
                why.append("estimate: " + a)
    if why:                                   # pin the message down, keep it
        for k, m in enumerate(msgs):
            r1, o1 = extract([m], cap)
            rf1, f1 = fields([m])
            if (r1 is None or r1.returncode != 0 or r1.stderr or (o1 and broken(cap, o1[0]))
                    or rf1 is None or rf1.returncode != 0 or rf1.stderr
                    or (f1 and fields_broken(f1[0]))):
                with open(os.path.join(W, "FAIL-b%d-m%d.eml" % (batch, k)), "wb") as f:
                    f.write(m)
                why.append("message %d saved as FAIL-b%d-m%d.eml" % (k, batch, k))
                break
    check("B: batch %02d: 20 random + 20 damaged mails, cap %d, as text and as fields" % (batch, cap),
          not why, "; ".join(why))

if not failed:
    shutil.rmtree(W)
else:
    print("kept " + W)
print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
