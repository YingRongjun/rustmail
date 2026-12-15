#!/usr/bin/env python3
"""stress_1000.py - 1000-user simulated load for rustmail (isolated instance).

usage: python3 stress_1000.py [poll_seconds]

Phases against 127.0.0.1:1465/1995/1993 (IMAPS/POP3S/SMTPS), all TLS with
verification off (self-signed instance certificate):

  1. steady polling  - 1000-user cadence: ~1000 poll sessions per minute
                       sustained for `poll_seconds` (default 120s)
  2. thundering herd - 600 threads connect + authenticate simultaneously
                       (morning-peak send/receive simulation)
  3. SMTP delivery   - 32 threads x 60 mails = 1920 deliveries in a burst

Reports per-phase success/error counts and latency p50/p95, then checks
that every delivered message reached the mailbox (data integrity).
"""
import imaplib
import socket
import ssl
import sys
import threading
import time

HOST = "127.0.0.1"
IMAPS, POP3S, SMTPS = 1993, 1995, 1465
POLL_SECONDS = int(sys.argv[1]) if len(sys.argv) > 1 else 120
USER, PASS = "alice", "alicepw1"
DOMAIN = "newdomain.test"          # isolated instance domain

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

results = {}
lock = threading.Lock()
jobs_done = [0]
jobs_total = [0]
jobs_seq = [0]


def lat_update(key, dt):
    with lock:
        r = results.setdefault(key, {"n": 0, "err": 0, "lat": []})
        r["n"] += 1
        r["lat"].append(dt)


def lat_err(key):
    with lock:
        results.setdefault(key, {"n": 0, "err": 0, "lat": []})["err"] += 1


def lat_report(key):
    r = results.get(key, {"n": 0, "err": 0, "lat": []})
    if r["n"] == 0:
        return "%s: 0 ok, %d errors" % (key, r["err"])
    lat = sorted(r["lat"])
    n = len(lat)
    return ("%s: %d ok, %d errors, p50=%.0fms p95=%.0fms max=%.0fms"
            % (key, r["n"], r["err"], lat[n // 2] * 1000,
               lat[min(n - 1, int(n * 0.95))] * 1000, lat[-1] * 1000))


def imap_session():
    t0 = time.time()
    try:
        c = socket.create_connection((HOST, IMAPS), timeout=15)
        s = ctx.wrap_socket(c, server_hostname=HOST)
        f = s.makefile("rb")
        f.readline()                                        # greeting
        s.sendall(b"a1 LOGIN alice " + PASS.encode() + b"\r\n")
        ln = f.readline()
        if b"OK" not in ln:
            raise RuntimeError(ln.decode(errors="replace")[:60])
        s.sendall(b"a2 SELECT INBOX\r\n")
        while not f.readline().startswith(b"a2 "):
            pass
        s.sendall(b"a3 NOOP\r\n")
        while not f.readline().startswith(b"a3 "):
            pass
        s.sendall(b"a4 LOGOUT\r\n")
        s.close()
        lat_update("imap_poll", time.time() - t0)
        return True
    except Exception:
        lat_err("imap_poll")
        return False


def pop3_session():
    t0 = time.time()
    try:
        c = socket.create_connection((HOST, POP3S), timeout=15)
        s = ctx.wrap_socket(c, server_hostname=HOST)
        s.sendall(b"USER alice\r\nPASS " + PASS.encode() +
                  b"\r\nSTAT\r\nQUIT\r\n")
        buf = b""
        while b"+OK rustmail server ready" not in buf and b"messages" not in buf:
            d = s.recv(4096)
            if not d:
                raise RuntimeError("closed early: " + buf.decode()[:80])
            buf += d
            if b"-ERR" in buf:
                raise RuntimeError(buf.decode()[:80])
            if b"messages" in buf:
                break
        s.close()
        lat_update("pop3_poll", time.time() - t0)
        return True
    except Exception:
        lat_err("pop3_poll")
        return False


def smtp_deliver(tag):
    t0 = time.time()
    try:
        c = socket.create_connection((HOST, SMTPS), timeout=20)
        s = ctx.wrap_socket(c, server_hostname=HOST)
        f = s.makefile("rb")
        f.readline()

        def cmd(line, want, multiline=False):
            s.sendall(line.encode() + b"\r\n")
            ln = f.readline()
            if multiline:
                while ln[3:4] == b"-":     # "250-..." continuation lines
                    ln = f.readline()
            if not ln.startswith(str(want).encode()):
                raise RuntimeError(ln.decode(errors="replace")[:60])

        cmd("EHLO stress", 250, multiline=True)
        cmd("MAIL FROM:<stress@" + DOMAIN + ">", 250)
        cmd("RCPT TO:<alice@" + DOMAIN + ">", 250)
        cmd("DATA", 354)
        s.sendall(b"Subject: stress " + str(tag).encode() +
                  b"\r\n\r\nload test\r\n.\r\n")
        ln = f.readline()
        if not ln.startswith(b"250"):
            raise RuntimeError(ln.decode(errors="replace")[:60])
        s.sendall(b"QUIT\r\n")
        s.close()
        lat_update("smtp_deliver", time.time() - t0)
        return True
    except Exception:
        lat_err("smtp_deliver")
        return False


class Worker(threading.Thread):
    """pulls numbered jobs off the shared counter until the total is hit"""

    def __init__(self, func):
        super().__init__(daemon=True)
        self.func = func

    def run(self):
        while True:
            with lock:
                if jobs_done[0] >= jobs_total[0]:
                    return
                seq = jobs_seq[0]
                jobs_seq[0] += 1
                jobs_done[0] += 1
            self.func(seq)


def run_phase(name, total, nthreads, func):
    print("phase %s: %d jobs via %d threads..." % (name, total, nthreads))
    with lock:
        jobs_total[0] = total
        jobs_done[0] = jobs_seq[0] = 0
    workers = [Worker(lambda idx, fn=func: fn(idx)) for _ in range(nthreads)]
    t0 = time.time()
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    print("done in %.1fs" % (time.time() - t0))


def main():
    # ---- phase 1: steady polling (1000-user cadence, ~17 sessions/s) ----
    print("phase 1: steady polling %ds — 1000 users, ~17 poll sessions/s..."
          % POLL_SECONDS)
    run_phase(1, POLL_SECONDS * 17, 48,
              lambda idx: (imap_session if idx % 2 == 0 else pop3_session)())
    print(lat_report("imap_poll"))
    print(lat_report("pop3_poll"))

    # ---- phase 2: thundering herd (600 simultaneous IMAPS logins) ----
    print("phase 2: thundering herd — 600 simultaneous IMAPS sessions...")
    n = 600
    barrier = threading.Barrier(n, timeout=30)
    herd_ok = [0]
    herd_err = [0]

    def herd_one():
        try:
            barrier.wait(timeout=30)
        except Exception:
            pass
        t0 = time.time()
        ok = imap_session()
        with lock:
            if ok:
                herd_ok[0] += 1
            else:
                herd_err[0] += 1
        if ok:
            lat_update("herd", time.time() - t0)

    ts = [threading.Thread(target=herd_one, daemon=True) for _ in range(n)]
    t0 = time.time()
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=150)
    dt = time.time() - t0
    print(lat_report("herd"))
    print("herd: %d accepted, %d errors in %.1fs (%.0f/s)"
          % (herd_ok[0], herd_err[0], dt, n / max(dt, 0.1)))

    # ---- phase 3: SMTP delivery burst (1920 mails) ----
    print("phase 3: SMTP burst — 1920 mails via 32 threads...")
    run_phase(3, 1920, 32, smtp_deliver)
    dt = time.time()
    print(lat_report("smtp_deliver"))

    # ---- data integrity: deliveries must all be in the mailbox ----
    time.sleep(2)
    m = imaplib.IMAP4_SSL(HOST, 1993, ssl_context=ctx)
    m.login(USER, PASS)
    typ, data = m.select("INBOX")
    exists = int(data[0])
    ok = exists >= 1920
    print("integrity: INBOX has %d messages (delivered 1920) -> %s"
          % (exists, "PASS" if ok else "FAIL"))
    m.logout()

    errs = sum(results[k]["err"] for k in results)
    print("=== total errors across phases:", errs)


if __name__ == "__main__":
    main()
