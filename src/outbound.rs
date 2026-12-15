/* outbound.rs - direct-to-MX outbound delivery (port of outbound.c).
 *
 * External recipients accepted from authenticated submission sessions are
 * written to a file queue (data_dir/outqueue/<id>.eml). A periodic runner
 * in rustmaild hands due queue items to worker threads; each makes one
 * delivery attempt: resolve the recipient domain's MX records (RFC 5321
 * implicit-MX fallback), connect on port 25, opportunistic STARTTLS
 * (self-signed certificates accepted, matching MTA practice), and relay
 * the message. 5xx rejections are permanent (a bounce is generated for
 * the local sender); timeouts, 4xx and unreachable hosts are temporary
 * (exponential backoff retry, give up after 48h with a bounce).
 *
 * Queue file layout (the message follows the blank line):
 *   X-Cmail-Queue: 1
 *   EnvelopeFrom: <addr>
 *   EnvelopeTo: <addr>
 *   Created: <unix ts>
 *   Attempts: <n>
 *   NextRetry: <unix ts>
 *   LastErr: <one-line reason>
 */
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use crate::config::Config;
use crate::dkim;
use crate::dns::{self, MxResult};
use crate::log;
use crate::maildir;
use crate::tls::{self, TlsStream};
use crate::util;

const OUTQ_LIFETIME: i64 = 48 * 3600;
const OUTQ_MAX_DELAY: i64 = 7200;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

static G_SEQ: AtomicI64 = AtomicI64::new(0);

fn qdir_of(cfg: &Config) -> String {
    format!("{}/outqueue", cfg.data_dir)
}

struct QFile {
    from: String,
    to: String,
    created: i64,
    attempts: i64,
    nextretry: i64,
    lasterr: String,
    msg: Vec<u8>,
}

/* read a queue file into its meta fields and message; None on garbage */
fn qfile_read(path: &str) -> Option<QFile> {
    let raw = fs::read(path).ok()?;
    let blank = find_crlfcrlf(&raw)?;
    if !raw.starts_with(b"X-Cmail-Queue:") {
        return None;
    }
    let mlen = blank + 4;
    let mut q = QFile {
        from: String::new(),
        to: String::new(),
        created: 0,
        attempts: 0,
        nextretry: 0,
        lasterr: "-".into(),
        msg: raw[mlen..].to_vec(),
    };
    for ln in raw[..mlen].split(|&c| c == b'\n') {
        let mut ln = ln;
        if ln.last() == Some(&b'\r') {
            ln = &ln[..ln.len() - 1];
        }
        if ln.is_empty() {
            continue;
        }
        let colon = match ln.iter().position(|&c| c == b':') {
            Some(c) => c,
            None => continue,
        };
        let key = &ln[..colon];
        let mut v = &ln[colon + 1..];
        while v.first() == Some(&b' ') {
            v = &v[1..];
        }
        let v = String::from_utf8_lossy(v).into_owned();
        if key.eq_ignore_ascii_case(b"EnvelopeFrom".as_ref()) {
            q.from = v;
        } else if key.eq_ignore_ascii_case(b"EnvelopeTo".as_ref()) {
            q.to = v;
        } else if key.eq_ignore_ascii_case(b"Created".as_ref()) {
            q.created = v.trim().parse().unwrap_or(0);
        } else if key.eq_ignore_ascii_case(b"Attempts".as_ref()) {
            q.attempts = v.trim().parse().unwrap_or(0);
        } else if key.eq_ignore_ascii_case(b"NextRetry".as_ref()) {
            q.nextretry = v.trim().parse().unwrap_or(0);
        } else if key.eq_ignore_ascii_case(b"LastErr".as_ref()) {
            q.lasterr = v;
        }
    }
    Some(q)
}

fn find_crlfcrlf(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n")
}

/* update the Attempts / NextRetry / LastErr lines in place */
fn qfile_update(path: &str, attempts: i64, nextretry: i64, lasterr: &str) -> io::Result<()> {
    let raw = fs::read(path)?;
    let blank = find_crlfcrlf(&raw).ok_or(io::Error::other("no blank line"))?;
    let mlen = blank + 4;
    let mut nb: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < mlen {
        let e = match raw[i..mlen].iter().position(|&c| c == b'\n') {
            Some(p) => i + p + 1,
            None => mlen,
        };
        let ln = &raw[i..e];
        let stripped = ln;
        if stripped.starts_with(b"Attempts:") {
            nb.extend_from_slice(format!("Attempts: {}\r\n", attempts).as_bytes());
        } else if stripped.starts_with(b"NextRetry:") {
            nb.extend_from_slice(format!("NextRetry: {}\r\n", nextretry).as_bytes());
        } else if stripped.starts_with(b"LastErr:") {
            let err80: String = lasterr.chars().take(280).collect();
            nb.extend_from_slice(format!("LastErr: {}\r\n", err80).as_bytes());
        } else {
            nb.extend_from_slice(ln);
        }
        if e >= mlen {
            break;
        }
        i = e;
        let _ = stripped;
    }
    nb.extend_from_slice(&raw[mlen..]);
    util::file_write_atomic(path, &nb, 0o644)
}

/* ------------------------------------------------------------------ */
/* bounce (DSN) generation                                             */
/* ------------------------------------------------------------------ */

fn bounce(cfg: &Config, from: &str, to: &str, err: &str, qid: &str) {
    /* bounces go to the (local) envelope sender */
    let local_part = from.split('@').next().unwrap_or(from);
    let local = local_part.to_lowercase();
    let md = match maildir::folder_path(cfg, &local, "") {
        Some(md) => md,
        None => return,
    };
    let date = util::rfc5322_date(util::now());
    let b = format!(
        "Received: by {} (cmail outbound)\r\n\
         Return-Path: <>\r\n\
         Delivered-To: {}\r\n\
         From: Mail Delivery System <mailer-daemon@{}>\r\n\
         To: <{}>\r\n\
         Subject: Undelivered Mail Returned to Sender\r\n\
         Date: {}\r\n\
         Auto-Submitted: auto-replied\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         This message was created automatically by cmail.\r\n\
         \r\n\
         Delivery to the following recipient failed permanently:\r\n\
         \r\n\
           <{}>\r\n\
         \r\n\
         Reason: {}\r\n\
         Queue ID: {}\r\n\
         \r\n\
         The original message is not attached. Contact the server\r\n\
         administrator if you need help.\r\n",
        cfg.hostname.chars().take(250).collect::<String>(),
        local.chars().take(128).collect::<String>(),
        cfg.domain.chars().take(250).collect::<String>(),
        local.chars().take(128).collect::<String>(),
        date.chars().take(120).collect::<String>(),
        to.chars().take(250).collect::<String>(),
        err.chars().take(280).collect::<String>(),
        qid.chars().take(80).collect::<String>(),
    );
    /* bounce delivery is exempt from the per-user quota */
    let _ = maildir::deliver(&md, b.as_bytes(), 0, 0, &cfg.hostname, 0);
}

/* ------------------------------------------------------------------ */
/* enqueue                                                             */
/* ------------------------------------------------------------------ */

/* store an outgoing message (DKIM-signed when a key is configured);
 * returns the queue identifier */
pub fn enqueue(cfg: &Config, from: &str, to: &str, data: &[u8], _hint: &str) -> Option<String> {
    let dir = qdir_of(cfg);
    util::mkdir_p(&dir).ok()?;

    let now = util::now();
    let seq = G_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let qid = format!("{}.{}.{}", now, std::process::id(), seq);

    /* DKIM-sign once at enqueue time (skipped when no key is configured) */
    let signed = dkim::sign(cfg, data);
    let body: &[u8] = signed.as_deref().unwrap_or(data);

    let mut f: Vec<u8> = Vec::new();
    f.extend_from_slice(
        format!(
            "X-Cmail-Queue: 1\r\nEnvelopeFrom: {}\r\nEnvelopeTo: {}\r\nCreated: {}\r\nAttempts: 0\r\nNextRetry: {}\r\nLastErr: -\r\n\r\n",
            from.chars().take(500).collect::<String>(),
            to.chars().take(500).collect::<String>(),
            now,
            now,
        )
        .as_bytes(),
    );
    f.extend_from_slice(body);

    let path = format!("{}/{}.eml", dir, qid);
    util::file_write_atomic(&path, &f, 0o644).ok()?;
    Some(qid)
}

/* fill paths with due queue items; returns them */
pub fn scan_due(cfg: &Config, maxp: usize) -> Vec<String> {
    let dir = qdir_of(cfg);
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(_) => return Vec::new(),
    };
    let now = util::now();
    let mut out = Vec::new();
    for e in rd.flatten() {
        if out.len() >= maxp {
            break;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        if name.len() < 5 || !name.ends_with(".eml") {
            continue;
        }
        let path = e.path().display().to_string();
        if let Some(q) = qfile_read(&path) {
            if q.nextretry <= now {
                out.push(path);
            }
        }
    }
    out
}

/* ------------------------------------------------------------------ */
/* SMTP client                                                         */
/* ------------------------------------------------------------------ */

struct Cli {
    stream: Option<TcpStream>,
    tls: Option<TlsStream>,
    rbuf: Vec<u8>,
    rpos: usize,
    eof: bool,
}

impl Cli {
    fn new(stream: TcpStream) -> Cli {
        let _ = stream.set_read_timeout(Some(CONNECT_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CONNECT_TIMEOUT));
        Cli {
            stream: Some(stream),
            tls: None,
            rbuf: Vec::new(),
            rpos: 0,
            eof: false,
        }
    }

    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some(t) = self.tls.as_mut() {
            let mut off = 0;
            while off < data.len() {
                let n = t.write(&data[off..])?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero"));
                }
                off += n;
            }
            t.flush()
        } else {
            let s = self.stream.as_mut().ok_or(io::Error::other("moved"))?;
            s.write_all(data)
        }
    }

    fn fill(&mut self) -> bool {
        if self.rpos < self.rbuf.len() {
            return true;
        }
        if self.eof {
            return false;
        }
        let mut tmp = vec![0u8; 8192];
        let n = if let Some(t) = self.tls.as_mut() {
            match t.read(&mut tmp) {
                Ok(n) => n,
                Err(_) => {
                    self.eof = true;
                    return false;
                }
            }
        } else {
            let s = self.stream.as_mut().unwrap();
            match s.read(&mut tmp) {
                Ok(n) => n,
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    self.eof = true;
                    return false;
                }
                Err(_) => {
                    self.eof = true;
                    return false;
                }
            }
        };
        if n == 0 {
            self.eof = true;
            return false;
        }
        self.rbuf.clear();
        self.rbuf.extend_from_slice(&tmp[..n]);
        self.rpos = 0;
        true
    }

    fn read_line(&mut self, cap: usize) -> Option<Vec<u8>> {
        let mut acc: Vec<u8> = Vec::new();
        loop {
            if self.rpos < self.rbuf.len() {
                if let Some(rel) = self.rbuf[self.rpos..].iter().position(|&c| c == b'\n') {
                    let end = self.rpos + rel;
                    acc.extend_from_slice(&self.rbuf[self.rpos..end]);
                    self.rpos = end + 1;
                    if acc.last() == Some(&b'\r') {
                        acc.pop();
                    }
                    return if acc.len() >= cap { None } else { Some(acc) };
                }
                let take = self.rbuf.len() - self.rpos;
                if acc.len() + take >= cap {
                    self.rpos = self.rbuf.len();
                    return None;
                }
                acc.extend_from_slice(&self.rbuf[self.rpos..]);
                self.rpos = self.rbuf.len();
            }
            if !self.fill() {
                if !acc.is_empty() {
                    if acc.last() == Some(&b'\r') {
                        acc.pop();
                    }
                    return Some(acc);
                }
                return None;
            }
        }
    }

    /* read one SMTP reply ("NNN text"); multiline replies are consumed
     * until the final line; returns the code or None */
    fn read_reply(&mut self) -> Option<(i64, String)> {
        loop {
            let ln = self.read_line(1024)?;
            if ln.len() < 3
                || !ln[0].is_ascii_digit()
                || ln[0] < b'1'
                || ln[0] > b'5'
                || !ln[1].is_ascii_digit()
                || !ln[2].is_ascii_digit()
            {
                continue; /* greeting noise: skip */
            }
            let code = (ln[0] - b'0') as i64 * 100 + (ln[1] - b'0') as i64 * 10 + (ln[2] - b'0') as i64;
            if ln.len() == 3 || ln[3] == b' ' {
                return Some((code, String::from_utf8_lossy(&ln).into_owned()));
            }
            /* continuation line ('-'): keep reading */
        }
    }

    fn cmd(&mut self, c: &str) -> Option<(i64, String)> {
        self.write(c.as_bytes()).ok()?;
        self.read_reply()
    }

    /* EHLO, recording whether the remote advertises STARTTLS */
    fn ehlo(&mut self, hostname: &str) -> Option<bool> {
        let c = format!("EHLO {}\r\n", hostname.chars().take(250).collect::<String>());
        self.write(c.as_bytes()).ok()?;
        loop {
            let ln = self.read_line(1024)?;
            if ln.len() < 3 || ln[0] != b'2' || ln[1] != b'5' || !ln[2].is_ascii_digit() {
                continue;
            }
            let mut has_starttls = false;
            if ln.len() > 9 {
                let rest = &ln[4..];
                if rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"STARTTLS") {
                    has_starttls = true;
                }
            }
            if ln.len() == 3 || ln[3] == b' ' {
                return Some(has_starttls);
            }
        }
    }

    /* STARTTLS upgrade: discard buffered plaintext, handshake, EHLO again
     * on success (the caller re-runs ehlo). Returns None to fall back to
     * plaintext, like the C original. */
    fn try_starttls(&mut self, host: &str) -> Option<()> {
        let stream = self.stream.take().unwrap();
        /* the handshake consumes a TcpStream; a duplicated fd lets the
         * plaintext fall back keep the original */
        let dup = match stream.try_clone() {
            Ok(d) => d,
            Err(_) => {
                self.stream = Some(stream);
                return None;
            }
        };
        match tls::TlsStream::connect(dup, tls::client_no_verify(), host) {
            Ok(t) => {
                self.tls = Some(t);
                self.rbuf.clear();
                self.rpos = 0;
                self.eof = false;
                Some(())
            }
            Err(_) => {
                /* opportunistic TLS failed: fall back to plaintext */
                self.stream = Some(stream);
                None
            }
        }
    }

    /* DATA payload with SMTP dot-stuffing */
    fn send_data(&mut self, msg: &[u8]) -> bool {
        let mut p = 0usize;
        let left = msg.len();
        while p < left {
            let nl = msg[p..].iter().position(|&c| c == b'\n');
            match nl {
                None => {
                    if msg[p] == b'.' && self.write(b".").is_err() {
                        return false;
                    }
                    return self.write(&msg[p..]).is_ok();
                }
                Some(k) => {
                    let ll = k + 1;
                    if msg[p] == b'.' && self.write(b".").is_err() {
                        return false;
                    }
                    if self.write(&msg[p..p + ll]).is_err() {
                        return false;
                    }
                    p += ll;
                }
            }
        }
        self.write(b".\r\n").is_ok()
    }
}

/* ------------------------------------------------------------------ */
/* one delivery attempt                                                */
/* ------------------------------------------------------------------ */

/* 0 delivered (removed) · 1 temporary failure · 2 permanent failure */
pub fn attempt(cfg: &Config, path: &str) -> i32 {
    /* queue id = the file's basename without ".eml" */
    let qid = {
        let base = path.rsplit('/').next().unwrap_or(path);
        base.trim_end_matches(".eml").to_string()
    };

    let q = match qfile_read(path) {
        Some(q) => q,
        None => {
            let _ = fs::remove_file(path); /* unreadable: drop it */
            return 2;
        }
    };
    let QFile {
        from,
        to,
        created,
        attempts,
        nextretry: _,
        lasterr,
        msg,
    } = q;
    let mut lasterr = lasterr;

    /* recipient domain */
    let domain = match to.rfind('@') {
        Some(at) if at + 1 < to.len() => to[at + 1..].to_string(),
        _ => {
            lasterr = format!("malformed recipient '{}'", to.chars().take(60).collect::<String>());
            bounce(cfg, &from, &to, &lasterr, &qid);
            let _ = fs::remove_file(path);
            return 2;
        }
    };

    let hosts = match dns::mx_lookup(&domain, 5) {
        MxResult::Hosts(h) => h,
        MxResult::NotFound => {
            lasterr = format!("domain '{}' does not exist", domain.chars().take(60).collect::<String>());
            bounce(cfg, &from, &to, &lasterr, &qid);
            let _ = fs::remove_file(path);
            log::msg(
                log::INFO,
                format!("outbound: permanent failure for {} ({})", to, lasterr),
            );
            return 2;
        }
        MxResult::Unreachable => {
            lasterr = "DNS resolver unreachable".into();
            return temporary(cfg, path, &qid, &from, &to, created, attempts, &mut lasterr);
        }
    };

    for host in &hosts {
        let addrs: Vec<std::net::SocketAddr> = match (host.as_str(), 25u16).to_socket_addrs() {
            Ok(it) => it.collect(),
            Err(_) => continue,
        };
        let mut stream: Option<TcpStream> = None;
        for ai in addrs {
            match TcpStream::connect_timeout(&ai, CONNECT_TIMEOUT) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(_) => continue, /* host unreachable: next address */
            }
        }
        let stream = match stream {
            Some(s) => s,
            None => continue, /* host unreachable: next MX */
        };

        let mut c = Cli::new(stream);
        let (code, text) = match c.read_reply() {
            Some(v) => v,
            None => continue, /* connection lost before the greeting */
        };
        if code != 220 {
            lasterr = format!(
                "{}: {}",
                host.chars().take(200).collect::<String>(),
                text.chars().take(90).collect::<String>()
            );
            if code >= 500 {
                return permanent(cfg, path, &from, &to, created, &lasterr, &qid);
            }
            continue;
        }
        /* EHLO on the plaintext connection first: this is where the remote
         * advertises STARTTLS */
        let has_tls = match c.ehlo(&cfg.hostname) {
            Some(v) => v,
            None => {
                lasterr = format!("{}: EHLO failed", host.chars().take(200).collect::<String>());
                continue;
            }
        };

        if has_tls {
            let (code2, _) = match c.cmd("STARTTLS\r\n") {
                Some(v) => v,
                None => continue,
            };
            if code2 == 220 {
                if c.try_starttls(host).is_some() {
                    match c.ehlo(&cfg.hostname) {
                        Some(_) => {}
                        None => {
                            lasterr = format!(
                                "{}: EHLO after TLS failed",
                                host.chars().take(200).collect::<String>()
                            );
                            continue;
                        }
                    }
                }
                /* TLS failure: fall back to plaintext below */
            }
        }

        let (code, text) = match c.cmd(&format!("MAIL FROM:<{}>\r\n", from.chars().take(500).collect::<String>())) {
            Some(v) => v,
            None => continue,
        };
        if code != 250 {
            lasterr = format!(
                "{}: {}",
                host.chars().take(200).collect::<String>(),
                text.chars().take(90).collect::<String>()
            );
            let perm = code >= 500;
            let _ = c.write(b"QUIT\r\n");
            if perm {
                return permanent(cfg, path, &from, &to, created, &lasterr, &qid);
            }
            continue;
        }
        let (code, text) = match c.cmd(&format!("RCPT TO:<{}>\r\n", to.chars().take(500).collect::<String>())) {
            Some(v) => v,
            None => continue,
        };
        if code != 250 && code != 251 {
            lasterr = format!(
                "{}: {}",
                host.chars().take(200).collect::<String>(),
                text.chars().take(90).collect::<String>()
            );
            let perm = code >= 500;
            let _ = c.write(b"QUIT\r\n");
            if perm {
                return permanent(cfg, path, &from, &to, created, &lasterr, &qid);
            }
            continue;
        }
        let (code, text) = match c.cmd("DATA\r\n") {
            Some(v) => v,
            None => continue,
        };
        if code != 354 {
            lasterr = format!(
                "{}: {}",
                host.chars().take(200).collect::<String>(),
                text.chars().take(90).collect::<String>()
            );
            let perm = code >= 500;
            let _ = c.write(b"QUIT\r\n");
            if perm {
                return permanent(cfg, path, &from, &to, created, &lasterr, &qid);
            }
            continue;
        }
        let wok = c.send_data(&msg);
        let (code, text) = if wok {
            match c.read_reply() {
                Some((code, text)) => (Some(code), text),
                None => (None, String::new()),
            }
        } else {
            (None, String::new())
        };
        let _ = c.write(b"QUIT\r\n");
        if let Some(t) = c.tls.as_mut() {
            t.shutdown_quiet();
        }
        if code == Some(250) {
            let _ = fs::remove_file(path);
            log::msg(
                log::INFO,
                format!("outbound: delivered {} -> {} via {}", from, to, host),
            );
            return 0;
        }
        lasterr = format!(
            "{}: {}",
            host.chars().take(200).collect::<String>(),
            if code.is_none() {
                "connection lost during DATA".to_string()
            } else {
                text.chars().take(90).collect()
            }
        );
        if code.map_or(false, |c| c >= 500) {
            return permanent(cfg, path, &from, &to, created, &lasterr, &qid);
        }
        continue; /* next MX */
    }

    temporary(cfg, path, &qid, &from, &to, created, attempts, &mut lasterr)
}

fn permanent(
    cfg: &Config,
    path: &str,
    from: &str,
    to: &str,
    _created: i64,
    lasterr: &str,
    qid: &str,
) -> i32 {
    bounce(cfg, from, to, lasterr, qid);
    let _ = fs::remove_file(path);
    log::msg(
        log::INFO,
        format!("outbound: permanent failure for {} ({})", to, lasterr),
    );
    2
}

fn temporary(
    cfg: &Config,
    path: &str,
    qid: &str,
    from: &str,
    to: &str,
    created: i64,
    attempts: i64,
    lasterr: &mut String,
) -> i32 {
    let attempts = attempts + 1;
    let shift = (attempts - 1).min(4);
    let mut delay = 300i64 << shift;
    if delay > OUTQ_MAX_DELAY {
        delay = OUTQ_MAX_DELAY;
    }
    let now = util::now();
    if created != 0 && now - created > OUTQ_LIFETIME {
        let tmsg = format!("gave up after 48h: {}", lasterr.chars().take(200).collect::<String>());
        *lasterr = tmsg;
        bounce(cfg, from, to, lasterr, qid);
        let _ = fs::remove_file(path);
        return 2;
    }
    let _ = qfile_update(path, attempts, now + delay, lasterr);
    log::msg(
        log::INFO,
        format!(
            "outbound: temporary failure for {} ({}), retry in {}s",
            to, lasterr, delay
        ),
    );
    1
}