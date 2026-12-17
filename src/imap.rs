/* imap.rs - IMAP4rev1 (RFC 3501 subset) server over the Maildir store
 * (port of imap.c).
 *
 * Implemented: CAPABILITY NOOP LOGOUT LOGIN AUTHENTICATE PLAIN ID NAMESPACE
 *   SELECT EXAMINE CLOSE UNSELECT EXPUNGE FETCH UID FETCH/STORE/SEARCH
 *   STORE COPY MOVE LIST LSUB STATUS CREATE DELETE RENAME SUBSCRIBE
 *   UNSUBSCRIBE APPEND (UIDPLUS APPENDUID/COPYUID), UID EXPUNGE (RFC 4315),
 *   STARTTLS/STLS, LITERAL+ (RFC 7888), modified UTF-7 folder names.
 *
 * Known limits: no IDLE push (NOOP carries EXISTS/RECENT/EXPUNGE
 * updates), no CONDSTORE/QRESYNC, no server-side threading.
 */
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;

use crate::auth;
use crate::config::Config;
use crate::log;
use crate::maildir::{self, MailMsg};
use crate::mime::{self, MimeNode};
use crate::proto::{LineRes, ProtoConn};
use crate::util::{self, ci_contains, find_blank_line, wildmatch};

pub const TIMEOUT: Duration = Duration::from_secs(1800);

const LINE_CAP: usize = 16384;

const CAPS_BASE: &str =
    "IMAP4rev1 AUTH=PLAIN LITERAL+ UIDPLUS UNSELECT MOVE CHILDREN ID NAMESPACE";

fn build_caps(tls_ready: bool, tls_active: bool) -> String {
    format!(
        "{}{}",
        CAPS_BASE,
        if tls_ready && !tls_active { " STARTTLS" } else { "" }
    )
}

/* ------------------------------------------------------------------ */
/* session                                                            */
/* ------------------------------------------------------------------ */

struct Sess<'a> {
    cfg: &'a Config,
    tls: &'a Option<Arc<ServerConfig>>,
    peer: String,
    user: String,
    state: u8, /* 0 = not auth, 1 = auth, 2 = selected */
    readonly: bool,
    maildir: Option<std::path::PathBuf>,
    folder: String,
    msgs: Vec<MailMsg>,
    authfails: u32, /* failed logins on this connection (C-7) */
    close_now: bool,
}

impl<'a> Sess<'a> {
    fn nmsgs(&self) -> usize {
        self.msgs.len()
    }
    fn uidmax(&self) -> i64 {
        self.msgs.last().map(|m| m.uid).unwrap_or(0)
    }
}

/* ------------------------------------------------------------------ */
/* command reader with literal support                                 */
/* ------------------------------------------------------------------ */

/* Assembles one command (possibly spanning literals) into out. The raw
 * protocol text is preserved: "{n}\r\n" is followed by n bytes, so the
 * parser can find literal payloads inline.
 * Returns Err(()) on io error, Err2 on literal too large. */
enum CmdRead {
    Ok,
    Eof,
    TooBig,
}

fn read_command(s: &Sess, conn: &mut ProtoConn, out: &mut Vec<u8>) -> CmdRead {
    out.clear();
    /* C-2: one command may carry many literals; cap the assembled total */
    let cap_total = s.cfg.max_mail_size.max(0) as usize;
    loop {
        let line = match conn.read_line(LINE_CAP) {
            LineRes::Line(v) => v,
            LineRes::Eof => return CmdRead::Eof,
        };
        let mut lit: i64 = -1;
        let mut litplus = false;
        /* trailing "{n}" or "{n+}"? */
        if line.len() > 2 && *line.last().unwrap() == b'}' {
            if let Some(bi) = line.iter().rposition(|&c| c == b'{') {
                if bi + 1 < line.len() && line[bi + 1].is_ascii_digit() {
                    let mut i = bi + 1;
                    while i < line.len() && line[i].is_ascii_digit() {
                        i += 1;
                    }
                    if let Ok(v) =
                        std::str::from_utf8(&line[bi + 1..i]).unwrap_or("").parse::<i64>()
                    {
                        let rest = &line[i..];
                        if rest == b"}" {
                            lit = v;
                        } else if rest == b"+}" {
                            lit = v;
                            litplus = true;
                        }
                    }
                }
            }
        }
        if out.len() + line.len() + 2 > cap_total {
            return CmdRead::TooBig;
        }
        out.extend_from_slice(&line);
        out.extend_from_slice(b"\r\n");
        if lit < 0 {
            return CmdRead::Ok;
        }
        if lit > cap_total as i64 || (lit as usize) > cap_total - out.len() {
            return CmdRead::TooBig;
        }
        if !litplus {
            if conn.write_str("+ OK\r\n").is_err() {
                return CmdRead::Eof;
            }
        }
        if lit > 0 {
            match conn.read_bytes(lit as usize) {
                Some(v) => out.extend_from_slice(&v),
                None => return CmdRead::Eof,
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* parse cursor                                                        */
/* ------------------------------------------------------------------ */

struct Pc<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> Pc<'a> {
    fn new(s: &'a [u8]) -> Pc<'a> {
        Pc { s, pos: 0 }
    }
    fn skipsp(&mut self) {
        while self.pos < self.s.len() && self.s[self.pos] == b' ' {
            self.pos += 1;
        }
    }
    fn end(&mut self) -> bool {
        self.skipsp();
        self.pos >= self.s.len() || self.s[self.pos] == b'\r' || self.s[self.pos] == b'\n'
    }
    /* atom: up to SP ( ) or CRLF; None when empty or >= cap */
    fn word(&mut self, cap: usize) -> Option<Vec<u8>> {
        self.skipsp();
        let st = self.pos;
        while self.pos < self.s.len() {
            let c = self.s[self.pos];
            if c == b' ' || c == b'(' || c == b')' || c == b'\r' || c == b'\n' {
                break;
            }
            self.pos += 1;
        }
        let n = self.pos - st;
        if n == 0 || n >= cap {
            return None;
        }
        Some(self.s[st..self.pos].to_vec())
    }
    /* astring: atom | quoted | literal. None on parse error. */
    fn astring(&mut self) -> Option<Vec<u8>> {
        self.skipsp();
        if self.pos >= self.s.len() {
            return None;
        }
        let c = self.s[self.pos];
        if c == b'"' {
            self.pos += 1;
            let mut b: Vec<u8> = Vec::new();
            while self.pos < self.s.len() && self.s[self.pos] != b'"' {
                if self.s[self.pos] == b'\\' && self.pos + 1 < self.s.len() {
                    self.pos += 1;
                }
                b.push(self.s[self.pos]);
                self.pos += 1;
            }
            if self.pos >= self.s.len() {
                return None;
            }
            self.pos += 1;
            return Some(b);
        }
        if c == b'{' {
            /* "{n}" or "{n+}" (LITERAL+, RFC 7888) then CRLF then n bytes */
            let mut i = self.pos + 1;
            let ns = i;
            while i < self.s.len() && self.s[i].is_ascii_digit() {
                i += 1;
            }
            if i == ns {
                return None;
            }
            let v: i64 = std::str::from_utf8(&self.s[ns..i]).ok()?.parse().ok()?;
            let mut litplus = false;
            if i < self.s.len() && self.s[i] == b'+' {
                litplus = true;
                i += 1;
            }
            if i >= self.s.len() || self.s[i] != b'}' {
                return None;
            }
            i += 1;
            if i + 1 >= self.s.len() || self.s[i] != b'\r' || self.s[i + 1] != b'\n' {
                return None;
            }
            let _ = litplus;
            self.pos = i + 2;
            if v < 0 {
                return None;
            }
            if self.pos + v as usize > self.s.len() {
                return None;
            }
            let d = self.s[self.pos..self.pos + v as usize].to_vec();
            self.pos += v as usize;
            return Some(d);
        }
        /* atom */
        let st = self.pos;
        while self.pos < self.s.len() {
            let ch = self.s[self.pos];
            if ch == b' ' || ch == b'(' || ch == b')' || ch == b'\r' || ch == b'\n' {
                break;
            }
            self.pos += 1;
        }
        if self.pos == st {
            return None;
        }
        Some(self.s[st..self.pos].to_vec())
    }
}

fn bytes2str(v: &[u8]) -> String {
    String::from_utf8_lossy(v).into_owned()
}

/* ------------------------------------------------------------------ */
/* quoting helpers                                                     */
/* ------------------------------------------------------------------ */

fn qstr(s: &str) -> String {
    if s.is_empty() {
        return "NIL".to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/* ------------------------------------------------------------------ */
/* IMAP modified UTF-7 (RFC 3501 §5.1.3) for non-ASCII mailbox names   */
/* ------------------------------------------------------------------ */

const MB64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

fn mb64_val(c: u8) -> Option<i32> {
    if c == 0 {
        return None;
    }
    MB64.iter().position(|&x| x == c).map(|p| p as i32)
}

/* UTF-16 code unit -> append UTF-8; returns bytes appended (0 on a lone
 * surrogate) */
fn utf16_append_utf8(u: u32, b: &mut Vec<u8>) -> usize {
    if (0xD800..0xDC00).contains(&u) {
        return 0; /* high surrogate handled by caller */
    }
    if (0xDC00..0xE000).contains(&u) {
        return 0;
    }
    match char::from_u32(u) {
        Some(c) => {
            let mut tmp = [0u8; 4];
            let s = c.encode_utf8(&mut tmp);
            b.extend_from_slice(s.as_bytes());
            s.len()
        }
        None => 0,
    }
}

/* decode modified UTF-7 (protocol name -> UTF-8); invalid encoding keeps
 * the original */
fn folder_decode(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string(); /* pure ASCII: identical */
    }
    let bs = s.as_bytes();
    let mut b: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bs.len() {
        if bs[i] != b'&' {
            b.push(bs[i]);
            i += 1;
            continue;
        }
        i += 1; /* skip '&' */
        if i < bs.len() && bs[i] == b'-' {
            /* "&-" encodes a literal '&' */
            b.push(b'&');
            i += 1;
            continue;
        }
        /* base64 run until '-' or end */
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        let mut hi: u32 = 0;
        let mut have_hi = false;
        let mut bad = false;
        while i < bs.len() && bs[i] != b'-' {
            let v = match mb64_val(bs[i]) {
                Some(v) => v,
                None => {
                    bad = true;
                    break;
                }
            };
            acc = (acc << 6) | v as u32;
            bits += 6;
            if bits >= 16 {
                let u = (acc >> (bits - 16)) & 0xFFFF;
                bits -= 16;
                if (0xD800..0xDC00).contains(&u) {
                    hi = u; /* high surrogate: pair with next */
                    have_hi = true;
                } else if (0xDC00..0xE000).contains(&u) && have_hi {
                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (u - 0xDC00);
                    utf16_append_utf8(cp, &mut b);
                    have_hi = false;
                } else {
                    utf16_append_utf8(u, &mut b);
                }
            }
            i += 1;
        }
        if i < bs.len() && bs[i] == b'-' {
            i += 1;
        }
        if bad {
            return s.to_string(); /* invalid encoding: keep original */
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

/* UTF-8 -> UTF-16 code unit (BMP + surrogate pair for astral); returns
 * (units consumed as code points, unit value). -1-length = invalid. */
fn utf8_next_utf16(p: &[u8]) -> Option<(usize, u32)> {
    if p.is_empty() {
        return Some((0, 0));
    }
    let c = p[0];
    if c < 0x80 {
        return Some((1, c as u32));
    }
    if c & 0xE0 == 0xC0 && p.len() >= 2 && p[1] & 0xC0 == 0x80 {
        return Some((2, ((c & 0x1F) as u32) << 6 | (p[1] & 0x3F) as u32));
    }
    if c & 0xF0 == 0xE0 && p.len() >= 3 && p[1] & 0xC0 == 0x80 && p[2] & 0xC0 == 0x80 {
        return Some((
            3,
            ((c & 0x0F) as u32) << 12
                | ((p[1] & 0x3F) as u32) << 6
                | (p[2] & 0x3F) as u32,
        ));
    }
    if c & 0xF8 == 0xF0 && p.len() >= 4 && p[1] & 0xC0 == 0x80 && p[2] & 0xC0 == 0x80 && p[3] & 0xC0 == 0x80
    {
        let cp = ((c & 0x07) as u32) << 18
            | ((p[1] & 0x3F) as u32) << 12
            | ((p[2] & 0x3F) as u32) << 6
            | (p[3] & 0x3F) as u32;
        if (0x10000..=0x10FFFF).contains(&cp) {
            return Some((4, 0xD800 + ((cp - 0x10000) >> 10))); /* caller pairs */
        }
        return None;
    }
    None
}

fn is_direct(c: u8) -> bool {
    c >= 0x20 && c <= 0x7E && c != b'&' && c != b'(' && c != b')' && c != b'%' && c != b'*' && c != b'\\' && c != b'"'
}

/* encode a UTF-8 string into modified UTF-7 */
fn folder_encode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if is_direct(c) {
            out.push(c as char);
            i += 1;
            continue;
        }
        if c == b'&' {
            out.push_str("&-");
            i += 1;
            continue;
        }
        /* non-ASCII run -> one base64 section */
        out.push('&');
        let mut units: Vec<u32> = Vec::new();
        let mut j = i;
        while j < b.len() {
            let (n, u) = match utf8_next_utf16(&b[j..]) {
                Some(v) => v,
                None => break,
            };
            if n == 0 {
                break;
            }
            /* stop the run when a direct-encodable ASCII char follows */
            if n == 1 && is_direct(u as u8) {
                break;
            }
            if units.len() + 2 > 512 {
                break;
            }
            units.push(u);
            if (0xD800..0xDC00).contains(&u) {
                /* need the low surrogate too: peek ahead */
                let (m, lo) = match utf8_next_utf16(&b[j + n..]) {
                    Some(v) => v,
                    None => (0, 0),
                };
                if m == 4 && (0xDC00..0xE000).contains(&lo) {
                    units.push(lo);
                    /* note: the C original adds m to n here, which the
                     * port keeps (the peeked pair belongs to the next
                     * character, consumed together) */
                }
            }
            j += n;
        }
        /* base64-encode the UTF-16 units */
        let mut acc: u64 = 0;
        let mut bits = 0u32;
        for &u in &units {
            acc = (acc << 16) | u as u64;
            bits += 16;
            while bits >= 6 {
                bits -= 6;
                out.push(MB64[((acc >> bits) & 0x3F) as usize] as char);
            }
        }
        if bits > 0 {
            /* flush partial group */
            out.push(MB64[((acc << (6 - bits)) & 0x3F) as usize] as char);
        }
        out.push('-');
        i = j;
    }
    out
}

/* normalize a mailbox argument received from the client: modified UTF-7
 * -> UTF-8 used for the Maildir path */
fn folder_norm(s: &str) -> String {
    folder_decode(&s.chars().take(599).collect::<String>())
}

/* ------------------------------------------------------------------ */
/* flags <-> response string                                           */
/* ------------------------------------------------------------------ */

fn msg_flags_str(m: &MailMsg, kws: &[maildir::Keyword]) -> String {
    let sys: [&str; 5] = ["\\Seen", "\\Answered", "\\Flagged", "\\Deleted", "\\Draft"];
    let bits: [u32; 5] = [
        maildir::MF_SEEN,
        maildir::MF_ANSWERED,
        maildir::MF_FLAGGED,
        maildir::MF_DELETED,
        maildir::MF_DRAFT,
    ];
    let mut out = String::new();
    for i in 0..5 {
        if m.flags & bits[i] != 0 {
            out.push_str(sys[i]);
            out.push(' ');
        }
    }
    for (i, k) in kws.iter().enumerate() {
        if m.flags & maildir::kwbit(i) != 0 {
            out.push_str(&k.name);
            out.push(' ');
        }
    }
    if m.recent {
        out.push_str("\\Recent ");
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/* ------------------------------------------------------------------ */
/* address parsing for ENVELOPE                                        */
/* ------------------------------------------------------------------ */

fn unescape_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(n) = it.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn addr_parse_item(item: &str) -> (String, String, String) {
    let mut name = String::new();
    let (addr, alen_src): (&str, &str) = if let Some(lt) = item.find('<') {
        let gt = item[lt..].find('>').map(|p| lt + p);
        match gt {
            Some(g) => {
                let nn = &item[..lt];
                name = nn.trim().to_string();
                if name.starts_with('"') && name.ends_with('"') && name.len() >= 2 {
                    name = unescape_name(&name[1..name.len() - 1]);
                }
                (&item[lt + 1..g], "")
            }
            None => (&item[..], ""),
        }
    } else {
        (item, "")
    };
    let _ = alen_src;
    let abuf = addr.trim();
    match abuf.rfind('@') {
        Some(at) => (name, abuf[..at].to_string(), abuf[at + 1..].to_string()),
        None => (name, abuf.to_string(), String::new()),
    }
}

fn split_addr_list(v: &str, max: usize) -> Vec<String> {
    let mut items: Vec<String> = Vec::new();
    let mut inq = false;
    let mut inangle = 0i32;
    let b = v.as_bytes();
    let mut st = 0usize;
    let mut i = 0usize;
    loop {
        if i < b.len() {
            if b[i] == b'"' && (i == 0 || b[i - 1] != b'\\') {
                inq = !inq;
            } else if b[i] == b'<' && !inq {
                inangle += 1;
            } else if b[i] == b'>' && !inq && inangle > 0 {
                inangle -= 1;
            }
        }
        let at_end = i >= b.len();
        if (b.get(i) == Some(&b',') && !inq && inangle == 0) || at_end {
            let tmp: String = v[st..i].trim().to_string();
            if !tmp.is_empty() && items.len() < max {
                items.push(tmp);
            }
            if at_end {
                break;
            }
            st = i + 1;
        }
        i += 1;
    }
    items
}

fn env_addrlist(val: Option<&str>) -> String {
    let items = match val {
        Some(v) => split_addr_list(v, 32),
        None => Vec::new(),
    };
    if items.is_empty() {
        return "NIL".to_string();
    }
    let mut out = String::from("(");
    for it in &items {
        let (name, mb, host) = addr_parse_item(it);
        out.push('(');
        out.push_str(&qstr(&name));
        out.push_str(" NIL ");
        out.push_str(&qstr(&mb));
        out.push(' ');
        out.push_str(&qstr(&host));
        out.push(')');
    }
    out.push(')');
    out
}

fn build_envelope(base: &[u8], root: &MimeNode, out: &mut String) -> usize {
    let mut n = 0;
    out.push('(');
    /* RFC 3501: envelope = "(" env-date SP env-subject SP ... ")" — every
     * field after the first needs a leading SP. Adjacent quoted strings or
     * NILs made strict parsers such as Outlook-Android discard the whole
     * envelope, leaving subjects blank */
    let v = mime::header_get(base, root.hdr_off, root.hdr_len, "Date");
    out.push_str(&qstr(&v));
    n += 1;
    let v = mime::header_get(base, root.hdr_off, root.hdr_len, "Subject");
    out.push(' ');
    out.push_str(&qstr(&v));
    n += 1;
    let from = mime::header_get(base, root.hdr_off, root.hdr_len, "From");
    out.push(' ');
    out.push_str(&env_addrlist(Some(&from)));
    let v = mime::header_get(base, root.hdr_off, root.hdr_len, "Sender");
    let sv = if v.is_empty() { from.clone() } else { v };
    out.push(' ');
    out.push_str(&env_addrlist(Some(&sv)));
    let v = mime::header_get(base, root.hdr_off, root.hdr_len, "Reply-To");
    let rv = if v.is_empty() { from.clone() } else { v };
    out.push(' ');
    out.push_str(&env_addrlist(Some(&rv)));
    let v = mime::header_get(base, root.hdr_off, root.hdr_len, "To");
    out.push(' ');
    out.push_str(&env_addrlist(Some(&v)));
    let v = mime::header_get(base, root.hdr_off, root.hdr_len, "Cc");
    out.push(' ');
    out.push_str(&env_addrlist(Some(&v)));
    let v = mime::header_get(base, root.hdr_off, root.hdr_len, "Bcc");
    out.push(' ');
    out.push_str(&env_addrlist(Some(&v)));
    let v = mime::header_get(base, root.hdr_off, root.hdr_len, "In-Reply-To");
    out.push(' ');
    out.push_str(&qstr(&v));
    n += 1;
    let v = mime::header_get(base, root.hdr_off, root.hdr_len, "Message-ID");
    out.push(' ');
    out.push_str(&qstr(&v));
    n += 1;
    out.push(')');
    n
}

/* ------------------------------------------------------------------ */
/* BODYSTRUCTURE                                                       */
/* ------------------------------------------------------------------ */

fn bs_leaf_params(base: &[u8], n: &MimeNode, out: &mut String) {
    let ct = mime::header_get(base, n.hdr_off, n.hdr_len, "Content-Type");
    let mut params = String::new();
    for chunk in ct.split(';') {
        let chunk = chunk.trim();
        if let Some(eq) = chunk.find('=') {
            let k = chunk[..eq].trim();
            if k.eq_ignore_ascii_case("charset") {
                let mut val = chunk[eq + 1..].trim().to_string();
                if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
                    val = val[1..val.len() - 1].to_string();
                }
                params = val;
            }
        }
    }
    if !params.is_empty() {
        out.push_str(&format!("(\"CHARSET\" {})", qstr(&params)));
    } else {
        out.push_str("NIL");
    }
}

fn bs_node(base: &[u8], n: &MimeNode, ext: bool, out: &mut String) {
    let typeup = if n.ctype.is_empty() {
        "TEXT".to_string()
    } else {
        n.ctype.to_ascii_uppercase()
    };
    let subup = if n.subtype.is_empty() {
        "PLAIN".to_string()
    } else {
        n.subtype.to_ascii_uppercase()
    };

    if n.is_multipart {
        out.push('(');
        for c in &n.children {
            bs_node(base, c, ext, out);
        }
        if n.children.is_empty() {
            /* degenerate multipart without parseable parts */
            out.push_str("(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\" 0 0 NIL NIL NIL NIL)");
        }
        out.push_str(&format!(" \"{}\"", if subup.is_empty() { "MIXED" } else { &subup }));
        if !n.boundary.is_empty() {
            out.push_str(" (\"BOUNDARY\" ");
            out.push_str(&qstr(&n.boundary));
            out.push(')');
        } else {
            out.push_str(" NIL");
        }
        if ext {
            /* body-ext-mpart (RFC 3501): params md5 dsp lang loc — id/desc/
             * enc belong to single-part bodies only; seven NILs here made
             * the structure nonconformant for strict parsers (T-3) */
            out.push_str(" NIL NIL NIL NIL");
        }
        /* close the multipart list paren opened above — the missing close
         * left the whole FETCH response unbalanced and Outlook-Android
         * retried the same FETCH forever ("downloading your mail") */
        out.push(')');
        /* fall-through here would append a spurious ordinary-leaf structure
         * after the closed multipart body (2026-12-17 review T-1) */
        return;
    }
    if n.ctype.eq_ignore_ascii_case("message")
        && n.subtype.eq_ignore_ascii_case("rfc822")
        && n.child.is_some()
    {
        let enc = if n.encoding.is_empty() { "7BIT" } else { &n.encoding };
        out.push_str(&format!(
            "(\"MESSAGE\" \"RFC822\" NIL NIL NIL \"{}\" {} ",
            enc, n.body_len
        ));
        if let Some(child) = &n.child {
            build_envelope(base, child, out);
            out.push(' ');
            bs_node(base, child, false, out);
        }
        out.push_str(&format!(" {}", n.lines));
        if ext {
            out.push_str(" NIL NIL NIL NIL");
        }
        out.push(')');
        return;
    }
    /* ordinary leaf */
    out.push_str(&format!("(\"{}\" \"{}\" ", typeup, subup));
    bs_leaf_params(base, n, out);
    let enc = if n.encoding.is_empty() { "7BIT" } else { &n.encoding };
    out.push_str(&format!(" NIL NIL \"{}\" {}", enc, n.body_len));
    if n.ctype.eq_ignore_ascii_case("text") || n.ctype.eq_ignore_ascii_case("message") {
        out.push_str(&format!(" {}", n.lines));
    }
    if ext {
        out.push_str(" NIL NIL NIL NIL");
    }
    out.push(')');
}

/* ------------------------------------------------------------------ */
/* section extraction for BODY[...]                                    */
/* ------------------------------------------------------------------ */

enum SectionKind {
    None,
    Header,
    Text,
    Mime,
    HeaderFields { invert: bool },
}

fn fetch_section(data: &[u8], spec: &str) -> Option<Vec<u8>> {
    let mut b: Vec<u8> = Vec::new();
    if spec.is_empty() {
        b.extend_from_slice(data);
        return Some(b);
    }
    /* numeric part path */
    let mut path: Vec<usize> = Vec::new();
    let mut p = spec;
    if p.starts_with(|c: char| c.is_ascii_digit()) {
        loop {
            let de = p
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(p.len());
            let v: usize = p[..de].parse().ok()?;
            if v < 1 {
                return None;
            }
            /* N-4: more part levels than the path table holds */
            if path.len() >= 16 {
                return None;
            }
            path.push(v);
            p = &p[de..];
            if p.starts_with('.') {
                p = &p[1..];
                if !p.starts_with(|c: char| c.is_ascii_digit()) {
                    return None;
                }
                continue;
            }
            break;
        }
        if p.starts_with('.') {
            return None;
        }
    }
    /* suffix */
    let mut kind = SectionKind::None;
    if p.is_empty() {
        /* kind None */
    } else if p.len() >= 17 && p[..17].eq_ignore_ascii_case("HEADER.FIELDS.NOT") {
        kind = SectionKind::HeaderFields { invert: true };
        p = &p[17..];
    } else if p.len() >= 13 && p[..13].eq_ignore_ascii_case("HEADER.FIELDS") {
        kind = SectionKind::HeaderFields { invert: false };
        p = &p[13..];
    } else if p.len() >= 6 && p[..6].eq_ignore_ascii_case("HEADER") {
        kind = SectionKind::Header;
        p = &p[6..];
        if !p.is_empty() {
            return None;
        }
    } else if p.len() >= 4 && p[..4].eq_ignore_ascii_case("TEXT") {
        kind = SectionKind::Text;
        p = &p[4..];
        if !p.is_empty() {
            return None;
        }
    } else if p.len() >= 4 && p[..4].eq_ignore_ascii_case("MIME") {
        kind = SectionKind::Mime;
        p = &p[4..];
        if !p.is_empty() {
            return None;
        }
    } else {
        return None;
    }
    if path.is_empty() && matches!(kind, SectionKind::Mime) {
        /* MIME without a part number is invalid */
        return None;
    }

    let root = mime::mime_parse(data, 0, data.len())?;
    let node = if path.is_empty() {
        &root
    } else {
        mime::find_part(&root, &path)?
    };
    match &kind {
        SectionKind::None => {
            if path.is_empty() {
                b.extend_from_slice(data);
            } else {
                b.extend_from_slice(&data[node.body_off..node.body_off + node.body_len]);
            }
        }
        SectionKind::Header => {
            b.extend_from_slice(&data[node.hdr_off..node.hdr_off + node.hdr_len]);
        }
        SectionKind::Text => {
            b.extend_from_slice(&data[node.body_off..node.body_off + node.body_len]);
        }
        SectionKind::Mime => {
            b.extend_from_slice(&data[node.hdr_off..node.hdr_off + node.hdr_len]);
        }
        SectionKind::HeaderFields { invert } => {
            /* parse field names from "(A B C)"; C-18: tabs separate too */
            let q = p.trim_start_matches(' ');
            let mut nf: Vec<String> = Vec::new();
            if q.starts_with('(') {
                let inner_end = q.find(')').unwrap_or(q.len());
                let inner = &q[1..inner_end];
                for tok in inner.split(|c| c == ' ' || c == '\t') {
                    let t = tok.trim();
                    if !t.is_empty() && nf.len() < 64 {
                        nf.push(t.to_string());
                    }
                }
            }
            if nf.is_empty() {
                return None;
            }
            let refs: Vec<&str> = nf.iter().map(|s| s.as_str()).collect();
            mime::header_fields_filter(data, node.hdr_off, node.hdr_len, &refs, *invert, &mut b);
        }
    }
    Some(b)
}

/* ------------------------------------------------------------------ */
/* sequence sets                                                       */
/* ------------------------------------------------------------------ */

/* mask over 1..nmax; None = bad syntax */
fn parse_seqset(set: &str, nmax: i64) -> Option<Vec<u8>> {
    let mut mask = vec![0u8; (nmax.max(0) as usize) + 2];
    let mut p = set;
    loop {
        if p.is_empty() {
            break;
        }
        let mut a: i64;
        let mut b: i64;
        let mut star = false;
        if p.starts_with('*') {
            star = true;
            a = nmax;
            p = &p[1..];
        } else {
            let de = p
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(p.len());
            if de == 0 {
                return None;
            }
            a = p[..de].parse().ok()?;
            p = &p[de..];
        }
        if p.starts_with(':') {
            p = &p[1..];
            if p.starts_with('*') {
                star = true;
                b = nmax;
                p = &p[1..];
            } else {
                let de = p
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(p.len());
                if de == 0 {
                    return None;
                }
                b = p[..de].parse().ok()?;
                p = &p[de..];
            }
        } else {
            b = a;
        }
        if star && a > b && nmax > 0 {
            /* RFC 3501: '*' means the largest number in the mailbox */
            let lo = if b < 1 { 1 } else { b };
            for v in lo..=nmax {
                mask[v as usize] = 1;
            }
        } else {
            if a > b {
                std::mem::swap(&mut a, &mut b);
            }
            /* N-2: clamp BEFORE looping */
            if a < 1 {
                a = 1;
            }
            if b > nmax {
                b = nmax;
            }
            for v in a..=b {
                if v >= 0 && (v as usize) < mask.len() {
                    mask[v as usize] = 1;
                }
            }
        }
        if p.starts_with(',') {
            p = &p[1..];
        } else if !p.is_empty() {
            return None;
        }
    }
    Some(mask)
}

/* ------------------------------------------------------------------ */
/* system flags / flag lists                                           */
/* ------------------------------------------------------------------ */

fn imap_sysflag(name: &str) -> u32 {
    let tbl: [(&str, u32); 5] = [
        ("SEEN", maildir::MF_SEEN),
        ("ANSWERED", maildir::MF_ANSWERED),
        ("FLAGGED", maildir::MF_FLAGGED),
        ("DELETED", maildir::MF_DELETED),
        ("DRAFT", maildir::MF_DRAFT),
    ];
    for (n, b) in tbl.iter() {
        if name.eq_ignore_ascii_case(n) {
            return *b;
        }
    }
    0
}

/* parse a flag list "(\\Seen kw1 ...)"; updates (and saves) the keyword
 * table. Returns Some(bits) or None on parse error. */
fn parse_flags_list(
    pc: &mut Pc,
    kws: &mut Vec<maildir::Keyword>,
    md: Option<&std::path::Path>,
) -> Option<u32> {
    pc.skipsp();
    if pc.pos >= pc.s.len() {
        return None;
    }
    if pc.s[pc.pos] == b'(' {
        pc.pos += 1;
    }
    let mut bits = 0u32;
    let mut kwnames: Vec<String> = Vec::new();
    loop {
        pc.skipsp();
        if pc.pos >= pc.s.len() {
            break;
        }
        let c = pc.s[pc.pos];
        if c == b'\r' || c == b'\n' {
            break;
        }
        if c == b')' {
            pc.pos += 1;
            break;
        }
        let st = pc.pos;
        while pc.pos < pc.s.len() {
            let ch = pc.s[pc.pos];
            if ch == b' ' || ch == b')' || ch == b'\r' || ch == b'\n' {
                break;
            }
            pc.pos += 1;
        }
        let wl = pc.pos - st;
        if wl == 0 || wl >= 64 {
            return None;
        }
        let tok = bytes2str(&pc.s[st..pc.pos]);
        if tok.starts_with('\\') {
            bits |= imap_sysflag(&tok[1..]);
        } else if kwnames.len() < 24 {
            kwnames.push(tok);
        }
    }
    for name in &kwnames {
        maildir::kw_assign(kws, name);
    }
    if !kwnames.is_empty() {
        if let Some(md) = md {
            let _ = maildir::kw_save(md, kws);
        }
    }
    for name in &kwnames {
        for (j, k) in kws.iter().enumerate() {
            if k.name.eq_ignore_ascii_case(name) {
                bits |= maildir::kwbit(j);
                break;
            }
        }
    }
    Some(bits)
}

/* ------------------------------------------------------------------ */
/* FETCH                                                               */
/* ------------------------------------------------------------------ */

#[derive(Clone, Copy, PartialEq)]
enum FetchKind {
    Flags,
    Uid,
    InternalDate,
    Size,
    Envelope,
    BodyStruct,
    BodyOnly,
    Rfc822,
    Rfc822Header,
    Rfc822Text,
    Section,
}

struct FetchItem {
    kind: FetchKind,
    peek: bool,
    spec: String,
    has_partial: bool,
    pstart: i64,
    plen: i64,
}

fn named_item(name: &str) -> Option<FetchKind> {
    Some(match name {
        "FLAGS" => FetchKind::Flags,
        "UID" => FetchKind::Uid,
        "INTERNALDATE" => FetchKind::InternalDate,
        "RFC822.SIZE" => FetchKind::Size,
        "ENVELOPE" => FetchKind::Envelope,
        "BODYSTRUCTURE" => FetchKind::BodyStruct,
        "BODY" => FetchKind::BodyOnly,
        "RFC822" => FetchKind::Rfc822,
        "RFC822.HEADER" => FetchKind::Rfc822Header,
        "RFC822.TEXT" => FetchKind::Rfc822Text,
        _ => return None,
    })
}

fn parse_fetch_items(pc: &mut Pc) -> Option<Vec<FetchItem>> {
    let mut items: Vec<FetchItem> = Vec::new();
    let mut paren = false;
    pc.skipsp();
    if pc.pos < pc.s.len() && pc.s[pc.pos] == b'(' {
        paren = true;
        pc.pos += 1;
    }
    loop {
        pc.skipsp();
        if pc.pos >= pc.s.len() {
            break;
        }
        let c = pc.s[pc.pos];
        if c == b'\r' || c == b'\n' {
            break;
        }
        if paren && c == b')' {
            pc.pos += 1;
            break;
        }
        let st = pc.pos;
        while pc.pos < pc.s.len() {
            let ch = pc.s[pc.pos];
            if ch == b' '
                || ch == b'('
                || ch == b')'
                || ch == b'\r'
                || ch == b'\n'
                || ch == b'['
            {
                break;
            }
            pc.pos += 1;
        }
        let wl = pc.pos - st;
        if wl == 0 || wl > 40 {
            return None;
        }
        let name = bytes2str(&pc.s[st..pc.pos]).to_ascii_uppercase();

        if name == "ALL" || name == "FAST" || name == "FULL" {
            let lst = ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"];
            let cnt = if name == "FAST" {
                3
            } else if name == "ALL" {
                4
            } else {
                5
            };
            for m in lst.iter().take(cnt) {
                match named_item(m) {
                    Some(k) => items.push(FetchItem {
                        kind: k,
                        peek: false,
                        spec: String::new(),
                        has_partial: false,
                        pstart: 0,
                        plen: 0,
                    }),
                    None => return None,
                }
            }
            continue;
        }

        let mut it = FetchItem {
            kind: FetchKind::Flags, /* replaced below */
            peek: false,
            spec: String::new(),
            has_partial: false,
            pstart: 0,
            plen: 0,
        };
        if pc.pos < pc.s.len() && pc.s[pc.pos] == b'[' {
            if name == "BODY.PEEK" {
                it.peek = true;
            } else if name != "BODY" {
                return None;
            }
            pc.pos += 1; /* '[' */
            let close = pc.s[pc.pos..].iter().position(|&c| c == b']')?;
            let slen = close;
            if slen >= 256 {
                return None;
            }
            it.spec = bytes2str(&pc.s[pc.pos..pc.pos + slen]);
            pc.pos += slen + 1;
            if pc.pos < pc.s.len() && pc.s[pc.pos] == b'<' {
                let gt = pc.s[pc.pos..].iter().position(|&c| c == b'>')?;
                let inner = &pc.s[pc.pos + 1..pc.pos + gt];
                /* "<start>.<len>" or "<start>" (fetch to the end); an
                 * unparseable range is simply not a partial (C: sscanf
                 * fails, has_partial stays 0) */
                let inner_s = bytes2str(inner);
                if let Some(dot) = inner_s.find('.') {
                    if let (Ok(a), Ok(b)) = (
                        inner_s[..dot].trim().parse::<i64>(),
                        inner_s[dot + 1..].trim().parse::<i64>(),
                    ) {
                        it.has_partial = true;
                        it.pstart = a;
                        it.plen = b;
                    }
                } else if let Ok(a) = inner_s.trim().parse::<i64>() {
                    it.has_partial = true;
                    it.pstart = a;
                    it.plen = -1; /* to the end of the section */
                }
                pc.pos += gt + 1;
            }
            it.kind = FetchKind::Section;
            items.push(it);
            continue;
        }
        it.kind = named_item(&name)?;
        items.push(it);
    }
    Some(items)
}

fn cmd_fetch(s: &mut Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str, byuid: bool) {
    if s.state < 2 {
        let _ = conn.write_str(&format!("{} BAD No mailbox selected\r\n", tag));
        return;
    }
    let set = match pc.word(300) {
        Some(v) => bytes2str(&v),
        None => {
            let _ = conn.write_str(&format!("{} BAD Bad sequence set\r\n", tag));
            return;
        }
    };
    let items = match parse_fetch_items(pc) {
        Some(v) if !v.is_empty() => v,
        _ => {
            let _ = conn.write_str(&format!("{} BAD Bad fetch items\r\n", tag));
            return;
        }
    };
    let nmax = if byuid { s.uidmax() } else { s.nmsgs() as i64 };
    let mask = match parse_seqset(&set, nmax) {
        Some(m) => m,
        None => {
            let _ = conn.write_str(&format!("{} BAD Bad sequence set\r\n", tag));
            return;
        }
    };
    let md = s.maildir.clone();
    let kws = match &md {
        Some(md) => maildir::kw_load(md),
        None => Vec::new(),
    };

    for idx in 0..s.msgs.len() {
        let i = idx + 1;
        let mut m = s.msgs[idx].clone();
        let key = if byuid { m.uid } else { i as i64 };
        if key < 0 || key > nmax || mask[key as usize] == 0 {
            continue;
        }

        let mut need_data = false;
        let mut need_seen = false;
        for it in &items {
            match it.kind {
                FetchKind::Section => {
                    need_data = true;
                    if !it.peek {
                        need_seen = true;
                    }
                }
                FetchKind::Rfc822 | FetchKind::Rfc822Text => {
                    need_data = true;
                    need_seen = true;
                }
                FetchKind::Rfc822Header | FetchKind::Envelope | FetchKind::BodyOnly | FetchKind::BodyStruct => {
                    need_data = true;
                }
                _ => {}
            }
        }
        let mut newly = false;
        let mut flags = m.flags;
        if need_seen && flags & maildir::MF_SEEN == 0 && !s.readonly {
            let nf = flags | maildir::MF_SEEN;
            if let Some(md) = &md {
                /* L-6: set_flags renames the file — the recorded path
                 * must follow it */
                if let Ok(newf) = maildir::set_flags(md, &m.base, nf) {
                    flags = nf;
                    newly = true;
                    s.msgs[idx].fname = newf.clone();
                    m.fname = newf; /* this message's own reads follow it */
                }
            }
        }
        if newly {
            s.msgs[idx].flags = flags;
        }
        let mflags = MailMsg {
            flags,
            ..m.clone()
        };
        let data: Option<Vec<u8>> = if need_data {
            maildir::msg_read(&m.fname).ok()
        } else {
            None
        };
        let root: Option<MimeNode> = match &data {
            Some(d) => mime::mime_parse(d, 0, d.len()),
            None => None,
        };

        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(format!("* {} FETCH (", i).as_bytes());
        let mut first = true;
        if newly {
            out.extend_from_slice(format!("FLAGS ({})", msg_flags_str(&mflags, &kws)).as_bytes());
            first = false;
        }
        for it in &items {
            if !first {
                out.push(b' ');
            }
            first = false;
            match it.kind {
                FetchKind::Flags => {
                    out.extend_from_slice(format!("FLAGS ({})", msg_flags_str(&mflags, &kws)).as_bytes());
                }
                FetchKind::Uid => {
                    out.extend_from_slice(format!("UID {}", m.uid).as_bytes());
                }
                FetchKind::InternalDate => {
                    out.extend_from_slice(
                        format!("INTERNALDATE \"{}\"", util::imap_internaldate(m.idate)).as_bytes(),
                    );
                }
                FetchKind::Size => {
                    out.extend_from_slice(format!("RFC822.SIZE {}", m.size).as_bytes());
                }
                FetchKind::Envelope => {
                    let mut e = String::new();
                    if let (Some(d), Some(r)) = (&data, &root) {
                        build_envelope(d, r, &mut e);
                    } else {
                        e = "NIL".into();
                    }
                    out.extend_from_slice(format!("ENVELOPE {}", e).as_bytes());
                }
                FetchKind::BodyOnly | FetchKind::BodyStruct => {
                    let mut e = String::new();
                    if let (Some(d), Some(r)) = (&data, &root) {
                        bs_node(d, r, it.kind == FetchKind::BodyStruct, &mut e);
                    } else {
                        e = "NIL".into();
                    }
                    let label = if it.kind == FetchKind::BodyStruct {
                        "BODYSTRUCTURE"
                    } else {
                        "BODY"
                    };
                    out.extend_from_slice(format!("{} {}", label, e).as_bytes());
                }
                FetchKind::Section | FetchKind::Rfc822 | FetchKind::Rfc822Header | FetchKind::Rfc822Text => {
                    let (label, spec, isect): (&str, &str, bool) = match it.kind {
                        FetchKind::Section => ("BODY", it.spec.as_str(), true),
                        FetchKind::Rfc822 => ("RFC822", "", false),
                        FetchKind::Rfc822Header => ("RFC822.HEADER", "", false),
                        _ => ("RFC822.TEXT", "", false),
                    };
                    let macro_spec = spec_for(it.kind);
                    let sec = match &data {
                        Some(d) => fetch_section(
                            d,
                            if isect { spec } else { macro_spec.as_str() },
                        ),
                        None => None,
                    };
                    let sec = match sec {
                        Some(v) => v,
                        None => {
                            if it.kind == FetchKind::Rfc822 {
                                out.extend_from_slice(b"RFC822 NIL");
                            } else {
                                out.extend_from_slice(format!("{}[{}] NIL", label, it.spec).as_bytes());
                            }
                            continue;
                        }
                    };
                    if it.has_partial && it.kind == FetchKind::Section {
                        let start = it.pstart;
                        let avail = (sec.len() as i64 - start).max(0);
                        let want = if it.plen < 0 { avail } else { it.plen };
                        let nn = want.min(avail).max(0);
                        out.extend_from_slice(
                            format!("{}[{}]<{}> {{{}}}\r\n", label, it.spec, start, nn).as_bytes(),
                        );
                        let off = if start >= 0 && start <= sec.len() as i64 {
                            start as usize
                        } else {
                            sec.len()
                        };
                        out.extend_from_slice(&sec[off..(off + nn as usize)]);
                    } else if it.kind == FetchKind::Rfc822 {
                        out.extend_from_slice(format!("RFC822 {{{}}}\r\n", sec.len()).as_bytes());
                        out.extend_from_slice(&sec);
                    } else {
                        out.extend_from_slice(
                            format!("{}[{}] {{{}}}\r\n", label, it.spec, sec.len())
                                .as_bytes(),
                        );
                        out.extend_from_slice(&sec);
                    }
                }
            }
        }
        out.push(b')');
        out.extend_from_slice(b"\r\n");
        let _ = conn.write_all(&out);
    }
    let _ = conn.write_str(&format!("{} OK FETCH completed\r\n", tag));
}

/* the section spec fetched for the RFC822.* macros */
fn spec_for(kind: FetchKind) -> String {
    match kind {
        FetchKind::Rfc822Header => "HEADER".to_string(),
        FetchKind::Rfc822Text => "TEXT".to_string(),
        _ => String::new(),
    }
}

/* ------------------------------------------------------------------ */
/* STORE                                                               */
/* ------------------------------------------------------------------ */

fn cmd_store(s: &mut Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str, byuid: bool) {
    if s.state < 2 {
        let _ = conn.write_str(&format!("{} BAD No mailbox selected\r\n", tag));
        return;
    }
    let set = match pc.word(300) {
        Some(v) => bytes2str(&v),
        None => {
            let _ = conn.write_str(&format!("{} BAD Bad STORE arguments\r\n", tag));
            return;
        }
    };
    let item = match pc.word(64) {
        Some(v) => bytes2str(&v),
        None => {
            let _ = conn.write_str(&format!("{} BAD Bad STORE arguments\r\n", tag));
            return;
        }
    };
    let mut op = 0u8;
    let mut fl = item.as_str();
    if fl.starts_with('+') {
        op = 1;
        fl = &fl[1..];
    } else if fl.starts_with('-') {
        op = 2;
        fl = &fl[1..];
    }
    let mut silent = false;
    if fl.len() >= 12 && fl[..12].eq_ignore_ascii_case("FLAGS.SILENT") {
        silent = true;
    } else if fl.len() < 5 || !fl[..5.min(fl.len())].eq_ignore_ascii_case("FLAGS") {
        let _ = conn.write_str(&format!("{} BAD Unknown STORE item\r\n", tag));
        return;
    }
    if s.readonly {
        let _ = conn.write_str(&format!("{} NO Mailbox is read-only\r\n", tag));
        return;
    }
    let md = s.maildir.clone();
    let mut kws = match &md {
        Some(md) => maildir::kw_load(md),
        None => Vec::new(),
    };
    let bits = match parse_flags_list(pc, &mut kws, md.as_deref()) {
        Some(b) => b,
        None => {
            let _ = conn.write_str(&format!("{} BAD Bad flag list\r\n", tag));
            return;
        }
    };

    let nmax = if byuid { s.uidmax() } else { s.nmsgs() as i64 };
    let mask = match parse_seqset(&set, nmax) {
        Some(m) => m,
        None => {
            let _ = conn.write_str(&format!("{} BAD Bad sequence set\r\n", tag));
            return;
        }
    };
    for idx in 0..s.msgs.len() {
        let i = idx + 1;
        let key = if byuid { s.msgs[idx].uid } else { i as i64 };
        if key < 0 || key > nmax || mask[key as usize] == 0 {
            continue;
        }
        let nf = if op == 1 {
            s.msgs[idx].flags | bits
        } else if op == 2 {
            s.msgs[idx].flags & !bits
        } else {
            bits
        };
        if nf != s.msgs[idx].flags {
            if let Some(md) = &md {
                if let Ok(newf) = maildir::set_flags(md, &s.msgs[idx].base, nf) {
                    s.msgs[idx].flags = nf;
                    s.msgs[idx].fname = newf;
                }
            }
        }
        if !silent {
            let fs = msg_flags_str(&s.msgs[idx], &kws);
            let _ = conn.write_str(&format!("* {} FETCH (FLAGS ({}))\r\n", i, fs));
        }
    }
    let _ = conn.write_str(&format!("{} OK STORE completed\r\n", tag));
}

/* ------------------------------------------------------------------ */
/* SEARCH                                                              */
/* ------------------------------------------------------------------ */

struct SearchKey {
    op: SearchOp,
}

enum SearchOp {
    All,
    Or(Box<SearchKey>, Box<SearchKey>),
    Not(Box<SearchKey>),
    List(Vec<SearchKey>),
    Flags { bit: u32, inv: bool },
    New,
    Old,
    Recent,
    /* 0..6: From/To/Cc/Bcc/Subject/BODY/TEXT · 7: HEADER field/value */
    Text { kind: usize, a1: String, a2: String },
    Size { inv: bool, n: i64 },
    /* sent: 'S' sent date / 'I' internal date · cmp: '<' '=' '>' */
    Date { sent: bool, cmp: u8, t: i64 },
    Uid { set: String, num: i64, mask: Option<Vec<u8>> },
    SeqSet { set: String, num: i64, mask: Option<Vec<u8>> },
}

fn search_parse(pc: &mut Pc, depth: usize) -> Option<SearchKey> {
    if depth > 24 {
        return None;
    }
    pc.skipsp();
    if pc.pos >= pc.s.len() {
        return None;
    }
    if pc.s[pc.pos] == b'(' {
        pc.pos += 1;
        let mut list: Vec<SearchKey> = Vec::new();
        loop {
            pc.skipsp();
            if pc.pos >= pc.s.len() {
                return None;
            }
            if pc.s[pc.pos] == b')' {
                pc.pos += 1;
                break;
            }
            let sub = search_parse(pc, depth + 1)?;
            list.push(sub);
        }
        if list.is_empty() {
            return None;
        }
        return Some(SearchKey {
            op: SearchOp::List(list),
        });
    }
    let word = pc.word(64)?;
    let word = bytes2str(&word).to_ascii_uppercase();

    let op = if word == "ALL" {
        SearchOp::All
    } else if word == "OR" {
        let a = search_parse(pc, depth + 1)?;
        let b = search_parse(pc, depth + 1)?;
        SearchOp::Or(Box::new(a), Box::new(b))
    } else if word == "NOT" {
        let a = search_parse(pc, depth + 1)?;
        SearchOp::Not(Box::new(a))
    } else if word == "SEEN" {
        SearchOp::Flags { bit: maildir::MF_SEEN, inv: false }
    } else if word == "UNSEEN" {
        SearchOp::Flags { bit: maildir::MF_SEEN, inv: true }
    } else if word == "ANSWERED" {
        SearchOp::Flags { bit: maildir::MF_ANSWERED, inv: false }
    } else if word == "UNANSWERED" {
        SearchOp::Flags { bit: maildir::MF_ANSWERED, inv: true }
    } else if word == "FLAGGED" {
        SearchOp::Flags { bit: maildir::MF_FLAGGED, inv: false }
    } else if word == "UNFLAGGED" {
        SearchOp::Flags { bit: maildir::MF_FLAGGED, inv: true }
    } else if word == "DELETED" {
        SearchOp::Flags { bit: maildir::MF_DELETED, inv: false }
    } else if word == "UNDELETED" {
        SearchOp::Flags { bit: maildir::MF_DELETED, inv: true }
    } else if word == "DRAFT" {
        SearchOp::Flags { bit: maildir::MF_DRAFT, inv: false }
    } else if word == "UNDRAFT" {
        SearchOp::Flags { bit: maildir::MF_DRAFT, inv: true }
    } else if word == "NEW" {
        SearchOp::New
    } else if word == "OLD" {
        SearchOp::Old
    } else if word == "RECENT" {
        SearchOp::Recent
    } else if matches!(
        word.as_str(),
        "FROM" | "TO" | "CC" | "BCC" | "SUBJECT" | "BODY" | "TEXT"
    ) {
        let kind = match word.as_str() {
            "FROM" => 0,
            "TO" => 1,
            "CC" => 2,
            "BCC" => 3,
            "SUBJECT" => 4,
            "BODY" => 5,
            _ => 6,
        };
        let a = pc.astring()?;
        SearchOp::Text { kind, a1: bytes2str(&a), a2: String::new() }
    } else if word == "HEADER" {
        let a = pc.astring()?;
        let b = pc.astring()?;
        SearchOp::Text { kind: 7, a1: bytes2str(&a), a2: bytes2str(&b) }
    } else if word == "LARGER" || word == "SMALLER" {
        let w = pc.word(64)?;
        let n: i64 = bytes2str(&w).trim().parse().unwrap_or(0);
        SearchOp::Size { inv: word == "SMALLER", n }
    } else if matches!(
        word.as_str(),
        "BEFORE" | "ON" | "SINCE" | "SENTBEFORE" | "SENTON" | "SENTSINCE"
    ) {
        /* SENT* keys compare the Date: header; BEFORE/ON/SINCE compare
         * INTERNALDATE — SINCE also starts with 'S', so match the full
         * prefix instead of the first byte */
        let sent = word.starts_with("SENT");
        let cmp = if word.ends_with("BEFORE") {
            b'<'
        } else if word.ends_with("ON") {
            b'='
        } else {
            b'>'
        };
        let a = pc.astring()?;
        let t = util::parse_imap_datetime(&bytes2str(&a))?;
        SearchOp::Date { sent, cmp, t }
    } else if word == "UID" {
        let a = pc.astring()?;
        SearchOp::Uid { set: bytes2str(&a), num: 0, mask: None }
    } else {
        /* a bare sequence set */
        let is_set = word
            .chars()
            .all(|c| c.is_ascii_digit() || c == '*' || c == ':' || c == ',');
        if !is_set {
            return None;
        }
        SearchOp::SeqSet { set: word, num: 0, mask: None }
    };
    Some(SearchKey { op })
}

fn search_prep(s: &Sess, k: &mut SearchKey) -> Option<()> {
    match &mut k.op {
        SearchOp::Uid { set, num, mask } => {
            let nmax = s.uidmax();
            *num = nmax;
            *mask = Some(parse_seqset(set, nmax)?);
            Some(())
        }
        SearchOp::SeqSet { set, num, mask } => {
            let nmax = s.nmsgs() as i64;
            *num = nmax;
            *mask = Some(parse_seqset(set, nmax)?);
            Some(())
        }
        SearchOp::Or(a, b) => {
            search_prep(s, a)?;
            search_prep(s, b)
        }
        SearchOp::Not(a) => search_prep(s, a),
        SearchOp::List(list) => {
            for x in list.iter_mut() {
                search_prep(s, x)?;
            }
            Some(())
        }
        _ => Some(()),
    }
}

fn day_ymd(t: i64) -> (i64, i64, i64) {
    use chrono::{Datelike, TimeZone};
    match chrono::Local.timestamp_opt(t, 0) {
        l if l.single().is_some() => {
            let d = l.single().unwrap();
            (d.year() as i64, d.month() as i64, d.day() as i64)
        }
        l if l.latest().is_some() => {
            let d = l.latest().unwrap();
            (d.year() as i64, d.month() as i64, d.day() as i64)
        }
        l if l.earliest().is_some() => {
            let d = l.earliest().unwrap();
            (d.year() as i64, d.month() as i64, d.day() as i64)
        }
        _ => (0, 0, 0),
    }
}

fn search_eval(s: &Sess, k: &SearchKey, seq: usize, m: &MailMsg, cache: &mut Option<Vec<u8>>) -> bool {
    match &k.op {
        SearchOp::All => true,
        SearchOp::List(list) => list.iter().all(|x| search_eval(s, x, seq, m, cache)),
        SearchOp::Or(a, b) => {
            search_eval(s, a, seq, m, cache) || search_eval(s, b, seq, m, cache)
        }
        SearchOp::Not(a) => !search_eval(s, a, seq, m, cache),
        SearchOp::Flags { bit, inv } => {
            let r = m.flags & bit != 0;
            if *inv {
                !r
            } else {
                r
            }
        }
        SearchOp::Recent => m.recent,
        SearchOp::New => m.recent && m.flags & maildir::MF_SEEN == 0,
        SearchOp::Old => !m.recent,
        SearchOp::Size { inv, n } => {
            if *inv {
                m.size < *n
            } else {
                m.size > *n
            }
        }
        SearchOp::Text { kind, a1, a2 } => {
            if cache.is_none() {
                *cache = maildir::msg_read(&m.fname).ok();
            }
            let data = cache.as_deref().unwrap_or(&[]);
            let bs = find_blank_line(data).unwrap_or(data.len());
            if *kind == 5 || *kind == 6 {
                /* BODY searches the body region, TEXT the whole message */
                let hay = if *kind == 6 { data } else { &data[bs..] };
                return ci_contains(hay, a1.as_bytes());
            }
            if *kind == 7 {
                /* N-3: HEADER <field> <string> matches the VALUE */
                let v = mime::header_get(data, 0, bs, a1);
                if v.is_empty() {
                    return false; /* header not present */
                }
                if a2.is_empty() {
                    return true; /* empty string: presence only */
                }
                return ci_contains(v.as_bytes(), a2.as_bytes());
            }
            let names = ["From", "To", "Cc", "Bcc", "Subject"];
            let v = mime::header_get(data, 0, bs, names[*kind]);
            ci_contains(v.as_bytes(), a1.as_bytes())
        }
        SearchOp::Date { sent, cmp, t } => {
            let mt = if !*sent {
                m.idate
            } else {
                if cache.is_none() {
                    *cache = maildir::msg_read(&m.fname).ok();
                }
                let data = cache.as_deref().unwrap_or(&[]);
                let bs = find_blank_line(data).unwrap_or(data.len());
                let v = mime::header_get(data, 0, bs, "Date");
                match util::parse_rfc5322_date(&v) {
                    Some(t2) => t2,
                    None => return false,
                }
            };
            let (y1, m1, d1) = day_ymd(*t);
            let (y2, m2, d2) = day_ymd(mt);
            let c = if y1 != y2 {
                if y1 < y2 {
                    -1
                } else {
                    1
                }
            } else if m1 != m2 {
                if m1 < m2 {
                    -1
                } else {
                    1
                }
            } else if d1 != d2 {
                if d1 < d2 {
                    -1
                } else {
                    1
                }
            } else {
                0
            };
            match cmp {
                b'<' => c > 0,
                b'>' => c <= 0,
                _ => c == 0,
            }
        }
        SearchOp::Uid { num, mask, .. } => {
            mask.as_ref().map_or(false, |mk| {
                m.uid >= 1 && m.uid <= *num && (m.uid as usize) < mk.len() && mk[m.uid as usize] != 0
            })
        }
        SearchOp::SeqSet { num, mask, .. } => {
            mask.as_ref().map_or(false, |mk| {
                seq >= 1
                    && (seq as i64) <= *num
                    && seq < mk.len()
                    && mk[seq] != 0
            })
        }
    }
}

fn cmd_search(s: &Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str, byuid: bool) {
    if s.state < 2 {
        let _ = conn.write_str(&format!("{} BAD No mailbox selected\r\n", tag));
        return;
    }
    /* optional CHARSET specifier */
    {
        let mut tmp = Pc { s: pc.s, pos: pc.pos };
        tmp.skipsp();
        if let Some(w) = tmp.word(16) {
            if bytes2str(&w).eq_ignore_ascii_case("CHARSET") {
                let cs = tmp.astring();
                let ok = cs.as_ref().map_or(false, |c| {
                    let c = bytes2str(c);
                    c.eq_ignore_ascii_case("US-ASCII") || c.eq_ignore_ascii_case("UTF-8")
                });
                if !ok {
                    let _ = conn.write_str(&format!(
                        "{} NO [BADCHARSET (US-ASCII UTF-8)] Charset not supported\r\n",
                        tag
                    ));
                    return;
                }
                pc.pos = tmp.pos;
            }
        }
    }
    /* RFC 3501 6.4.4: multiple search keys are implicitly ANDed — e.g.
     * Outlook's `UID SEARCH 1:* SINCE <date>` sends a seq-set and a date
     * criterion in one key list. Collect all of them into one node, or
     * such clients never discover new mail. */
    let mut subs: Vec<SearchKey> = Vec::new();
    loop {
        match search_parse(pc, 0) {
            Some(sub) => subs.push(sub),
            None => break,
        }
    }
    let mut k = match subs.len() {
        0 => {
            let _ = conn.write_str(&format!("{} BAD Bad search key\r\n", tag));
            return;
        }
        1 => subs.remove(0),
        _ => SearchKey {
            op: SearchOp::List(subs),
        },
    };
    if !pc.end() {
        let _ = conn.write_str(&format!("{} BAD Bad search key\r\n", tag));
        return;
    }
    if search_prep(s, &mut k).is_none() {
        let _ = conn.write_str(&format!("{} NO Search failed\r\n", tag));
        return;
    }
    let mut res = String::new();
    for (idx, m) in s.msgs.iter().enumerate() {
        let seq = idx + 1;
        /* per-message content cache; must not leak across messages */
        let mut cache: Option<Vec<u8>> = None;
        if search_eval(s, &k, seq, m, &mut cache) {
            res.push_str(&format!(
                "{} ",
                if byuid { m.uid } else { seq as i64 }
            ));
        }
    }
    let _ = conn.write_str(&format!("* SEARCH {}\r\n", res));
    let _ = conn.write_str(&format!("{} OK SEARCH completed\r\n", tag));
}

/* ------------------------------------------------------------------ */
/* COPY / MOVE                                                         */
/* ------------------------------------------------------------------ */

/* append uids as an IMAP uid-set, compressing consecutive runs ("1,3,5:7") */
fn append_uidset(out: &mut String, uids: &[i64]) {
    let mut i = 0;
    while i < uids.len() {
        let mut j = i;
        while j + 1 < uids.len() && uids[j + 1] == uids[j] + 1 {
            j += 1;
        }
        if i > 0 {
            out.push(',');
        }
        if j > i {
            out.push_str(&format!("{}:{}", uids[i], uids[j]));
        } else {
            out.push_str(&format!("{}", uids[i]));
        }
        i = j + 1;
    }
}

struct CopyItem {
    seq: usize,
    srcuid: i64,
    base: String,
}

fn cmd_copy(s: &mut Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str, byuid: bool, is_move: bool) {
    if s.state < 2 {
        let _ = conn.write_str(&format!("{} BAD No mailbox selected\r\n", tag));
        return;
    }
    let set = match pc.word(300) {
        Some(v) => bytes2str(&v),
        None => {
            let _ = conn.write_str(&format!("{} BAD Bad sequence set\r\n", tag));
            return;
        }
    };
    let folder = pc.astring().map(|v| folder_norm(&bytes2str(&v)));
    let md = match &folder {
        Some(f) => maildir::folder_path(s.cfg, &s.user, f),
        None => None,
    };
    let md = match md {
        Some(md) if maildir::folder_exists(&md) => md,
        _ => {
            let _ = conn.write_str(&format!("{} NO [TRYCREATE] No such mailbox\r\n", tag));
            return;
        }
    };
    if s.readonly && is_move {
        let _ = conn.write_str(&format!("{} NO Mailbox is read-only\r\n", tag));
        return;
    }
    let nmax = if byuid { s.uidmax() } else { s.nmsgs() as i64 };
    let mask = match parse_seqset(&set, nmax) {
        Some(m) => m,
        None => {
            let _ = conn.write_str(&format!("{} BAD Bad sequence set\r\n", tag));
            return;
        }
    };
    /* deliver every copy and remember its Maildir base name */
    let mut items: Vec<CopyItem> = Vec::new();
    for (idx, m) in s.msgs.clone().iter().enumerate() {
        let i = idx + 1;
        let key = if byuid { m.uid } else { i as i64 };
        if key < 0 || key > nmax || mask[key as usize] == 0 {
            continue;
        }
        let data = match maildir::msg_read(&m.fname) {
            Ok(d) => d,
            Err(_) => continue,
        };
        match maildir::deliver(
            &md,
            &data,
            m.flags,
            0,
            &s.cfg.hostname,
            s.cfg.mailbox_quota,
        ) {
            Ok(base) => items.push(CopyItem {
                seq: i,
                srcuid: m.uid,
                base,
            }),
            Err(_) => continue,
        }
    }
    if items.is_empty() {
        let _ = conn.write_str(&format!("{} NO No matching messages\r\n", tag));
        return;
    }

    /* the UIDs of exactly the messages just delivered are assigned and
     * read back from the target's uidlist in one locked step (C-15) */
    let bases: Vec<&str> = items.iter().map(|it| it.base.as_str()).collect();
    let resolved = maildir::uid_assign(&md, &bases);
    let (v1, srcuids, dstuids) = match resolved {
        Some((dst, v, _un)) => {
            let src: Vec<i64> = items.iter().map(|it| it.srcuid).collect();
            (v, src, dst)
        }
        None => (0, Vec::new(), Vec::new()),
    };

    if is_move {
        log::msg(
            log::DEBUG,
            format!(
                "imap: MOVE {} -> {}, {} messages",
                s.maildir
                    .as_ref()
                    .map(|m| m.display().to_string())
                    .unwrap_or_default(),
                md.display(),
                items.len()
            ),
        );
        /* emit untagged EXPUNGE descending by original sequence */
        for it in items.iter().rev() {
            if let Some(sm) = s.maildir.as_ref() {
                let _ = maildir::expunge_base(sm, &s.msgs[it.seq - 1].base);
            }
            let _ = conn.write_str(&format!("* {} EXPUNGE\r\n", it.seq));
        }
        let mut w = 0usize;
        for i in 0..s.msgs.len() {
            let moved = items.iter().any(|it| it.seq == i + 1);
            if !moved {
                s.msgs[w] = s.msgs[i].clone();
                w += 1;
            }
        }
        s.msgs.truncate(w);
    }

    let mut resp;
    if dstuids.is_empty() && !items.is_empty() {
        resp = format!(
            "{} NO [SERVERBUG] Could not resolve the UIDs of the copied messages\r\n",
            tag
        );
    } else {
        resp = format!("{} OK [COPYUID {} ", tag, v1);
        append_uidset(&mut resp, &srcuids);
        resp.push(' ');
        append_uidset(&mut resp, &dstuids);
        resp.push_str(&format!(
            "] {} completed\r\n",
            if is_move { "MOVE" } else { "COPY" }
        ));
    }
    let _ = conn.write_str(&resp);
}

/* ------------------------------------------------------------------ */
/* APPEND                                                              */
/* ------------------------------------------------------------------ */

fn cmd_append(s: &mut Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str) {
    let folder = pc.astring().map(|v| folder_norm(&bytes2str(&v)));
    let md = match &folder {
        Some(f) if auth::valid_foldername(f) => maildir::folder_path(s.cfg, &s.user, f),
        _ => None,
    };
    let md = match md {
        Some(md) if maildir::folder_exists(&md) => md,
        _ => {
            let _ = conn.write_str(&format!("{} NO [TRYCREATE] No such mailbox\r\n", tag));
            return;
        }
    };
    let mut kws = maildir::kw_load(&md);
    let mut flags = 0u32;
    {
        let mut tmp = Pc { s: pc.s, pos: pc.pos };
        tmp.skipsp();
        if tmp.pos < tmp.s.len() && tmp.s[tmp.pos] == b'(' {
            if let Some(b) = parse_flags_list(pc, &mut kws, Some(md.as_path())) {
                flags = b;
            }
        }
    }
    let mut idate = 0i64;
    pc.skipsp();
    if pc.pos < pc.s.len() && pc.s[pc.pos] == b'"' {
        if let Some(dt) = pc.astring() {
            idate = util::parse_imap_datetime(&bytes2str(&dt)).unwrap_or(0);
        }
    }
    let mlen_bytes = match pc.astring() {
        Some(v) => v,
        None => {
            let _ = conn.write_str(&format!("{} BAD Message literal required\r\n", tag));
            return;
        }
    };
    if mlen_bytes.len() as i64 > s.cfg.max_mail_size {
        let _ = conn.write_str(&format!("{} NO [TOOBIG] Message too large\r\n", tag));
        return;
    }
    let drc = maildir::deliver(
        &md,
        &mlen_bytes,
        flags,
        idate,
        &s.cfg.hostname,
        s.cfg.mailbox_quota,
    );
    let base = match drc {
        Ok(b) => b,
        Err(maildir::DeliverErr::Quota) => {
            let _ = conn.write_str(&format!("{} NO Mailbox is full (quota exceeded)\r\n", tag));
            return;
        }
        Err(maildir::DeliverErr::Io) => {
            let _ = conn.write_str(&format!("{} NO Server storage failure\r\n", tag));
            return;
        }
    };

    /* UIDs are assigned lazily by scans, so APPEND names its own now */
    let selected_here =
        s.state == 2 && s.maildir.as_deref() == Some(md.as_path()) && !s.readonly;
    let (v, newuid) = match maildir::uid_assign(&md, &[base.as_str()]) {
        Some((_uids, v, _un)) => (v, _uids[0]),
        None => (0, 0),
    };

    /* the session view follows when appending into the selected mailbox */
    if selected_here {
        if let Ok(sr) = maildir::scan_ex(&md, true) {
            let recent = sr.msgs.iter().filter(|m| m.recent).count();
            s.msgs = sr.msgs;
            let _ = conn.write_str(&format!("* {} EXISTS\r\n", s.msgs.len()));
            let _ = conn.write_str(&format!("* {} RECENT\r\n", recent));
        }
    }
    if newuid > 0 {
        let _ = conn.write_str(&format!(
            "{} OK [APPENDUID {} {}] APPEND completed\r\n",
            tag, v, newuid
        ));
    } else {
        let _ = conn.write_str(&format!("{} OK APPEND completed\r\n", tag));
    }
}

/* ------------------------------------------------------------------ */
/* LIST / LSUB / STATUS                                                */
/* ------------------------------------------------------------------ */

fn cmd_list(s: &Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str) {
    let ref_ = pc.astring();
    let pat = pc.astring();
    let (ref_, pat) = match (ref_, pat) {
        (Some(r), Some(p)) => (r, p),
        _ => {
            let _ = conn.write_str(&format!("{} BAD Bad LIST arguments\r\n", tag));
            return;
        }
    };
    if pat.is_empty() {
        let _ = conn.write_str("* LIST (\\Noselect) \".\" \"\"\r\n");
        let _ = conn.write_str(&format!("{} OK LIST completed\r\n", tag));
        return;
    }
    let mut full = bytes2str(&ref_);
    full.push_str(&bytes2str(&pat));
    full = folder_decode(&full); /* match against UTF-8 names */
    let names = maildir::list_folders(s.cfg, &s.user);
    for name in &names {
        if !wildmatch(&full, name, '.') {
            continue;
        }
        let bl = name.len();
        let has = names.iter().any(|o| {
            o != name && o.len() > bl && o.as_bytes()[bl] == b'.' && o.starts_with(name)
        });
        /* RFC 6154 SPECIAL-USE */
        let mut spat: Option<&str> = None;
        if !has {
            for (si, spname) in maildir::SPECIAL_FOLDERS.iter().enumerate() {
                if name == spname {
                    spat = Some(maildir::SPECIAL_ATTRS[si]);
                    break;
                }
            }
        }
        let attr = spat.unwrap_or(if has { "\\HasChildren" } else { "\\HasNoChildren" });
        let en = folder_encode(name);
        let _ = conn.write_str(&format!("* LIST ({}) \".\" {}\r\n", attr, qstr(&en)));
    }
    let _ = conn.write_str(&format!("{} OK LIST completed\r\n", tag));
}

fn cmd_status(s: &Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str) {
    let folder = pc.astring().map(|v| folder_norm(&bytes2str(&v)));
    let folder = match folder {
        Some(f) => f,
        None => {
            let _ = conn.write_str(&format!("{} BAD Bad STATUS arguments\r\n", tag));
            return;
        }
    };
    let md = match maildir::folder_path(s.cfg, &s.user, &folder) {
        Some(md) if maildir::folder_exists(&md) => md,
        _ => {
            let _ = conn.write_str(&format!("{} NO No such mailbox\r\n", tag));
            return;
        }
    };
    let mut items: Vec<String> = Vec::new();
    pc.skipsp();
    if pc.pos < pc.s.len() && pc.s[pc.pos] == b'(' {
        pc.pos += 1;
    }
    loop {
        pc.skipsp();
        if pc.pos >= pc.s.len() {
            break;
        }
        if pc.s[pc.pos] == b')' {
            pc.pos += 1;
            break;
        }
        match pc.word(24) {
            Some(w) if items.len() < 8 => items.push(bytes2str(&w).to_ascii_uppercase()),
            _ => break,
        }
    }
    /* a failed scan reads as an empty mailbox with zero UIDs, like C */
    let (msgs, uidvalidity, uidnext) = match maildir::scan_ex(&md, false) {
        Ok(sr) => (sr.msgs, sr.uidvalidity, sr.uidnext),
        Err(_) => (Vec::new(), 0i64, 0i64),
    };
    let rec = msgs.iter().filter(|m| m.recent).count();
    let unseen = msgs.iter().filter(|m| m.flags & maildir::MF_SEEN == 0).count();
    let canon = if folder.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_string()
    } else {
        folder.clone()
    };
    let mut b = String::from("* STATUS ");
    b.push_str(&qstr(&canon));
    b.push_str(" (");
    let mut first = true;
    for it in &items {
        if !first {
            b.push(' ');
        }
        first = false;
        match it.as_str() {
            "MESSAGES" => b.push_str(&format!("MESSAGES {}", msgs.len())),
            "RECENT" => b.push_str(&format!("RECENT {}", rec)),
            "UIDNEXT" => b.push_str(&format!("UIDNEXT {}", uidnext)),
            "UIDVALIDITY" => b.push_str(&format!("UIDVALIDITY {}", uidvalidity)),
            "UNSEEN" => b.push_str(&format!("UNSEEN {}", unseen)),
            _ => {}
        }
    }
    b.push_str(")\r\n");
    let _ = conn.write_str(&b);
    let _ = conn.write_str(&format!("{} OK STATUS completed\r\n", tag));
}

/* ------------------------------------------------------------------ */
/* SELECT / CLOSE / EXPUNGE                                            */
/* ------------------------------------------------------------------ */

fn cmd_select(s: &mut Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str, examine: bool) {
    let folder = pc.astring().map(|v| folder_norm(&bytes2str(&v)));
    let folder = match folder {
        Some(f) => f,
        None => {
            let _ = conn.write_str(&format!("{} NO No such mailbox\r\n", tag));
            return;
        }
    };
    let md = match maildir::folder_path(s.cfg, &s.user, &folder) {
        Some(md) if maildir::folder_exists(&md) => md,
        _ => {
            let _ = conn.write_str(&format!("{} NO No such mailbox\r\n", tag));
            return;
        }
    };
    let sr = match maildir::scan_ex(&md, !examine) {
        Ok(sr) => sr,
        Err(_) => {
            let _ = conn.write_str(&format!("{} NO Mailbox scan failed\r\n", tag));
            return;
        }
    };
    s.msgs = sr.msgs;
    s.readonly = examine;
    s.maildir = Some(md.clone());
    s.folder = folder.clone();
    s.state = 2;
    let recent = s.msgs.iter().filter(|m| m.recent).count();
    let first_unseen = s
        .msgs
        .iter()
        .position(|m| m.flags & maildir::MF_SEEN == 0)
        .map(|p| p + 1);
    let _ = conn.write_str("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n");
    let _ = conn.write_str(&format!("* {} EXISTS\r\n", s.msgs.len()));
    let _ = conn.write_str(&format!("* {} RECENT\r\n", recent));
    if let Some(fu) = first_unseen {
        let _ = conn.write_str(&format!("* OK [UNSEEN {}] First unseen message\r\n", fu));
    }
    if examine {
        let _ = conn.write_str("* OK [PERMANENTFLAGS ()] Read-only mailbox\r\n");
    } else {
        let _ = conn.write_str(
            "* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Flags permitted\r\n",
        );
    }
    let _ = conn.write_str(&format!("* OK [UIDVALIDITY {}] UIDs valid\r\n", sr.uidvalidity));
    let _ = conn.write_str(&format!("* OK [UIDNEXT {}] Predicted next UID\r\n", sr.uidnext));
    let _ = conn.write_str(&format!(
        "{} OK [{}] {} completed\r\n",
        tag,
        if examine { "READ-ONLY" } else { "READ-WRITE" },
        if examine { "EXAMINE" } else { "SELECT" }
    ));
}

fn cmd_close(s: &mut Sess, conn: &mut ProtoConn, tag: &str, expunge: bool) {
    if s.state < 2 {
        let _ = conn.write_str(&format!("{} BAD No mailbox selected\r\n", tag));
        return;
    }
    if expunge && !s.readonly {
        if let Some(md) = &s.maildir {
            for m in &s.msgs {
                if m.flags & maildir::MF_DELETED != 0 {
                    let _ = maildir::expunge_base(md, &m.base);
                }
            }
        }
    }
    s.msgs.clear();
    s.state = 1;
    let _ = conn.write_str(&format!(
        "{} OK {} completed\r\n",
        tag,
        if expunge { "CLOSE" } else { "UNSELECT" }
    ));
}

fn cmd_expunge(s: &mut Sess, conn: &mut ProtoConn, tag: &str, byuid: bool, set: Option<&str>) {
    if s.state < 2 {
        let _ = conn.write_str(&format!("{} BAD No mailbox selected\r\n", tag));
        return;
    }
    if s.readonly {
        let _ = conn.write_str(&format!("{} NO Mailbox is read-only\r\n", tag));
        return;
    }
    /* UID EXPUNGE (RFC 4315): only messages BOTH flagged \Deleted AND in
     * the given UID set */
    let mask = if byuid {
        match set {
            Some(st) => {
                let nmax = s.uidmax();
                match parse_seqset(st, nmax) {
                    Some(m) => Some((m, nmax)),
                    None => {
                        let _ =
                            conn.write_str(&format!("{} BAD Bad UID EXPUNGE sequence set\r\n", tag));
                        return;
                    }
                }
            }
            None => {
                let _ = conn.write_str(&format!("{} BAD Bad UID EXPUNGE sequence set\r\n", tag));
                return;
            }
        }
    } else {
        None
    };
    /* descending original sequence numbers so client renumbering works */
    for i in (0..s.msgs.len()).rev() {
        if let Some((mk, nmax)) = &mask {
            let key = s.msgs[i].uid;
            if key < 1 || key > *nmax || (key as usize) >= mk.len() || mk[key as usize] == 0 {
                continue;
            }
        }
        if s.msgs[i].flags & maildir::MF_DELETED != 0 {
            if let Some(md) = &s.maildir {
                if maildir::expunge_base(md, &s.msgs[i].base).is_ok() {
                    let _ = conn.write_str(&format!("* {} EXPUNGE\r\n", i + 1));
                }
            }
        }
    }
    let mut w = 0usize;
    for i in 0..s.msgs.len() {
        if s.msgs[i].flags & maildir::MF_DELETED == 0 {
            s.msgs[w] = s.msgs[i].clone();
            w += 1;
        }
    }
    s.msgs.truncate(w);
    let _ = conn.write_str(&format!(
        "{} OK {} EXPUNGE completed\r\n",
        tag,
        if byuid { "UID " } else { "" }
    ));
}

/* ------------------------------------------------------------------ */
/* folder management                                                   */
/* ------------------------------------------------------------------ */

fn cmd_create(s: &Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str) {
    let folder = pc.astring().map(|v| folder_norm(&bytes2str(&v)));
    let folder = match folder {
        Some(f)
            if auth::valid_foldername(&f) && !f.eq_ignore_ascii_case("INBOX") =>
        {
            f
        }
        _ => {
            let _ = conn.write_str(&format!("{} NO Invalid or reserved mailbox name\r\n", tag));
            return;
        }
    };
    let md = match maildir::folder_path(s.cfg, &s.user, &folder) {
        Some(md) => md,
        None => {
            let _ = conn.write_str(&format!("{} NO Invalid mailbox name\r\n", tag));
            return;
        }
    };
    if maildir::folder_exists(&md) {
        let _ = conn.write_str(&format!("{} NO Mailbox already exists\r\n", tag));
        return;
    }
    let rc = maildir::ensure(&md).is_ok();
    let _ = conn.write_str(&format!(
        "{} {} CREATE completed\r\n",
        tag,
        if rc { "OK" } else { "NO" }
    ));
}

fn cmd_delete(s: &Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str) {
    let folder = pc.astring().map(|v| folder_norm(&bytes2str(&v)));
    let folder = match folder {
        Some(f) if !f.eq_ignore_ascii_case("INBOX") => f,
        _ => {
            let _ = conn.write_str(&format!("{} NO INBOX cannot be deleted\r\n", tag));
            return;
        }
    };
    let md = match maildir::folder_path(s.cfg, &s.user, &folder) {
        Some(md) if maildir::folder_exists(&md) => md,
        _ => {
            let _ = conn.write_str(&format!("{} NO No such mailbox\r\n", tag));
            return;
        }
    };
    let rc = util::rmtree(&md.display().to_string()).is_ok();
    let _ = conn.write_str(&format!(
        "{} {} DELETE completed\r\n",
        tag,
        if rc { "OK" } else { "NO" }
    ));
}

fn cmd_rename(s: &Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str) {
    let oldf = pc.astring().map(|v| folder_norm(&bytes2str(&v)));
    let newf = pc.astring().map(|v| folder_norm(&bytes2str(&v)));
    let (oldf, newf) = match (oldf, newf) {
        (Some(o), Some(n)) if !o.eq_ignore_ascii_case("INBOX") => (o, n),
        _ => {
            let _ = conn.write_str(&format!("{} NO Cannot rename INBOX\r\n", tag));
            return;
        }
    };
    let omd = match maildir::folder_path(s.cfg, &s.user, &oldf) {
        Some(m) if maildir::folder_exists(&m) => m,
        _ => {
            let _ = conn.write_str(&format!("{} NO Invalid mailbox names\r\n", tag));
            return;
        }
    };
    let nmd = match maildir::folder_path(s.cfg, &s.user, &newf) {
        Some(m) if !maildir::folder_exists(&m) => m,
        _ => {
            let _ = conn.write_str(&format!("{} NO Invalid mailbox names\r\n", tag));
            return;
        }
    };
    /* ensure parent dirs of the new name exist */
    if let Some(parent) = nmd.parent() {
        let _ = util::mkdir_p(&parent.display().to_string());
    }
    let rc = std::fs::rename(&omd, &nmd).is_ok();
    let _ = conn.write_str(&format!(
        "{} {} RENAME completed\r\n",
        tag,
        if rc { "OK" } else { "NO" }
    ));
}

/* ------------------------------------------------------------------ */
/* authentication                                                      */
/* ------------------------------------------------------------------ */

const MAX_AUTHFAILS_CONN: u32 = 3;

fn refuse_and_close(s: &mut Sess, conn: &mut ProtoConn, tag: &str, why: &str) {
    let _ = conn.write_str(&format!("{} NO [AUTHENTICATIONFAILED] {}\r\n", tag, why));
    let _ = conn.write_str(&format!("* BYE {}\r\n", why));
    s.close_now = true;
}

fn login_core(s: &mut Sess, conn: &mut ProtoConn, tag: &str, user: &str, pass: &str) {
    /* strip a local-domain suffix first */
    let norm = auth::normalize_login(s.cfg, user);
    let u: String = norm.to_lowercase().chars().take(127).collect();

    /* an address with too many recent failures is turned away before the
     * password is even looked at; the attempt is not counted either */
    if let Some(wait) = crate::authfail::blocked(s.cfg, &s.peer) {
        log::msg(
            log::INFO,
            format!("imap: login for {} from {} blocked ({}s left)", u, s.peer, wait),
        );
        refuse_and_close(
            s,
            conn,
            tag,
            &format!("Too many failed login attempts; try again in {} seconds", wait),
        );
        return;
    }
    if auth::check(s.cfg, &u, pass) {
        let md = match maildir::ensure_folder(s.cfg, &u, "") {
            Some(md) => md,
            None => {
                let _ = conn.write_str(&format!("{} NO Storage failure\r\n", tag));
                return;
            }
        };
        s.user = u.clone();
        s.state = 1;
        /* provision RFC 6154 special folders once per login (idempotent) */
        if let Some(root) = maildir::user_root(s.cfg, &u) {
            maildir::ensure_specials(&root);
        }
        s.maildir = Some(md);
        log::msg(log::INFO, format!("imap: {} logged in from {}", u, s.peer));
        let caps = build_caps(s.tls.is_some(), conn.tls_active());
        let _ = conn.write_str(&format!(
            "{} OK [CAPABILITY {}] LOGIN completed\r\n",
            tag, caps
        ));
    } else {
        crate::authfail::record(s.cfg, &s.peer);
        s.authfails += 1;
        log::msg(
            log::INFO,
            format!("imap: auth failure for {} from {}", u, s.peer),
        );
        if s.authfails >= MAX_AUTHFAILS_CONN {
            refuse_and_close(s, conn, tag, "Too many authentication failures");
        } else {
            let _ = conn.write_str(&format!(
                "{} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n",
                tag
            ));
        }
    }
}

fn cmd_login(s: &mut Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str) {
    let user = pc.astring();
    let pass = pc.astring();
    match (user, pass) {
        (Some(u), Some(p)) => {
            login_core(s, conn, tag, &bytes2str(&u), &bytes2str(&p));
        }
        _ => {
            let _ = conn.write_str(&format!("{} BAD LOGIN requires username and password\r\n", tag));
        }
    }
}

fn cmd_authenticate(s: &mut Sess, conn: &mut ProtoConn, pc: &mut Pc, tag: &str) {
    let mech = match pc.word(32) {
        Some(v) => bytes2str(&v).to_ascii_uppercase(),
        None => {
            let _ = conn.write_str(&format!("{} BAD Missing mechanism\r\n", tag));
            return;
        }
    };
    if mech != "PLAIN" {
        let _ = conn.write_str(&format!("{} NO Only PLAIN authentication is supported\r\n", tag));
        return;
    }
    let b64: Vec<u8> = {
        let mut tmp = Pc { s: pc.s, pos: pc.pos };
        tmp.skipsp();
        if !tmp.end() {
            match tmp.astring() {
                Some(v) => v,
                None => {
                    let _ = conn.write_str(&format!("{} BAD Bad credentials\r\n", tag));
                    return;
                }
            }
        } else {
            let _ = conn.write_str("+ \r\n");
            match conn.read_line(1200) {
                LineRes::Line(v) => {
                    if v == b"*" {
                        let _ = conn.write_str(&format!("{} NO Authentication cancelled\r\n", tag));
                        return;
                    }
                    v
                }
                LineRes::Eof => return,
            }
        }
    };
    let dec = util::base64_decode(&b64);
    /* split on the NULs: [authzid] \0 authcid \0 passwd */
    let mut authcid: Option<&[u8]> = None;
    let mut pass: Option<&[u8]> = None;
    if let Some(z1) = dec.iter().position(|&c| c == 0) {
        let seg = &dec[z1 + 1..];
        match seg.iter().position(|&c| c == 0) {
            Some(k) => {
                authcid = Some(&seg[..k]);
                pass = Some(&seg[k + 1..]);
            }
            None => {
                /* only one NUL: no pass → bad response, like the C
                 * original (authcid would swallow the password) */
                authcid = Some(seg);
            }
        }
    }
    match (authcid, pass) {
        (Some(ac), Some(pw)) if !ac.is_empty() => {
            login_core(s, conn, tag, &bytes2str(ac), &bytes2str(pw));
        }
        _ => {
            let _ = conn.write_str(&format!("{} NO Bad PLAIN response\r\n", tag));
        }
    }
}

/* ------------------------------------------------------------------ */
/* main loop                                                           */
/* ------------------------------------------------------------------ */

pub fn serve(
    conn: &mut ProtoConn,
    cfg: &Config,
    tls: &Option<Arc<ServerConfig>>,
    implicit_tls: bool,
) {
    let peer = conn.peer().to_string();
    log::msg(
        log::INFO,
        format!(
            "imap: connection from {}{}",
            peer,
            if implicit_tls { " (implicit TLS)" } else { "" }
        ),
    );

    if implicit_tls && !conn.implicit_handshake(tls, "imap", &peer) {
        return;
    }

    let mut s = Sess {
        cfg,
        tls,
        peer: peer.clone(),
        user: String::new(),
        state: 0,
        readonly: false,
        maildir: None,
        folder: String::new(),
        msgs: Vec::new(),
        authfails: 0,
        close_now: false,
    };

    let caps = build_caps(tls.is_some(), conn.tls_active());
    let _ = conn.write_str(&format!(
        "* OK [CAPABILITY {}] cmail IMAP4rev1 server ready\r\n",
        caps
    ));

    let mut cmd: Vec<u8> = Vec::new();
    let mut quit = false;
    while !quit {
        match read_command(&s, conn, &mut cmd) {
            CmdRead::TooBig => {
                let _ = conn.write_str("* BYE Message too large\r\n");
                break;
            }
            CmdRead::Eof => break,
            CmdRead::Ok => {}
        }
        let mut pc = Pc::new(&cmd);
        let tag = match pc.word(128) {
            Some(v) => bytes2str(&v),
            None => {
                let _ = conn.write_str("* BAD Missing tag\r\n");
                continue;
            }
        };
        let name = match pc.word(32) {
            Some(v) => bytes2str(&v).to_ascii_uppercase(),
            None => {
                let _ = conn.write_str(&format!("{} BAD Missing command\r\n", tag));
                continue;
            }
        };
        /* command trace: LOGIN/AUTHENTICATE arguments are credentials */
        if name != "LOGIN" && name != "AUTHENTICATE" {
            let args = bytes2str(&cmd[pc.pos.min(cmd.len())..]);
            log::msg(
                log::DEBUG,
                format!(
                    "imap: {} cmd {} {} {}",
                    if s.user.is_empty() { "(pre-auth)" } else { &s.user },
                    tag,
                    name,
                    args.chars().take(200).collect::<String>()
                ),
            );
        } else {
            log::msg(
                log::DEBUG,
                format!(
                    "imap: {} cmd {} {}",
                    if s.user.is_empty() { "(pre-auth)" } else { &s.user },
                    tag,
                    name
                ),
            );
        }

        match name.as_str() {
            "CAPABILITY" => {
                let caps = build_caps(tls.is_some(), conn.tls_active());
                let _ = conn.write_str(&format!(
                    "* CAPABILITY {}\r\n{} OK CAPABILITY completed\r\n",
                    caps, tag
                ));
            }
            "NOOP" => {
                /* RFC 3501 5.4: NOOP carries pending untagged responses —
                 * report vanished messages as EXPUNGE and growth as
                 * EXISTS/RECENT without a re-SELECT */
                if s.state == 2 && !s.readonly {
                    if let Some(md) = s.maildir.clone() {
                        if let Ok(sr) = maildir::scan_ex(&md, false) {
                            let gone: Vec<usize> = s
                                .msgs
                                .iter()
                                .enumerate()
                                .filter(|(_, m)| !sr.msgs.iter().any(|n| n.base == m.base))
                                .map(|(i, _)| i)
                                .collect();
                            let added = sr
                                .msgs
                                .iter()
                                .filter(|n| !s.msgs.iter().any(|m| m.base == n.base))
                                .count();
                            if !gone.is_empty() || added > 0 {
                                for &i in gone.iter().rev() {
                                    let _ = conn.write_str(&format!("* {} EXPUNGE\r\n", i + 1));
                                }
                                let rec = sr.msgs.iter().filter(|m| m.recent).count();
                                let _ = conn.write_str(&format!("* {} EXISTS\r\n", sr.msgs.len()));
                                let _ = conn.write_str(&format!("* {} RECENT\r\n", rec));
                                s.msgs = sr.msgs;
                            }
                        }
                    }
                }
                let _ = conn.write_str(&format!("{} OK NOOP completed\r\n", tag));
            }
            "LOGOUT" => {
                let _ = conn.write_str("* BYE cmail IMAP server logging out\r\n");
                let _ = conn.write_str(&format!("{} OK LOGOUT completed\r\n", tag));
                quit = true;
            }
            "ID" => {
                let _ = conn.write_str(&format!("* ID NIL\r\n{} OK ID completed\r\n", tag));
            }
            "NAMESPACE" => {
                let _ = conn.write_str(&format!(
                    "* NAMESPACE ((\"\" \".\")) NIL NIL\r\n{} OK NAMESPACE completed\r\n",
                    tag
                ));
            }
            "STARTTLS" => {
                if conn.tls_active() {
                    let _ = conn.write_str(&format!("{} BAD TLS already active\r\n", tag));
                } else if tls.is_none() {
                    let _ = conn.write_str(&format!("{} NO TLS not available\r\n", tag));
                } else {
                    let _ = conn.write_str(&format!("{} OK Begin TLS negotiation now\r\n", tag));
                    if let Err(e) = conn.upgrade(tls.clone().unwrap()) {
                        log::msg(log::ERROR, format!("tls: STARTTLS failed: {}", e));
                        quit = true; /* handshake broken: close */
                    } else {
                        log::msg(
                            log::INFO,
                            format!("imap: STARTTLS established from {}", peer),
                        );
                    }
                }
            }
            "LOGIN" => cmd_login(&mut s, conn, &mut pc, &tag),
            "AUTHENTICATE" => cmd_authenticate(&mut s, conn, &mut pc, &tag),
            _ => {
                if s.state == 0 {
                    let _ = conn.write_str(&format!("{} NO Please authenticate first\r\n", tag));
                } else {
                    match name.as_str() {
                        "SELECT" => cmd_select(&mut s, conn, &mut pc, &tag, false),
                        "EXAMINE" => cmd_select(&mut s, conn, &mut pc, &tag, true),
                        "LIST" | "LSUB" => cmd_list(&s, conn, &mut pc, &tag),
                        "STATUS" => cmd_status(&s, conn, &mut pc, &tag),
                        "CREATE" => cmd_create(&s, conn, &mut pc, &tag),
                        "DELETE" => cmd_delete(&s, conn, &mut pc, &tag),
                        "RENAME" => cmd_rename(&s, conn, &mut pc, &tag),
                        "SUBSCRIBE" | "UNSUBSCRIBE" => {
                            let _ = conn.write_str(&format!("{} OK {} completed\r\n", tag, name));
                        }
                        "APPEND" => cmd_append(&mut s, conn, &mut pc, &tag),
                        "UID" => {
                            let sub = match pc.word(32) {
                                Some(v) => bytes2str(&v).to_ascii_uppercase(),
                                None => {
                                    let _ =
                                        conn.write_str(&format!("{} BAD Missing UID subcommand\r\n", tag));
                                    continue;
                                }
                            };
                            match sub.as_str() {
                                "FETCH" => cmd_fetch(&mut s, conn, &mut pc, &tag, true),
                                "STORE" => cmd_store(&mut s, conn, &mut pc, &tag, true),
                                "SEARCH" => cmd_search(&s, conn, &mut pc, &tag, true),
                                "COPY" => cmd_copy(&mut s, conn, &mut pc, &tag, true, false),
                                "MOVE" => cmd_copy(&mut s, conn, &mut pc, &tag, true, true),
                                "EXPUNGE" => {
                                    pc.skipsp();
                                    let set = pc.astring().map(|v| bytes2str(&v));
                                    cmd_expunge(&mut s, conn, &tag, true, set.as_deref());
                                }
                                _ => {
                                    let _ = conn.write_str(&format!("{} BAD Unknown UID subcommand\r\n", tag));
                                }
                            }
                        }
                        _ => {
                            if s.state < 2 {
                                let _ =
                                    conn.write_str(&format!("{} BAD No mailbox selected\r\n", tag));
                            } else {
                                match name.as_str() {
                                    "FETCH" => cmd_fetch(&mut s, conn, &mut pc, &tag, false),
                                    "STORE" => cmd_store(&mut s, conn, &mut pc, &tag, false),
                                    "SEARCH" => cmd_search(&s, conn, &mut pc, &tag, false),
                                    "COPY" => cmd_copy(&mut s, conn, &mut pc, &tag, false, false),
                                    "MOVE" => cmd_copy(&mut s, conn, &mut pc, &tag, false, true),
                                    "EXPUNGE" => cmd_expunge(&mut s, conn, &tag, false, None),
                                    "CLOSE" => cmd_close(&mut s, conn, &tag, true),
                                    "UNSELECT" => cmd_close(&mut s, conn, &tag, false),
                                    _ => {
                                        let _ = conn.write_str(&format!("{} BAD Unknown command\r\n", tag));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if s.close_now {
            break;
        }
    }
    conn.close();
    log::msg(log::INFO, format!("imap: connection from {} closed", peer));
}