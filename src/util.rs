/* util.rs - strings, files, dates, base64, locks (port of util.c) */
use std::fs;
use std::io::{self, Write};
use std::net::ToSocketAddrs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/* ------------------------------------------------------------------ */
/* time                                                                */
/* ------------------------------------------------------------------ */

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/* "2026-12-15 11:56:00" local time */
pub fn local_timestamp() -> String {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    use chrono::TimeZone;
    match chrono::Local.timestamp_opt(t, 0) {
        l if l.single().is_some() => l.single().unwrap().format("%Y-%m-%d %H:%M:%S").to_string(),
        l if l.latest().is_some() => l.latest().unwrap().format("%Y-%m-%d %H:%M:%S").to_string(),
        l if l.earliest().is_some() => l.earliest().unwrap().format("%Y-%m-%d %H:%M:%S").to_string(),
        _ => "?".to_string(),
    }
}

/* "Thu, 22 Nov 2026 10:00:00 +0800" (RFC 5322, local time) */
pub fn rfc5322_date(t: i64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_opt(t, 0) {
        l if l.single().is_some() => {
            l.single().unwrap().format("%a, %d %b %Y %H:%M:%S %z").to_string()
        }
        l if l.latest().is_some() => {
            l.latest().unwrap().format("%a, %d %b %Y %H:%M:%S %z").to_string()
        }
        l if l.earliest().is_some() => {
            l.earliest().unwrap().format("%a, %d %b %Y %H:%M:%S %z").to_string()
        }
        _ => String::new(),
    }
}

/* "22-Nov-2026 10:00:00 +0800" (IMAP internal date) */
pub fn imap_internaldate(t: i64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_opt(t, 0) {
        l if l.single().is_some() => {
            l.single().unwrap().format("%d-%b-%Y %H:%M:%S %z").to_string()
        }
        l if l.latest().is_some() => {
            l.latest().unwrap().format("%d-%b-%Y %H:%M:%S %z").to_string()
        }
        l if l.earliest().is_some() => {
            l.earliest().unwrap().format("%d-%b-%Y %H:%M:%S %z").to_string()
        }
        _ => String::new(),
    }
}

fn month_from_name(m: &str) -> Option<u32> {
    let mn = ["jan", "feb", "mar", "apr", "may", "jun",
              "jul", "aug", "sep", "oct", "nov", "dec"];
    if m.len() < 3 {
        return None;
    }
    let low = m.to_ascii_lowercase();
    for (i, name) in mn.iter().enumerate() {
        if low.starts_with(name) {
            return Some(i as u32 + 1);
        }
    }
    None
}

/* parse the leading decimal integer of s; returns (value, rest) */
fn parse_leading_int(s: &str) -> Option<(i64, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        neg = bytes[i] == b'-';
        i += 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    let v: i64 = s[start..i].parse().ok()?;
    Some((if neg { -v } else { v }, &s[i..]))
}

/* "HH:MM:SS" plus an optional "[+/-]HHMM" offset tail of s.
 * Returns (hh, mm, ss, offset_seconds, sign). s may start with spaces;
 * missing time components default to 0 (sscanf semantics). */
fn parse_hms_offset(s: &str) -> (u32, u32, u32, i64, i64) {
    let mut hh = 0u32;
    let mut mm = 0u32;
    let mut ss = 0u32;
    let mut oh = 0i64;
    let mut om = 0i64;
    let mut sign = 1i64;
    /* C: sp = strchr(s, ' '); the time is only parsed when a space precedes it */
    let sp = match s.find(' ') {
        Some(i) => &s[i..],
        None => return (hh, mm, ss, 0, sign),
    };
    let p = sp.trim_start_matches(' ');
    if p.starts_with(|c: char| c.is_ascii_digit()) {
        /* sscanf "%d:%d:%d": digit groups separated by ':' */
        let mut nums = [0i64; 3];
        let mut n = 0;
        let mut cur = String::new();
        let mut it = p.chars().peekable();
        loop {
            match it.peek() {
                Some(c) if c.is_ascii_digit() => {
                    cur.push(*c);
                    it.next();
                }
                Some(':') if n < 3 && !cur.is_empty() => {
                    nums[n] = cur.parse().unwrap_or(0);
                    n += 1;
                    cur.clear();
                    it.next();
                }
                _ => break,
            }
        }
        if !cur.is_empty() && n < 3 {
            nums[n] = cur.parse().unwrap_or(0);
            n += 1;
        }
        if n > 0 {
            hh = nums[0] as u32;
        }
        if n > 1 {
            mm = nums[1] as u32;
        }
        if n > 2 {
            ss = nums[2] as u32;
        }
    }
    /* the offset: first '+' or '-' after the space (C: strchr(sp, '+')) */
    if let Some(z) = p.find('+') {
        let rest = &p[z + 1..];
        if rest.starts_with(|c: char| c.is_ascii_digit()) {
            parse_off(rest, &mut oh, &mut om);
        }
    } else if let Some(z) = p.find('-') {
        sign = -1;
        let rest = &p[z + 1..];
        if rest.starts_with(|c: char| c.is_ascii_digit()) {
            parse_off(rest, &mut oh, &mut om);
        }
    }
    (hh, mm, ss, oh * 60 + om, sign)
}

/* "+HHMM" or "+HH:MM": sscanf "%2d:%2d" / "%2d%2d" semantics — at most
 * two digits per group */
fn parse_off(rest: &str, oh: &mut i64, om: &mut i64) {
    let b = rest.as_bytes();
    let mut i = 0;
    let mut g1 = String::new();
    while i < b.len() && g1.len() < 2 && b[i].is_ascii_digit() {
        g1.push(b[i] as char);
        i += 1;
    }
    if i < b.len() && b[i] == b':' {
        i += 1;
    }
    let mut g2 = String::new();
    while i < b.len() && g2.len() < 2 && b[i].is_ascii_digit() {
        g2.push(b[i] as char);
        i += 1;
    }
    *oh = g1.parse().unwrap_or(0);
    *om = g2.parse().unwrap_or(0);
}

/* build the epoch from (y, m, d, hh, mm, ss) treated as UTC minus the
 * offset (timegm + offset subtraction, as util.c does) */
fn epoch_from(y: i64, m: u32, d: i64, hh: u32, mm: u32, ss: u32, off: i64, sign: i64) -> Option<i64> {
    if d < 1 || d > 31 || y < 1900 {
        return None;
    }
    use chrono::NaiveDate;
    let date = NaiveDate::from_ymd_opt(y as i32, m, d as u32)?;
    let time = chrono::NaiveTime::from_hms_opt(hh, mm, ss)?;
    let g = date.and_time(time).and_utc().timestamp();
    Some(g - sign * off * 60)
}

/* "22-Nov-2026 [HH:MM:SS [+/-HHMM]]" (IMAP search dates) */
pub fn parse_imap_datetime(s: &str) -> Option<i64> {
    let d1 = s.find('-')?;
    let (day, _) = parse_leading_int(&s[..d1])?;
    let rest = &s[d1 + 1..];
    let d2 = rest.find('-')?;
    let mon = month_from_name(&rest[..d2])?;
    let rest2 = &rest[d2 + 1..];
    let (year, time_part) = parse_leading_int(rest2)?;
    let (hh, mm, ss, off, sign) = parse_hms_offset(time_part);
    epoch_from(year, mon, day, hh, mm, ss, off, sign)
}

/* "Thu, 22 Nov 2026 10:00:00 +0800" */
pub fn parse_rfc5322_date(s: &str) -> Option<i64> {
    let p = match s.find(',') {
        Some(i) => &s[i + 1..],
        None => s,
    };
    let p = p.trim_start_matches(' ');
    /* sscanf "%d %15[a-zA-Z] %d %d:%d:%d" — at least day, month, year */
    let (day, r1) = parse_leading_int(p)?;
    let r1 = r1.trim_start_matches([' ', '\t']);
    let m_end = r1
        .find(|c: char| c == ' ' || c == '\t')
        .unwrap_or(r1.len());
    let mon = month_from_name(&r1[..m_end])?;
    let r2 = r1[m_end..].trim_start_matches([' ', '\t']);
    let (year, time_part) = parse_leading_int(r2)?;
    let (hh, mm, ss, off, sign) = parse_hms_offset(time_part);
    epoch_from(year, mon, day, hh, mm, ss, off, sign)
}

/* ------------------------------------------------------------------ */
/* hostname / pid                                                      */
/* ------------------------------------------------------------------ */

pub fn gethostname() -> Option<String> {
    let mut buf = vec![0u8; 256];
    let r = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, 255) };
    if r != 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

pub fn hostname_or(dflt: &str) -> String {
    gethostname().unwrap_or_else(|| dflt.to_string())
}

/* ------------------------------------------------------------------ */
/* strings                                                             */
/* ------------------------------------------------------------------ */

pub fn str_ieq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

pub fn ci_eq_n(a: &[u8], b: &[u8], n: usize) -> bool {
    a.len() >= n
        && b.len() >= n
        && a[..n].eq_ignore_ascii_case(&b[..n])
}

/* case-insensitive "contains", byte-wise (IMAP SEARCH) */
pub fn ci_contains(hay: &[u8], needle: &[u8]) -> bool {
    let nl = needle.len();
    if nl == 0 {
        return true;
    }
    for i in 0..hay.len() {
        let mut j = 0;
        while j < nl && i + j < hay.len()
            && hay[i + j].to_ascii_lowercase() == needle[j].to_ascii_lowercase()
        {
            j += 1;
        }
        if j == nl {
            return true;
        }
    }
    false
}

/* IMAP LIST/LSUB wildcards: '*' crosses the hierarchy, '%' stays within
 * one level (delim); letters match case-insensitively */
pub fn wildmatch(pat: &str, s: &str, delim: char) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    wm(&p, 0, &t, 0, delim)
}

fn wm(p: &[char], pi: usize, t: &[char], ti: usize, delim: char) -> bool {
    if pi >= p.len() {
        return ti >= t.len();
    }
    if p[pi] == '*' {
        if wm(p, pi + 1, t, ti, delim) {
            return true;
        }
        if ti >= t.len() {
            return false;
        }
        return wm(p, pi, t, ti + 1, delim);
    }
    if p[pi] == '%' {
        if wm(p, pi + 1, t, ti, delim) {
            return true;
        }
        if ti >= t.len() || t[ti] == delim {
            return false;
        }
        return wm(p, pi, t, ti + 1, delim);
    }
    if ti >= t.len() {
        return false;
    }
    if p[pi].to_ascii_lowercase() != t[ti].to_ascii_lowercase() {
        return false;
    }
    wm(p, pi + 1, t, ti + 1, delim)
}

/* ------------------------------------------------------------------ */
/* base64 / hex / sha256                                               */
/* ------------------------------------------------------------------ */

fn b64val(c: u8) -> Option<i32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as i32),
        b'a'..=b'z' => Some((c - b'a') as i32 + 26),
        b'0'..=b'9' => Some((c - b'0') as i32 + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/* tolerant base64 decode (util.c): stops at '=', skips anything else */
pub fn base64_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in input {
        if c == b'=' {
            break;
        }
        if let Some(v) = b64val(c) {
            acc = (acc << 6) | v as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((acc >> bits) & 0xFF) as u8);
            }
        }
    }
    out
}

pub fn base64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    use ring::digest::{digest, SHA256};
    let d = digest(&SHA256, data);
    hex_encode(d.as_ref())
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    use ring::digest::{digest, SHA256};
    digest(&SHA256, data).as_ref().to_vec()
}

/* 8 random bytes -> 16 hex chars (auth salts); panics like the C original
 * when /dev/urandom cannot be read */
pub fn random_hex(nbytes: usize) -> String {
    hex_encode(&random_bytes(nbytes))
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    use std::io::Read;
    let mut f = fs::File::open("/dev/urandom")
        .unwrap_or_else(|_| panic!("fatal: cannot read /dev/urandom"));
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)
        .unwrap_or_else(|_| panic!("fatal: cannot read /dev/urandom"));
    buf
}

/* ------------------------------------------------------------------ */
/* files                                                               */
/* ------------------------------------------------------------------ */

pub fn mkdir_p(path: &str) -> io::Result<()> {
    if path.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    fs::create_dir_all(path)
}

pub fn rmtree(path: &str) -> io::Result<()> {
    /* C-12: a path too long to be sure of is refused */
    if path.len() >= 700 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path too long"));
    }
    fs::remove_dir_all(path)
}

pub fn file_read_all(path: &str) -> Option<Vec<u8>> {
    fs::read(path).ok()
}

/* Write via <path>.tmp.<pid>.<rand> + rename (atomic). The tmp file gets
 * `mode` at creation — umask-independent — because the rename replaces
 * the inode: without an explicit mode, a secret file first created 0600
 * would silently drop to the umask default on every rewrite (review
 * M-1). The random suffix keeps concurrent rewrites of the same path
 * inside one process off a shared tmp (review M-3). */
pub fn file_write_atomic(path: &str, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = format!("{}.tmp.{}.{}", path, std::process::id(), random_hex(4));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    /* belt and braces: the creation mode is masked by the umask */
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    fs::rename(&tmp, path)?;
    Ok(())
}

/* ------------------------------------------------------------------ */
/* advisory locks (flock on <name>.lock files)                         */
/* ------------------------------------------------------------------ */

fn lock_file(path: &str) -> io::Result<fs::File> {
    /* the directory may not exist yet on a fresh installation */
    if let Some(slash) = path.rfind('/') {
        let dir = &path[..slash];
        if !dir.is_empty() {
            let _ = mkdir_p(dir);
        }
    }
    fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)
}

pub struct FileLock {
    f: fs::File,
}

impl FileLock {
    /* blocking LOCK_EX (config.json, users.txt, uidlist) */
    pub fn blocking(path: &str) -> Option<FileLock> {
        let f = lock_file(path).ok()?;
        let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
        if r != 0 {
            return None;
        }
        Some(FileLock { f })
    }
    /* LOCK_EX with a bounded wait (~1s): authfail / greylist tables */
    pub fn bounded(path: &str) -> Option<FileLock> {
        let f = lock_file(path).ok()?;
        for _ in 0..50 {
            let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if r == 0 {
                return Some(FileLock { f });
            }
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(x) if x == libc::EACCES || x == libc::EWOULDBLOCK => {}
                _ => return None,
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe { libc::flock(self.f.as_raw_fd(), libc::LOCK_UN) };
    }
}

/* ------------------------------------------------------------------ */
/* message helpers                                                     */
/* ------------------------------------------------------------------ */

/* find the blank line separating header block from body.
 * returns the offset of the first body byte */
pub fn find_blank_line(d: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 1 < d.len() {
        if d[i] == b'\n' && d[i + 1] == b'\n' {
            return Some(i + 2);
        }
        if d[i] == b'\r' && d[i + 1] == b'\n' && i + 3 < d.len() && d[i + 2] == b'\r' && d[i + 3] == b'\n'
        {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

/* send data over a socket with POP3/SMTP dot-stuffing */
pub fn send_stuffed(w: &mut dyn Write, data: &[u8]) -> io::Result<()> {
    let len = data.len();
    let mut i = 0;
    while i < len {
        let mut e = i;
        while e < len && data[e] != b'\n' {
            e += 1;
        }
        let mut linestart = i;
        while linestart < e && data[linestart] == b'\r' {
            linestart += 1; /* skip leading CRs for the dot check */
        }
        if linestart < e && data[linestart] == b'.' {
            w.write_all(b".")?;
        }
        w.write_all(&data[i..e])?;
        if e < len {
            w.write_all(b"\n")?;
            i = e + 1;
        } else {
            /* final line without newline: terminate it cleanly */
            w.write_all(b"\r\n")?;
            i = e;
        }
    }
    if len == 0 {
        w.write_all(b"\r\n")?;
    }
    Ok(())
}

/* ------------------------------------------------------------------ */
/* size settings ("5G" / "512K" / bytes)                               */
/* ------------------------------------------------------------------ */

/* strtod prefix of s: returns (value, rest). Accepts [+-]?digits[.digits]
 * with an optional exponent, like the C original. */
fn strtod(s: &str) -> Option<(f64, &str)> {
    let b = s.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut frac = false;
    if i < b.len() && b[i] == b'.' {
        frac = true;
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i == int_start && !frac {
        return None;
    }
    let mut end = i;
    if end < b.len() && (b[end] == b'e' || b[end] == b'E') {
        let mut j = end + 1;
        if j < b.len() && (b[j] == b'+' || b[j] == b'-') {
            j += 1;
        }
        let es = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j > es {
            end = j;
        }
    }
    let v: f64 = s[..end].parse().ok()?;
    Some((v, &s[end..]))
}

/* a size setting: a plain byte count, or a K/M/G/T suffixed string
 * ("512K", "5M", "2G", "1T", "5GB" — case-insensitive, optional B).
 * Returns the byte count, or None when unparseable/absurd (the caller
 * falls back to the built-in default, as cfg_size in config.c does). */
pub fn parse_size(s: &str) -> Option<i64> {
    let (v, mut end) = strtod(s)?;
    while end.starts_with(' ') {
        end = &end[1..];
    }
    let mult: f64 = match end.as_bytes().first() {
        Some(b'T') | Some(b't') => {
            end = &end[1..];
            1024f64 * 1024.0 * 1024.0 * 1024.0
        }
        Some(b'G') | Some(b'g') => {
            end = &end[1..];
            1024.0 * 1024.0 * 1024.0
        }
        Some(b'M') | Some(b'm') => {
            end = &end[1..];
            1024.0 * 1024.0
        }
        Some(b'K') | Some(b'k') => {
            end = &end[1..];
            1024.0
        }
        Some(b'B') | Some(b'b') => 1.0,
        _ => 1.0,
    };
    if end.starts_with('B') || end.starts_with('b') {
        end = &end[1..];
    }
    let _ = end; /* the C original consumes the optional B and checks nothing else */
    if v < 0.0 || mult > 9.2e18 / (if v > 1.0 { v } else { 1.0 }) {
        return None;
    }
    Some((v * mult) as i64)
}

/* the web UI's parseSizeBytes: same grammar, empty string = 0 */
pub fn parse_size_bytes_web(s: &str) -> Option<i64> {
    let t = s.trim();
    if t.is_empty() {
        return Some(0);
    }
    let u = t.to_ascii_uppercase();
    let mut num = u.as_str();
    let mut mult: i64 = 1;
    if let Some(n) = num.strip_suffix('B') {
        num = n;
    }
    if let Some(n) = num.strip_suffix('T') {
        mult = 1024 * 1024 * 1024 * 1024;
        num = n;
    } else if let Some(n) = num.strip_suffix('G') {
        mult = 1024 * 1024 * 1024;
        num = n;
    } else if let Some(n) = num.strip_suffix('M') {
        mult = 1024 * 1024;
        num = n;
    } else if let Some(n) = num.strip_suffix('K') {
        mult = 1024;
        num = n;
    }
    let n: i64 = num.trim().parse().ok()?;
    if n < 0 || (n != 0 && n > (1i64 << 62) / mult) {
        return None;
    }
    Some(n * mult)
}

/* ------------------------------------------------------------------ */
/* misc                                                                */
/* ------------------------------------------------------------------ */

pub fn human_size(n: usize) -> String {
    if n < 1024 {
        format!("{} B", n)
    } else if n < 1024 * 1024 {
        format!("{} KB", (n + 512) / 1024)
    } else {
        format!("{}.{} MB", n / (1024 * 1024), (n % (1024 * 1024)) * 10 / (1024 * 1024))
    }
}
/* bind a TCP listener with SO_REUSEADDR — the C original sets it before
 * bind (main.c), which makes restarts immune to the TIME_WAIT residue of
 * scanner connections; without it rustmaild crash-loops on "Address
 * already in use" for a minute after every restart (2026-12-17) */
pub fn bind_reuse(addr: std::net::SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    sock.set_reuse_address(true)?;
    sock.bind(&addr.into())?;
    sock.listen(128)?;
    Ok(std::net::TcpListener::from(sock))
}

/* resolve a listener address to a SocketAddr: IP literals first (the
 * config contract allows bare IPv6 like ::1), hostname/DNS second
 * (webui -addr localhost:8090). Callers must NOT build the address by
 * string concatenation — "::1" + ":143" yields "::1:143", which
 * SocketAddr::parse rejects (2026-12-17 review T-1) */
pub fn parse_listen(host: &str, port: u16) -> io::Result<std::net::SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, port));
    }
    (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cannot resolve {}:{}", host, port),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::ToSocketAddrs;

    /* regression (2026-12-17 review T-1): the listener address used to be
     * built by string concatenation + SocketAddr::parse, which rejects
     * bare IPv6 literals ("::1:143") and hostnames — parse_listen must
     * accept every address form the config contract allows, and the
     * concatenated failure mode is pinned so a revert is visible */
    #[test]
    fn parse_listen_forms() {
        let expected = std::net::SocketAddr::new(
            "0:0:0:0:0:0:0:1".parse::<std::net::IpAddr>().unwrap(),
            143,
        );
        assert_eq!(
            parse_listen("::1", 143).expect("bare IPv6 literal"),
            expected
        );
        assert!(parse_listen("0.0.0.0", 25).is_ok());
        assert!(parse_listen("localhost", 8090).is_ok());
        /* pin the failure mode: the concatenated form is unparseable */
        assert!("::1:143".parse::<std::net::SocketAddr>().is_err());
    }

    /* bind_reuse binding coverage (IPv4/IPv6/hostname-resolved) — this
     * anchors the bind side, not the caller-side parsing (see above) */
    #[test]
    fn bind_reuse_address_forms() {
        for a in ["127.0.0.1:0", "[::1]:0"] {
            let sa: std::net::SocketAddr = a.parse().expect("test addr");
            let l = bind_reuse(sa).expect(a);
            drop(l);
        }
        let sa = parse_listen("localhost", 0).expect("resolve localhost");
        let l = bind_reuse(sa).expect("bind localhost");
        drop(l);
    }
}
