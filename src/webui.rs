/* webui.rs - the web management UI (port of the Go webapp): HTTP
 * plumbing, the App (config read-modify-write, user management through
 * rustmailctl, service control through systemctl/journalctl), the login
 * session tokens and CSRF, and the page renderers.
 *
 * The HTTP server is hand-rolled (one thread per connection, keep-alive),
 * mirroring the Go original's net/http usage; templates are built with
 * format! instead of html/template (the esc() helper plays the part of
 * the automatic escaping).
 */
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use x509_parser::prelude::*;

use rustls::ServerConfig;
use serde_json::json;

use crate::config::{self, Config};
use crate::dkim;
use crate::tls::TlsStream;
use crate::util;

/* ------------------------------------------------------------------ */
/* socket abstraction (plain or TLS)                                   */
/* ------------------------------------------------------------------ */

pub enum Sock {
    Plain(TcpStream),
    Tls(TlsStream),
}

impl Sock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Sock::Plain(s) => s.read(buf),
            Sock::Tls(s) => s.read(buf),
        }
    }
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Sock::Plain(s) => s.write_all(buf),
            Sock::Tls(s) => s.write_all(buf),
        }
    }
    fn set_timeouts(&self, rd: Duration, wr: Duration) {
        match self {
            Sock::Plain(s) => {
                let _ = s.set_read_timeout(Some(rd));
                let _ = s.set_write_timeout(Some(wr));
            }
            Sock::Tls(s) => s.set_timeouts(rd.max(wr)),
        }
    }
}

/* ------------------------------------------------------------------ */
/* HTTP request / response                                             */
/* ------------------------------------------------------------------ */

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>, /* lowercased names */
    pub body: Vec<u8>,
    pub remote: String,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn cookie(&self, name: &str) -> Option<String> {
        let raw = self.header("cookie")?;
        for part in raw.split(';') {
            let mut it = part.splitn(2, '=');
            let k = it.next().unwrap_or("").trim();
            let v = it.next().unwrap_or("").trim();
            if k == name {
                return Some(v.to_string());
            }
        }
        None
    }
    /* POST form fields, then query fields (Go's r.FormValue order aside,
     * the keys never collide in practice) */
    pub fn form(&self) -> Form {
        let mut fields: Vec<(String, String)> = Vec::new();
        let body = String::from_utf8_lossy(&self.body).into_owned();
        if self
            .header("content-type")
            .map_or(false, |ct| ct.contains("application/x-www-form-urlencoded"))
        {
            fields.extend(parse_form(&body));
        }
        fields.extend(self.query.iter().cloned());
        Form(fields)
    }
}

#[derive(Clone)]
pub struct Form(Vec<(String, String)>);

impl Form {
    pub fn get(&self, key: &str) -> Option<String> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    }
    pub fn has(&self, key: &str) -> bool {
        self.0.iter().any(|(k, _)| k == key)
    }
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let h = (b[i + 1] as char).to_digit(16);
                let l = (b[i + 2] as char).to_digit(16);
                match (h, l) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            _ => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_form(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut it = pair.splitn(2, '=');
        let k = url_decode(it.next().unwrap_or(""));
        let v = url_decode(it.next().unwrap_or(""));
        out.push((k, v));
    }
    out
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub close: bool,
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

fn resp_html(status: u16, html: String) -> Response {
    Response {
        status,
        headers: vec![(
            "Content-Type".into(),
            "text/html; charset=utf-8".into(),
        )],
        body: html.into_bytes(),
        close: false,
    }
}

fn resp_json(status: u16, json: String) -> Response {
    Response {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: json.into_bytes(),
        close: false,
    }
}

fn resp_redirect(loc: &str) -> Response {
    Response {
        status: 303,
        headers: vec![("Location".into(), loc.to_string())],
        body: Vec::new(),
        close: false,
    }
}

fn write_response(sock: &mut Sock, resp: &Response) -> io::Result<()> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(
        format!("HTTP/1.1 {} {}\r\n", resp.status, reason(resp.status)).as_bytes(),
    );
    let mut has_len = false;
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_len = true;
        }
        out.extend_from_slice(format!("{}: {}\r\n", k, v).as_bytes());
    }
    if resp.close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    if !has_len {
        out.extend_from_slice(format!("Content-Length: {}\r\n", resp.body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&resp.body);
    sock.write_all(&out)
}

const HEADER_CAP: usize = 1 << 20; /* Go's MaxHeaderBytes */
const BODY_CAP: usize = 4 << 20;

fn read_request(sock: &mut Sock, remote: String) -> io::Result<Option<Request>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    let hdr_end = loop {
        if let Some(p) = buf
            .windows(4)
            .position(|w| *w == *b"\r\n\r\n")
            .or_else(|| buf.windows(2).position(|w| *w == *b"\n\n"))
        {
            /* normalise: the header block ends at the first blank line */
            break if buf[p..p + 4] == *b"\r\n\r\n" {
                p + 4
            } else {
                p + 2
            };
        }
        if buf.len() > HEADER_CAP {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "headers too large"));
        }
        let n = sock.read(&mut tmp)?;
        if n == 0 {
            return Ok(None); /* EOF */
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
    let mut lines = head.split(|c| c == '\n' || c == '\r');
    let reqline = match lines.next() {
        Some(l) => l,
        None => return Ok(None),
    };
    let mut parts = reqline.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let rawpath = parts.next().unwrap_or("/").to_string();
    if method.is_empty() || rawpath.is_empty() {
        return Ok(None);
    }
    let (path, query) = match rawpath.find('?') {
        Some(q) => (
            rawpath[..q].to_string(),
            parse_form(&rawpath[q + 1..]),
        ),
        None => (rawpath.clone(), Vec::new()),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for l in lines {
        if let Some(c) = l.find(':') {
            headers.push((
                l[..c].trim().to_ascii_lowercase(),
                l[c + 1..].trim().to_string(),
            ));
        }
    }

    /* body by Content-Length */
    let clen: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body = buf[hdr_end..].to_vec();
    while body.len() < clen.min(BODY_CAP) {
        let n = sock.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n.min(BODY_CAP)]);
    }
    body.truncate(clen.min(BODY_CAP));

    Ok(Some(Request {
        method,
        path,
        query,
        headers,
        body,
        remote,
    }))
}

/* ------------------------------------------------------------------ */
/* the app                                                             */
/* ------------------------------------------------------------------ */

pub struct UserRow {
    pub name: String,
    pub mailbox_ok: bool,
}

struct PortState {
    name: &'static str,
    port: i64,
    open: bool,
}

struct LoginFail {
    count: u32,
    first: Instant,
}

const LOGIN_FAIL_TABLE_MAX: usize = 4096;

pub struct App {
    pub root: PathBuf,
    pub unit: String,
    save_mu: Mutex<()>,
    login_fails: Mutex<HashMap<String, LoginFail>>,
    pub cookie_secure: AtomicBool,
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn attr(s: &str) -> String {
    esc(s)
}

impl App {
    pub fn new(root: PathBuf, unit: String) -> App {
        App {
            root,
            unit,
            save_mu: Mutex::new(()),
            login_fails: Mutex::new(HashMap::new()),
            cookie_secure: AtomicBool::new(false),
        }
    }

    fn config_path(&self) -> PathBuf {
        self.root.join("config.json")
    }

    fn ctl_path(&self) -> PathBuf {
        let p = self.root.join("rustmailctl");
        if p.exists() {
            return p;
        }
        match std::env::current_exe() {
            Ok(exe) => exe.parent().map(|d| d.join("rustmailctl")).unwrap_or(p),
            Err(_) => p,
        }
    }

    fn resolve_rel(&self, p: &str) -> PathBuf {
        let pb = Path::new(p);
        if pb.is_absolute() {
            pb.to_path_buf()
        } else {
            self.root.join(pb)
        }
    }

    /* (config, error string) — a missing file serves the defaults */
    pub fn load_config(&self) -> (Config, Option<String>) {
        let path = self.config_path();
        match fs::read(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (Config::defaults(), None),
            Err(e) => (Config::defaults(), Some(format!("config.json 读取失败: {}", e))),
            Ok(data) => match Config::from_json(&data) {
                Ok(mut cfg) => {
                    /* hostname may be left empty: derive "mail.<domain>" */
                    if cfg.hostname.trim().is_empty() && !cfg.domain.trim().is_empty() {
                        cfg.hostname = format!("mail.{}", cfg.domain.trim());
                    }
                    (cfg, None)
                }
                Err(e) => (Config::defaults(), Some(format!("config.json 解析失败: {}", e))),
            },
        }
    }

    fn save_config(&self, cfg: &Config) -> io::Result<()> {
        /* 0600 like rustmailctl's config write: the file holds the
         * admin hash, the salt, the spam key and the session secret */
        util::file_write_atomic(
            &self.config_path().display().to_string(),
            cfg.to_json().as_bytes(),
            0o600,
        )
    }

    /* updateConfig: an atomic locked read-modify-write of config.json —
     * the same flock `rustmailctl webadmin` takes */
    fn update_config<F>(&self, mutate: F) -> Result<(), String>
    where
        F: FnOnce(&mut Config) -> Result<(), String>,
    {
        let _mu = self.save_mu.lock().unwrap_or_else(|e| e.into_inner());
        let lfd = config::config_lock(&self.config_path().display().to_string())
            .ok_or_else(|| "config.json.lock 不可用".to_string())?;
        let (mut cfg, err) = self.load_config();
        if let Some(e) = err {
            return Err(e);
        }
        mutate(&mut cfg)?;
        self.save_config(&cfg).map_err(|e| e.to_string())?;
        drop(lfd);
        Ok(())
    }

    /* run rustmailctl with the app's config; merged stdout+stderr, exit
     * code. -1 means the binary could not be executed at all. */
    fn run_ctl(&self, stdin: &str, args: &[&str]) -> (String, i32) {
        let ctl = self.ctl_path();
        let conf = self.config_path();
        let mut cmd = Command::new(&ctl);
        cmd.arg("-c")
            .arg(&conf)
            .args(args)
            .current_dir(&self.root)
            .stdin(if stdin.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return (
                    format!("无法执行 rustmailctl: {}", e),
                    -1,
                )
            }
        };
        if !stdin.is_empty() {
            if let Some(mut si) = child.stdin.take() {
                let _ = si.write_all(format!("{}\n", stdin).as_bytes());
            }
        }
        let out = child.wait_with_output();
        match out {
            Ok(o) => {
                let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
                s.push_str(&String::from_utf8_lossy(&o.stderr));
                (s.trim().to_string(), o.status.code().unwrap_or(-1))
            }
            Err(e) => (format!("无法执行 rustmailctl: {}", e), -1),
        }
    }

    fn systemctl(&self, action: &str) -> (String, i32) {
        let out = Command::new("systemctl")
            .arg("--user")
            .arg(action)
            .arg(&self.unit)
            .output();
        match out {
            Ok(o) => {
                let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
                s.push_str(&String::from_utf8_lossy(&o.stderr));
                (s.trim().to_string(), o.status.code().unwrap_or(-1))
            }
            Err(e) => (format!("无法执行 systemctl: {}", e), -1),
        }
    }

    fn service_status(&self) -> String {
        let (out, _) = self.systemctl("is-active");
        if out.is_empty() {
            "unknown".to_string()
        } else {
            out
        }
    }

    fn journal_tail(&self, n: usize) -> String {
        let out = Command::new("journalctl")
            .arg("--user")
            .arg("-u")
            .arg(&self.unit)
            .arg("-n")
            .arg(n.to_string())
            .arg("--no-pager")
            .arg("-o")
            .arg("short-iso")
            .output();
        match out {
            Ok(o) => {
                let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
                s.push_str(&String::from_utf8_lossy(&o.stderr));
                s.trim().to_string()
            }
            Err(_) => String::new(),
        }
    }

    fn list_users(&self) -> Result<Vec<UserRow>, String> {
        let (cfg, err) = self.load_config();
        if let Some(e) = err {
            return Err(e);
        }
        let data = match fs::read_to_string(self.resolve_rel(&cfg.users_file)) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.to_string()),
        };
        let mut rows = Vec::new();
        for line in data.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let name = line.split(':').next().unwrap_or("");
            if name.is_empty() {
                continue;
            }
            rows.push(UserRow {
                name: name.to_string(),
                mailbox_ok: self.mailbox_exists(&cfg, name),
            });
        }
        Ok(rows)
    }

    fn mailbox_exists(&self, cfg: &Config, user: &str) -> bool {
        if !valid_username(user) {
            return false;
        }
        let dir = self.resolve_rel(&cfg.data_dir).join("users").join(user);
        dir.is_dir()
    }

    /* ---------------------------------------------------------------- */
    /* login: stateless signed tokens                                    */
    /* ---------------------------------------------------------------- */

    fn login_configured(cfg: &Config) -> bool {
        /* R-1: the session secret counts as part of "login configured"
         * too — in an upgraded config (triple present, secret absent)
         * the empty secret is publicly known, so a token MAC'd under it
         * would be forgeable; refuse the whole login surface instead */
        !cfg.web_admin_user.is_empty()
            && !cfg.web_admin_salt.is_empty()
            && !cfg.web_admin_sha256.is_empty()
            && !cfg.web_session_secret.is_empty()
    }

    fn digest(s: &str) -> Vec<u8> {
        util::sha256(s.as_bytes())
    }

    fn check_login(cfg: &Config, user: &str, pass: &str) -> bool {
        if !Self::login_configured(cfg) {
            return false;
        }
        /* C-19: hash both sides to fixed 32 bytes, compare always */
        let uok = Self::digest(user) == Self::digest(&cfg.web_admin_user);
        let stored = util::sha256_hex(format!("{}{}", cfg.web_admin_salt, pass).as_bytes());
        let pok = Self::digest(&stored) == Self::digest(&cfg.web_admin_sha256);
        uok && pok
    }

    /* the token secret is the independent random key from
     * `rustmailctl webadmin` (review M-2), never the password hash */
    fn auth_secret(cfg: &Config) -> String {
        cfg.web_session_secret.clone()
    }

    fn session_ttl(cfg: &Config) -> Duration {
        if cfg.web_session_ttl <= 0 {
            Duration::from_secs(8 * 3600)
        } else {
            Duration::from_secs(cfg.web_session_ttl as u64)
        }
    }

    fn token_mac(secret: &str, ts: &str, r: &str) -> String {
        util::sha256_hex(
            format!("rustmailweb-auth|{}|{}|{}", secret, ts, r).as_bytes(),
        )
    }

    fn make_auth_token(secret: &str, issued: i64) -> String {
        let r = util::random_hex(32);
        let ts = issued.to_string();
        format!("{}.{}{}", ts, r, Self::token_mac(secret, &ts, &r))
    }

    fn valid_auth_token(cfg: &Config, tok: &str) -> bool {
        if !Self::login_configured(cfg) {
            return false;
        }
        let i = match tok.find('.') {
            Some(0) | None => return false,
            Some(i) => i,
        };
        let (ts, rest) = (&tok[..i], &tok[i + 1..]);
        if rest.len() != 128 {
            return false;
        }
        let issued: i64 = match ts.parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let now = util::now();
        let ttl = Self::session_ttl(cfg).as_secs() as i64;
        if issued > now + 60 || now - issued >= ttl {
            return false;
        }
        /* constant-time compare */
        let expect = Self::token_mac(&Self::auth_secret(cfg), ts, &rest[..64]);
        let a = Self::digest(&expect);
        let b = Self::digest(&rest[64..]);
        a == b
    }

    /* login throttling (C-7), in memory like the Go original */
    fn login_blocked(&self, ip: &str, max: i64, window: Duration) -> Option<Duration> {
        if max <= 0 || window.is_zero() {
            return None;
        }
        let m = self.login_fails.lock().unwrap();
        let e = m.get(ip)?;
        let left = window.saturating_sub(e.first.elapsed());
        if left.is_zero() {
            return None;
        }
        if e.count >= max as u32 {
            Some(left)
        } else {
            None
        }
    }

    fn login_record_fail(&self, ip: &str, window: Duration) {
        let mut m = self.login_fails.lock().unwrap();
        let now = Instant::now();
        m.retain(|_, e| now.duration_since(e.first) < window);
        match m.get(ip) {
            Some(_) => {}
            None => {
                if m.len() >= LOGIN_FAIL_TABLE_MAX {
                    /* table full: recycle the entry closest to expiry */
                    if let Some(k) = m
                        .iter()
                        .min_by_key(|(_, e)| e.first)
                        .map(|(k, _)| k.clone())
                    {
                        m.remove(&k);
                    }
                }
                m.insert(
                    ip.to_string(),
                    LoginFail {
                        count: 0,
                        first: now,
                    },
                );
            }
        }
        if let Some(e) = m.get_mut(ip) {
            e.count += 1;
        }
    }

    /* ---------------------------------------------------------------- */
    /* CSRF                                                              */
    /* ---------------------------------------------------------------- */

    fn session_token(&self, req: &Request, set_cookie: &mut Option<String>) -> String {
        if let Some(c) = req.cookie("cweb_session") {
            if c.len() == 64 && c.chars().all(|x| x.is_ascii_hexdigit()) {
                return c;
            }
        }
        let tok = util::random_hex(32);
        let mut sc = format!(
            "cweb_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400",
            tok
        );
        if self.cookie_secure.load(Ordering::Relaxed) {
            sc.push_str("; Secure");
        }
        *set_cookie = Some(sc);
        tok
    }

    fn csrf_ok(&self, req: &Request) -> bool {
        let c = match req.cookie("cweb_session") {
            Some(c) if c.len() == 64 => c,
            _ => return false,
        };
        let v = req.form().get("_csrf").unwrap_or_default();
        if v.is_empty() {
            return false;
        }
        /* constant-time compare */
        let expect = util::sha256_hex(c.as_bytes());
        Self::digest(&expect) == Self::digest(&v)
    }

    fn flash_redirect(&self, path: &str, msg: &str, err: &str) -> Response {
        let mut q: Vec<String> = Vec::new();
        if !msg.is_empty() {
            q.push(format!("msg={}", url_enc(msg)));
        }
        if !err.is_empty() {
            q.push(format!("err={}", url_enc(err)));
        }
        let sep = if path.contains('?') { '&' } else { '?' };
        let loc = if q.is_empty() {
            path.to_string()
        } else {
            format!("{}{}{}", path, sep, q.join("&"))
        };
        resp_redirect(&loc)
    }

    fn authed(&self, req: &Request) -> (bool, Config) {
        let (cfg, _) = self.load_config();
        let ok = req
            .cookie("cweb_auth")
            .map(|c| Self::valid_auth_token(&cfg, &c))
            .unwrap_or(false);
        (ok, cfg)
    }

    /* ---------------------------------------------------------------- */
    /* diagnostics helpers                                               */
    /* ---------------------------------------------------------------- */

    fn port_states(&self, cfg: &Config) -> Vec<PortState> {
        let ip = if cfg.listen_addr == "0.0.0.0" || cfg.listen_addr.is_empty() {
            IpAddr::from([127, 0, 0, 1])
        } else {
            cfg.listen_addr.parse().unwrap_or(IpAddr::from([127, 0, 0, 1]))
        };
        let mk = |name: &'static str, port: i64| PortState {
            name,
            port,
            open: port > 0 && dial_open(ip, port),
        };
        vec![
            mk("SMTP(MX)", cfg.smtp_port),
            mk("SMTPS", cfg.smtps_port),
            mk("POP3S", cfg.pop3s_port),
            mk("IMAPS", cfg.imaps_port),
        ]
    }

    fn dkim_txt_record(&self, cfg: &Config) -> String {
        dkim::txt_record(&self.resolve_rel(&cfg.dkim_key).display().to_string())
            .unwrap_or_default()
    }

    /* ---------------------------------------------------------------- */
    /* TLS certificate management                                        */
    /* ---------------------------------------------------------------- */

    fn cert_paths(&self, cfg: &Config) -> (Option<PathBuf>, Option<PathBuf>) {
        if cfg.tls_cert.trim().is_empty() || cfg.tls_key.trim().is_empty() {
            return (None, None);
        }
        (
            Some(self.resolve_rel(&cfg.tls_cert)),
            Some(self.resolve_rel(&cfg.tls_key)),
        )
    }

    /* parse a PEM cert + key pair; returns the leaf certificate summary */
    fn cert_summary(&self, cert_path: &Path, key_path: &Path) -> CertInfo {
        let mut info = CertInfo::default();
        let cb = match fs::read(cert_path) {
            Ok(b) => b,
            Err(_) => return info,
        };
        info.cert_pem = String::from_utf8_lossy(&cb).into_owned();
        info.configured = true;
        let kb = fs::read(key_path).unwrap_or_default();
        info.key_pem = String::from_utf8_lossy(&kb).into_owned();
        if cb.is_empty() || kb.is_empty() {
            return info;
        }
        let der = match pem_to_der(&cb) {
            Some(d) => d,
            None => return info,
        };
        let cert = match x509_parser::parse_x509_certificate(&der) {
            Ok((_rem, c)) => c,
            Err(_) => return info,
        };
        info.subject = cn_of(cert.subject());
        info.issuer = cn_of(cert.issuer());
        info.ca_signed = cert.issuer().as_raw() != cert.subject().as_raw();
        if let Some(san) = san_of(&cert) {
            info.san = san;
        }
        let na = cert.validity().not_after.timestamp();
        info.notafter = fmt_date(na);
        let now = util::now();
        info.days_left = (na - now).div_euclid(86400);
        /* pair check: the certificate's SPKI must match the key */
        let spki = cert.public_key().raw.to_vec();
        if let Some(their) = pubkey_der_from_pem(&String::from_utf8_lossy(&kb)) {
            info.paired = their.as_slice() == spki.as_slice();
        }
        info
    }

    /* re-issue the self-signed certificate for the configured identity
     * (CN = hostname, SAN = hostname + domain + localhost + 127.0.0.1).
     * Returns skipped=true when the current certificate is CA-signed. */
    fn regen_cert(&self, cfg: &Config) -> Result<(bool, String), String> {
        let (cert_path, key_path) = self.cert_paths(cfg);
        let (cert_path, key_path) = match (cert_path, key_path) {
            (Some(c), Some(k)) => (c, k),
            _ => return Err("tls_cert/tls_key 未配置".into()),
        };
        /* CA-signed protection: parsed + Issuer != Subject → skip */
        if let Ok(cb) = fs::read(&cert_path) {
            if let Some(der) = pem_to_der(&cb) {
                if let Ok((_rem, cert)) = x509_parser::parse_x509_certificate(&der) {
                    if cert.issuer().as_raw() != cert.subject().as_raw() {
                        return Ok((true, String::new()));
                    }
                }
            }
        }
        if let Some(dir) = cert_path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let host = if cfg.hostname.trim().is_empty() {
            format!("mail.{}", cfg.domain.trim())
        } else {
            cfg.hostname.trim().to_string()
        };
        let (cert_pem, key_pem) = gen_self_signed(&host, &cfg.domain)
            .map_err(|e| format!("{}", e))?;
        let tmp_c = cert_path.with_extension("crt.new");
        let tmp_k = key_path.with_extension("key.new");
        fs::write(&tmp_c, cert_pem.as_bytes()).map_err(|e| e.to_string())?;
        fs::write(&tmp_k, key_pem.as_bytes()).map_err(|e| e.to_string())?;
        let epoch = util::now();
        if let Ok(old) = fs::read(&cert_path) {
            let _ = fs::write(
                format!("{}.bak-{}", cert_path.display(), epoch),
                old,
            );
        }
        if let Ok(old) = fs::read(&key_path) {
            let bak = format!("{}.bak-{}", key_path.display(), epoch);
            let _ = fs::write(&bak, old);
            /* the private-key backup must not sit world-readable */
            let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_c, &cert_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_c);
            let _ = fs::remove_file(&tmp_k);
            e.to_string()
        })?;
        fs::rename(&tmp_k, &key_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_k);
            e.to_string()
        })?;
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        Ok((false, String::new()))
    }

    /* ---------------------------------------------------------------- */
    /* the dispatcher                                                    */
    /* ---------------------------------------------------------------- */

    pub fn dispatch(&self, req: &Request) -> Response {
        let close = req.header("connection").map_or(false, |v| {
            v.to_ascii_lowercase().contains("close")
        }) || req.header("connection").is_none();
        let mut resp = self.route(req);
        resp.close = close;
        resp
    }

    fn route(&self, req: &Request) -> Response {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/") => resp_redirect("/config"),
            ("GET", "/login") => self.handle_login_page(req),
            ("POST", "/login/post") => self.handle_login_post(req),
            ("GET" | "POST", "/logout") => self.require_login(req, Self::handle_logout),
            ("GET", "/config") => self.require_login(req, Self::handle_config),
            ("POST", "/config/save") => self.require_login(req, Self::handle_config_save),
            ("GET", "/config/cert") => self.require_login(req, Self::handle_cert_get),
            ("POST", "/config/cert") => self.require_login(req, Self::handle_cert_save),
            ("POST", "/service") => self.require_login(req, Self::handle_service),
            ("GET", "/users") => self.require_login(req, Self::handle_users),
            ("POST", "/users/add") => self.require_login(req, Self::handle_user_add),
            ("POST", "/users/del") => self.require_login(req, Self::handle_user_del),
            ("POST", "/users/passwd") => {
                self.require_login(req, Self::handle_user_passwd)
            }
            ("GET", "/diag") => self.require_login(req, Self::handle_diag),
            _ => {
                if req.path == "/" {
                    resp_redirect("/config")
                } else {
                    resp_html(
                        404,
                        "<!doctype html><html><body><h1>404 Not Found</h1></body></html>"
                            .into(),
                    )
                }
            }
        }
    }

    fn require_login(
        &self,
        req: &Request,
        h: fn(&App, &Request) -> Response,
    ) -> Response {
        let (ok, _) = self.authed(req);
        if !ok {
            return resp_redirect("/login");
        }
        h(self, req)
    }

    /* ---------------------------------------------------------------- */
    /* login / logout                                                    */
    /* ---------------------------------------------------------------- */

    fn handle_login_page(&self, req: &Request) -> Response {
        let mut set_cookie = None;
        let tok = self.session_token(req, &mut set_cookie);
        let (ok, cfg) = self.authed(req);
        if ok {
            return resp_redirect("/config");
        }
        let err = req
            .query
            .iter()
            .find(|(k, _)| k == "err")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let mut resp = resp_html(200, render_login(&tok, &err, Self::login_configured(&cfg)));
        if let Some(sc) = set_cookie {
            resp.headers.push(("Set-Cookie".into(), sc));
        }
        resp
    }

    fn handle_login_post(&self, req: &Request) -> Response {
        if req.method != "POST" {
            return resp_redirect("/login");
        }
        if !self.csrf_ok(req) {
            return self.flash_redirect("/login", "", "请求校验失败(CSRF),请重试");
        }
        let (cfg, err) = self.load_config();
        if let Some(e) = err {
            return self.flash_redirect("/login", "", &format!("读取配置失败:{}", e));
        }
        /* C-7: an address with too many recent failures is turned away
         * before the password is checked; the attempt is not counted */
        let ip = req.remote.clone();
        let window = Duration::from_secs(cfg.auth_fail_window.max(0) as u64);
        if let Some(left) = self.login_blocked(&ip, cfg.auth_fail_max, window) {
            let secs = left.as_secs() as i64 + 1;
            return self.flash_redirect(
                "/login",
                "",
                &format!("登录尝试过于频繁,请 {} 秒后再试", secs),
            );
        }
        let form = req.form();
        let user = form.get("username").unwrap_or_default();
        let pass = form.get("password").unwrap_or_default();
        if !Self::check_login(&cfg, &user, &pass) {
            self.login_record_fail(&ip, window);
            return self.flash_redirect("/login", "", "用户名或密码错误");
        }
        /* (the empty-secret case never reaches here: check_login's
         * login_configured gate refuses it upstream — review R-1) */
        let ttl = Self::session_ttl(&cfg).as_secs();
        let tok = Self::make_auth_token(&Self::auth_secret(&cfg), util::now());
        let mut sc = format!(
            "cweb_auth={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
            tok, ttl
        );
        if self.cookie_secure.load(Ordering::Relaxed) {
            sc.push_str("; Secure");
        }
        let mut resp = resp_redirect("/config");
        resp.headers.push(("Set-Cookie".into(), sc));
        resp
    }

    /* L-3: logout is POST + CSRF — a GET-only logout could be forced by
     * a third-party page */
    fn handle_logout(&self, req: &Request) -> Response {
        if req.method != "POST" {
            return resp_redirect("/config");
        }
        if !self.csrf_ok(req) {
            return self.flash_redirect("/config", "", "请求校验失败(CSRF),请重试");
        }
        let mut resp = resp_redirect("/login");
        resp.headers.push((
            "Set-Cookie".into(),
            "cweb_auth=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax".into(),
        ));
        resp
    }

    /* ---------------------------------------------------------------- */
    /* config page                                                       */
    /* ---------------------------------------------------------------- */

    fn handle_config(&self, req: &Request) -> Response {
        let dbg = std::env::var_os("RUSTMAIL_WEBDBG").is_some();
        let t0 = Instant::now();
        let mut set_cookie = None;
        let tok = self.session_token(req, &mut set_cookie);
        let (msg, ferr) = flash_of(req);
        let (cfg, err) = self.load_config();
        let cfg_missing = !self.config_path().exists();
        let t1 = Instant::now();
        let status = self.service_status();
        let t2 = Instant::now();
        let ports = self.port_states(&cfg);
        let t3 = Instant::now();
        let dkim = self.dkim_txt_record(&cfg);
        let t4 = Instant::now();
        let html = render_config(
            &tok,
            &msg,
            &ferr,
            &status,
            &cfg,
            err.as_deref(),
            cfg_missing,
            &ports,
            &dkim,
        );
        if dbg {
            eprintln!(
                "[webdbg] config: load={}ms status={}ms ports={}ms dkim={}ms render={}ms",
                t1.duration_since(t0).as_millis(),
                t2.duration_since(t1).as_millis(),
                t3.duration_since(t2).as_millis(),
                t4.duration_since(t3).as_millis(),
                t4.elapsed().as_millis()
            );
        }
        let mut resp = resp_html(200, html);
        if let Some(sc) = set_cookie {
            resp.headers.push(("Set-Cookie".into(), sc));
        }
        resp
    }

    fn handle_config_save(&self, req: &Request) -> Response {
        if req.method != "POST" {
            return resp_redirect("/config");
        }
        let tab = form_tab(req);
        let fail_to = if tab.is_empty() {
            "/config".to_string()
        } else {
            format!("/config?tab={}", tab)
        };
        if !self.csrf_ok(req) {
            return self.flash_redirect(&fail_to, "", "请求校验失败(CSRF),请重试");
        }
        /* capture the identity before the save */
        let (old_cfg, _) = self.load_config();

        let errs: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let save_err = self.update_config(|cfg| {
            apply_config_form(cfg, req, &errs);
            let mut e = errs.lock().unwrap();
            e.extend(validate_config(cfg));
            if !e.is_empty() {
                return Err(String::new()); /* nothing is saved */
            }
            Ok(())
        });
        let errs = errs.lock().unwrap().clone();
        if !errs.is_empty() {
            return self.flash_redirect(&fail_to, "", &errs.join(";"));
        }
        if let Err(e) = save_err {
            return self.flash_redirect(&fail_to, "", &format!("保存失败: {}", e));
        }
        let ok_to = if tab.is_empty() {
            "/config".to_string()
        } else {
            format!("/config?tab={}", tab)
        };

        /* identity changed → re-issue the self-signed certificate */
        let (new_cfg, _) = self.load_config();
        let mut cert_note = String::new();
        let mut cert_err = String::new();
        if old_cfg.domain != new_cfg.domain || old_cfg.hostname != new_cfg.hostname {
            match self.regen_cert(&new_cfg) {
                Ok((skipped, _)) => {
                    cert_note = if skipped {
                        "(检测到 CA 签发证书,未自动重签)".to_string()
                    } else {
                        format!("(证书已更新为 {})", new_cfg.hostname)
                    };
                }
                Err(e) => {
                    cert_err = format!("证书更新失败(已保留原证书): {}", e);
                }
            }
        }

        if req.form().get("restart_after_save").as_deref() == Some("1") {
            let (out, code) = self.systemctl("restart");
            if code == -1 {
                return self.flash_redirect(
                    &ok_to,
                    &format!("配置已保存{},但重启服务失败: {}", cert_note, out),
                    &cert_err,
                );
            }
            return self.flash_redirect(
                &ok_to,
                &format!(
                    "配置已保存{},服务已重启,新配置已生效(当前状态: {})",
                    cert_note,
                    self.service_status()
                ),
                &cert_err,
            );
        }
        if !cert_err.is_empty() {
            return self
                .flash_redirect(&ok_to, "配置已保存。服务运行中时需重启后生效。", &cert_err);
        }
        self.flash_redirect(
            &ok_to,
            &format!("配置已保存{}。服务运行中时需重启后生效。", cert_note),
            "",
        )
    }

    fn handle_service(&self, req: &Request) -> Response {
        if req.method != "POST" {
            return resp_redirect("/config");
        }
        if !self.csrf_ok(req) {
            return self.flash_redirect("/config", "", "请求校验失败(CSRF),请重试");
        }
        let action = req.form().get("action").unwrap_or_default();
        if action != "start" && action != "stop" && action != "restart" {
            return self.flash_redirect("/config", "", &format!("未知操作: {}", action));
        }
        let (out, code) = self.systemctl(&action);
        if code == -1 {
            return self.flash_redirect("/config", "", &out);
        }
        self.flash_redirect(
            "/config",
            &format!("systemctl {} 完成: {}", action, self.service_status()),
            "",
        )
    }

    /* GET /config/cert — certificate summary + PEM contents */
    fn handle_cert_get(&self, req: &Request) -> Response {
        if req.method != "GET" {
            return resp_redirect("/config");
        }
        let (cfg, _) = self.load_config();
        let (cert_path, key_path) = self.cert_paths(&cfg);
        let (cert_path, key_path) = match (cert_path, key_path) {
            (Some(c), Some(k)) => (c, k),
            _ => return resp_json(200, json_fail("tls_cert/tls_key 未配置")),
        };
        let info = self.cert_summary(&cert_path, &key_path);
        resp_json(200, cert_info_json(&cfg, &info))
    }

    /* POST /config/cert — validate (parse + pair) then swap into place */
    fn handle_cert_save(&self, req: &Request) -> Response {
        if req.method != "POST" {
            return resp_redirect("/config");
        }
        if !self.csrf_ok(req) {
            return resp_json(200, json_fail("请求校验失败(CSRF),请重试"));
        }
        let form = req.form();
        let cert_pem = form.get("cert_pem").unwrap_or_default();
        let key_pem = form.get("key_pem").unwrap_or_default();
        let (cfg, _) = self.load_config();
        let (cert_path, key_path) = self.cert_paths(&cfg);
        let (cert_path, key_path) = match (cert_path, key_path) {
            (Some(c), Some(k)) => (c, k),
            _ => return resp_json(200, json_fail("tls_cert/tls_key 未配置")),
        };
        /* parse cert + key, and the public keys must match */
        let cert_der = match pem_to_der(cert_pem.as_bytes()) {
            Some(d) => d,
            None => {
                return resp_json(
                    200,
                    json_fail("证书或私钥无法解析/两者不匹配: 证书 PEM 无效"),
                )
            }
        };
        let cert = match x509_parser::parse_x509_certificate(&cert_der) {
            Ok((_rem, c)) => c,
            Err(e) => return resp_json(200, json_fail(&format!("证书解析失败: {}", e))),
        };
        let spki = cert.public_key().raw.to_vec();
        let paired = pubkey_der_from_pem(&key_pem)
            .map(|d| d.as_slice() == spki.as_slice())
            .unwrap_or(false);
        if !paired {
            return resp_json(
                200,
                json_fail("证书或私钥无法解析/两者不匹配: 私钥无效或公钥不一致"),
            );
        }
        let subject = cn_of(cert.subject());
        let mut warning = String::new();
        let host = cfg.hostname.trim();
        if !host.is_empty() {
            let san = san_of(&cert).unwrap_or_default();
            if !san.iter().any(|s| s.eq_ignore_ascii_case(host))
                && !subject.eq_ignore_ascii_case(host)
            {
                warning = format!("证书 SAN 不包含当前主机名 {}(仍已保存)", host);
            }
        }
        if let Some(dir) = cert_path.parent() {
            if let Err(e) = fs::create_dir_all(dir) {
                return resp_json(200, json_fail(&format!("证书目录创建失败: {}", e)));
            }
        }
        let epoch = util::now();
        if let Ok(old) = fs::read(&cert_path) {
            let _ = fs::write(format!("{}.bak-{}", cert_path.display(), epoch), old);
        }
        if let Ok(old) = fs::read(&key_path) {
            let bak = format!("{}.bak-{}", key_path.display(), epoch);
            let _ = fs::write(&bak, old);
            /* the private-key backup must not sit world-readable */
            let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = fs::write(&cert_path, cert_pem.as_bytes()) {
            return resp_json(200, json_fail(&format!("证书写入失败: {}", e)));
        }
        if let Err(e) = fs::write(&key_path, key_pem.as_bytes()) {
            return resp_json(200, json_fail(&format!("私钥写入失败: {}", e)));
        }
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        eprintln!(
            "rustmailweb: TLS certificate updated (CN={}, CA={}, by={})",
            subject,
            cert.issuer().as_raw() != cert.subject().as_raw(),
            req.remote
        );
        resp_json(
            200,
            json!({ "ok": true, "warning": warning, "subject": subject }).to_string(),
        )
    }

    /* ---------------------------------------------------------------- */
    /* users page                                                        */
    /* ---------------------------------------------------------------- */

    fn handle_users(&self, req: &Request) -> Response {
        let mut set_cookie = None;
        let tok = self.session_token(req, &mut set_cookie);
        let (msg, ferr) = flash_of(req);
        let rows = self.list_users();
        let (rows, ferr) = match rows {
            Ok(r) => (r, ferr),
            Err(e) => (Vec::new(), format!("读取用户失败: {}", e)),
        };
        let (_, cfg) = self.authed(req);
        let mut resp = resp_html(
            200,
            render_users(&tok, &msg, &ferr, &self.service_status(), &rows, &cfg),
        );
        if let Some(sc) = set_cookie {
            resp.headers.push(("Set-Cookie".into(), sc));
        }
        resp
    }

    fn handle_user_add(&self, req: &Request) -> Response {
        if req.method != "POST" {
            return resp_redirect("/users");
        }
        if !self.csrf_ok(req) {
            return self.flash_redirect("/users", "", "请求校验失败(CSRF),请重试");
        }
        let form = req.form();
        let name = form.get("name").unwrap_or_default().trim().to_lowercase();
        let pass = form.get("password").unwrap_or_default();
        if !valid_username(&name) {
            return self.flash_redirect(
                "/users",
                "",
                "用户名只能由小写字母/数字开头,包含小写字母、数字、. _ -,且不含连续点",
            );
        }
        if pass.is_empty() || pass.len() > 200 {
            return self.flash_redirect("/users", "", "密码需为 1-200 个字符");
        }
        /* L-2: the password goes to rustmailctl over stdin */
        let (out, code) = self.run_ctl(&pass, &["adduser", &name, "-"]);
        if code != 0 {
            return self.flash_redirect("/users", "", &format!("创建失败: {}", out));
        }
        self.flash_redirect("/users", &format!("用户 {} 已创建", name), "")
    }

    fn handle_user_del(&self, req: &Request) -> Response {
        if req.method != "POST" {
            return resp_redirect("/users");
        }
        if !self.csrf_ok(req) {
            return self.flash_redirect("/users", "", "请求校验失败(CSRF),请重试");
        }
        let name = req.form().get("name").unwrap_or_default().trim().to_string();
        if !valid_username(&name) {
            return self.flash_redirect("/users", "", "无效的用户名");
        }
        let (out, code) = self.run_ctl("", &["deluser", &name]);
        if code != 0 {
            return self.flash_redirect("/users", "", &format!("删除失败: {}", out));
        }
        self.flash_redirect(
            "/users",
            &format!("用户 {} 已删除(邮箱文件保留)", name),
            "",
        )
    }

    fn handle_user_passwd(&self, req: &Request) -> Response {
        if req.method != "POST" {
            return resp_redirect("/users");
        }
        if !self.csrf_ok(req) {
            return self.flash_redirect("/users", "", "请求校验失败(CSRF),请重试");
        }
        let form = req.form();
        let name = form.get("name").unwrap_or_default().trim().to_lowercase();
        let pass = form.get("password").unwrap_or_default();
        if !valid_username(&name) {
            return self.flash_redirect("/users", "", "无效的用户名");
        }
        if pass.is_empty() || pass.len() > 200 {
            return self.flash_redirect("/users", "", "密码需为 1-200 个字符");
        }
        let (out, code) = self.run_ctl(&pass, &["passwd", &name, "-"]);
        if code != 0 {
            return self.flash_redirect("/users", "", &format!("修改失败: {}", out));
        }
        self.flash_redirect("/users", &format!("用户 {} 的密码已修改", name), "")
    }

    /* ---------------------------------------------------------------- */
    /* diagnostics page                                                  */
    /* ---------------------------------------------------------------- */

    fn handle_diag(&self, req: &Request) -> Response {
        let mut set_cookie = None;
        let tok = self.session_token(req, &mut set_cookie);
        let (msg, ferr) = flash_of(req);
        let (cfg, cfg_err) = self.load_config();
        let (selftest, self_code) = self.run_ctl("", &["selftest"]);
        let journal = self.journal_tail(60);
        let ports = self.port_states(&cfg);
        let mut ferr = ferr;
        if self_code != 0 && self_code != -1 {
            ferr = format!("selftest 未通过(退出码 {})", self_code);
        }
        let mut resp = resp_html(
            200,
            render_diag(
                &tok,
                &msg,
                &ferr,
                &self.service_status(),
                &selftest,
                &journal,
                &ports,
                &cfg_err.unwrap_or_default(),
                &self.unit,
            ),
        );
        if let Some(sc) = set_cookie {
            resp.headers.push(("Set-Cookie".into(), sc));
        }
        resp
    }
}

fn url_enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn flash_of(req: &Request) -> (String, String) {
    let msg = req
        .query
        .iter()
        .find(|(k, _)| k == "msg")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let err = req
        .query
        .iter()
        .find(|(k, _)| k == "err")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    (msg, err)
}

/* the tab hint of a config form POST, restricted to lowercase letters */
fn form_tab(req: &Request) -> String {
    let t = req.form().get("tab").unwrap_or_default();
    let t = t.trim().to_string();
    if t.chars().all(|c| c.is_ascii_lowercase()) {
        t
    } else {
        String::new()
    }
}

fn dial_open(ip: IpAddr, port: i64) -> bool {
    if port <= 0 || port > 65535 {
        return false;
    }
    TcpStream::connect_timeout(&SocketAddr::new(ip, port as u16), Duration::from_secs(1))
        .is_ok()
}

fn valid_username(u: &str) -> bool {
    /* ^[a-z0-9][a-z0-9._-]{0,62}$ and no ".." */
    let b = u.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return false;
    }
    for &c in b {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'_' || c == b'-')
        {
            return false;
        }
    }
    !u.contains("..")
}

/* ------------------------------------------------------------------ */
/* certificate helpers                                                 */
/* ------------------------------------------------------------------ */

#[derive(Default)]
struct CertInfo {
    subject: String,
    san: Vec<String>,
    issuer: String,
    notafter: String,
    days_left: i64,
    ca_signed: bool,
    cert_pem: String,
    key_pem: String,
    configured: bool,
    paired: bool,
}

fn pem_to_der(pem: &[u8]) -> Option<Vec<u8>> {
    /* the same rustls-pemfile parser the server itself uses to load
     * certificates — no hand-rolled marker slicing (the previous +25
     * offset left "--" inside the base64 and every decode failed).
     * certs() yields the blocks in file order; a fullchain file starts
     * with the leaf, which is what the UI summarizes. */
    let mut rd = pem;
    let first = rustls_pemfile::certs(&mut rd).next()?.ok()?;
    Some(first.into_owned().to_vec())
}

fn cn_of(name: &X509Name) -> String {
    /* the common name (OID 2.5.4.3) of a distinguished name.
     * Oid::from_der parses a full TLV — the previous call passed the
     * content bytes [0x55,0x04,0x03] without the 06/03 header, the parse
     * always failed and every CN lookup returned empty */
    let cn = match asn1_rs::Oid::from_der(&[0x06, 0x03, 0x55, 0x04, 0x03]) {
        Ok((_, o)) => o,
        Err(_) => return String::new(),
    };
    for rdn in name.iter() {
        for atv in rdn.iter() {
            if *atv.attr_type() == cn {
                if let Ok(s) = atv.as_str() {
                    return s.to_string();
                }
            }
        }
    }
    String::new()
}

fn san_of(cert: &X509Certificate) -> Option<Vec<String>> {
    let map = cert.extensions_map().ok()?;
    let san_oid = asn1_rs::Oid::from_der(&[0x06, 0x03, 0x55, 0x1d, 0x11]).ok()?.1;
    let ext = map.get(&san_oid)?;
    if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
        let mut out = Vec::new();
        for gn in &san.general_names {
            match gn {
                GeneralName::DNSName(s) => out.push(s.to_string()),
                GeneralName::IPAddress(b) => {
                    out.push(match b.len() {
                        4 => format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
                        _ => String::from_utf8_lossy(b).into_owned(),
                    })
                }
                _ => {}
            }
        }
        return Some(out);
    }
    None
}

fn fmt_date(t: i64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_opt(t, 0) {
        l if l.single().is_some() => l.single().unwrap().format("%Y-%m-%d").to_string(),
        l if l.latest().is_some() => l.latest().unwrap().format("%Y-%m-%d").to_string(),
        _ => String::new(),
    }
}

fn load_rsa_key(pem: &str) -> Result<rsa::RsaPrivateKey, String> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    if let Ok(k) = rsa::RsaPrivateKey::from_pkcs8_pem(pem) {
        return Ok(k);
    }
    if let Ok(k) = rsa::RsaPrivateKey::from_pkcs1_pem(pem) {
        return Ok(k);
    }
    Err("私钥不是可解析的 RSA PEM".into())
}

/* public-key DER (SPKI) of a PEM private key — RSA and EC P-256
 * (Let's Encrypt ECC issuance produces P-256 PKCS#8 keys) */
fn pubkey_der_from_pem(pem: &str) -> Option<Vec<u8>> {
    use rsa::pkcs8::EncodePublicKey;
    if let Ok(k) = load_rsa_key(pem) {
        if let Ok(d) = k.to_public_key().to_public_key_der() {
            return Some(d.as_ref().to_vec());
        }
    }
    {
        use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
        if let Ok(k) = p256::SecretKey::from_pkcs8_pem(pem) {
            if let Ok(d) = k.public_key().to_public_key_der() {
                return Some(d.as_ref().to_vec());
            }
        }
    }
    if let Ok(k) = p256::SecretKey::from_sec1_pem(pem) {
        use p256::pkcs8::EncodePublicKey;
        if let Ok(d) = k.public_key().to_public_key_der() {
            return Some(d.as_ref().to_vec());
        }
    }
    None
}

fn gen_self_signed(host: &str, domain: &str) -> Result<(String, String), String> {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    let mut rng = rand::rngs::OsRng;
    /* RSA 2048, like the C original's `openssl req -newkey rsa:2048`;
     * rcgen's ring backend cannot generate RSA keys, so the rsa crate
     * does and rcgen signs with it */
    let priv_key = rsa::RsaPrivateKey::new(&mut rng, 2048).map_err(|e| e.to_string())?;
    let key_pem: String = priv_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| e.to_string())?
        .to_string();
    let key_pair = KeyPair::from_pem_and_sign_algo(&key_pem, &rcgen::PKCS_RSA_SHA256)
        .map_err(|e| e.to_string())?;

    let mut params = CertificateParams::new(vec![
        host.to_string(),
        domain.to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(), /* becomes an IP SAN */
    ])
    .map_err(|e| e.to_string())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, host);
    params.distinguished_name = dn;
    /* 10 years, like the C original's -days 3650 */
    let now = ::time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + ::time::Duration::days(3650);
    let cert = params.self_signed(&key_pair).map_err(|e| e.to_string())?;
    Ok((cert.pem(), key_pem))
}

fn json_fail(msg: &str) -> String {
    json!({ "ok": false, "error": msg }).to_string()
}

fn cert_info_json(cfg: &Config, info: &CertInfo) -> String {
    json!({
        "ok": true,
        "hostname": cfg.hostname,
        "domain": cfg.domain,
        "subject": info.subject,
        "san": info.san,
        "issuer": info.issuer,
        "notafter": info.notafter,
        "days_left": info.days_left,
        "ca_signed": info.ca_signed,
        "cert_pem": info.cert_pem,
        "key_pem": info.key_pem,
        "configured": info.configured,
    })
    .to_string()
}

/* ------------------------------------------------------------------ */
/* the config form merge (applyConfigForm) and validation              */
/* ------------------------------------------------------------------ */

/* setStr: a field present in the POST form replaces the current value
 * (trimmed); absent fields keep theirs (merge semantics) */
macro_rules! set_str {
    ($form:expr, $cfg:expr, $name:expr, $field:ident) => {
        if $form.has($name) {
            $cfg.$field = $form.get($name).unwrap_or_default().trim().to_string();
        }
    };
}

fn set_int_checked(form: &Form, name: &str, dst: &mut i64, errs: &Mutex<Vec<String>>) {
    if !form.has(name) {
        return;
    }
    let raw = form.get(name).unwrap_or_default();
    let raw = raw.trim();
    if raw.is_empty() {
        return; /* keep current */
    }
    match raw.parse::<i64>() {
        Ok(v) => *dst = v,
        Err(_) => errs.lock().unwrap().push(format!("{} 必须是整数", name)),
    }
}

fn apply_config_form(cfg: &mut Config, req: &Request, errs: &Mutex<Vec<String>>) {
    let form = req.form();
    /* POST membership decides; Go reads r.PostForm — the form here is
     * POST-first, which matches for every field the UI sends */
    set_str!(form, cfg, "hostname", hostname);
    set_str!(form, cfg, "domain", domain);
    set_str!(form, cfg, "data_dir", data_dir);
    set_str!(form, cfg, "users_file", users_file);
    set_str!(form, cfg, "listen_addr", listen_addr);
    set_str!(form, cfg, "tls_cert", tls_cert);
    set_str!(form, cfg, "tls_key", tls_key);

    set_int_checked(&form, "smtps_port", &mut cfg.smtps_port, errs);
    set_int_checked(&form, "pop3s_port", &mut cfg.pop3s_port, errs);
    set_int_checked(&form, "imaps_port", &mut cfg.imaps_port, errs);
    set_int_checked(&form, "auth_fail_max", &mut cfg.auth_fail_max, errs);
    set_int_checked(&form, "auth_fail_window", &mut cfg.auth_fail_window, errs);
    if let Some(v) = form.get("mailbox_quota") {
        let v = v.trim();
        if !v.is_empty() {
            /* 校验能解析才保存;原样保留用户输入 */
            if util::parse_size_bytes_web(v).is_some() {
                cfg.mailbox_quota_raw = v.to_string();
                cfg.mailbox_quota = util::parse_size_bytes_web(v).unwrap_or(0);
            } else {
                errs.lock()
                    .unwrap()
                    .push("mailbox_quota 格式无效(支持字节或 K/M/G/T 后缀,如 5G)".into());
            }
        }
    }
    set_int_checked(&form, "web_session_ttl", &mut cfg.web_session_ttl, errs);
    set_int_checked(&form, "max_conn_per_ip", &mut cfg.max_conn_per_ip, errs);
    set_int_checked(&form, "max_conns_total", &mut cfg.max_conns_total, errs);
    set_int_checked(&form, "smtp_port", &mut cfg.smtp_port, errs);
    set_int_checked(&form, "greylist", &mut cfg.greylist, errs);
    set_int_checked(&form, "spam_filter", &mut cfg.spam_filter, errs);
    set_int_checked(&form, "spam_api_timeout", &mut cfg.spam_api_timeout, errs);
    set_str!(form, cfg, "spam_api_protocol", spam_api_protocol);
    /* only sent with the Jev protocol selected; sent empty = the default */
    set_str!(form, cfg, "spam_filter_level", spam_filter_level);
    if cfg.spam_filter_level.is_empty() {
        cfg.spam_filter_level = "balanced".into();
    }
    set_str!(form, cfg, "spam_junk_delivery", spam_junk_delivery);
    if cfg.spam_junk_delivery.is_empty() {
        cfg.spam_junk_delivery = "folder".into();
    }
    set_str!(form, cfg, "spam_api_url", spam_api_url);
    set_str!(form, cfg, "spam_api_key", spam_api_key);
    set_str!(form, cfg, "spam_api_model", spam_api_model);
    set_str!(form, cfg, "server_ip", server_ip);
    /* plaintext client ports are not accepted from the form and are
     * forced to 0, whatever a crafted request may contain */
    cfg.pop3_port = 0;
    cfg.imap_port = 0;
    if form.has("max_mail_size") {
        let raw = form.get("max_mail_size").unwrap_or_default();
        let raw = raw.trim();
        if raw.is_empty() {
            errs.lock().unwrap().push("max_mail_size 不能为空".into());
        } else if util::parse_size_bytes_web(raw).is_none() {
            errs
                .lock()
                .unwrap()
                .push("max_mail_size 格式无效(支持字节或 K/M/G/T 后缀,如 10M、512M)".into());
        } else {
            cfg.max_mail_size_raw = raw.to_string();
            cfg.max_mail_size = util::parse_size_bytes_web(raw).unwrap_or(0);
        }
    }
    if form.has("verbose") {
        if let Ok(v) = form.get("verbose").unwrap_or_default().trim().parse::<i64>() {
            cfg.verbose = v;
        }
    }
}

fn validate_config(cfg: &Config) -> Vec<String> {
    let mut probs: Vec<String> = Vec::new();
    if cfg.domain.trim().is_empty() {
        probs.push("domain 不能为空".into());
    }
    if cfg.data_dir.trim().is_empty() {
        probs.push("data_dir 不能为空".into());
    }
    if cfg.users_file.trim().is_empty() {
        probs.push("users_file 不能为空".into());
    }
    if cfg.listen_addr.parse::<IpAddr>().is_err() {
        probs.push("listen_addr 不是合法的 IP 地址".into());
    }
    if cfg.smtp_port < 0 || cfg.smtp_port > 65535 {
        probs.push("smtp_port 必须在 0-65535 之间(0=关闭 MX 收信)".into());
    }
    if cfg.smtp_port > 0 && cfg.smtp_port == cfg.smtps_port {
        probs.push("smtp_port 与 smtps_port 端口冲突".into());
    }
    if cfg.pop3_port != 0 {
        probs.push("pop3_port 已禁用:客户端协议仅支持 TLS 加密端口,明文端口必须为 0".into());
    }
    if cfg.imap_port != 0 {
        probs.push("imap_port 已禁用:客户端协议仅支持 TLS 加密端口,明文端口必须为 0".into());
    }
    if cfg.max_conn_per_ip < 1 || cfg.max_conn_per_ip > 256 {
        probs.push("max_conn_per_ip 必须在 1-256 之间".into());
    }
    if !cfg.mailbox_quota_raw.is_empty()
        && util::parse_size_bytes_web(&cfg.mailbox_quota_raw).is_none()
    {
        probs.push("mailbox_quota 格式无效(支持字节或 K/M/G/T 后缀,如 5G)".into());
    }
    if cfg.max_conns_total < 1 || cfg.max_conns_total > 2048 {
        probs.push("max_conns_total 必须在 1-2048 之间(守护进程连接表容量)".into());
    }
    if cfg.greylist != 0 && cfg.greylist != 1 {
        probs.push("greylist 只能是 0 或 1".into());
    }
    if cfg.spam_filter != 0 && cfg.spam_filter != 1 {
        probs.push("spam_filter 只能是 0 或 1".into());
    }
    if !cfg.spam_api_protocol.is_empty()
        && cfg.spam_api_protocol != "openai"
        && cfg.spam_api_protocol != "jev"
    {
        probs.push("spam_api_protocol 只能是 openai 或 jev".into());
    }
    if !cfg.spam_filter_level.is_empty()
        && cfg.spam_filter_level != "strict"
        && cfg.spam_filter_level != "balanced"
        && cfg.spam_filter_level != "lenient"
    {
        probs.push("spam_filter_level 只能是 strict、balanced 或 lenient".into());
    }
    if !cfg.spam_junk_delivery.is_empty()
        && cfg.spam_junk_delivery != "folder"
        && cfg.spam_junk_delivery != "inbox"
    {
        probs.push("spam_junk_delivery 只能是 folder 或 inbox".into());
    }
    if cfg.spam_filter == 1
        && !cfg.spam_api_url.is_empty()
        && !cfg.spam_api_url.starts_with("http://")
        && !cfg.spam_api_url.starts_with("https://")
    {
        probs.push("spam_api_url 必须以 http:// 或 https:// 开头".into());
    }
    if cfg.spam_api_timeout < 1 || cfg.spam_api_timeout > 60 {
        probs.push("spam_api_timeout 必须在 1-60 秒之间".into());
    }
    if !cfg.server_ip.is_empty() && cfg.server_ip.trim().parse::<IpAddr>().is_err() {
        probs.push("server_ip 必须是合法的 IPv4 地址(或留空)".into());
    }
    if cfg.max_conns_total < cfg.max_conn_per_ip {
        probs.push("max_conns_total 不能小于 max_conn_per_ip".into());
    }
    /* the daemon buffers a whole message in memory: 1 byte .. 1 GiB */
    let n = util::parse_size_bytes_web(&cfg.max_mail_size_raw);
    match n {
        None => probs.push(
            "max_mail_size 必须在 1 字节到 1G 之间(支持 K/M/G/T 后缀,如 10M、512M)".into(),
        ),
        Some(v) if v < 1 || v > 1024 * 1024 * 1024 => probs.push(
            "max_mail_size 必须在 1 字节到 1G 之间(支持 K/M/G/T 后缀,如 10M、512M)".into(),
        ),
        _ => {}
    }
    if cfg.verbose != 0 && cfg.verbose != 1 {
        probs.push("verbose 只能是 0 或 1".into());
    }
    let tls_ports = [
        ("smtps_port", cfg.smtps_port),
        ("pop3s_port", cfg.pop3s_port),
        ("imaps_port", cfg.imaps_port),
    ];
    for (name, port) in tls_ports.iter() {
        if *port < 0 || *port > 65535 {
            probs.push(format!("{} 必须在 0-65535 之间(0=关闭该服务)", name));
        }
    }
    for i in 0..tls_ports.len() {
        for j in (i + 1)..tls_ports.len() {
            if tls_ports[i].1 > 0 && tls_ports[i].1 == tls_ports[j].1 {
                probs.push(format!(
                    "{} 与 {} 端口冲突",
                    tls_ports[i].0, tls_ports[j].0
                ));
            }
        }
    }
    if cfg.tls_cert.trim().is_empty() || cfg.tls_key.trim().is_empty() {
        probs.push("tls_cert 与 tls_key 不能为空(服务仅支持 TLS)".into());
    }
    if cfg.auth_fail_max < 0 || cfg.auth_fail_max > 100000 {
        probs.push("auth_fail_max 必须在 0-100000 之间(0 表示关闭认证失败限速)".into());
    }
    if cfg.auth_fail_window < 1 || cfg.auth_fail_window > 365 * 86400 {
        probs.push("auth_fail_window 必须在 1-31536000 秒之间".into());
    }
    if cfg.web_session_ttl < 60 || cfg.web_session_ttl > 30 * 86400 {
        probs.push("web_session_ttl 必须在 60-2592000 秒之间".into());
    }
    probs
}

/* ------------------------------------------------------------------ */
/* page renderers                                                      */
/* ------------------------------------------------------------------ */

fn status_badge(status: &str) -> String {
    match status {
        "active" => "<span class=\"badge on\">运行中</span>".into(),
        "inactive" => "<span class=\"badge off\">已停止</span>".into(),
        "failed" => "<span class=\"badge off\">失败</span>".into(),
        _ => format!("<span class=\"badge off\">{}</span>", esc(status)),
    }
}

fn layout(title: &str, active: &str, msg: &str, flash_err: &str, status: &str, csrf: &str, content: &str) -> String {
    let nav = |id: &str, label: &str| {
        format!(
            "<a href=\"{}\"{}>{}</a>",
            id,
            if active == id { " class=\"on\"" } else { "" },
            label
        )
    };
    format!(
        "<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{t} - rustmail 管理台</title>\n\
         <style>{css}</style>\n\
         </head>\n<body>\n\
         <nav>\n  <span class=\"brand\">rustmail 管理台</span>\n  \
         {n1}  {n2}  {n3}\n  \
         <span class=\"right\">服务状态: {badge}\n\
         <form method=\"post\" action=\"/logout\" style=\"display:inline;margin-left:8px\">{csrf}\
         <button class=\"logoutbtn\" type=\"submit\">退出</button></form>\n  </span>\n</nav>\n\
         {msgdiv}{errdiv}\n<div class=\"wrap\">\n{content}\n</div>\n</body>\n</html>",
        t = esc(title),
        css = LAYOUT_CSS,
        n1 = nav("/config", "配置参数"),
        n2 = nav("/users", "用户管理"),
        n3 = nav("/diag", "诊断"),
        badge = status_badge(status),
        csrf = csrf,
        msgdiv = if msg.is_empty() {
            String::new()
        } else {
            format!("<div class=\"flash ok\">{}</div>", esc(msg))
        },
        errdiv = if flash_err.is_empty() {
            String::new()
        } else {
            format!("<div class=\"flash bad\">{}</div>", esc(flash_err))
        },
        content = content,
    )
}

const LAYOUT_CSS: &str = include_str!("webui_layout.css");

fn render_login(csrf_tok: &str, err: &str, configured: bool) -> String {
    format!(
        "<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>登录 - rustmail 管理台</title>\n\
         <style>{css}</style>\n</head>\n<body>\n\
         <div class=\"card\">\n  <h1>rustmail 管理台</h1>\n{errdiv}\n{notcfg}\n\
         <form method=\"post\" action=\"/login/post\">\n    {csrf}\n\
         <label>用户名</label>\n    <input type=\"text\" name=\"username\" autofocus required>\n\
         <label>密码</label>\n    <input type=\"password\" name=\"password\" required>\n\
         <button type=\"submit\">登录</button>\n  </form>\n\
         <p class=\"muted\">凭据由 <code>rustmailctl webadmin</code> 生成;密码只以\n\
         SHA-256(加盐)保存在 config.json 中。</p>\n</div>\n</body>\n</html>",
        css = LOGIN_CSS,
        errdiv = if err.is_empty() {
            String::new()
        } else {
            format!("  <div class=\"bad\">{}</div>\n", esc(err))
        },
        notcfg = if configured {
            String::new()
        } else {
            "  <div class=\"bad\">尚未设置登录凭据。请先在服务器上运行:<br>\n\
             \x20   <code>./rustmailctl -c config.json webadmin</code><br>\n\
             \x20   该命令会生成随机用户名和密码(仅显示一次)。</div>\n"
                .to_string()
        },
        csrf = csrf_field_static(csrf_tok),
    )
}

fn csrf_field_static(tok: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"_csrf\" value=\"{}\">",
        util::sha256_hex(tok.as_bytes())
    )
}

const LOGIN_CSS: &str = include_str!("webui_login.css");

fn render_users(csrf_tok: &str, msg: &str, ferr: &str, status: &str, rows: &[UserRow], _cfg: &Config) -> String {
    let csrf = csrf_field_static(csrf_tok);
    let mut table: String;
    if rows.is_empty() {
        table = "<p class=\"muted\">还没有用户。</p>".into();
    } else {
        table = "<table>\n    <tr><th>用户名</th><th>邮箱目录</th><th style=\"width:90px\">操作</th></tr>\n".into();
        for r in rows {
            table.push_str(&format!(
                "    <tr>\n      <td>{}</td>\n      <td>{}</td>\n      <td>\n\
                 \x20       <form method=\"post\" action=\"/users/del\" onsubmit=\"return confirm('删除用户 {} ?')\">\n\
                 \x20         {}<input type=\"hidden\" name=\"name\" value=\"{}\">\n\
                 \x20         <button class=\"small red\">删除</button>\n        </form>\n      </td>\n    </tr>\n",
                esc(&r.name),
                if r.mailbox_ok {
                    "<span class=\"badge on\">已创建</span>"
                } else {
                    "<span class=\"badge off\">未创建(首次登录时自动创建)</span>"
                },
                esc(&r.name),
                csrf,
                attr(&r.name),
            ));
        }
        table.push_str("  </table>");
    }
    let content = format!(
        "<div class=\"card\">\n  <h2>用户列表</h2>\n  {}\n</div>\n\n\
         <div class=\"grid\">\n  <div class=\"card\">\n    <h2>添加用户</h2>\n\
         <form method=\"post\" action=\"/users/add\">\n      {}\n\
         <label>用户名(小写字母/数字开头,可含 . _ -)</label>\n\
         <input type=\"text\" name=\"name\" required>\n\
         <label>密码</label>\n      <input type=\"password\" name=\"password\" required>\n\
         <button type=\"submit\">创建</button>\n    </form>\n\
         <p class=\"muted\">用户名会自动转为小写(与登录行为一致)。</p>\n  </div>\n\
         <div class=\"card\">\n    <h2>修改密码</h2>\n\
         <form method=\"post\" action=\"/users/passwd\">\n      {}\n\
         <label>用户名</label>\n      <input type=\"text\" name=\"name\" required>\n\
         <label>新密码</label>\n      <input type=\"password\" name=\"password\" required>\n\
         <button type=\"submit\" class=\"gray\">更新</button>\n    </form>\n  </div>\n\
         </div>",
        table, csrf, csrf
    );
    layout("用户管理", "users", msg, ferr, status, &csrf, &content)
}

fn render_diag(csrf_tok: &str, msg: &str, ferr: &str, status: &str, selftest: &str, journal: &str, ports: &[PortState], _cfg_err: &str, unit: &str) -> String {
    let csrf = csrf_field_static(csrf_tok);
    let mut badges = String::new();
    for p in ports {
        badges.push_str(&format!(
            "<span class=\"badge {}\">{} :{} {}</span>\n      ",
            if p.open { "on" } else { "off" },
            p.name,
            p.port,
            if p.open { "开放" } else { "关闭" }
        ));
    }
    let content = format!(
        "<div class=\"card\">\n  <h2>rustmailctl selftest</h2>\n  <div class=\"mono\">{}</div>\n\
         <p class=\"muted\">等价于命令行 <code>rustmailctl -c config.json selftest</code>。</p>\n\
         <p class=\"muted\">端口连通性: {}</p>\n</div>\n\
         <div class=\"card\">\n  <h2>服务日志(journalctl --user -u {},最近 60 行)</h2>\n\
         <div class=\"mono\">{}</div>\n</div>",
        esc(selftest),
        badges,
        esc(unit),
        esc(journal),
    );
    layout("诊断", "diag", msg, ferr, status, &csrf, &content)
}

fn render_config(csrf_tok: &str, msg: &str, ferr: &str, status: &str, cfg: &Config, cfg_err: Option<&str>, cfg_missing: bool, ports: &[PortState], dkim_txt: &str) -> String {
    let csrf = csrf_field_static(csrf_tok);
    let mut badges = String::new();
    for p in ports {
        badges.push_str(&format!(
            "<span class=\"badge {}\">{} :{} {}</span>\n    ",
            if p.open { "on" } else { "off" },
            p.name,
            p.port,
            if p.open { "开放" } else { "关闭" }
        ));
    }
    let content = format!(
        "<div class=\"card\">\n  <h2>服务控制</h2>\n  <div class=\"row\">\n\
         <form method=\"post\" action=\"/service\">{c}<button name=\"action\" value=\"start\">启动</button></form>\n\
         <form method=\"post\" action=\"/service\">{c}<button name=\"action\" value=\"stop\" class=\"gray\">停止</button></form>\n\
         <form method=\"post\" action=\"/service\">{c}<button name=\"action\" value=\"restart\" class=\"gray\">重启</button></form>\n\
         <span class=\"muted\">当前状态:{st}</span>\n  </div>\n\
         <p class=\"muted\">端口连通性:\n    {badges}</p>\n\
         <p class=\"muted\">保存参数时会询问是否立即重启服务;也可以在此手动重启。</p>\n</div>\n\n\
         <div class=\"card\">\n  <h2>守护进程参数(config.json)</h2>\n{cfgbanners}\n\
         <div class=\"tab-nav\">\n\
         <button type=\"button\" class=\"tab-btn active\" data-tab=\"basic\">基本</button>\n\
         <button type=\"button\" class=\"tab-btn\" data-tab=\"ports\">端口与 TLS</button>\n\
         <button type=\"button\" class=\"tab-btn\" data-tab=\"security\">安全防护</button>\n\
         <button type=\"button\" class=\"tab-btn\" data-tab=\"model\">决策模型</button>\n  </div>\n\n\
         {tab_basic}{tab_ports}{tab_security}{tab_model}\n</div>\n\n\
         {dns_dialog}{gl_dialog}{cert_dialog}{save_dialog}\n\n\
         <script>\n{js}\n</script>",
        c = csrf,
        st = esc(status),
        badges = badges,
        cfgbanners = {
            let mut b = String::new();
            if cfg_missing {
                b.push_str("<p class=\"flash bad\" style=\"margin:0 0 10px\">config.json 不存在,下面是内置默认值,保存后将在服务目录创建该文件。</p>\n");
            }
            if let Some(e) = cfg_err {
                b.push_str(&format!(
                    "<p class=\"flash bad\" style=\"margin:0 0 10px\">config.json 解析失败:{}(下面是内置默认值,保存可修复该文件)</p>\n",
                    esc(e)
                ));
            }
            b
        },
        tab_basic = render_tab_basic(&csrf, cfg),
        tab_ports = render_tab_ports(&csrf, cfg),
        tab_security = render_tab_security(&csrf, cfg),
        tab_model = render_tab_model(&csrf, cfg),
        dns_dialog = render_dns_dialog(cfg, dkim_txt),
        gl_dialog = GREYLIST_DIALOG,
        cert_dialog = CERT_DIALOG,
        save_dialog = SAVE_DIALOG,
        js = config_js(&cfg.domain),
    );
    layout("配置参数", "config", msg, ferr, status, &csrf, &content)
}

fn render_tab_basic(csrf: &str, cfg: &Config) -> String {
    format!(
        "<form id=\"tab-basic\" class=\"tab-pane active\" method=\"post\" action=\"/config/save\">\n  {}\n  <input type=\"hidden\" name=\"tab\" value=\"basic\">\n  <div class=\"grid\">\n    <div>\n\
         <label>hostname — 主机名(问候语 / Received 头;留空自动使用 mail.&lt;域名&gt;)</label>\n\
         <input type=\"text\" name=\"hostname\" value=\"{}\" placeholder=\"留空 = mail.&lt;域名&gt;\">\n\
         <label>domain — 本邮件域</label>\n\
         <input type=\"text\" name=\"domain\" value=\"{}\">\n\
         <button type=\"button\" class=\"gray\" id=\"dnsGuideBtn\">域名解析设置指南</button>\n\
         <label>listen_addr — 监听地址(IP)</label>\n\
         <input type=\"text\" name=\"listen_addr\" value=\"{}\">\n\
         <label>server_ip — 邮箱服务器 IP 地址(公网,用于域名解析指南预填)</label>\n\
         <input type=\"text\" name=\"server_ip\" value=\"{}\" placeholder=\"例如 183.193.52.106\">\n\
         <label>verbose — 日志级别(1=调试 0=信息)</label>\n\
         <select name=\"verbose\">\n\
         <option value=\"1\"{}>1(调试)</option>\n\
         <option value=\"0\"{}>0(信息)</option>\n\
         </select>\n    </div>\n    <div>\n\
         <label>data_dir — 存储根目录(相对服务目录或绝对路径)</label>\n\
         <input type=\"text\" name=\"data_dir\" value=\"{}\">\n\
         <label>users_file — 用户数据库路径</label>\n\
         <input type=\"text\" name=\"users_file\" value=\"{}\">\n\
         <label>mailbox_quota — 单用户邮箱配额(0=不限;支持 K/M/G/T 后缀,如 5G、512M)</label>\n\
         <input type=\"text\" name=\"mailbox_quota\" value=\"{}\" placeholder=\"例如 5G、512M 或字节数\">\n\
         <label>max_mail_size — 单封邮件大小上限(支持 K/M/G/T 后缀,如 10M、512M;最大 1G)</label>\n\
         <input type=\"text\" name=\"max_mail_size\" value=\"{}\" placeholder=\"例如 10M、512M 或字节数\">\n    </div>\n  </div>\n  <button type=\"submit\">保存基本设置</button>\n</form>",
        csrf,
        attr(&cfg.hostname),
        attr(&cfg.domain),
        attr(&cfg.listen_addr),
        attr(&cfg.server_ip),
        if cfg.verbose == 1 { " selected" } else { "" },
        if cfg.verbose == 0 { " selected" } else { "" },
        attr(&cfg.data_dir),
        attr(&cfg.users_file),
        attr(&cfg.mailbox_quota_raw),
        attr(&cfg.max_mail_size_raw),
    )
}

fn render_tab_ports(csrf: &str, cfg: &Config) -> String {
    format!(
        "<form id=\"tab-ports\" class=\"tab-pane\" method=\"post\" action=\"/config/save\">\n  {}\n  <input type=\"hidden\" name=\"tab\" value=\"ports\">\n  <div class=\"grid\">\n    <div>\n\
         <label>smtp_port — MX 收信端口(标准 25,服务器间投递,0=关闭)</label>\n\
         <input type=\"number\" name=\"smtp_port\" value=\"{}\">\n\
         <label>smtps_port — SMTP over TLS(标准 465,0=关闭)</label>\n\
         <input type=\"number\" name=\"smtps_port\" value=\"{}\">\n\
         <label>pop3s_port — POP3 over TLS(标准 995,0=关闭)</label>\n\
         <input type=\"number\" name=\"pop3s_port\" value=\"{}\">\n\
         <label>imaps_port — IMAP over TLS(标准 993,0=关闭)</label>\n\
         <input type=\"number\" name=\"imaps_port\" value=\"{}\">\n    </div>\n    <div>\n\
         <label>tls_cert — 证书路径(PEM)</label>\n\
         <input type=\"text\" name=\"tls_cert\" value=\"{}\">\n\
         <label>tls_key — 私钥路径(PEM)</label>\n\
         <input type=\"text\" name=\"tls_key\" value=\"{}\">\n\
         <button type=\"button\" class=\"gray\" id=\"certBtn\">TLS 证书</button>\n    </div>\n  </div>\n  <p class=\"muted\">安全说明:客户端协议(POP3/IMAP)只提供 TLS 加密端口,明文端口固定为 0,守护进程拒绝非 0 配置启动。三个 TLS 端口填 0 即关闭该服务:POP3 没有文件夹,进「垃圾邮件」文件夹的邮件对 POP3 客户端不可见,收信端都用 IMAP 时 995 可以关掉。smtp_port=25 是唯一例外——互联网上其他邮件服务器经 MX 投递只走 25 端口(明文 + 机会式 STARTTLS),关闭它(设 0)即完全不接收外部来信。生成自签名证书:<code>rustmailctl gencert certs &lt;主机名&gt;</code></p>\n  <button type=\"submit\">保存端口与 TLS</button>\n</form>",
        csrf,
        cfg.smtp_port,
        cfg.smtps_port,
        cfg.pop3s_port,
        cfg.imaps_port,
        attr(&cfg.tls_cert),
        attr(&cfg.tls_key),
    )
}

fn render_tab_security(csrf: &str, cfg: &Config) -> String {
    let grey_on = cfg.greylist == 1;
    format!(
        "<form id=\"tab-security\" class=\"tab-pane\" method=\"post\" action=\"/config/save\">\n  {}\n  <input type=\"hidden\" name=\"tab\" value=\"security\">\n  <div class=\"grid\">\n    <div>\n\
         <label>greylist — 灰名单开关(仅 MX 入站生效,认证出站不受影响)</label>\n\
         <div class=\"switch-row\">\n\
         <label class=\"switch\">\n\
         <input type=\"checkbox\" id=\"greylistSwitch\" name=\"greylist_switch\" value=\"1\"{}>\n\
         <span class=\"slider\"></span>\n\
         </label>\n\
         <span class=\"switch-label\" id=\"greylistStateText\">{}</span>\n\
         <button type=\"button\" class=\"helpbtn\" id=\"greylistHelpBtn\" title=\"灰名单使用原理与限制\" aria-label=\"灰名单使用原理与限制\"><span class=\"help-ic\">{}</span></button>\n\
         </div>\n\
         <input type=\"hidden\" name=\"greylist\" id=\"greylistVal\" value=\"{}\">\n\
         <label>auth_fail_max — 认证失败限速:窗口内允许的失败次数(0=关闭)</label>\n\
         <input type=\"number\" name=\"auth_fail_max\" value=\"{}\">\n\
         <label>auth_fail_window — 统计窗口(秒)</label>\n\
         <input type=\"number\" name=\"auth_fail_window\" value=\"{}\">\n\
         <p class=\"muted\">认证失败限速按来源地址计数,POP3/IMAP 与管理台登录共用同一组阈值;达上限后该地址的登录在窗口结束前一律拒绝(成功登录不会清零计数)。</p>\n    </div>\n    <div>\n\
         <label>max_conn_per_ip — 单 IP 并发连接上限(防洪)</label>\n\
         <input type=\"number\" name=\"max_conn_per_ip\" value=\"{}\">\n\
         <label>max_conns_total — 守护进程并发连接总上限</label>\n\
         <input type=\"number\" name=\"max_conns_total\" value=\"{}\">\n\
         <label>web_session_ttl — 管理台登录有效期(秒,服务端强制)</label>\n\
         <input type=\"number\" name=\"web_session_ttl\" value=\"{}\">\n    </div>\n  </div>\n  <button type=\"submit\">保存安全防护</button>\n</form>",
        csrf,
        if grey_on { " checked" } else { "" },
        if grey_on { "已开启" } else { "已关闭" },
        HELP_IC,
        cfg.greylist,
        cfg.auth_fail_max,
        cfg.auth_fail_window,
        cfg.max_conn_per_ip,
        cfg.max_conns_total,
        cfg.web_session_ttl,
    )
}

fn render_tab_model(csrf: &str, cfg: &Config) -> String {
    let spam_on = cfg.spam_filter == 1;
    let jev = cfg.spam_api_protocol == "jev";
    format!(
        "<form id=\"tab-model\" class=\"tab-pane\" method=\"post\" action=\"/config/save\">\n  {}\n  <input type=\"hidden\" name=\"tab\" value=\"model\">\n  <div class=\"grid\">\n    <div>\n\
         <div class=\"switch-row\">\n\
         <label class=\"switch\">\n\
         <input type=\"checkbox\" id=\"spamSwitch\" name=\"spam_switch\" value=\"1\"{}>\n\
         <span class=\"slider\"></span>\n\
         </label>\n\
         <span class=\"switch-label\" id=\"spamStateText\">{}</span>\n\
         </div>\n\
         <input type=\"hidden\" name=\"spam_filter\" id=\"spamFilterVal\" value=\"{}\">\n\
         <label>spam_api_timeout — 垃圾分类 API 超时(秒,超时即投收件箱)</label>\n\
         <input type=\"number\" name=\"spam_api_timeout\" value=\"{}\">\n\
         <label>spam_api_protocol — 分类 API 协议</label>\n\
         <select name=\"spam_api_protocol\" id=\"spamApiProtocol\">\n\
         <option value=\"openai\"{}>OpenAI 兼容(/v1/chat/completions)</option>\n\
         <option value=\"jev\"{}>Jev 兼容(/v1/systemone)</option>\n\
         </select>\n\
         <label>spam_filter_level — 过滤力度(仅 Jev 兼容协议:得分到阈值就算可疑)</label>\n\
         <select name=\"spam_filter_level\" id=\"spamFilterLevel\">\n\
         <option value=\"strict\"{}>严格过滤(0.3):拦得多,误放也多</option>\n\
         <option value=\"balanced\"{}>平衡过滤(0.5):默认</option>\n\
         <option value=\"lenient\"{}>宽松过滤(0.7):误放少,漏得多</option>\n\
         </select>\n\
         <label>spam_api_url — 分类 API 地址(仅 MX 入站信调用,失败投收件箱)</label>\n\
         <input type=\"text\" name=\"spam_api_url\" value=\"{}\" id=\"spamApiUrl\" placeholder=\"http://127.0.0.1:8000/v1\">\n\
         <label>spam_api_key — API 密钥(可空)</label>\n\
         <input type=\"password\" name=\"spam_api_key\" value=\"{}\" id=\"spamApiKey\" placeholder=\"留空 = 默认密钥 123456\">\n\
         <label>spam_api_model — 模型 id(Jev 兼容协议下留空 = 由服务端选择)</label>\n\
         <input type=\"text\" name=\"spam_api_model\" value=\"{}\">\n\
         <label>spam_junk_delivery — 垃圾邮件放哪(两种协议通用)</label>\n\
         <select name=\"spam_junk_delivery\" id=\"spamJunkDelivery\">\n\
         <option value=\"folder\"{}>垃圾邮件文件夹(默认):POP3 客户端看不到它</option>\n\
         <option value=\"inbox\"{}>收件箱:只加 X-Spam 标记头(用 POP3 收信的选它)</option>\n\
         </select>\n    </div>\n    <div>\n\
         <p class=\"muted\">{}</p>\n    </div>\n  </div>\n  <button type=\"submit\">保存决策模型</button>\n</form>",
        csrf,
        if spam_on { " checked" } else { "" },
        if spam_on { "已开启" } else { "已关闭" },
        cfg.spam_filter,
        cfg.spam_api_timeout,
        if !jev { " selected" } else { "" },
        if jev { " selected" } else { "" },
        sel_str(&cfg.spam_filter_level, "strict"),
        sel_str(&cfg.spam_filter_level, "balanced"),
        sel_str(&cfg.spam_filter_level, "lenient"),
        attr(&cfg.spam_api_url),
        attr(&cfg.spam_api_key),
        attr(&cfg.spam_api_model),
        if cfg.spam_junk_delivery != "inbox" { " selected" } else { "" },
        if cfg.spam_junk_delivery == "inbox" { " selected" } else { "" },
        MODEL_HELP,
    )
}

fn sel_str(cur: &str, want: &str) -> &'static str {
    if cur == want {
        " selected"
    } else {
        ""
    }
}

fn render_dns_dialog(cfg: &Config, dkim_txt: &str) -> String {
    let dkim_row = if dkim_txt.is_empty() {
        String::new()
    } else {
        format!(
            "      <tr>\n        <td class=\"nowrap\">mail._domainkey</td>\
             <td class=\"nowrap\">TXT</td>\n        <td class=\"dns-dkim\">{}</td>\n\
             <td><button type=\"button\" class=\"copybtn\" data-copytext=\"{}\">复制</button></td>\n      </tr>\n",
            esc(dkim_txt),
            attr(dkim_txt)
        )
    };
    format!(
        "<div id=\"dnsOverlay\" class=\"dns-overlay\" style=\"display:none\">\n  <div class=\"dns-dialog\">\n    <h3>域名解析设置指南</h3>\n\
         <p class=\"muted\">在你的域名服务商解析面板中,添加以下记录(主机名、类型为固定值;记录值已按当前服务器配置动态生成,点击「复制」按钮复制对应值。「邮箱服务器公网IP地址」请填写本服务器的外网 IP):</p>\n\
         <table class=\"dns-table\">\n      <tr><th>主机名</th><th>类型</th><th>记录值</th><th></th></tr>\n\
         <tr>\n        <td class=\"nowrap\">@</td><td class=\"nowrap\">MX</td>\n\
         <td id=\"dnsMxVal\">mail.<span class=\"dns-domain\">{}</span>(优先级 10)</td>\n\
         <td><button type=\"button\" class=\"copybtn\" data-copy=\"mail.{}\">复制</button></td>\n      </tr>\n\
         <tr>\n        <td class=\"nowrap\">mail</td><td class=\"nowrap\">A</td>\n\
         <td><input type=\"text\" id=\"dnsAVal\" placeholder=\"&lt;邮箱服务器公网IP地址&gt;\" style=\"width:100%\"></td>\n\
         <td><button type=\"button\" class=\"copybtn\" data-copyref=\"dnsAVal\">复制</button></td>\n      </tr>\n\
         <tr>\n        <td class=\"nowrap\">@</td><td class=\"nowrap\">TXT</td>\n\
         <td><input type=\"text\" id=\"dnsSpfVal\" placeholder=\"v=spf1 mx ip4:&lt;邮箱服务器公网IP地址&gt; ~all\" style=\"width:100%\"></td>\n\
         <td><button type=\"button\" class=\"copybtn\" data-copyref=\"dnsSpfVal\">复制</button></td>\n      </tr>\n\
         {dkim_row}    </table>\n\
         <p class=\"muted\">说明:MX 记录让其他邮件服务器找到本邮件域的收信主机;A 记录与 SPF 中的 IP\n\
         为本服务器的外网 IP(请手动填写);DKIM 行仅在服务器上已生成签名密钥\n\
         (<code>rustmailctl dkim</code>)时显示。MX 优先级填 10 即可。</p>\n\
         <div class=\"row\" style=\"justify-content:flex-end\">\n\
         <button type=\"button\" class=\"gray\" id=\"dnsClose\">关闭</button>\n    </div>\n  </div>\n</div>",
        esc(&cfg.domain),
        attr(&format!("mail.{}", cfg.domain)),
        dkim_row = dkim_row,
    )
}

const GREYLIST_DIALOG: &str = r#"<div id="greylistOverlay" class="dns-overlay" style="display:none">
  <div class="dns-dialog">
    <h3>灰名单:使用原理与限制</h3>
    <p><b>原理</b> — 利用「正规邮件服务器都会自动重试」这一行业约定:</p>
    <p class="muted">
      1. 首次出现的 <b>来源 IP(/24 网段) + 发件人 + 收件人</b> 三元组,先以 450 临时错误拒收;<br>
      2. 正规服务器几分钟后自动重试,重试命中已记录的三元组 → 放行投递,并把该三元组加入白名单(此后 60 天内同三元组直接放行);<br>
      3. 垃圾邮件群发器大多不重试、或每封信换 IP / 伪造三元组,因此被挡在门外。
    </p>
    <p><b>限制</b></p>
    <p class="muted">
      · 每个新三元组的第一封信延迟约 5-15 分钟(取决于对方服务器的重试间隔),急件可能迟到;<br>
      · 不遵守重试规范的发件系统(个别老旧/自制服务器)的信件会收不到,可用 <code>rustmailctl greylist allow &lt;IP或/24&gt;</code> 手工放行;<br>
      · 白名单条目 60 天无来往自动过期;<br>
      · 记录按 /24 网段聚合,同一网段的发件人共享条目;<br>
      · 仅作用于 MX 25 端口的入站信;认证用户经 465 端口出站不受影响;<br>
      · 灰名单自身存储异常时一律放行(fail-open),不会因灰名单本身丢信。
    </p>
    <div class="row" style="justify-content:flex-end">
      <button type="button" class="gray" id="greylistHelpClose">关闭</button>
    </div>
  </div>
</div>"#;

const CERT_DIALOG: &str = r#"<div id="certOverlay" class="dns-overlay" style="display:none">
  <div class="dns-dialog" style="max-width:920px">
    <h3>TLS 证书</h3>
    <div id="certSummary" class="muted">加载中…</div>
    <div id="certWarn" class="flash bad" style="display:none;margin:10px 0 0;max-width:none"></div>
    <div id="certMsg" class="flash ok" style="display:none;margin:10px 0 0;max-width:none"></div>
    <div style="display:flex;gap:14px">
      <div style="flex:1;min-width:0">
        <label>服务器证书(PEM;CA 签发请按 叶证书 → 中间链 顺序拼接)</label>
        <textarea id="certPem" rows="14" class="mono" style="width:100%" spellcheck="false"></textarea>
      </div>
      <div style="flex:1;min-width:0">
        <label>私钥(PEM;与证书必须配对)</label>
        <textarea id="keyPem" rows="14" class="mono" style="width:100%" spellcheck="false"></textarea>
      </div>
    </div>
    <div class="row" style="justify-content:flex-end;margin-top:14px">
      <button type="button" class="gray" id="certClose">关闭</button>
      <button type="button" id="certSave">保存证书</button>
    </div>
  </div>
</div>"#;

const SAVE_DIALOG: &str = r#"<div id="saveOverlay" class="dns-overlay" style="display:none">
  <div class="dns-dialog" style="max-width:430px">
    <h3>保存设置</h3>
    <p>是否在保存后立即重启服务,使新配置生效?</p>
    <p class="muted">守护进程只在启动时读取 config.json:「保存并重启」立即生效;「仅保存」在下次重启后生效。</p>
    <div class="row" style="justify-content:flex-end;margin-top:14px">
      <button type="button" class="gray" id="saveAbort">取消</button>
      <button type="button" class="gray" id="saveCancel">仅保存</button>
      <button type="button" id="saveRestart">保存并重启</button>
    </div>
  </div>
</div>"#;

const HELP_IC: &str = r#"<svg t="1796519267993" class="icon" viewBox="0 0 1024 1024" version="1.1" xmlns="http://www.w3.org/2000/svg" p-id="5237" width="16" height="16" fill="currentColor"><path d="M511.333 63.333c-247.424 0-448 200.576-448 448s200.576 448 448 448 448-200.576 448-448-200.576-448-448-448z m271.529 719.529c-35.286 35.287-76.359 62.983-122.078 82.321-47.3 20.006-97.583 30.15-149.451 30.15-51.868 0-102.15-10.144-149.451-30.15-45.719-19.337-86.792-47.034-122.078-82.321-35.287-35.286-62.983-76.359-82.321-122.078-20.006-47.3-30.15-97.583-30.15-149.451s10.144-102.15 30.15-149.451c19.337-45.719 47.034-86.792 82.321-122.078 35.286-35.287 76.359-62.983 122.078-82.321 47.3-20.006 97.583-30.15 149.451-30.15 51.868 0 102.15 10.144 149.451 30.15 45.719 19.337 86.792 47.034 122.078 82.321 35.287 35.286 62.983 76.359 82.321 122.078 20.006 47.3 30.15 97.583 30.15 149.451s-10.144 102.15-30.15 149.451c-19.337 45.719-47.034 86.792-82.321 122.078z" fill="currentColor" p-id="5238"></path><path d="M642.045 285.629c-26.482-39.772-72.632-61.676-129.945-61.676-45.43 0-81.73 14.938-107.891 44.4-21.679 24.415-34.958 57.378-39.469 97.974-3.153 28.378-0.747 50.163-0.462 52.553 2.091 17.549 18.02 30.084 35.56 27.991 17.549-2.09 30.081-18.011 27.991-35.56-0.019-0.161-1.845-16.636 0.52-37.916 2.077-18.688 7.877-44.708 23.717-62.547 13.679-15.406 33.317-22.895 60.034-22.895 35.722 0 62.235 11.462 76.675 33.147 15.268 22.93 14.215 52.064 6.398 70.765-4.475 10.704-25.708 30.276-42.77 46.002-35.924 33.111-73.07 67.349-73.07 108.723v61.457c0 17.673 14.327 32 32 32s32-14.327 32-32V546.59c0-0.684 0.354-7.103 12.607-21.925 10.498-12.696 25.413-26.444 39.837-39.739 24.981-23.025 48.576-44.774 58.443-68.379 8.323-19.912 11.834-42.319 10.153-64.799-1.794-24.014-9.516-46.877-22.328-66.119z" fill="currentColor" p-id="5239"></path><path d="M512.099 702.965m-40 0a40 40 0 1 0 80 0 40 40 0 1 0-80 0Z" fill="currentColor" p-id="5240"></path></svg>"#;

const MODEL_HELP: &str = r#"⚠️ 两种协议选其一,其余设置共用。<br>
        <b>OpenAI 兼容</b>:/v1/chat/completions 风格(POST JSON,
        响应需携带决策 JSON
        <code>{"decision": "clean"|"junk"|"spam", "score": 0.0-1.0}</code>
        ——位于 choices[0].message.content 或响应体顶层)。
        发给模型的是邮件<b>解码后的文本</b>:主题与正文(base64/quoted-printable 解码并转 UTF-8,
        HTML 去标签),附件内容不发送,只在末尾列出类型和文件名,超过 16 KiB 的部分截断。
        带推理过程的模型一次判定可能要十几秒,超时不宜设得太短。<br>
        <b>Jev 兼容</b>:TypeSafe Jev,或 laya 的 Jev 兼容接口
        (<code>http://127.0.0.1:8000/v1/systemone</code>,密钥填服务端设置的 API key;留空则发默认密钥
        <code>123456</code>——laya 那边把 <code>LAYA_API_KEY</code> 设成它,或不设密钥)。
        模型不生成文字:邮件按字段(主题、发件人、正文、附件清单)组成 state 送出,
        提示词是内置的两个问题:<b>①</b>"这是否未经请求的垃圾邮件或群发推广?"(是/否);
        <b>②</b>"正文是哪一类邮件?"——人与人的往来 / 收件人自己账户、订单、账单的通知 / 广告或 newsletter / 诈骗或钓鱼。
        判定取两个概率中较小的一个:①答"是"的概率,与②答"不是自己的通知"的概率;≥ 0.90 记为垃圾,
        到了「过滤力度」的阈值记为可疑——严格 0.3、平衡 0.5、宽松 0.7;junk 和 spam 的去向相同(见「垃圾邮件放哪」),
        阈值越低被判为可疑的邮件越多。OpenAI 兼容协议下没有这个阈值(clean / junk / spam 由模型回答),该选项置灰。
        整个 state 控制在约 900 token;429/503/529 会在超时时间内自动重试。
        ⚠️ 未微调的 laya-multilingual 检查点上,74 封标注邮件实测(正常邮件被误放 / 垃圾邮件进垃圾箱,共 36 封):
        严格 11 封 / 36 封,平衡 6 封 / 36 封,宽松 5 封 / 33 封——严格档没有多拦住垃圾,却多误放了工资条、
        验证码这类邮件。详见 README;切换后请先看日志。<br>
        <b>垃圾邮件放哪</b>:判为可疑或垃圾的邮件默认进「垃圾邮件」文件夹。<b>POP3 没有文件夹</b>,POP3 只收
        收件箱里的邮件,用 POP3 收信的客户端看不到那个文件夹,这些邮件就像没收到一样。这样的部署请选「收件箱」:
        邮件照常送到,头与进文件夹时一样:垃圾邮件 <code>X-Spam-Flag: YES</code>;可疑邮件和正常邮件都是 NO,
        区别只在 <code>X-Spam-Score</code>(可疑的得分到了「过滤力度」的阈值)。客户端按 YES 过滤能拦下垃圾邮件。<br>
        两种协议下,任何调用失败/超时/输出不可解析一律投递收件箱(fail-open),
        分类只会把邮件路由到垃圾邮件文件夹(或按「垃圾邮件放哪」留在收件箱),永不拒收或删除。"#;

fn config_js(domain: &str) -> String {
    format!(
        r#"(function () {{
  var ICON_COPY = '<svg aria-hidden="true" viewBox="0 0 16 16" width="13" height="13" fill="currentColor"><path d="M0 6.75C0 5.784.784 5 1.75 5h1.5a.75.75 0 0 1 0 1.5h-1.5a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-1.5a.75.75 0 0 1 1.5 0v1.5A1.75 1.75 0 0 1 9.25 16h-7.5A1.75 1.75 0 0 1 0 14.25Z"></path><path d="M5 1.75C5 .784 5.784 0 6.75 0h7.5C15.216 0 16 .784 16 1.75v7.5A1.75 1.75 0 0 1 14.25 11h-7.5A1.75 1.75 0 0 1 5 9.25Zm1.75-.25a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-7.5a.25.25 0 0 0-.25-.25Z"></path></svg>';
  var ICON_CHECK = '<svg aria-hidden="true" viewBox="0 0 16 16" width="13" height="13" fill="currentColor"><path d="M13.78 4.22a.75.75 0 0 1 0 1.06l-7.25 7.25a.75.75 0 0 1-1.06 0L2.22 9.28a.751.751 0 0 1 .018-1.042.751.751 0 0 1 1.042-.018L6 10.94l6.72-6.72a.75.75 0 0 1 1.06 0Z"></path></svg>';

  function activateTab(name) {{
    document.querySelectorAll('.tab-pane').forEach(function (p) {{
      p.classList.toggle('active', p.id === 'tab-' + name);
    }});
    document.querySelectorAll('.tab-btn').forEach(function (b) {{
      b.classList.toggle('active', b.dataset.tab === name);
    }});
  }}
  document.querySelectorAll('.tab-btn').forEach(function (btn) {{
    btn.addEventListener('click', function () {{ activateTab(btn.dataset.tab); }});
  }});
  var t = new URLSearchParams(location.search).get('tab');
  if (t) activateTab(t);

  /* ---- 决策模型开关(switch) ---- */
  var sw = document.getElementById('spamSwitch');
  var swText = document.getElementById('spamStateText');
  var swVal = document.getElementById('spamFilterVal');
  function syncSwitch() {{
    swVal.value = sw.checked ? '1' : '0';
    swText.textContent = sw.checked ? '已开启' : '已关闭';
  }}
  if (sw) {{
    sw.addEventListener('change', syncSwitch);
    syncSwitch();
  }}

  /* ---- 决策模型协议:地址和密钥输入框的提示随协议切换;过滤力度是 Jev ---- */
  var spamProto = document.getElementById('spamApiProtocol');
  var spamUrl = document.getElementById('spamApiUrl');
  var spamKey = document.getElementById('spamApiKey');
  var spamLevel = document.getElementById('spamFilterLevel');
  if (spamProto && spamUrl) {{
    var spamHint = {{
      openai: 'http://127.0.0.1:8000/v1/chat/completions',
      jev: 'http://127.0.0.1:8000/v1/systemone'
    }};
    var keyHint = {{
      openai: '不需要密钥的本地服务可留空',
      jev: '留空 = 默认密钥 123456'
    }};
    function syncSpamProto() {{
      spamUrl.placeholder = spamHint[spamProto.value] || spamHint.openai;
      if (spamKey) spamKey.placeholder = keyHint[spamProto.value] || keyHint.openai;
      if (spamLevel) spamLevel.disabled = spamProto.value !== 'jev';
    }}
    spamProto.addEventListener('change', syncSpamProto);
    syncSpamProto();
  }}

  /* ---- 灰名单开关(switch) + 帮助按钮 ---- */
  var gl = document.getElementById('greylistSwitch');
  var glText = document.getElementById('greylistStateText');
  var glVal = document.getElementById('greylistVal');
  function syncGreylist() {{
    glVal.value = gl.checked ? '1' : '0';
    glText.textContent = gl.checked ? '已开启' : '已关闭';
  }}
  if (gl) {{
    gl.addEventListener('change', syncGreylist);
    syncGreylist();
  }}
  var glHelpBtn = document.getElementById('greylistHelpBtn');
  if (glHelpBtn) glHelpBtn.addEventListener('click', function () {{
    document.getElementById('greylistOverlay').style.display = 'flex';
  }});
  var glHelpClose = document.getElementById('greylistHelpClose');
  if (glHelpClose) glHelpClose.addEventListener('click', function () {{
    document.getElementById('greylistOverlay').style.display = 'none';
  }});

  /* ---- hostname 自动跟随 domain:空值或仍等于旧派生值才跟随,手改尊重 ---- */
  var domEl = document.querySelector('#tab-basic input[name="domain"]');
  var hostEl = document.querySelector('#tab-basic input[name="hostname"]');
  if (domEl && hostEl) {{
    var prevDom = domEl.value.trim();
    function followDomain() {{
      var d = domEl.value.trim();
      if (!d) {{ prevDom = d; return; }}
      var h = hostEl.value.trim();
      if (h === '' || h === 'mail.' + prevDom)
        hostEl.value = 'mail.' + d;
      prevDom = d;
    }}
    domEl.addEventListener('input', followDomain);
    if (hostEl.value.trim() === '' && prevDom)
      hostEl.value = 'mail.' + prevDom;
  }}

  /* ---- 保存确认:自定义居中对话框(不用原生 confirm) ---- */
  var pendingForm = null;
  document.querySelectorAll('form[id^="tab-"]').forEach(function (f) {{
    f.addEventListener('submit', function (e) {{
      e.preventDefault();
      pendingForm = f;
      document.getElementById('saveOverlay').style.display = 'flex';
    }});
  }});
  function finishSave(restart) {{
    var f = pendingForm;
    pendingForm = null;
    document.getElementById('saveOverlay').style.display = 'none';
    if (!f)
      return;
    var inp = f.querySelector('input[name="restart_after_save"]');
    if (!inp) {{
      inp = document.createElement('input');
      inp.type = 'hidden';
      inp.name = 'restart_after_save';
      f.appendChild(inp);
    }}
    inp.value = restart ? '1' : '0';
    f.submit();
  }}
  document.getElementById('saveRestart').addEventListener('click', function () {{ finishSave(true); }});
  document.getElementById('saveCancel').addEventListener('click', function () {{ finishSave(false); }});
  document.getElementById('saveAbort').addEventListener('click', function () {{
    pendingForm = null;
    document.getElementById('saveOverlay').style.display = 'none';
  }});

  /* ---- TLS 证书管理弹窗 ---- */
  var csrfVal = (document.querySelector('input[name="_csrf"]') || {{}}).value || '';
  var certTa = document.getElementById('certPem');
  var keyTa = document.getElementById('keyPem');
  function certFlash(text, bad) {{
    var el = document.getElementById(bad ? 'certWarn' : 'certMsg');
    var other = document.getElementById(bad ? 'certMsg' : 'certWarn');
    other.style.display = 'none';
    el.textContent = text;
    el.style.display = 'block';
  }}
  function renderCertSummary(j) {{
    var el = document.getElementById('certSummary');
    if (!j.configured) {{
      el.textContent = '尚未配置证书(保存后自动生成为 ' + j.hostname + ')';
      return;
    }}
    if (!j.subject) {{
      el.textContent = '已配置的证书无法解析,请重新粘贴正确的 PEM';
      return;
    }}
    el.textContent = '';
    el.style.lineHeight = '1.9';
    var days = j.days_left;
    var daysText = days < 0 ? '已过期 ' + (-days) + ' 天' : '剩余 ' + days + ' 天';
    var daysColor = days < 7 ? '#c0392b' : days < 30 ? '#b08800' : '';
    function line(label, value, valueColor) {{
      var d = document.createElement('div');
      d.appendChild(document.createTextNode(label));
      var v = document.createElement('span');
      v.textContent = value;
      if (valueColor) v.style.color = valueColor;
      d.appendChild(v);
      el.appendChild(d);
    }}
    line('CN: ', j.subject);
    line('SAN: ', (j.san && j.san.length) ? j.san.join(', ') : '(无)');
    line('签发者: ', j.issuer);
    line('有效期至: ', j.notafter + '（' + daysText + '）', daysColor);
    line('类型: ', j.ca_signed ? 'CA 签发（改域名不会自动覆盖，需自行续期）' : '自签名');
  }}
  function openCertDialog() {{
    document.getElementById('certMsg').style.display = 'none';
    document.getElementById('certWarn').style.display = 'none';
    document.getElementById('certOverlay').style.display = 'flex';
    fetch('/config/cert').then(function (r) {{ return r.json(); }}).then(function (j) {{
      renderCertSummary(j);
      certTa.value = j.cert_pem || '';
      keyTa.value = j.key_pem || '';
    }}).catch(function () {{
      certFlash('证书信息加载失败', true);
    }});
  }}
  document.getElementById('certBtn').addEventListener('click', openCertDialog);
  document.getElementById('certClose').addEventListener('click', function () {{
    document.getElementById('certOverlay').style.display = 'none';
  }});
  document.getElementById('certSave').addEventListener('click', function () {{
    var body = new URLSearchParams({{
      _csrf: csrfVal, cert_pem: certTa.value, key_pem: keyTa.value
    }});
    fetch('/config/cert', {{ method: 'POST',
        headers: {{ 'Content-Type': 'application/x-www-form-urlencoded' }},
        body: body.toString() }})
      .then(function (r) {{ return r.json(); }})
      .then(function (j) {{
        if (!j.ok) {{ certFlash(j.error || '保存失败', true); return; }}
        fetch('/config/cert').then(function (r) {{ return r.json(); }})
          .then(function (fresh) {{ renderCertSummary(fresh); }})
          .catch(function () {{}});
        certFlash('证书已保存' + (j.warning ? '(警告: ' + j.warning + ')' : '') +
          '。重启服务后生效。', false);
      }})
      .catch(function () {{ certFlash('保存请求失败', true); }});
  }});

  /* ---- DNS guide dialog ---- */
  function currentDomain() {{
    var el = document.querySelector('#tab-basic input[name="domain"]');
    return (el && el.value.trim()) || '{dom}';
  }}
  function fallbackCopy(text) {{
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {{ document.execCommand('copy'); }} catch (e) {{}}
    document.body.removeChild(ta);
  }}
  function copyText(text, btn) {{
    var done = function () {{
      var ic = btn.querySelector('.cp-ic');
      if (!ic) return;
      ic.innerHTML = ICON_CHECK;
      btn.classList.add('cp-done');
      setTimeout(function () {{ ic.innerHTML = ICON_COPY; btn.classList.remove('cp-done'); }}, 1000);
    }};
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(text).then(done, function () {{ fallbackCopy(text); done(); }});
    }} else {{
      fallbackCopy(text); done();
    }}
  }}
  function copyRef(ref) {{
    var el = document.getElementById(ref);
    if (!el) return '';
    return (el.value !== undefined && el.tagName === 'INPUT') ? el.value
         : el.textContent.replace(/（.*）/, '').trim();
  }}
  function openDnsGuide() {{
    var dom = currentDomain().replace(/^@?/, '');
    var mxCell = document.getElementById('dnsMxVal');
    mxCell.textContent = 'mail.' + dom + '（优先级 10）';
    mxCell.closest('tr').querySelector('.copybtn').dataset.copy = 'mail.' + dom;
    var ipEl = document.querySelector('#tab-basic input[name="server_ip"]');
    var ip = (ipEl && ipEl.value.trim()) || '';
    if (ip) {{
      var aVal = document.getElementById('dnsAVal');
      var spfVal = document.getElementById('dnsSpfVal');
      if (aVal && aVal.dataset.touched != '1') aVal.value = ip;
      if (spfVal && spfVal.dataset.touched != '1') spfVal.value = 'v=spf1 mx ip4:' + ip + ' ~all';
    }}
    document.getElementById('dnsOverlay').style.display = 'flex';
  }}
  ['dnsAVal', 'dnsSpfVal'].forEach(function (id) {{
    var el = document.getElementById(id);
    if (el) el.addEventListener('input', function () {{ el.dataset.touched = '1'; }});
  }});
  var guideBtn = document.getElementById('dnsGuideBtn');
  if (guideBtn) guideBtn.addEventListener('click', openDnsGuide);
  var closeBtn = document.getElementById('dnsClose');
  if (closeBtn) closeBtn.addEventListener('click', function () {{
    document.getElementById('dnsOverlay').style.display = 'none';
  }});
  document.querySelectorAll('.copybtn[data-copy],.copybtn[data-copyref],.copybtn[data-copytext]').forEach(function (btn) {{
    btn.innerHTML = '<span class="cp-ic">' + ICON_COPY + '</span>';
    btn.addEventListener('click', function () {{
      if (btn.dataset.copy) copyText(btn.dataset.copy, btn);
      else if (btn.dataset.copyref) copyText(copyRef(btn.dataset.copyref), btn);
      else if (btn.dataset.copytext) copyText(btn.dataset.copytext, btn);
    }});
  }});
}})();"#,
        dom = esc(domain),
    )
}

/* ------------------------------------------------------------------ */
/* the listener                                                        */
/* ------------------------------------------------------------------ */

/* serve `addr`, TLS-wrapping every connection when the certificate pair
 * from the deployment's config.json loads (C-8: the management
 * credentials never cross the network in the clear; plain HTTP only when
 * no certificate can be loaded). */
pub fn run(app: Arc<App>, addr: &str, tls_cfg: Option<Arc<ServerConfig>>) -> io::Result<()> {
    /* -addr is a host:port string; util::parse_listen handles IP literals
     * (incl. bare IPv6 — hence the rsplit + bracket strip), hostnames and
     * DNS, keeping the original TcpListener::bind(&str) semantics */
    let (host, port_str) = addr.rsplit_once(':').ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("{}: 缺少端口", addr))
    })?;
    let port: u16 = port_str
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{}: {}", port_str, e)))?;
    let sa = util::parse_listen(host.trim_matches(|c| c == '[' || c == ']'), port)?;
    let listener = util::bind_reuse(sa)?;
    let listener = Arc::new(listener);
    loop {
        let (stream, peer) = match listener.accept() {
            Ok(v) => v,
            Err(e) => {
                if e.kind() == io::ErrorKind::WouldBlock {
                    continue;
                }
                return Err(e);
            }
        };
        let remote = peer.ip().to_string();
        let app2 = app.clone();
        let tls2 = tls_cfg.clone();
        let _ = std::thread::spawn(move || {
            let sock = match tls2 {
                Some(cfg) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
                    match TlsStream::accept(stream, cfg) {
                        Ok(t) => Sock::Tls(t),
                        Err(_) => return, /* handshake failed: drop */
                    }
                }
                None => Sock::Plain(stream),
            };
            let mut sock = sock;
            sock.set_timeouts(Duration::from_secs(60), Duration::from_secs(120));
            let dbg = std::env::var_os("RUSTMAIL_WEBDBG").is_some();
            loop {
                match read_request(&mut sock, remote.clone()) {
                    Ok(Some(req)) => {
                        if dbg {
                            eprintln!("[webdbg] req {} {}", req.method, req.path);
                        }
                        let resp = app2.dispatch(&req);
                        if write_response(&mut sock, &resp).is_err() {
                            if dbg {
                                eprintln!("[webdbg] write failed");
                            }
                            break;
                        }
                        if dbg {
                            eprintln!("[webdbg] wrote {} bytes", resp.body.len());
                        }
                        if resp.close {
                            break;
                        }
                    }
                    Ok(None) => break, /* EOF */
                    Err(_) => break,   /* timeout / parse error */
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /* regression (2026-12-17): pem_to_der skipped only 25 of the 27-byte
     * BEGIN marker so every decode failed; cn_of/san_of handed content-only
     * OID bytes to Oid::from_der (no TLV header) so the parse always failed
     * and subjects rendered blank on the TLS page. The three layers must
     * work together on a real self-issued certificate. */
    #[test]
    fn cert_summary_parsing_end_to_end() {
        let mut params = rcgen::CertificateParams::new(vec!["mail.example.com".into()])
            .expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "mail.example.com");
        let key = rcgen::KeyPair::generate().expect("keypair");
        let cert = params.self_signed(&key).expect("self-signed");
        let pem = cert.pem();

        let der = pem_to_der(pem.as_bytes()).expect("pem_to_der on leaf");
        let (_rem, parsed) = x509_parser::parse_x509_certificate(&der).expect("x509");
        assert_eq!(cn_of(parsed.subject()), "mail.example.com");
        let san = san_of(&parsed).expect("san present");
        assert!(san.iter().any(|s| s == "mail.example.com"));

        /* fullchain: the leaf must still be found when intermediates follow */
        let mut full = pem.clone();
        full.push_str(pem.as_str());
        assert!(pem_to_der(full.as_bytes()).is_some());

        /* rcgen's default key is ECDSA P-256 PKCS#8 — the same shape Let's
         * Encrypt ECC issuance produces; the pair check must accept it */
        let their = pubkey_der_from_pem(&key.serialize_pem()).expect("EC key parses");
        assert_eq!(their.as_slice(), parsed.public_key().raw);
    }
}

