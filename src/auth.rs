/* auth.rs - user database: users.txt lines of "user:salt_hex:sha256_hex"
 * (port of auth.c).
 *
 * Password hash = SHA-256(salt_hex_string || password). The salt is 16 hex
 * chars from /dev/urandom. The file lives inside data_dir with 0600 perms.
 */
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;

use crate::config::Config;
use crate::util::{self, FileLock};

pub fn valid_username(u: &str) -> bool {
    if u.is_empty() {
        return false;
    }
    if u.len() > 63 {
        return false;
    }
    let b = u.as_bytes();
    if !(b[0].is_ascii_alphanumeric()) {
        return false;
    }
    for i in 0..b.len() {
        let c = b[i];
        if !(c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'_') {
            return false;
        }
        if c == b'.' && i + 1 < b.len() && b[i + 1] == b'.' {
            return false;
        }
    }
    true
}

pub fn valid_foldername(f: &str) -> bool {
    if f.is_empty() {
        return false;
    }
    if f.eq_ignore_ascii_case("INBOX") {
        return true;
    }
    /* C-11: over-long names would be silently truncated by the path */
    if f.len() > 128 {
        return false;
    }
    if f.contains("..") {
        return false;
    }
    if f.starts_with('.') || f.ends_with('.') {
        return false;
    }
    for &c in f.as_bytes() {
        /* UTF-8 continuation/lead bytes pass through: CJK mailbox names
         * (e.g. created via IMAP modified UTF-7) are legitimate */
        if c >= 0x80 {
            continue;
        }
        if !(c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'_' || c == b' ') {
            return false;
        }
    }
    true
}

/* users.txt lock: separate lock file so atomic rewrites stay safe */
fn users_lock(cfg: &Config) -> Option<FileLock> {
    FileLock::blocking(&format!("{}.lock", cfg.users_file))
}

/* find user; returns Some((salt, hash)) when present */
fn find_user(usersfile: &str, user: &str) -> Option<(String, String)> {
    let content = fs::read(usersfile).ok()?;
    for line in String::from_utf8_lossy(&content).lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.splitn(3, ':');
        let name = it.next()?;
        let salt = it.next()?;
        let hash = it.next()?;
        if name == user {
            return Some((salt.to_string(), hash.to_string()));
        }
    }
    None
}

fn verify_hash(salt: &str, pass: &str, hash: &str) -> bool {
    let cat = format!("{}{}", salt, pass);
    util::sha256_hex(cat.as_bytes()) == hash
}

/* normalize a login name for lookup: mail clients commonly send the full
 * address as the login name, so when it carries the LOCAL mail domain
 * suffix ("user@domain") strip it; anything else is returned unchanged. */
pub fn normalize_login(cfg: &Config, user: &str) -> String {
    if let Some(at) = user.rfind('@') {
        let ul = &user[..at];
        if !ul.is_empty() && util::str_ieq(&user[at + 1..], &cfg.domain) {
            return ul.to_string();
        }
    }
    user.to_string()
}

pub fn check(cfg: &Config, user: &str, pass: &str) -> bool {
    let user = normalize_login(cfg, user);
    if !valid_username(&user) {
        return false;
    }
    match find_user(&cfg.users_file, &user) {
        Some((salt, hash)) => verify_hash(&salt, pass, &hash),
        None => false,
    }
}

pub fn exists(cfg: &Config, user: &str) -> bool {
    if !valid_username(user) {
        return false;
    }
    find_user(&cfg.users_file, user).is_some()
}

fn gen_salt() -> String {
    /* C-9: /dev/urandom is essential for salt strength */
    util::random_hex(8)
}

fn ensure_dir_of(path: &str) {
    if let Some(slash) = path.rfind('/') {
        let dir = &path[..slash];
        if !dir.is_empty() {
            let _ = util::mkdir_p(dir);
        }
    }
}

/* rewrite users.txt, calling cb per parsed line. C-3: the callback must
 * NOT modify the input line; to replace a line it returns a fresh String,
 * keep=false drops the line. */
fn users_rewrite<F>(cfg: &Config, cb: &mut F) -> io::Result<()>
where
    F: FnMut(&str) -> io::Result<(bool, Option<String>)>,
{
    /* C-10 for the rewrite paths too (review M-3): setpass/deluser
     * rewrite the WHOLE file, so they hold the same users lock that
     * adduser holds around its check-then-append — otherwise a
     * concurrent adduser can be lost to a stale-snapshot overwrite.
     * adduser appends under the lock without calling users_rewrite,
     * so there is no nested flock here. */
    let _lf = match users_lock(cfg) {
        Some(l) => l,
        None => {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "users lock unavailable",
            ))
        }
    };
    let content = fs::read(&cfg.users_file).unwrap_or_default();
    let text = String::from_utf8_lossy(&content).into_owned();
    let mut newf = String::new();
    for ln in text.split('\n') {
        let ln = ln.trim();
        if ln.is_empty() || ln.starts_with('#') {
            newf.push_str(ln);
            newf.push('\n');
            continue;
        }
        let (keep, replacement) = cb(ln)?;
        if keep {
            match replacement {
                Some(r) => {
                    newf.push_str(&r);
                    newf.push('\n');
                }
                None => {
                    newf.push_str(ln);
                    newf.push('\n');
                }
            }
        }
    }
    ensure_dir_of(&cfg.users_file);
    /* 0600: salt + password hashes (review M-1) */
    util::file_write_atomic(&cfg.users_file, newf.as_bytes(), 0o600)
}

/* 0 ok, -1 io, -2 duplicate, -3 invalid */
pub fn adduser(cfg: &Config, user: &str, pass: &str) -> i32 {
    if !valid_username(user) {
        return -3;
    }
    if pass.is_empty() || pass.len() > 200 {
        return -3;
    }
    /* C-10: check-then-append inside the lock (no TOCTOU window) */
    let _lf = match users_lock(cfg) {
        Some(l) => l,
        None => return -1,
    };
    if find_user(&cfg.users_file, user).is_some() {
        return -2;
    }
    let salt = gen_salt();
    let cat = format!("{}{}", salt, pass);
    let hash = util::sha256_hex(cat.as_bytes());
    let line = format!("{}:{}:{}\n", user, salt, hash);
    ensure_dir_of(&cfg.users_file);
    let mut f = match OpenOptions::new()
        .create(true)
        .append(true)
        .write(true)
        .mode(0o600)
        .open(&cfg.users_file)
    {
        Ok(f) => f,
        Err(_) => return -1,
    };
    let rc = f.write_all(line.as_bytes()).and_then(|_| f.sync_all());
    drop(f);
    if rc.is_ok() {
        0
    } else {
        -1
    }
}

/* 0 ok, -1 io, -2 not found */
pub fn setpass(cfg: &Config, user: &str, pass: &str) -> i32 {
    let mut found = false;
    let r = users_rewrite(
        cfg,
        &mut |line: &str| {
            let mut it = line.splitn(2, ':');
            let name = it.next().unwrap_or("");
            if name != user {
                return Ok((true, None));
            }
            let salt = gen_salt();
            let cat = format!("{}{}", salt, pass);
            let hash = util::sha256_hex(cat.as_bytes());
            found = true;
            Ok((true, Some(format!("{}:{}:{}", name, salt, hash))))
        },
    );
    match r {
        Err(_) => -1,
        Ok(()) => {
            if found {
                0
            } else {
                -2
            }
        }
    }
}

/* 0 ok, -1 io, -2 not found */
pub fn deluser(cfg: &Config, user: &str) -> i32 {
    let mut found = false;
    let r = users_rewrite(
        cfg,
        &mut |line: &str| {
            let name = line.splitn(2, ':').next().unwrap_or("");
            if name == user {
                found = true;
                Ok((false, None))
            } else {
                Ok((true, None))
            }
        },
    );
    match r {
        Err(_) => -1,
        Ok(()) => {
            if found {
                0
            } else {
                -2
            }
        }
    }
}

pub fn listusers(cfg: &Config) -> Option<String> {
    let content = fs::read(&cfg.users_file).ok()?;
    let text = String::from_utf8_lossy(&content).into_owned();
    let mut out = String::new();
    for ln in text.split('\n') {
        let ln = ln.trim();
        if ln.is_empty() || ln.starts_with('#') {
            continue;
        }
        let name = ln.split(':').next().unwrap_or("");
        out.push_str(name);
        out.push('\n');
    }
    Some(out)
}