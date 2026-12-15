/* authfail.rs - authentication failure tracking shared across connections
 * (port of authfail.c).
 *
 * The table is kept in <data_dir>/authfail.tsv, one
 * "<ip> <count> <first-failure>" line per address (POP3 and IMAP count
 * together), under an flock on <data_dir>/authfail.lock.
 *
 * Policy (C-7): an address is blocked once it has auth_fail_max failed
 * logins within auth_fail_window seconds. The window is anchored at the
 * first failure. A *successful* login does NOT clear the counter.
 * Blocked attempts are rejected before the password is checked and are
 * not counted. Any I/O problem fails OPEN.
 */
use std::fs;

use crate::config::Config;
use crate::util::{self, FileLock};

const AF_MAX_ENTRIES: usize = 1024;

struct AfEnt {
    ip: String,
    count: i64,
    first: i64,
}

fn af_enabled(cfg: &Config) -> bool {
    cfg.auth_fail_max > 0 && cfg.auth_fail_window > 0
}

fn af_paths(cfg: &Config) -> (String, String) {
    (
        format!("{}/authfail.tsv", cfg.data_dir),
        format!("{}/authfail.lock", cfg.data_dir),
    )
}

/* parse the table into ents; expired / corrupt entries are dropped */
fn af_load(path: &str, now: i64, window: i64) -> Vec<AfEnt> {
    let mut ents = Vec::new();
    let content = match fs::read(path) {
        Ok(c) => c,
        Err(_) => return ents,
    };
    for line in String::from_utf8_lossy(&content).lines() {
        let mut it = line.split_whitespace();
        let ip = match it.next() {
            Some(s) => s.to_string(),
            None => continue,
        };
        let count: i64 = match it.next().and_then(|s| s.parse().ok()) {
            Some(v) => v,
            None => continue,
        };
        let first: i64 = match it.next().and_then(|s| s.parse().ok()) {
            Some(v) => v,
            None => continue,
        };
        if count <= 0 || first <= 0 || first > now + 60 {
            continue;
        }
        if now - first >= window {
            continue;
        }
        if ents.len() >= AF_MAX_ENTRIES {
            break;
        }
        ents.push(AfEnt { ip, count, first });
    }
    ents
}

/* replace the table atomically (tmp + rename); no fsync */
fn af_save(path: &str, ents: &[AfEnt]) -> std::io::Result<()> {
    let tmp = format!("{}.tmp.{}", path, std::process::id());
    let mut out = String::new();
    for e in ents {
        out.push_str(&format!("{} {} {}\n", e.ip, e.count, e.first));
    }
    util::file_write_atomic(&tmp, out.as_bytes(), 0o644)?;
    fs::rename(&tmp, path)
}

/* returns Some(seconds until the block lifts) when logins from ip are
 * refused, None when allowed */
pub fn blocked(cfg: &Config, ip: &str) -> Option<i64> {
    if !af_enabled(cfg) || ip.is_empty() {
        return None;
    }
    let (tbl, lock) = af_paths(cfg);
    let now = util::now();
    let _lfd = match FileLock::bounded(&lock) {
        Some(l) => l,
        None => {
            /* m-1: fail open, but say so — a lock storm should be
             * visible in the log */
            crate::log::msg(
                crate::log::ERROR,
                format!("authfail: cannot lock {}, failing open", lock),
            );
            return None;
        }
    };
    let ents = af_load(&tbl, now, cfg.auth_fail_window);
    drop(_lfd);
    for e in &ents {
        if e.ip == ip && e.count >= cfg.auth_fail_max {
            let left = cfg.auth_fail_window - (now - e.first);
            return Some(if left > 0 { left } else { 1 });
        }
    }
    None
}

/* count one failed login from ip */
pub fn record(cfg: &Config, ip: &str) {
    if !af_enabled(cfg) || ip.is_empty() {
        return;
    }
    let (tbl, lock) = af_paths(cfg);
    let now = util::now();
    let lfd = match FileLock::bounded(&lock) {
        Some(l) => l,
        None => {
            crate::log::msg(
                crate::log::ERROR,
                format!("authfail: cannot lock {}, nothing counted", lock),
            );
            return;
        }
    };
    let mut ents = af_load(&tbl, now, cfg.auth_fail_window); /* prunes expired */
    let hit = match ents.iter().position(|e| e.ip == ip) {
        Some(i) => i,
        None => {
            if ents.len() < AF_MAX_ENTRIES {
                ents.push(AfEnt {
                    ip: ip.to_string(),
                    count: 0,
                    first: now,
                });
                ents.len() - 1
            } else {
                /* table full: recycle the entry closest to expiry */
                let mut victim = 0;
                for i in 1..ents.len() {
                    if ents[i].first < ents[victim].first {
                        victim = i;
                    }
                }
                ents[victim].count = 0;
                ents[victim].ip = ip.to_string();
                ents[victim].first = now;
                victim
            }
        }
    };
    ents[hit].count += 1;
    if let Err(e) = af_save(&tbl, &ents) {
        crate::log::msg(
            crate::log::ERROR,
            format!("authfail: cannot update {} ({})", tbl, e),
        );
    }
    drop(lfd);
}