/* greylist.rs - strict-tuple greylisting for inbound MX traffic
 * (port of greylist.c).
 *
 * The tuple table lives in <data_dir>/greylist.tsv, one
 *   "<ip24> <sender> <rcpt> <first> <last> <passed>" line per tuple,
 * under an flock on <data_dir>/greylist.lock.
 *
 * Policy (strict tuple mode): the tuple is (IP /24, envelope sender,
 * recipient). An unknown tuple gets a temporary 450; a legitimate MTA
 * retries after a few minutes and the tuple is promoted to the
 * whitelist. Fail-open everywhere: a full table, an unrecordable tuple
 * or a table I/O error all ACCEPT the mail.
 */
use std::fs;

use crate::config::Config;
use crate::util::{self, FileLock};

const GL_MIN_INTERVAL: i64 = 300;
const GL_PASS_TTL: i64 = 60 * 24 * 3600;
const GL_PENDING_TTL: i64 = 7 * 24 * 3600;
const GL_MAX_ENTRIES: usize = 2048;
const GL_MAX_PENDING_PER_IP: i64 = 256;

#[derive(Clone)]
struct GlEnt {
    ip: String,
    from: String,
    rcpt: String,
    first: i64,
    last: i64,
    passed: bool,
}

fn gl_paths(cfg: &Config) -> (String, String) {
    (
        format!("{}/greylist.tsv", cfg.data_dir),
        format!("{}/greylist.lock", cfg.data_dir),
    )
}

/* load and prune; an empty envelope sender is stored as "-".
 * Returns None when the table is unusable (I/O errors) so callers can
 * fail open. A missing file = empty table. */
fn gl_load(path: &str, now: i64) -> Option<Vec<GlEnt>> {
    let content = match fs::read(path) {
        Ok(c) => c,
        /* a missing table is an empty table, not a read error: the first
         * unknown tuple must still be recorded and greylisted */
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return None,
    };
    let mut ents = Vec::new();
    for line in String::from_utf8_lossy(&content).lines() {
        let mut it = line.split_whitespace();
        let ip = match it.next() {
            Some(s) => s.to_string(),
            None => continue,
        };
        let from = it.next().unwrap_or("-").to_string();
        let rcpt = it.next().unwrap_or("-").to_string();
        let first: i64 = match it.next().and_then(|s| s.parse().ok()) {
            Some(v) => v,
            None => continue,
        };
        let last: i64 = match it.next().and_then(|s| s.parse().ok()) {
            Some(v) => v,
            None => continue,
        };
        let passed: i64 = match it.next().and_then(|s| s.parse().ok()) {
            Some(v) => v,
            None => continue,
        };
        let from = if from == "-" { String::new() } else { from };
        if first <= 0 || first > now + 60 {
            continue;
        }
        if passed != 0 {
            if now - last >= GL_PASS_TTL {
                continue;
            }
        } else if now - first >= GL_PENDING_TTL {
            continue;
        }
        if ents.len() >= GL_MAX_ENTRIES {
            break;
        }
        ents.push(GlEnt {
            ip,
            from,
            rcpt,
            first,
            last,
            passed: passed != 0,
        });
    }
    Some(ents)
}

/* replace the table atomically (tmp + rename); throwaway state, no fsync */
fn gl_save(path: &str, ents: &[GlEnt]) -> std::io::Result<()> {
    let tmp = format!("{}.tmp.{}", path, std::process::id());
    let mut out = String::new();
    for e in ents {
        let from = if e.from.is_empty() { "-" } else { &e.from };
        out.push_str(&format!(
            "{} {} {} {} {} {}\n",
            e.ip,
            from,
            e.rcpt,
            e.first,
            e.last,
            e.passed as i64
        ));
    }
    util::file_write_atomic(&tmp, out.as_bytes(), 0o644)?;
    fs::rename(&tmp, path)
}

/* mask an IPv4 address to its /24 network ("a.b.c.0"); anything that does
 * not parse as dotted quad is used verbatim */
fn gl_ip24(ip: &str) -> String {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 {
        let ok = parts.iter().all(|p| {
            p.parse::<u16>().map(|v| v <= 255).unwrap_or(false)
        });
        if ok {
            return format!("{}.{}.{}.0", parts[0], parts[1], parts[2]);
        }
    }
    ip.to_string()
}

/* returns 1 = accept (known/promoted), 0 = greylist (caller replies 450) */
pub fn check(cfg: &Config, peer_ip: &str, sender: &str, rcpt: &str) -> bool {
    if cfg.greylist == 0 || peer_ip.is_empty() || rcpt.is_empty() {
        return true; /* disabled / bad args: fail open. NOTE: an empty
                        MAIL FROM (<>) IS greylisted like any sender */
    }
    let ip24 = gl_ip24(peer_ip);
    let from = sender.to_lowercase();
    let rcp = rcpt.to_lowercase();
    let (tbl, lock) = gl_paths(cfg);
    let now = util::now();
    let lfd = match FileLock::bounded(&lock) {
        Some(l) => l,
        None => return true, /* fail open */
    };
    let mut ents = match gl_load(&tbl, now) {
        Some(e) => e,
        None => {
            drop(lfd);
            crate::log::msg(
                crate::log::ERROR,
                format!("greylist: cannot read {}, failing open", tbl),
            );
            return true;
        }
    };

    let hit = ents
        .iter()
        .position(|e| e.ip == ip24 && e.from == from && e.rcpt == rcp);

    let mut accept = true;
    match hit {
        Some(i) if ents[i].passed => {
            /* whitelist hit refreshes last, throttled to one write/day */
            if now - ents[i].last >= 86400 {
                ents[i].last = now;
                if gl_save(&tbl, &ents).is_err() {
                    crate::log::msg(
                        crate::log::ERROR,
                        format!("greylist: cannot refresh {} (mail accepted anyway)", tbl),
                    );
                }
            }
        }
        Some(i) if now - ents[i].first >= GL_MIN_INTERVAL => {
            /* retried after the minimum interval: promote to whitelist */
            ents[i].passed = true;
            ents[i].last = now;
            if gl_save(&tbl, &ents).is_err() {
                crate::log::msg(
                    crate::log::ERROR,
                    format!(
                        "greylist: cannot save {}, accepting mail but the \
                         promotion is not persisted (will re-greylist)",
                        tbl
                    ),
                );
            }
            accept = true;
        }
        Some(_) => {
            /* too-early retry: keep the original anchor, reject again */
            accept = false;
        }
        None => {
            /* unknown tuple: record it — unless the table is full, or this
             * source /24 already holds too many pending entries */
            let mut recorded = false;
            let mut pending_same_ip = 0i64;
            let mut victim: Option<usize> = None;
            for (i, e) in ents.iter().enumerate() {
                if !e.passed {
                    if e.ip == ip24 {
                        pending_same_ip += 1;
                    }
                    match victim {
                        None => victim = Some(i),
                        Some(v) => {
                            if e.first < ents[v].first {
                                victim = Some(i);
                            }
                        }
                    }
                }
            }
            if ents.len() >= GL_MAX_ENTRIES {
                if let Some(v) = victim {
                    ents[v] = GlEnt {
                        ip: ip24.clone(),
                        from: from.clone(),
                        rcpt: rcp.clone(),
                        first: now,
                        last: now,
                        passed: false,
                    };
                    recorded = gl_save(&tbl, &ents).is_ok();
                }
            } else if pending_same_ip < GL_MAX_PENDING_PER_IP {
                ents.push(GlEnt {
                    ip: ip24.clone(),
                    from: from.clone(),
                    rcpt: rcp.clone(),
                    first: now,
                    last: now,
                    passed: false,
                });
                recorded = gl_save(&tbl, &ents).is_ok();
            }
            if !recorded {
                crate::log::msg(
                    crate::log::ERROR,
                    format!(
                        "greylist: cannot record tuple from {} (table state \
                         unchanged), failing open",
                        peer_ip
                    ),
                );
            }
            /* recorded → the tuple is now pending → greylist it (450);
             * unrecordable → fail open (250) */
            accept = !recorded;
        }
    }
    drop(lfd);
    accept
}

/* operator override (rustmailctl greylist allow): 0 ok, -1 on error */
pub fn allow(cfg: &Config, ip: &str, sender: &str, rcpt: &str) -> i32 {
    let ip24 = gl_ip24(ip);
    let from = sender.to_lowercase();
    let rcp = rcpt.to_lowercase();
    let (tbl, lock) = gl_paths(cfg);
    let now = util::now();
    let lfd = match FileLock::bounded(&lock) {
        Some(l) => l,
        None => {
            crate::log::msg(
                crate::log::ERROR,
                format!("greylist: cannot lock {}", lock),
            );
            return -1;
        }
    };
    let mut ents = match gl_load(&tbl, now) {
        Some(e) => e,
        None => {
            drop(lfd);
            return -1;
        }
    };
    if let Some(i) = ents
        .iter()
        .position(|e| e.ip == ip24 && e.from == from && e.rcpt == rcp)
    {
        ents[i].passed = true;
        ents[i].last = now;
        let w = gl_save(&tbl, &ents);
        drop(lfd);
        return if w.is_ok() { 0 } else { -1 };
    }
    let mut rc = -1;
    if ents.len() < GL_MAX_ENTRIES {
        ents.push(GlEnt {
            ip: ip24.clone(),
            from: from.clone(),
            rcpt: rcp.clone(),
            first: now,
            last: now,
            passed: true,
        });
        rc = if gl_save(&tbl, &ents).is_ok() { 0 } else { -1 };
    } else {
        /* table full of whitelist entries: evict the oldest pending */
        let victim = ents
            .iter()
            .enumerate()
            .filter(|(_, e)| !e.passed)
            .min_by_key(|(_, e)| e.first)
            .map(|(i, _)| i);
        if let Some(v) = victim {
            ents[v] = GlEnt {
                ip: ip24.clone(),
                from: from.clone(),
                rcpt: rcp.clone(),
                first: now,
                last: now,
                passed: true,
            };
            rc = if gl_save(&tbl, &ents).is_ok() { 0 } else { -1 };
        }
    }
    if rc < 0 {
        crate::log::msg(
            crate::log::ERROR,
            "greylist: cannot record allow entry".to_string(),
        );
    }
    drop(lfd);
    rc
}

pub fn clear(cfg: &Config) -> i32 {
    let (_, lock) = gl_paths(cfg);
    let lfd = match FileLock::bounded(&lock) {
        Some(l) => l,
        None => {
            crate::log::msg(
                crate::log::ERROR,
                format!("greylist: cannot lock {}, clear refused", lock),
            );
            return -1;
        }
    };
    let (tbl, _) = gl_paths(cfg);
    let _ = fs::remove_file(&tbl);
    drop(lfd);
    0
}

/* human-readable listing (rustmailctl greylist list) */
pub fn list(cfg: &Config) -> String {
    let (tbl, lock) = gl_paths(cfg);
    let now = util::now();
    let _lfd = FileLock::bounded(&lock);
    let ents = gl_load(&tbl, now).unwrap_or_default();
    let mut out = String::new();
    for e in &ents {
        let st = if e.passed { "whitelist" } else { "pending" };
        let from120: String = e.from.chars().take(120).collect();
        let rcpt120: String = e.rcpt.chars().take(120).collect();
        let ip64: String = e.ip.chars().take(64).collect();
        out.push_str(&format!(
            "{:<64}  {:<120} -> {:<120}  {}  first={} last={}\n",
            ip64, from120, rcpt120, st, e.first, e.last
        ));
    }
    if ents.is_empty() {
        out.push_str(&format!("(greylist table empty: {})\n", tbl));
    }
    out
}