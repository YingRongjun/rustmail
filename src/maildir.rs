/* maildir.rs - Maildir-style mailbox storage with IMAP UID management
 * (port of maildir.c).
 *
 * Layout:
 *   <data_dir>/users/<user>/            INBOX
 *   <data_dir>/users/<user>/.<Folder>   folders (Maildir++ naming, '.' delimiter)
 *      new/  cur/  tmp/
 *      cmail-uidlist     "V<uidvalidity>", "U<uidnext>" (high-water mark),
 *                        then one "<uid> <base>" line per message
 *      cmail-keywords    "<char> <keyword>" lines for non-system flags
 */
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::log;
use crate::util::{self, FileLock};

pub const MF_SEEN: u32 = 0x01;
pub const MF_ANSWERED: u32 = 0x02;
pub const MF_FLAGGED: u32 = 0x04;
pub const MF_DELETED: u32 = 0x08;
pub const MF_DRAFT: u32 = 0x10;
/* keyword bits start at 0x20, one per entry in the keyword table */
pub fn kwbit(i: usize) -> u32 {
    0x20u32 << i
}

/* zh-CN classic Outlook IMAP defaults (README) */
pub const SPECIAL_FOLDERS: [&str; 4] = ["已发送邮件", "草稿", "垃圾邮件", "已删除邮件"];
pub const SPECIAL_ATTRS: [&str; 4] = ["\\Sent", "\\Drafts", "\\Junk", "\\Trash"];
/* Maildir++ folder (UTF-8 name) where the classifier's junk/spam lands */
pub const SPAM_FOLDER: &str = "垃圾邮件";

#[derive(Clone)]
pub struct Keyword {
    pub ch: char,
    pub name: String,
}

#[derive(Clone)]
pub struct MailMsg {
    pub uid: i64,
    pub base: String, /* maildir unique name without the ":2,FLAGS" suffix */
    pub fname: String, /* full path of the message file (L-6) */
    pub flags: u32,
    pub size: i64,
    pub idate: i64, /* internal date = file mtime */
    pub recent: bool,
}

pub struct ScanResult {
    pub msgs: Vec<MailMsg>,
    pub uidvalidity: i64,
    pub uidnext: i64,
}

pub enum DeliverErr {
    Io,
    Quota,
}

/* deterministic order for fresh UID assignment: the Maildir unique basename
 * starts with the epoch timestamp, so sorting by name sorts by creation
 * time (readdir order is arbitrary and must not influence UIDs) */

/* ------------------------------------------------------------------ */
/* paths                                                               */
/* ------------------------------------------------------------------ */

pub fn user_root(cfg: &Config, user: &str) -> Option<PathBuf> {
    if !crate::auth::valid_username(user) {
        return None;
    }
    Some(PathBuf::from(format!("{}/users/{}", cfg.data_dir, user)))
}

pub fn folder_path(cfg: &Config, user: &str, folder: &str) -> Option<PathBuf> {
    /* empty name and "INBOX" (any case) map to the user's root Maildir */
    if folder.is_empty() || folder.eq_ignore_ascii_case("INBOX") {
        return user_root(cfg, user);
    }
    if !crate::auth::valid_foldername(folder) {
        return None;
    }
    let root = user_root(cfg, user)?;
    Some(root.join(format!(".{}", folder)))
}

pub fn ensure(md: &Path) -> io::Result<()> {
    util::mkdir_p(&format!("{}/new", md.display()))?;
    util::mkdir_p(&format!("{}/cur", md.display()))?;
    util::mkdir_p(&format!("{}/tmp", md.display()))?;
    Ok(())
}

/* create the RFC 6154 special folders under a user's maildir root;
 * idempotent, called once per login */
pub fn ensure_specials(user_root: &Path) {
    for sp in SPECIAL_FOLDERS.iter() {
        let md = user_root.join(format!(".{}", sp));
        let _ = ensure(&md);
    }
}

pub fn ensure_folder(cfg: &Config, user: &str, folder: &str) -> Option<PathBuf> {
    let md = folder_path(cfg, user, folder)?;
    ensure(&md).ok()?;
    Some(md)
}

pub fn folder_exists(md: &Path) -> bool {
    let p = md.join("cur");
    p.is_dir()
}

/* ------------------------------------------------------------------ */
/* keywords                                                            */
/* ------------------------------------------------------------------ */

fn kw_path(md: &Path) -> PathBuf {
    md.join("cmail-keywords")
}

pub fn kw_load(md: &Path) -> Vec<Keyword> {
    let mut out = Vec::new();
    let content = match fs::read(kw_path(md)) {
        Ok(c) => c,
        Err(_) => return out,
    };
    for ln in String::from_utf8_lossy(&content).lines() {
        let ln = ln.trim();
        if ln.is_empty() {
            continue;
        }
        let mut it = ln.chars();
        let ch = match it.next() {
            Some(c) => c,
            None => continue,
        };
        let name: String = it.collect::<String>().trim_start_matches(' ').to_string();
        if name.is_empty() {
            continue;
        }
        out.push(Keyword { ch, name });
    }
    out
}

pub fn kw_save(md: &Path, kws: &[Keyword]) -> io::Result<()> {
    let mut out = String::new();
    for k in kws {
        out.push_str(&format!("{} {}\n", k.ch, k.name));
    }
    util::file_write_atomic(&kw_path(md).display().to_string(), out.as_bytes(), 0o644)
}

/* find or assign a keyword char for a name; returns the char */
pub fn kw_assign(kws: &mut Vec<Keyword>, name: &str) -> Option<char> {
    for k in kws.iter() {
        if k.name.eq_ignore_ascii_case(name) {
            return Some(k.ch);
        }
    }
    let used = "DFRST";
    for ch in 'a'..'z' {
        if used.contains(ch) {
            continue;
        }
        if kws.iter().any(|k| k.ch == ch) {
            continue;
        }
        kws.push(Keyword { ch, name: name.to_string() });
        return Some(ch);
    }
    None
}

pub fn kw_lookup(kws: &[Keyword], ch: char) -> Option<&str> {
    kws.iter().find(|k| k.ch == ch).map(|k| k.name.as_str())
}

fn kw_index_bit(kws: &[Keyword], ch: char) -> u32 {
    for (i, k) in kws.iter().enumerate() {
        if k.ch == ch {
            return kwbit(i);
        }
    }
    0
}

/* flags -> maildir info string (ASCII-sorted flag characters) */
pub fn flags_infostr(flags: u32, kws: &[Keyword]) -> String {
    let mut v: Vec<char> = Vec::new();
    if flags & MF_DRAFT != 0 {
        v.push('D');
    }
    if flags & MF_FLAGGED != 0 {
        v.push('F');
    }
    if flags & MF_ANSWERED != 0 {
        v.push('R');
    }
    if flags & MF_SEEN != 0 {
        v.push('S');
    }
    if flags & MF_DELETED != 0 {
        v.push('T');
    }
    for (i, k) in kws.iter().enumerate() {
        if flags & kwbit(i) != 0 {
            v.push(k.ch);
        }
    }
    v.sort();
    v.dedup();
    v.into_iter().collect()
}

pub fn infostr_flags(s: &str, kws: &[Keyword]) -> u32 {
    let mut f = 0u32;
    for c in s.chars() {
        match c {
            'D' => f |= MF_DRAFT,
            'F' => f |= MF_FLAGGED,
            'R' => f |= MF_ANSWERED,
            'S' => f |= MF_SEEN,
            'T' => f |= MF_DELETED,
            _ => f |= kw_index_bit(kws, c),
        }
    }
    f
}

/* ------------------------------------------------------------------ */
/* uidlist                                                             */
/* ------------------------------------------------------------------ */

#[derive(Clone)]
struct UidEnt {
    uid: i64,
    base: String,
}

struct UidList {
    validity: i64, /* 0 when the file carries no V line yet */
    uidnext: i64,  /* 0 when the file carries no U line */
    ents: Vec<UidEnt>,
}

fn uidlist_path(md: &Path) -> PathBuf {
    md.join("cmail-uidlist")
}

fn uidlist_lock(md: &Path) -> Option<FileLock> {
    FileLock::blocking(&md.join("cmail-uidlist.lock").display().to_string())
}

/* parse the file; a missing or unreadable file yields an empty list */
fn uidlist_read(md: &Path) -> UidList {
    let mut ul = UidList {
        validity: 0,
        uidnext: 0,
        ents: Vec::new(),
    };
    let content = match fs::read(uidlist_path(md)) {
        Ok(c) => c,
        Err(_) => return ul,
    };
    for ln in String::from_utf8_lossy(&content).lines() {
        let ln = ln.trim();
        if ln.is_empty() {
            continue;
        }
        if let Some(rest) = ln.strip_prefix('V') {
            ul.validity = rest.trim().parse().unwrap_or(0);
            continue;
        }
        if let Some(rest) = ln.strip_prefix('U') {
            ul.uidnext = rest.trim().parse().unwrap_or(0);
            continue;
        }
        let mut it = ln.splitn(2, ' ');
        let uid_s = it.next().unwrap_or("");
        let base = it.next().unwrap_or("");
        let uid: i64 = uid_s.parse().unwrap_or(0);
        if uid <= 0 || base.is_empty() {
            continue;
        }
        ul.ents.push(UidEnt { uid, base: base.to_string() });
    }
    ul
}

fn uidlist_write(md: &Path, ul: &UidList) -> io::Result<()> {
    let mut out = format!("V{}\nU{}\n", ul.validity, ul.uidnext);
    for e in &ul.ents {
        out.push_str(&format!("{} {}\n", e.uid, e.base));
    }
    util::file_write_atomic(&uidlist_path(md).display().to_string(), out.as_bytes(), 0o644)
}

/* mailbox header values consistent with the list just read: validity is
 * minted on first use and uidnext never drops below the highest recorded
 * UID + 1 */
fn uidlist_head(ul: &mut UidList) -> i64 {
    if ul.validity <= 0 {
        ul.validity = util::now();
    }
    let mut maxuid = 0i64;
    for e in &ul.ents {
        if e.uid > maxuid {
            maxuid = e.uid;
        }
    }
    /* The high-water mark only moves forward: entries of expunged messages
     * are pruned from the file, but their UIDs are never handed out again. */
    if ul.uidnext > maxuid + 1 {
        ul.uidnext
    } else {
        maxuid + 1
    }
}

/* Assign (or look up) the UID of each message base name, touching only the
 * uidlist: one locked read-modify-write and no directory scan. */
pub fn uid_assign(
    md: &Path,
    bases: &[&str],
) -> Option<(Vec<i64>, i64, i64)> {
    let lfd = uidlist_lock(md)?;
    let mut ul = uidlist_read(md);
    let had_v = ul.validity > 0;
    let had_u = ul.uidnext > 0;
    let mut uidnext = uidlist_head(&mut ul);

    /* existing entries sorted by base for binary search; newly assigned
     * ones are appended and everything is sorted by UID on write */
    let n0 = ul.ents.len();
    ul.ents.sort_by(|a, b| a.base.cmp(&b.base));
    let mut changed = !had_v || !had_u;
    let mut uids = Vec::with_capacity(bases.len());
    for base in bases {
        let mut uid = 0i64;
        let mut lo = 0isize;
        let mut hi = n0 as isize - 1;
        while lo <= hi {
            let mid = (lo + hi) / 2;
            match ul.ents[mid as usize].base.as_str().cmp(*base) {
                std::cmp::Ordering::Equal => {
                    uid = ul.ents[mid as usize].uid;
                    break;
                }
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid - 1,
            }
        }
        if uid == 0 {
            uid = uidnext;
            uidnext += 1;
            ul.ents.push(UidEnt {
                uid,
                base: base.to_string(),
            });
            changed = true;
        }
        uids.push(uid);
    }
    if changed {
        ul.ents.sort_by_key(|e| e.uid);
        if uidlist_write(md, &ul).is_err() {
            drop(lfd);
            return None;
        }
    }
    let out = (uids, ul.validity, uidnext);
    drop(lfd);
    Some(out)
}

/* uidvalidity / uidnext for a mailbox, from the uidlist file alone */
pub fn uidmeta(md: &Path) -> (i64, i64) {
    let lfd = uidlist_lock(md);
    let mut ul = uidlist_read(md);
    let un = uidlist_head(&mut ul);
    drop(lfd);
    (ul.validity, un)
}

/* ------------------------------------------------------------------ */
/* delivery                                                            */
/* ------------------------------------------------------------------ */

static DELIVER_SEQ: AtomicI64 = AtomicI64::new(0);

fn now_timevals() -> (i64, i64) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_micros() as i64),
        Err(_) => (0, 0),
    }
}

/* total size of the message files of a folder (new/ or cur/) */
fn usage_folder_msgs(d: &Path) -> i64 {
    let rd = match fs::read_dir(d) {
        Ok(rd) => rd,
        Err(_) => return 0,
    };
    let mut total = 0i64;
    for e in rd.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        if let Ok(md) = e.metadata() {
            if md.is_file() {
                total += md.len() as i64;
            }
        }
    }
    total
}

/* user root behind a maildir path: INBOX's maildir IS the user root, a
 * folder maildir is <root>/.<name> — the basename tells which */
fn user_root_of(md: &Path) -> PathBuf {
    match md.file_name() {
        Some(bn) => {
            let bn = bn.to_string_lossy();
            if bn.starts_with('.') && bn.len() > 1 {
                md.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| md.to_path_buf())
            } else {
                md.to_path_buf()
            }
        }
        None => md.to_path_buf(),
    }
}

/* total size of the user's whole mailbox (INBOX + every ".folder";
 * .retention has no new//cur/ and is skipped) */
fn usage_of_root(root: &Path) -> i64 {
    let mut total = usage_folder_msgs(&root.join("new"));
    total += usage_folder_msgs(&root.join("cur"));
    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with('.')
                || name.len() < 2
                || name == ".."
                || name == ".retention"
            {
                continue;
            }
            total += usage_folder_msgs(&root.join(&name).join("new"));
            total += usage_folder_msgs(&root.join(&name).join("cur"));
        }
    }
    total
}

/* 1 when adding `incoming` bytes to the mailbox rooted at md would exceed
 * the configured per-user quota (0 = unlimited) */
pub fn quota_exceeded(cfg: &Config, md: &Path, incoming: usize) -> bool {
    if cfg.mailbox_quota <= 0 {
        return false;
    }
    let root = user_root_of(md);
    usage_of_root(&root) + incoming as i64 > cfg.mailbox_quota
}

pub fn msg_read(path: &str) -> io::Result<Vec<u8>> {
    fs::read(path)
}

/* write a message; flags!=0 stores directly into cur/ with flags.
 * idate!=0 forces the file mtime. Returns the unique basename. */
pub fn deliver(
    md: &Path,
    data: &[u8],
    flags: u32,
    idate: i64,
    hosttag: &str,
    quota: i64,
) -> Result<String, DeliverErr> {
    /* quota gate (only when a cap is configured) */
    if quota > 0 {
        let root = user_root_of(md);
        let used = usage_of_root(&root);
        if used + data.len() as i64 > quota {
            return Err(DeliverErr::Quota);
        }
    }
    ensure(md).map_err(|_| DeliverErr::Io)?;

    let hosttag = if hosttag.is_empty() {
        util::hostname_or("localhost")
    } else {
        hosttag.to_string()
    };
    let (sec, usec) = now_timevals();
    let seq = DELIVER_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    /* usec is zero-padded to 6 digits (Maildir spec) so that lexicographic
     * basename order equals chronological order */
    let base = format!(
        "{}.M{:06}P{}Q{}.{}",
        sec,
        usec,
        std::process::id(),
        seq,
        hosttag
    );

    let tpath = md.join("tmp").join(&base);
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tpath)
            .map_err(|_| DeliverErr::Io)?;
        f.write_all(data).map_err(|_| DeliverErr::Io)?;
        f.sync_all().map_err(|_| DeliverErr::Io)?;
    }

    let fpath = if flags != 0 {
        let kws = kw_load(md);
        let info = flags_infostr(flags, &kws);
        md.join("cur").join(format!("{}:2,{}", base, info))
    } else {
        md.join("new").join(&base)
    };
    fs::rename(&tpath, &fpath).map_err(|_| {
        let _ = fs::remove_file(&tpath);
        DeliverErr::Io
    })?;
    log::msg(
        log::DEBUG,
        format!(
            "maildir: delivered {} ({} bytes) into {}",
            base,
            data.len(),
            fpath.display()
        ),
    );
    if idate > 0 {
        set_mtime(&fpath, idate);
    }
    Ok(base)
}

fn set_mtime(path: &Path, t: i64) {
    use std::os::unix::ffi::OsStrExt;
    let cpath = match std::ffi::CString::new(path.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return,
    };
    let ts = [
        libc::timespec { tv_sec: t, tv_nsec: 0 },
        libc::timespec { tv_sec: t, tv_nsec: 0 },
    ];
    unsafe {
        libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), ts.as_ptr(), 0);
    }
}

/* ------------------------------------------------------------------ */
/* scanning / UID resolution                                           */
/* ------------------------------------------------------------------ */

fn stat_msg(path: &Path) -> Option<(i64, i64)> {
    let md = fs::metadata(path).ok()?;
    let size = md.len() as i64;
    let idate = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Some((size, idate))
}

pub fn scan_ex(
    md: &Path,
    take_new: bool,
) -> Result<ScanResult, ()> {
    ensure(md).map_err(|_| ())?;
    let kws = kw_load(md);

    /* pass 0: names currently in new/ */
    let mut newnames: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(md.join("new")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with('.') {
                newnames.push(name);
            }
        }
    }

    /* move new -> cur when the caller wants Maildir SELECT semantics */
    if take_new {
        for n in &newnames {
            let from = md.join("new").join(n);
            let to = md.join("cur").join(format!("{}:2,", n));
            let _ = fs::rename(&from, &to);
        }
    }

    let mut msgs: Vec<MailMsg> = Vec::new();

    /* pass 1: scan cur/ */
    if let Ok(rd) = fs::read_dir(md.join("cur")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let suffix = match name.find(":2,") {
                Some(i) => i,
                None => continue, /* malformed; skip */
            };
            if suffix == 0 {
                continue;
            }
            let base = &name[..suffix];
            let flags = infostr_flags(&name[suffix + 3..], &kws);
            let fname = md.join("cur").join(&name);
            if let Some((size, idate)) = stat_msg(&fname) {
                let recent = newnames.iter().any(|n| n == base);
                msgs.push(MailMsg {
                    uid: 0,
                    base: base.to_string(),
                    fname: fname.display().to_string(),
                    flags,
                    size,
                    idate,
                    recent,
                });
            }
        }
    }

    /* pass 2: when not taking new, also list new/ messages */
    if !take_new {
        for n in &newnames {
            let fname = md.join("new").join(n);
            if let Some((size, idate)) = stat_msg(&fname) {
                msgs.push(MailMsg {
                    uid: 0,
                    base: n.clone(),
                    fname: fname.display().to_string(),
                    flags: 0,
                    size,
                    idate,
                    recent: true,
                });
            }
        }
    }

    /* UID resolution under lock; sort first so fresh UIDs are assigned in
     * deterministic (creation-time) order regardless of readdir order */
    msgs.sort_by(|a, b| a.base.cmp(&b.base));
    let lfd = match uidlist_lock(md) {
        Some(l) => l,
        None => {
            /* L-7: without the lock we must not write the uidlist */
            log::msg(
                log::ERROR,
                format!("maildir: uidlist lock failed for {}", md.display()),
            );
            return Err(());
        }
    };
    let mut ul = uidlist_read(md);
    let had_v = ul.validity > 0;
    let had_u = ul.uidnext > 0;
    let mut uidnext = uidlist_head(&mut ul);

    /* C-15: the file is rewritten only when its content really changes */
    let mut changed = !had_v || !had_u || ul.ents.len() != msgs.len();

    /* msgs[] is sorted by base already; sort the uidlist the same way and
     * walk both in lockstep */
    ul.ents.sort_by(|a, b| a.base.cmp(&b.base));
    {
        let mut j = 0usize;
        for m in msgs.iter_mut() {
            while j < ul.ents.len() && ul.ents[j].base < m.base {
                j += 1;
            }
            if j < ul.ents.len() && ul.ents[j].base == m.base {
                m.uid = ul.ents[j].uid;
            } else {
                m.uid = uidnext;
                uidnext += 1;
                changed = true;
            }
        }
    }

    if changed {
        let mut fresh: Vec<UidEnt> = msgs
            .iter()
            .map(|m| UidEnt {
                uid: m.uid,
                base: m.base.clone(),
            })
            .collect();
        fresh.sort_by_key(|e| e.uid);
        let nw = UidList {
            validity: ul.validity,
            uidnext,
            ents: fresh,
        };
        let _ = uidlist_write(md, &nw);
    }
    let validity = ul.validity;
    drop(lfd);

    msgs.sort_by_key(|m| m.uid);
    Ok(ScanResult {
        msgs,
        uidvalidity: validity,
        uidnext,
    })
}

pub fn scan(md: &Path, take_new: bool) -> Result<ScanResult, ()> {
    scan_ex(md, take_new)
}

/* ------------------------------------------------------------------ */
/* flag changes / expunging                                            */
/* ------------------------------------------------------------------ */

/* Set flags by renaming inside the Maildir; returns the new message path
 * (MailMsg.fname must be updated with it on success). */
pub fn set_flags(md: &Path, base: &str, newflags: u32) -> Result<String, ()> {
    let kws = kw_load(md);
    let info = flags_infostr(newflags, &kws);
    let newfname = format!("{}/cur/{}:2,{}", md.display(), base, info);

    let cur = md.join("cur");
    if let Ok(rd) = fs::read_dir(&cur) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(base) && name[base.len()..].starts_with(":2,") {
                let from = cur.join(&name);
                if from.display().to_string() == newfname {
                    return Ok(newfname);
                }
                return fs::rename(&from, &newfname)
                    .map(|_| newfname)
                    .map_err(|_| ());
            }
        }
    }
    /* maybe still in new/ */
    let from = md.join("new").join(base);
    if from.exists() {
        return fs::rename(&from, &newfname)
            .map(|_| newfname)
            .map_err(|_| ());
    }
    Err(())
}

/* Move an expunged message into the user's retention area instead of
 * unlinking it — deletions are kept for audit (留痕). Files land under
 * <user_root>/.retention/<folder-tag>/<epoch>_<maildir-name-with-flags>.
 * All deletion paths route through this single function: IMAP EXPUNGE /
 * CLOSE, MOVE source removal and POP3 DELE-on-QUIT. */
pub fn expunge_base(md: &Path, base: &str) -> io::Result<()> {
    let mut found: Option<PathBuf> = None;
    let cur = md.join("cur");
    if let Ok(rd) = fs::read_dir(&cur) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(base) && name[base.len()..].starts_with(":2,") {
                found = Some(cur.join(&name));
                break;
            }
        }
    }
    let found = match found {
        Some(f) => f,
        None => {
            let f = md.join("new").join(base);
            if !f.exists() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no such message"));
            }
            f
        }
    };

    /* derive the user root and a folder tag from the maildir path */
    let (user_root, tag) = match md.file_name() {
        Some(bn) => {
            let bn = bn.to_string_lossy().into_owned();
            if bn.starts_with('.') && bn.len() > 1 {
                (
                    md.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| md.to_path_buf()),
                    bn[1..].to_string(),
                )
            } else {
                (md.to_path_buf(), "INBOX".to_string())
            }
        }
        None => (md.to_path_buf(), "INBOX".to_string()),
    };

    let rroot = user_root.join(".retention");
    fs::create_dir_all(&rroot)?;
    let rdir = rroot.join(&tag);
    fs::create_dir_all(&rdir)?;
    let fn_name = found.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let dst = rdir.join(format!("{}_{}", util::now(), fn_name));
    fs::rename(&found, &dst)?;
    log::msg(
        log::INFO,
        format!(
            "maildir: deleted mail retained {} -> {}",
            found.display(),
            dst.display()
        ),
    );
    Ok(())
}

/* ------------------------------------------------------------------ */
/* folder enumeration                                                  */
/* ------------------------------------------------------------------ */

pub fn list_folders(cfg: &Config, user: &str) -> Vec<String> {
    let root = match user_root(cfg, user) {
        Some(r) => r,
        None => return vec!["INBOX".to_string()],
    };
    let mut names = vec!["INBOX".to_string()]; /* INBOX always exists */
    if let Ok(rd) = fs::read_dir(&root) {
        let mut rest: Vec<String> = Vec::new();
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            /* folder directories are named ".<name>"; "." and ".." must be
             * skipped, and .retention has no new/ so it never surfaces */
            if !name.starts_with('.') || name.len() < 2 || name == ".." {
                continue;
            }
            if !root.join(&name).join("new").is_dir() {
                continue;
            }
            rest.push(name[1..].to_string()); /* strip leading '.' */
        }
        rest.sort();
        names.extend(rest);
    }
    names
}