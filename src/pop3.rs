/* pop3.rs - RFC 1939 POP3 server over the Maildir store (port of pop3.c).
 *
 * USER/PASS auth, then STAT/LIST/UIDL/RETR/TOP/DELE/RSET/NOOP/CAPA/QUIT.
 * Messages RETRieved are marked \Seen in the Maildir. DELE applies at QUIT.
 */
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;

use crate::auth;
use crate::config::Config;
use crate::log;
use crate::maildir::{self, MailMsg};
use crate::proto::{LineRes, ProtoConn};
use crate::util::find_blank_line;

pub const TIMEOUT: Duration = Duration::from_secs(600);
const LINE_CAP: usize = 4096;

struct Session {
    user: String,
    maildir: Option<std::path::PathBuf>,
    msgs: Vec<MailMsg>,
    delmask: Vec<bool>,
    authed: bool,
}

fn load_mailbox(s: &mut Session) {
    s.msgs.clear();
    s.delmask.clear();
    if let Some(md) = &s.maildir {
        if let Ok(sr) = maildir::scan(md, false) {
            s.msgs = sr.msgs;
        }
    }
    s.delmask = vec![false; s.msgs.len().max(1)];
}

/* msg index args are 1-based POP3 sequence numbers.
 * Ok(i) = ok · Err(true) = deleted (C -2) · Err(false) = bad/missing (C -1).
 * C-14: trailing garbage ("1abc") is not a message number. */
fn msg_idx(s: &Session, arg: &str) -> Result<usize, bool> {
    if arg.is_empty() {
        return Err(false);
    }
    let n: i64 = match arg.parse() {
        Ok(v) => v,
        Err(_) => return Err(false),
    };
    if n < 1 || (n as usize) > s.msgs.len() {
        return Err(false);
    }
    let i = n as usize - 1;
    if s.delmask[i] {
        return Err(true); /* deleted */
    }
    Ok(i)
}

fn mark_seen(s: &mut Session, i: usize) {
    let m = &s.msgs[i];
    if m.flags & maildir::MF_SEEN != 0 {
        return;
    }
    let nf = m.flags | maildir::MF_SEEN;
    if let Some(md) = &s.maildir {
        /* L-6: set_flags renames the file — the session's recorded path
         * must follow it, or later reads break */
        if let Ok(newf) = maildir::set_flags(md, &m.base, nf) {
            s.msgs[i].flags = nf;
            s.msgs[i].fname = newf;
        }
    }
}

/* tokenize a POP3 line into (cmd, arg, rest) */
fn tokenize(line: &[u8]) -> (String, String, String) {
    let text = String::from_utf8_lossy(line).into_owned();
    let mut it = text.split_whitespace();
    let cmd = it.next().unwrap_or("").to_ascii_uppercase();
    let arg = it.next().unwrap_or("").to_string();
    let rest = it.collect::<Vec<_>>().join(" ");
    (cmd, arg, rest)
}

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
            "pop3: connection from {}{}",
            peer,
            if implicit_tls { " (implicit TLS)" } else { "" }
        ),
    );

    if implicit_tls && !conn.implicit_handshake(tls, "pop3", &peer) {
        return;
    }

    let mut s = Session {
        user: String::new(),
        maildir: None,
        msgs: Vec::new(),
        delmask: Vec::new(),
        authed: false,
    };
    let mut authfails = 0u32; /* failed PASS commands on this connection (C-7) */
    let mut done = false;

    let w = |conn: &mut ProtoConn, sv: String| {
        let _ = conn.write_str(&sv);
    };

    w(conn, "+OK POP3 cmail server ready\r\n".into());

    while !done {
        let line = match conn.read_line(LINE_CAP) {
            LineRes::Line(v) => v,
            LineRes::Eof => break,
        };
        let (cmd, arg, rest) = tokenize(&line);

        if !s.authed {
            match cmd.as_str() {
                "USER" => {
                    /* C-13: validate (after lowercasing) and refuse bad
                     * names; a local-domain suffix is stripped first */
                    if arg.is_empty() {
                        w(conn, "-ERR USER requires a username\r\n".into());
                        continue;
                    }
                    let norm = auth::normalize_login(cfg, &arg);
                    let user = norm.to_lowercase();
                    if !auth::valid_username(&user) {
                        s.user.clear();
                        w(conn, "-ERR invalid username\r\n".into());
                        continue;
                    }
                    s.user = user.chars().take(127).collect();
                    w(conn, "+OK send PASS\r\n".into());
                }
                "PASS" => {
                    if s.user.is_empty() {
                        w(conn, "-ERR send USER first\r\n".into());
                        continue;
                    }
                    /* C-7: an address with too many recent failures is
                     * turned away before the password is checked */
                    if let Some(wait) = crate::authfail::blocked(cfg, &peer) {
                        log::msg(
                            log::INFO,
                            format!("pop3: login for {} from {} blocked ({}s left)", s.user, peer, wait),
                        );
                        w(
                            conn,
                            format!(
                                "-ERR [AUTH] Too many failed logins; try again in {} seconds\r\n",
                                wait
                            ),
                        );
                        done = true;
                        continue;
                    }
                    if auth::check(cfg, &s.user, &arg) {
                        match maildir::ensure_folder(cfg, &s.user, "") {
                            Some(md) => {
                                s.maildir = Some(md);
                                load_mailbox(&mut s);
                                s.authed = true;
                                log::msg(
                                    log::INFO,
                                    format!("pop3: {} logged in from {}", s.user, peer),
                                );
                                w(
                                    conn,
                                    format!(
                                        "+OK {}'s maildrop has {} messages\r\n",
                                        s.user,
                                        s.msgs.len()
                                    ),
                                );
                            }
                            None => {
                                w(conn, "-ERR mailbox storage failure\r\n".into());
                            }
                        }
                    } else {
                        crate::authfail::record(cfg, &peer);
                        log::msg(
                            log::INFO,
                            format!("pop3: auth failure for {} from {}", s.user, peer),
                        );
                        w(conn, "-ERR invalid user or password\r\n".into());
                        /* C-7: hang up on a connection that keeps guessing */
                        authfails += 1;
                        if authfails >= 3 {
                            w(
                                conn,
                                "-ERR Too many authentication failures, closing connection\r\n"
                                    .into(),
                            );
                            done = true;
                        }
                    }
                }
                "CAPA" => {
                    w(
                        conn,
                        "+OK capability list follows\r\nUSER\r\nTOP\r\nUIDL\r\nPIPELINING\r\n"
                            .into(),
                    );
                    if tls.is_some() && !conn.tls_active() {
                        w(conn, "STLS\r\n".into());
                    }
                    w(conn, "IMPLEMENTATION cmail\r\n.\r\n".into());
                }
                "STLS" => {
                    if conn.tls_active() {
                        w(conn, "-ERR TLS already active\r\n".into());
                    } else if tls.is_none() {
                        w(conn, "-ERR TLS not available\r\n".into());
                    } else {
                        w(conn, "+OK Begin TLS negotiation\r\n".into());
                        if let Err(e) = conn.upgrade(tls.clone().unwrap()) {
                            log::msg(log::ERROR, format!("tls: STLS failed: {}", e));
                            break;
                        }
                        log::msg(
                            log::INFO,
                            format!("pop3: STLS established from {}", peer),
                        );
                    }
                }
                "QUIT" => {
                    w(conn, "+OK cmail POP3 server signing off\r\n".into());
                    done = true;
                }
                "NOOP" => {
                    w(conn, "+OK\r\n".into());
                }
                _ => {
                    w(conn, "-ERR not authenticated\r\n".into());
                }
            }
            continue;
        }

        /* --- transaction state --- */
        match cmd.as_str() {
            "STAT" => {
                let mut cnt = 0usize;
                let mut bytes = 0usize;
                for (i, m) in s.msgs.iter().enumerate() {
                    if !s.delmask[i] {
                        cnt += 1;
                        bytes += m.size as usize;
                    }
                }
                w(conn, format!("+OK {} {}\r\n", cnt, bytes));
            }
            "LIST" => {
                if !arg.is_empty() {
                    match msg_idx(&s, &arg) {
                        Err(true) => w(conn, "-ERR message deleted\r\n".into()),
                        Err(false) => w(conn, "-ERR no such message\r\n".into()),
                        Ok(i) => {
                            w(conn, format!("+OK {} {}\r\n", i + 1, s.msgs[i].size));
                        }
                    }
                } else {
                    let mut cnt = 0usize;
                    let mut bytes = 0usize;
                    for (i, m) in s.msgs.iter().enumerate() {
                        if !s.delmask[i] {
                            cnt += 1;
                            bytes += m.size as usize;
                        }
                    }
                    w(conn, format!("+OK {} messages ({} octets)\r\n", cnt, bytes));
                    for (i, m) in s.msgs.iter().enumerate() {
                        if !s.delmask[i] {
                            w(conn, format!("{} {}\r\n", i + 1, m.size));
                        }
                    }
                    w(conn, ".\r\n".into());
                }
            }
            "UIDL" => {
                if !arg.is_empty() {
                    match msg_idx(&s, &arg) {
                        Err(true) => w(conn, "-ERR message deleted\r\n".into()),
                        Err(false) => w(conn, "-ERR no such message\r\n".into()),
                        Ok(i) => {
                            w(conn, format!("+OK {} {}\r\n", i + 1, s.msgs[i].base));
                        }
                    }
                } else {
                    w(conn, "+OK unique-id listing follows\r\n".into());
                    for (i, m) in s.msgs.iter().enumerate() {
                        if !s.delmask[i] {
                            w(conn, format!("{} {}\r\n", i + 1, m.base));
                        }
                    }
                    w(conn, ".\r\n".into());
                }
            }
            "RETR" => {
                let i = match msg_idx(&s, &arg) {
                    Err(true) => {
                        w(conn, "-ERR message deleted\r\n".into());
                        continue;
                    }
                    Err(false) => {
                        w(conn, "-ERR no such message\r\n".into());
                        continue;
                    }
                    Ok(i) => i,
                };
                let data = match maildir::msg_read(&s.msgs[i].fname) {
                    Ok(d) => d,
                    Err(_) => {
                        w(conn, "-ERR message unreadable\r\n".into());
                        continue;
                    }
                };
                w(conn, format!("+OK {} octets\r\n", data.len()));
                let _ = conn.write_stuffed(&data);
                let _ = conn.write_str(".\r\n");
                mark_seen(&mut s, i);
            }
            "TOP" => {
                let i = match msg_idx(&s, &arg) {
                    Err(true) => {
                        w(conn, "-ERR message deleted\r\n".into());
                        continue;
                    }
                    Err(false) => {
                        w(conn, "-ERR bad message number or line count\r\n".into());
                        continue;
                    }
                    Ok(i) => i,
                };
                /* L-5: reject trailing garbage ("2abc"), same as C-14 */
                let klines: i64 = if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
                    -1
                } else {
                    rest.parse().unwrap_or(-1)
                };
                if klines < 0 {
                    w(conn, "-ERR bad message number or line count\r\n".into());
                    continue;
                }
                let data = match maildir::msg_read(&s.msgs[i].fname) {
                    Ok(d) => d,
                    Err(_) => {
                        w(conn, "-ERR message unreadable\r\n".into());
                        continue;
                    }
                };
                let body_start = find_blank_line(&data).unwrap_or(data.len());
                let mut out: Vec<u8> = Vec::new();
                out.extend_from_slice(&data[..body_start]); /* headers incl. blank line */
                /* first k body lines */
                let mut k = 0i64;
                let mut p = body_start;
                while p < data.len() && k < klines {
                    let mut e = p;
                    while e < data.len() && data[e] != b'\n' {
                        e += 1;
                    }
                    let e2 = if e < data.len() { e + 1 } else { e };
                    out.extend_from_slice(&data[p..e2]);
                    p = e2;
                    k += 1;
                }
                w(conn, format!("+OK top of message {} follows\r\n", i + 1));
                let _ = conn.write_stuffed(&out);
                let _ = conn.write_str(".\r\n");
            }
            "DELE" => match msg_idx(&s, &arg) {
                Err(true) => w(conn, "-ERR message already deleted\r\n".into()),
                Err(false) => w(conn, "-ERR no such message\r\n".into()),
                Ok(i) => {
                    s.delmask[i] = true;
                    w(conn, format!("+OK message {} deleted\r\n", i + 1));
                }
            },
            "RSET" => {
                for d in s.delmask.iter_mut() {
                    *d = false;
                }
                w(conn, "+OK\r\n".into());
            }
            "NOOP" => {
                w(conn, "+OK\r\n".into());
            }
            "CAPA" => {
                w(
                    conn,
                    "+OK capability list follows\r\nUSER\r\nTOP\r\nUIDL\r\nPIPELINING\r\nIMPLEMENTATION cmail\r\n.\r\n"
                        .into(),
                );
            }
            "QUIT" => {
                let mut removed = 0usize;
                if let Some(md) = &s.maildir {
                    for (i, m) in s.msgs.iter().enumerate() {
                        if s.delmask[i] && maildir::expunge_base(md, &m.base).is_ok() {
                            removed += 1;
                        }
                    }
                }
                log::msg(
                    log::INFO,
                    format!("pop3: {} quit ({} messages removed)", s.user, removed),
                );
                w(
                    conn,
                    format!(
                        "+OK cmail POP3 server signing off ({} messages removed)\r\n",
                        removed
                    ),
                );
                done = true;
            }
            _ => {
                w(conn, "-ERR unknown command\r\n".into());
            }
        }
    }
    conn.close();
    log::msg(log::INFO, format!("pop3: connection from {} closed", peer));
}