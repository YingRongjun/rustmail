/* smtp.rs - RFC 5321 (simplified) SMTP server, local delivery into Maildir
 * (port of smtp.c).
 *
 * Supports: HELO/EHLO, MAIL, RCPT, DATA, AUTH, RSET, NOOP, QUIT, VRFY,
 * HELP, STARTTLS. Delivery policy: RCPT for local users is always accepted
 * (MX role); RCPT for non-local domains only on authenticated sessions,
 * queued for direct-to-MX outbound delivery (outbound.rs) — never an open
 * relay.
 */
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;

use crate::auth;
use crate::config::Config;
use crate::greylist;
use crate::log;
use crate::maildir;
use crate::outbound;
use crate::proto::{LineRes, ProtoConn};
use crate::spam;
use crate::util::{self, base64_decode};

const SMTP_MAX_RCPT: usize = 32;
const LINE_CAP: usize = 8192;
const DATA_LINE_CAP: usize = 65536;

pub const TIMEOUT: Duration = Duration::from_secs(300);

fn starts_with_ci(line: &[u8], pre: &[u8]) -> bool {
    line.len() >= pre.len() && line[..pre.len()].eq_ignore_ascii_case(pre)
}

/* the byte at `at` is a command delimiter (CR, LF or end of line) */
fn delim(line: &[u8], at: usize) -> bool {
    at >= line.len() || line[at] == b'\r' || line[at] == b'\n'
}

/* the byte at `at` is a space or tab */
fn ws(line: &[u8], at: usize) -> bool {
    at < line.len() && (line[at] == b' ' || line[at] == b'\t')
}

/* first whitespace-delimited token starting at `at` (the EHLO/HELO arg) */
fn first_token(line: &[u8], at: usize) -> String {
    let mut i = at;
    while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
        i += 1;
    }
    let start = i;
    while i < line.len() && line[i] != b' ' && line[i] != b'\t' && line[i] != b'\r' && line[i] != b'\n'
    {
        i += 1;
    }
    String::from_utf8_lossy(&line[start..i]).into_owned()
}

/* extract address after "FROM:" / "TO:"; accepts <a@b> or bare token */
fn extract_addr(rest: &[u8]) -> String {
    let mut i = 0;
    while i < rest.len() && (rest[i] == b' ' || rest[i] == b'\t') {
        i += 1;
    }
    let mut a = i;
    let mut b;
    if i < rest.len() && rest[i] == b'<' {
        a = i + 1;
        b = match rest[a..].iter().position(|&c| c == b'>') {
            Some(p) => a + p,
            None => rest.len(),
        };
    } else {
        b = a;
        while b < rest.len() && rest[b] != b' ' && rest[b] != b'\t' {
            b += 1;
        }
    }
    /* strip source route "@a,@b:" — the part after the last ':' wins */
    let mut colon: Option<usize> = None;
    let mut p = a;
    while p < b {
        if rest[p] == b':' {
            colon = Some(p);
        } else if rest[p] == b'@' && colon.is_none() {
            break;
        }
        p += 1;
    }
    if let Some(c) = colon {
        if c > a && c < b {
            a = c + 1;
        }
    }
    /* sanitize: keep printable non-space characters only (C-5 header
     * injection), so CR/LF from a crafted MAIL FROM never reaches the
     * stored Return-Path/Received headers */
    let mut out = String::new();
    for &c in &rest[a..b] {
        if c == b'\r' || c == b'\n' || c == b' ' || c == b'\t' || c == b'<' || c == b'>' {
            continue;
        }
        if c < 0x20 || c > 0x7E {
            continue; /* isprint in the C locale */
        }
        out.push(c as char);
    }
    out.trim().to_string()
}

/* ------------------------------------------------------------------ */
/* AUTH                                                                */
/* ------------------------------------------------------------------ */

fn auth_line(conn: &mut ProtoConn) -> Option<Vec<u8>> {
    match conn.read_line(1200) {
        LineRes::Line(v) => Some(v),
        LineRes::Eof => None,
    }
}

fn do_auth(conn: &mut ProtoConn, cfg: &Config, peer: &str, line: &[u8], authed: &mut bool) {
    if !conn.tls_active() {
        let _ = conn.write_str("538 5.7.11 Encryption required for AUTH\r\n");
        return;
    }

    /* mechanism token after "AUTH" */
    let mut i = 4;
    while i < line.len() && line[i] == b' ' {
        i += 1;
    }
    let start = i;
    while i < line.len() && line[i] != b' ' {
        i += 1;
    }
    let mech = String::from_utf8_lossy(&line[start..i]).to_ascii_uppercase();
    let rest = &line[i..];

    let (user, pass): (String, String) = if mech == "PLAIN" {
        /* [authzid] NUL authcid NUL passwd, base64 — optionally inline */
        let mut ir = rest;
        while ir.first() == Some(&b' ') {
            ir = &ir[1..];
        }
        let b64: Vec<u8> = if ir.is_empty() {
            if conn.write_str("334 \r\n").is_err() {
                return;
            }
            match auth_line(conn) {
                Some(v) => v,
                None => return,
            }
        } else {
            ir.to_vec()
        };
        let dec = base64_decode(&b64);
        if dec.is_empty() {
            let _ = conn.write_str("535 5.7.8 Bad base64 in AUTH PLAIN\r\n");
            return;
        }
        /* split on the two NULs within the decoded length */
        let parts: Vec<&[u8]> = dec.splitn(3, |&c| c == 0).collect();
        if parts.len() < 3 {
            let _ = conn.write_str("535 5.7.8 Malformed AUTH PLAIN\r\n");
            return;
        }
        (
            String::from_utf8_lossy(parts[1]).into_owned(),
            String::from_utf8_lossy(parts[2]).into_owned(),
        )
    } else if mech == "LOGIN" {
        if conn.write_str("334 VXNlcm5hbWU6\r\n").is_err() {
            return; /* base64("Username:") */
        }
        let b64 = match auth_line(conn) {
            Some(v) => v,
            None => return,
        };
        let dec = base64_decode(&b64);
        if dec.is_empty() {
            let _ = conn.write_str("535 5.7.8 Bad base64 in username\r\n");
            return;
        }
        let user = String::from_utf8_lossy(&dec).into_owned();
        if conn.write_str("334 UGFzc3dvcmQ6\r\n").is_err() {
            return; /* base64("Password:") */
        }
        let b64 = match auth_line(conn) {
            Some(v) => v,
            None => return,
        };
        let dec = base64_decode(&b64);
        if dec.is_empty() {
            let _ = conn.write_str("535 5.7.8 Bad base64 in password\r\n");
            return;
        }
        let pass = String::from_utf8_lossy(&dec).into_owned();
        (user, pass)
    } else {
        let _ = conn.write_str("504 5.5.4 Only LOGIN and PLAIN are supported\r\n");
        return;
    };

    /* same throttling as IMAP/POP3: recent failures refuse without even
     * looking at the password */
    if let Some(wait) = crate::authfail::blocked(cfg, peer) {
        log::msg(
            log::INFO,
            format!("smtp: AUTH for {} from {} blocked ({}s left)", user, peer, wait),
        );
        let _ = conn.write_str(&format!(
            "421 4.7.1 Too many failed login attempts; try again in {} seconds\r\n",
            wait
        ));
        return;
    }
    if auth::check(cfg, &user, &pass) {
        *authed = true;
        log::msg(
            log::INFO,
            format!("smtp: {} authenticated from {}", user, peer),
        );
        let _ = conn.write_str("235 2.7.0 Authentication successful\r\n");
    } else {
        crate::authfail::record(cfg, peer);
        log::msg(
            log::INFO,
            format!("smtp: auth failure for {} from {}", user, peer),
        );
        let _ = conn.write_str("535 5.7.8 Authentication credentials invalid\r\n");
    }
}

/* ------------------------------------------------------------------ */
/* the server                                                          */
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
            "smtp: connection from {}{}",
            peer,
            if implicit_tls { " (implicit TLS)" } else { "" }
        ),
    );

    if implicit_tls && !conn.implicit_handshake(tls, "smtp", &peer) {
        return; /* handshake failed: nothing sensible to say in clear */
    }

    let mut helo = String::from("unknown");
    let mut mailfrom = String::new();
    let mut rcpts: Vec<String> = Vec::new();
    let mut rcpts_ext: Vec<String> = Vec::new();
    let mut authed = false;
    let mut had_mail = false; /* <> (bounce) still counts as MAIL */

    let w = |conn: &mut ProtoConn, s: String| {
        if conn.write_str(&s).is_err() {
            /* the protocol loops treat a write error as a closed connection */
        }
    };

    w(conn, format!("220 {} ESMTP cmail ready\r\n", cfg.hostname));

    loop {
        let line = match conn.read_line(LINE_CAP) {
            LineRes::Line(v) => v,
            LineRes::Eof => break,
        };
        if line.is_empty() {
            w(conn, "500 Empty command\r\n".into());
            continue;
        }

        if starts_with_ci(&line, b"EHLO") && ws(&line, 4) {
            let arg = first_token(&line, 4);
            if !arg.is_empty() {
                helo = arg;
            }
            w(conn, format!("250-{} Hello {} [{}]\r\n", cfg.hostname, helo, peer));
            w(conn, "250-PIPELINING\r\n".into());
            w(conn, format!("250-SIZE {}\r\n", cfg.max_mail_size));
            w(conn, "250-8BITMIME\r\n".into());
            if conn.tls_active() {
                w(conn, "250-AUTH LOGIN PLAIN\r\n".into());
            }
            if tls.is_some() && !conn.tls_active() {
                w(conn, "250-STARTTLS\r\n".into());
            }
            w(conn, "250 HELP\r\n".into());
        } else if starts_with_ci(&line, b"HELO") && ws(&line, 4) {
            let arg = first_token(&line, 4);
            if !arg.is_empty() {
                helo = arg;
            }
            w(conn, format!("250 {} Hello {} [{}]\r\n", cfg.hostname, helo, peer));
        } else if starts_with_ci(&line, b"MAIL")
            && starts_with_ci(&line[4.min(line.len())..], b" FROM:")
        {
            mailfrom = extract_addr(&line[10.min(line.len())..]);
            rcpts.clear();
            rcpts_ext.clear();
            had_mail = true;
            log::msg(log::DEBUG, format!("smtp: MAIL FROM:<{}>", mailfrom));
            w(conn, "250 2.1.0 OK\r\n".into());
        } else if starts_with_ci(&line, b"RCPT")
            && starts_with_ci(&line[4.min(line.len())..], b" TO:")
        {
            let addr = extract_addr(&line[8.min(line.len())..]);
            if !had_mail {
                w(conn, "503 5.5.1 Error: need MAIL command\r\n".into());
                continue;
            }
            /* local part = up to '@' (or whole), lowercased */
            let (local, domain) = match addr.find('@') {
                Some(at) => (addr[..at].to_ascii_lowercase(), &addr[at + 1..]),
                None => (addr.to_ascii_lowercase(), ""),
            };
            if rcpts.len() + rcpts_ext.len() >= SMTP_MAX_RCPT {
                w(conn, "452 4.5.3 Too many recipients\r\n".into());
                continue;
            }
            let is_local = domain.is_empty()
                || util::str_ieq(domain, &cfg.domain)
                || util::str_ieq(domain, &cfg.hostname);
            if is_local {
                /* local recipient (MX role, no authentication required) */
                if auth::exists(cfg, &local) {
                    /* per-user mailbox quota: reject the recipient up front */
                    if cfg.mailbox_quota > 0 {
                        if let Some(qmd) = maildir::folder_path(cfg, &local, "") {
                            if maildir::quota_exceeded(cfg, &qmd, 0) {
                                log::msg(
                                    log::INFO,
                                    format!("smtp: RCPT {} rejected (mailbox over quota)", local),
                                );
                                w(conn, "452 4.2.2 Mailbox full (quota exceeded)\r\n".into());
                                continue;
                            }
                        }
                    }
                    /* greylisting (strict tuple) on unauthenticated MX sessions */
                    if !authed && cfg.greylist != 0 && !greylist::check(cfg, &peer, &mailfrom, &local)
                    {
                        log::msg(
                            log::INFO,
                            format!("smtp: greylisted {} from {} (rcpt {})", mailfrom, peer, local),
                        );
                        w(
                            conn,
                            "450 4.7.1 Greylisted, please try again later\r\n".into(),
                        );
                        continue;
                    }
                    rcpts.push(local.clone());
                    log::msg(log::DEBUG, format!("smtp: RCPT TO:<{}> ok", local));
                    w(conn, "250 2.1.5 OK\r\n".into());
                } else {
                    log::msg(
                        log::INFO,
                        format!("smtp: RCPT TO:<{}> rejected (no such user)", local),
                    );
                    w(conn, "550 5.1.1 No such user here\r\n".into());
                }
            } else if authed {
                /* authenticated submission: queue for direct-to-MX delivery */
                rcpts_ext.push(addr.chars().take(500).collect());
                log::msg(
                    log::INFO,
                    format!("smtp: RCPT TO:<{}> accepted (outbound)", addr),
                );
                w(conn, "250 2.1.5 OK\r\n".into());
            } else {
                log::msg(
                    log::INFO,
                    format!("smtp: RCPT TO:<{}> rejected (relay denied, not authenticated)", addr),
                );
                w(
                    conn,
                    "550 5.7.1 Relay denied: authentication required for external recipients\r\n"
                        .into(),
                );
            }
        } else if starts_with_ci(&line, b"DATA") && delim(&line, 4) {
            if !had_mail || (rcpts.is_empty() && rcpts_ext.is_empty()) {
                w(conn, "503 5.5.1 Error: need MAIL and RCPT first\r\n".into());
                continue;
            }
            w(conn, "354 End data with <CR><LF>.<CR><LF>\r\n".into());

            let mut msg: Vec<u8> = Vec::new();
            let mut failed = 0u8; /* 1 = too big, 2 = connection lost */
            for _ in 0..usize::MAX {
                let ln = match conn.read_line(DATA_LINE_CAP) {
                    LineRes::Line(v) => v,
                    LineRes::Eof => {
                        failed = 2;
                        break;
                    }
                };
                if ln == b"." {
                    break;
                }
                let d = if ln.first() == Some(&b'.') {
                    &ln[1..]
                } else {
                    &ln[..]
                };
                /* C-1: once over the size limit, keep consuming the DATA
                 * stream but buffer nothing */
                if failed == 0 {
                    msg.extend_from_slice(d);
                    msg.extend_from_slice(b"\r\n");
                    if msg.len() > cfg.max_mail_size as usize {
                        failed = 1;
                    }
                }
            }
            if failed == 2 {
                break;
            }
            if failed == 1 {
                w(conn, "552 5.3.4 Message size exceeds fixed maximum\r\n".into());
                rcpts.clear();
                rcpts_ext.clear();
                had_mail = false;
                continue;
            }

            let date = util::rfc5322_date(util::now());
            let qid = format!("{}.{}", util::now(), std::process::id());

            /* external spam classifier — MX-inbound mail only, once per
             * message, fail-open to INBOX */
            let mut spam_dec = -1i32;
            let mut spam_score = 0.0f64;
            if !authed && cfg.spam_filter != 0 && !cfg.spam_api_url.is_empty() && !rcpts.is_empty()
            {
                log::msg(
                    log::DEBUG,
                    format!(
                        "smtp: spam hook entry (authed={} filter={} url='{}' nrcpt={} next={})",
                        authed,
                        cfg.spam_filter,
                        cfg.spam_api_url.chars().take(80).collect::<String>(),
                        rcpts.len(),
                        rcpts_ext.len()
                    ),
                );
                if let Some((dec, score)) = spam::classify(cfg, &msg) {
                    spam_dec = dec;
                    spam_score = score;
                    log::msg(
                        log::INFO,
                        format!("smtp: spam filter decision {} (score {:.2})", dec, score),
                    );
                }
            }
            let spam_flag = if spam_dec == 2 { "YES" } else { "NO" };

            /* junk and spam go to the Junk mailbox — or stay in the INBOX
             * for clients that cannot look into it (POP3) */
            let junk_in_inbox = cfg.spam_junk_delivery == "inbox";

            let mut ok = true;
            let mut quota_fail = false;
            for rcpt in &rcpts {
                let single = rcpts.len() == 1;
                let mut fin: Vec<u8> = Vec::new();
                fin.extend_from_slice(
                    format!(
                        "Received: from {} ([{}])\r\n\tby {} (cmail) with ESMTP id {}\r\n",
                        helo.chars().take(200).collect::<String>(),
                        peer.chars().take(60).collect::<String>(),
                        cfg.hostname.chars().take(250).collect::<String>(),
                        qid.chars().take(60).collect::<String>(),
                    )
                    .as_bytes(),
                );
                if single {
                    fin.extend_from_slice(format!("\tfor <{}>\r\n", rcpt).as_bytes());
                }
                fin.extend_from_slice(format!("\t{}\r\n", date).as_bytes());
                fin.extend_from_slice(format!("Return-Path: <{}>\r\n", mailfrom).as_bytes());
                if spam_dec >= 0 {
                    fin.extend_from_slice(
                        format!("X-Spam-Flag: {}\r\nX-Spam-Score: {:.2}\r\n", spam_flag, spam_score)
                            .as_bytes(),
                    );
                }
                fin.extend_from_slice(
                    format!("Delivered-To: {}@{}\r\n", rcpt, cfg.domain).as_bytes(),
                );
                fin.extend_from_slice(&msg);

                let folder = if (spam_dec == 1 || spam_dec == 2) && !junk_in_inbox {
                    maildir::SPAM_FOLDER
                } else {
                    ""
                };
                if let Some(md) = maildir::folder_path(cfg, rcpt, folder) {
                    match maildir::deliver(&md, &fin, 0, 0, &cfg.hostname, cfg.mailbox_quota) {
                        Ok(_) => {
                            log::msg(
                                log::INFO,
                                format!(
                                    "smtp: delivered id={} to {}{} ({} bytes)",
                                    qid,
                                    rcpt,
                                    if spam_dec == 1 || spam_dec == 2 {
                                        if junk_in_inbox {
                                            " [junk, kept in INBOX]"
                                        } else {
                                            " [junk]"
                                        }
                                    } else {
                                        ""
                                    },
                                    msg.len()
                                ),
                            );
                        }
                        Err(maildir::DeliverErr::Quota) => {
                            /* clear ok as well: the 250 branch tests
                             * ok && !qfail, so quota must fall through
                             * to the 452 reply */
                            quota_fail = true;
                            ok = false;
                        }
                        Err(maildir::DeliverErr::Io) => ok = false,
                    }
                } else {
                    ok = false;
                }
            }
            /* external recipients: enqueue for direct-to-MX delivery */
            let mut qfail = false;
            for (i, ext) in rcpts_ext.iter().enumerate() {
                let mut fin: Vec<u8> = Vec::new();
                fin.extend_from_slice(
                    format!(
                        "Received: from {} ([{}])\r\n\tby {} (cmail) with ESMTP id {};\r\n\t{}\r\nReturn-Path: <{}>\r\n",
                        helo.chars().take(200).collect::<String>(),
                        peer.chars().take(60).collect::<String>(),
                        cfg.hostname.chars().take(250).collect::<String>(),
                        qid.chars().take(60).collect::<String>(),
                        date,
                        mailfrom,
                    )
                    .as_bytes(),
                );
                fin.extend_from_slice(&msg);
                let oqid = format!("{}.{}", qid, i);
                if outbound::enqueue(cfg, &mailfrom, ext, &fin, &oqid).is_some() {
                    log::msg(
                        log::INFO,
                        format!(
                            "smtp: queued outbound id={} to {} ({} bytes)",
                            oqid,
                            ext,
                            msg.len()
                        ),
                    );
                } else {
                    log::msg(
                        log::ERROR,
                        format!("smtp: outbound enqueue failed for {}", ext),
                    );
                    qfail = true;
                }
            }
            if ok && !qfail {
                w(conn, format!("250 2.0.0 OK: queued as {}\r\n", qid));
            } else if quota_fail {
                w(conn, "452 4.2.2 Mailbox full (quota exceeded)\r\n".into());
            } else {
                w(conn, "451 4.3.0 Temporary local delivery failure\r\n".into());
            }
            rcpts.clear();
            rcpts_ext.clear();
            had_mail = false;
        } else if starts_with_ci(&line, b"STARTTLS") && delim(&line, 8) {
            if conn.tls_active() {
                w(conn, "503 5.5.1 TLS already active\r\n".into());
            } else if tls.is_none() {
                w(conn, "454 4.7.0 TLS not available\r\n".into());
            } else {
                w(conn, "220 2.0.0 Ready to start TLS\r\n".into());
                if let Err(e) = conn.upgrade(tls.clone().unwrap()) {
                    /* handshake broken: close */
                    log::msg(
                        log::ERROR,
                        format!("tls: STARTTLS failed: {}", e),
                    );
                    break;
                }
                log::msg(
                    log::INFO,
                    format!("smtp: STARTTLS established from {}", peer),
                );
                rcpts.clear();
                rcpts_ext.clear();
                had_mail = false;
                helo.clear(); /* RFC 3207: forget client knowledge */
            }
        } else if starts_with_ci(&line, b"RSET") && delim(&line, 4) {
            rcpts.clear();
            rcpts_ext.clear();
            had_mail = false;
            w(conn, "250 2.0.0 OK\r\n".into());
        } else if starts_with_ci(&line, b"NOOP") {
            w(conn, "250 2.0.0 OK\r\n".into());
        } else if starts_with_ci(&line, b"QUIT") {
            w(
                conn,
                format!("221 2.0.0 {} closing connection\r\n", cfg.hostname),
            );
            break;
        } else if starts_with_ci(&line, b"VRFY") {
            w(
                conn,
                "252 2.1.5 Cannot VRFY user, but will accept message and attempt delivery\r\n"
                    .into(),
            );
        } else if starts_with_ci(&line, b"HELP") {
            w(
                conn,
                "214 2.0.0 Commands: HELO EHLO MAIL RCPT DATA RSET NOOP QUIT VRFY\r\n".into(),
            );
        } else if starts_with_ci(&line, b"AUTH") {
            do_auth(conn, cfg, &peer, &line, &mut authed);
        } else {
            w(conn, "500 5.5.2 Error: command not recognized\r\n".into());
        }
    }
    conn.close();
    log::msg(log::INFO, format!("smtp: connection from {} closed", peer));
}