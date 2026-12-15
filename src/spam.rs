/* spam.rs - external spam-classification API client (decision model hook,
 * port of spam.c).
 *
 * After DATA completes, an MX-inbound message can be classified by an
 * external decision model. spam_api_protocol selects the wire protocol:
 *
 * "openai" — an OpenAI-compatible chat endpoint:
 *   request : POST <spam_api_url>  {"model": id,
 *              "messages":[{"role":"system","content":<contract>},
 *                          {"role":"user","content":<mail text>}],
 *              "temperature": 0}
 *            Authorization: Bearer <spam_api_key> when a key is set.
 *   response: {"decision": "clean"|"junk"|"spam", "score": 0.0-1.0} —
 *             either flat or inside choices[0].message.content.
 *
 * "jev" — the Jev-compatible System One endpoint: the mail goes as a
 * structured state, the task as two typed questions, the answer is a
 * probability per question. decision = min(P(spam), 1 - P(own notice)).
 *
 * ANY failure — disabled, connection/timeout, HTTP error, unparseable
 * output — is fail-open: None, and the mail is delivered to INBOX.
 */
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::config::Config;
use crate::log;
use crate::spamtext;
use crate::tls::{self, TlsStream};

pub const SPAM_CONTENT_LIMIT: usize = 16384; /* mail text sent to the API */
const SPAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SPAM_RETRY_MAX: u32 = 3; /* retries on HTTP 429 / 503 / 529 */
const SPAM_RETRY_MS: u64 = 250; /* first pause; it doubles every time */
const SPAM_RETRY_CAP_MS: u64 = 2000;
const JEV_T_SPAM: f64 = 0.90;

/* the key sent under the Jev-compatible protocol when spam_api_key is
 * empty: these servers ask for a bearer */
const SPAM_JEV_DEFAULT_KEY: &str = "123456";

const SPAM_SYSTEM_PROMPT: &str = "You are an email security classifier. Decide whether the email is spam. \
Answer ONLY with a JSON object, exactly this shape and nothing else: \
{\"decision\": \"clean\"|\"junk\"|\"spam\", \"score\": 0.0-1.0}. \
\"spam\" = unsolicited bulk/phishing mail (high confidence), \
\"junk\" = suspicious but uncertain, \"clean\" = legitimate mail. \
No explanations, no markdown, no other keys.";

/* the two built-in questions of the Jev-compatible protocol (its prompt) */
const JEV_Q_IS_SPAM: &str = r#"{"type": "noul","instructions": "Is this email unsolicited spam or bulk marketing?"}"#;
const JEV_Q_KIND: &str = r#"{"type": "choice","instructions": "What kind of email is `body`?","criteria": {"conversation": "people writing to each other","own_notice": "an automated notice about the recipient's own account, order, bill or booking","promotion": "an advertisement or newsletter","fraud": "a scam or phishing"}}"#;

fn junk_threshold(cfg: &Config) -> f64 {
    match cfg.spam_filter_level.as_str() {
        "strict" => 0.30,
        "lenient" => 0.70,
        _ => 0.50, /* balanced */
    }
}

/* ------------------------------------------------------------------ */
/* url parsing                                                         */
/* ------------------------------------------------------------------ */

fn parse_url(url: &str) -> Option<(bool, String, u16, String)> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };
    let mut port: u16 = if tls { 443 } else { 80 };
    let (hostpart, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hostpart.is_empty() {
        return None;
    }
    let host = match hostpart.find(':') {
        Some(c) => {
            let p: i64 = hostpart[c + 1..].trim().parse().ok()?;
            if p <= 0 || p > 65535 {
                return None;
            }
            port = p as u16;
            &hostpart[..c]
        }
        None => hostpart,
    };
    Some((tls, host.to_string(), port, path.to_string()))
}

/* ------------------------------------------------------------------ */
/* the request bodies                                                  */
/* ------------------------------------------------------------------ */

fn openai_request(cfg: &Config, msg: &[u8]) -> Option<String> {
    /* the readable text of the mail (decoded headers and body, no
     * attachment bytes), truncated to SPAM_CONTENT_LIMIT */
    let text = spamtext::text_extract(msg, SPAM_CONTENT_LIMIT);
    let model = if cfg.spam_api_model.is_empty() {
        "laya"
    } else {
        cfg.spam_api_model.as_str()
    };
    let req = json!({
        "model": model,
        "messages": [
            { "role": "system", "content": SPAM_SYSTEM_PROMPT },
            { "role": "user", "content": String::from_utf8_lossy(&text) }
        ],
        "temperature": 0
    });
    Some(req.to_string())
}

fn jev_request(cfg: &Config, msg: &[u8]) -> Option<String> {
    let (subject, from, body, atts) = spamtext::fields_extract(msg);
    let mut state = json!({
        "subject": subject,
        "from": from,
        "body": body
    });
    if !atts.is_empty() {
        state["attachments"] = json!(atts);
    }
    let q1: Value = serde_json::from_str(JEV_Q_IS_SPAM).ok()?;
    let q2: Value = serde_json::from_str(JEV_Q_KIND).ok()?;
    let mut req = json!({
        "state": state,
        "questions": { "is_spam": q1, "kind": q2 }
    });
    /* Jev's own API requires a model; laya picks its checkpoint itself
     * when none is named. The built-in default "laya" is not sent. */
    if !cfg.spam_api_model.is_empty() && !cfg.spam_api_model.eq_ignore_ascii_case("laya") {
        req["model"] = json!(cfg.spam_api_model);
    }
    Some(req.to_string())
}

/* ------------------------------------------------------------------ */
/* the decisions                                                       */
/* ------------------------------------------------------------------ */

/* extract decision/score from a JSON object: the flat contract
 * {"decision": ..., "score": ...} */
fn spam_parse_decision(obj: &Value) -> Option<(i32, f64)> {
    let v = obj.get("decision")?.as_str()?;
    let decision = if v.eq_ignore_ascii_case("spam") {
        2
    } else if v.eq_ignore_ascii_case("junk") {
        1
    } else if v.eq_ignore_ascii_case("clean") || v.eq_ignore_ascii_case("ham") {
        0
    } else {
        return None;
    };
    /* score optional: default to the decision's representative value */
    let score = obj
        .get("score")
        .and_then(|s| s.as_f64())
        .unwrap_or(if decision == 2 {
            0.99
        } else if decision == 1 {
            0.60
        } else {
            0.10
        });
    Some((decision, score))
}

fn openai_decision(pbody: Option<&str>, raw: &[u8]) -> Option<(i32, f64)> {
    let root: Value = match pbody.and_then(|p| serde_json::from_str(p).ok()) {
        Some(v) => v,
        None => {
            let peek: String = pbody
                .map(|p| p.chars().take(80).collect())
                .unwrap_or_else(|| {
                    if raw.is_empty() {
                        "(no response)".into()
                    } else {
                        String::from_utf8_lossy(&raw[..raw.len().min(80)]).into_owned()
                    }
                });
            log::msg(
                log::ERROR,
                format!("spam: API response unparseable, failing open (body: {})", peek),
            );
            return None;
        }
    };
    if root.get("error").is_some() {
        log::msg(log::ERROR, "spam: API returned error, failing open");
        return None;
    }
    /* flat contract first, then OpenAI-style content */
    let rc = if root.get("decision").is_some() {
        spam_parse_decision(&root)
    } else {
        let content = root
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c0| c0.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(|c| c.as_str());
        match content.and_then(|c| serde_json::from_str::<Value>(c).ok()) {
            Some(inner) => spam_parse_decision(&inner),
            None => None,
        }
    };
    match rc {
        Some(v) => Some(v),
        None => {
            log::msg(log::ERROR, "spam: API decision unparseable, failing open");
            None
        }
    }
}

fn jev_decision(cfg: &Config, pbody: Option<&str>, raw: &[u8], status: i32) -> Option<(i32, f64)> {
    let root: Option<Value> = pbody.and_then(|p| serde_json::from_str(p).ok());
    if !(200..300).contains(&status) {
        /* these servers name the reason: {"detail": "..."} */
        if let Some(d) = root.as_ref().and_then(|r| r.get("detail")).and_then(|d| d.as_str()) {
            log::msg(
                log::ERROR,
                format!(
                    "spam: API answered HTTP {}, failing open ({})",
                    status,
                    d.chars().take(120).collect::<String>()
                ),
            );
        } else {
            let peek: String = if raw.is_empty() {
                "(no response)".into()
            } else {
                String::from_utf8_lossy(&raw[..raw.len().min(80)]).into_owned()
            };
            log::msg(
                log::ERROR,
                format!("spam: API answered HTTP {}, failing open (body: {})", status, peek),
            );
        }
        /* refused with the default key: the server wants another one */
        if status == 401 && cfg.spam_api_key.is_empty() {
            log::msg(
                log::ERROR,
                format!(
                    "spam: no API key is set, so the default one was sent: \
                     set the server's key, or serve the model with \"{}\"",
                    SPAM_JEV_DEFAULT_KEY
                ),
            );
        }
        return None;
    }
    let root = match root {
        Some(v) => v,
        None => {
            let peek: String = if raw.is_empty() {
                "(no response)".into()
            } else {
                String::from_utf8_lossy(&raw[..raw.len().min(80)]).into_owned()
            };
            log::msg(
                log::ERROR,
                format!("spam: API response unparseable, failing open (body: {})", peek),
            );
            return None;
        }
    };
    let s = match root
        .get("answers")
        .and_then(|a| a.get("is_spam"))
        .and_then(|a| a.get("noul"))
        .and_then(|n| n.as_f64())
    {
        Some(v) => v,
        None => {
            log::msg(log::ERROR, "spam: API decision unparseable, failing open");
            return None;
        }
    };
    let mut s = s;
    /* a notice about the recipient's own account is not spam, whatever
     * the first question makes of its bulk-mail look */
    if let Some(own) = root
        .get("answers")
        .and_then(|a| a.get("kind"))
        .and_then(|k| k.get("probabilities"))
        .and_then(|p| p.get("own_notice"))
        .and_then(|o| o.as_f64())
    {
        if 1.0 - own < s {
            s = 1.0 - own;
        }
    }
    /* laya reports here when the state was longer than its context */
    if root
        .get("usage")
        .and_then(|u| u.get("truncated"))
        .and_then(|t| t.as_bool())
        == Some(true)
    {
        let dropped = root
            .get("usage")
            .and_then(|u| u.get("state_tokens_dropped"))
            .and_then(|d| d.as_i64())
            .unwrap_or(-1);
        log::msg(
            log::INFO,
            format!("spam: API cut the state, {} tokens dropped", dropped),
        );
    }
    if !(s >= 0.0 && s <= 1.0) {
        /* NaN, or out of range */
        log::msg(log::ERROR, "spam: API decision unparseable, failing open");
        return None;
    }
    let decision = if s >= JEV_T_SPAM {
        2
    } else if s >= junk_threshold(cfg) {
        1
    } else {
        0
    };
    Some((decision, s))
}

/* ------------------------------------------------------------------ */
/* transport: one POST, the whole answer read back                     */
/* ------------------------------------------------------------------ */

/* seconds since t0 */
fn since_s(t0: &Instant) -> f64 {
    t0.elapsed().as_secs_f64()
}

/* POST `body` and read the whole answer — headers included. *status gets
 * the HTTP status code, 0 when there is no status line. `left` (seconds)
 * bounds each socket operation. Returns the raw response, or None after
 * logging the cause. */
fn spam_http_post(
    cfg: &Config,
    body: &str,
    left: f64,
    t0: &Instant,
) -> Option<(Vec<u8>, i32)> {
    let (url_tls, host, port, path) = parse_url(&cfg.spam_api_url)?;

    /* the connect phase keeps its own short limit */
    let addrs = {
        let hostport = format!("{}:{}", host, port);
        match hostport.to_socket_addrs() {
            Ok(it) => it.collect::<Vec<_>>(),
            Err(_) => {
                log::msg(
                    log::ERROR,
                    format!("spam: API {} unreachable, failing open", cfg.spam_api_url),
                );
                return None;
            }
        }
    };
    let mut plain: Option<TcpStream> = None;
    for ai in addrs {
        match TcpStream::connect_timeout(&ai, SPAM_CONNECT_TIMEOUT) {
            Ok(s) => {
                plain = Some(s);
                break;
            }
            Err(_) => continue,
        }
    }
    let stream = match plain {
        Some(s) => s,
        None => {
            log::msg(
                log::ERROR,
                format!("spam: API {} unreachable, failing open", cfg.spam_api_url),
            );
            return None;
        }
    };
    let to = Duration::from_secs_f64(left.max(0.001));
    let _ = stream.set_read_timeout(Some(to));
    let _ = stream.set_write_timeout(Some(to));

    /* TLS or plain */
    let mut tls: Option<TlsStream> = None;
    let mut stream2 = if url_tls {
        match TlsStream::connect(stream, tls::client_webpki(), &host) {
            Ok(t) => {
                t.set_timeouts(to);
                tls = Some(t);
                None
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                {
                    log::msg(
                        log::ERROR,
                        format!(
                            "spam: API TLS handshake timed out after {:.1}s (limit {}s), failing open",
                            since_s(t0),
                            cfg.spam_api_timeout
                        ),
                    );
                } else {
                    log::msg(log::ERROR, "spam: TLS to API failed, failing open");
                }
                return None;
            }
        }
    } else {
        Some(stream)
    };

    /* send request */
    let key = if cfg.spam_api_key.is_empty() && cfg.spam_api_protocol == "jev" {
        SPAM_JEV_DEFAULT_KEY
    } else {
        cfg.spam_api_key.as_str()
    };
    let mut req: Vec<u8> = Vec::new();
    req.extend_from_slice(
        format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n",
            path,
            host,
            body.len()
        )
        .as_bytes(),
    );
    if !key.is_empty() {
        req.extend_from_slice(
            format!("Authorization: Bearer {}\r\n", key.chars().take(300).collect::<String>())
                .as_bytes(),
        );
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body.as_bytes());

    let wres = if let Some(t) = tls.as_mut() {
        t.write_all_bytes(&req)
    } else {
        stream2.as_mut().unwrap().write_all(&req)
    };
    if let Err(e) = wres {
        if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut {
            log::msg(
                log::ERROR,
                format!(
                    "spam: API write timed out after {:.1}s (limit {}s), failing open",
                    since_s(t0),
                    cfg.spam_api_timeout
                ),
            );
        } else {
            log::msg(log::ERROR, "spam: API write failed, failing open");
        }
        return None;
    }

    /* read the whole response (Connection: close ⇒ EOF terminates) */
    let mut r: Vec<u8> = Vec::new();
    let mut timed_out = false;
    let mut tmp = [0u8; 8192];
    loop {
        let n = if let Some(t) = tls.as_mut() {
            match t.read(&mut tmp) {
                Ok(n) => n,
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    timed_out = true;
                    0
                }
                Err(_) => 0,
            }
        } else {
            match stream2.as_mut().unwrap().read(&mut tmp) {
                Ok(n) => n,
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    timed_out = true;
                    0
                }
                Err(_) => 0,
            }
        };
        if n == 0 {
            break;
        }
        r.extend_from_slice(&tmp[..n]);
        if r.len() > 1024 * 1024 {
            break; /* absurd: stop reading */
        }
    }
    if let Some(t) = tls.as_mut() {
        t.shutdown_quiet();
    }

    if timed_out {
        log::msg(
            log::ERROR,
            format!(
                "spam: API response timed out after {:.1}s (limit {}s, {} bytes received), failing open",
                since_s(t0),
                cfg.spam_api_timeout,
                r.len()
            ),
        );
        return None;
    }
    /* the status line: "HTTP/1.1 200 OK" */
    let status = if r.starts_with(b"HTTP/") && r.len() > 9 {
        let digits: String = r[9..]
            .iter()
            .take_while(|&&c| c.is_ascii_digit())
            .map(|&c| c as char)
            .collect();
        digits.parse().unwrap_or(0)
    } else {
        0
    };
    Some((r, status))
}

/* the seconds a Retry-After header names, 0 when there is none */
fn retry_after_s(resp: &[u8]) -> i64 {
    let end = match resp.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(e) => e,
        None => resp.len(),
    };
    let lc = resp[..end].to_ascii_lowercase();
    match lc.windows(13).position(|w| w == b"\nretry-after:") {
        Some(p) => {
            let rest = &lc[p + 13..];
            /* "Retry-After: 1" — skip the space(s) the value starts with */
            let digits: String = rest
                .iter()
                .skip_while(|&&c| c == b' ' || c == b'\t')
                .take_while(|&&c| c.is_ascii_digit())
                .map(|&c| c as char)
                .collect();
            digits.parse().unwrap_or(0)
        }
        None => 0,
    }
}

/* Cloud APIs answer with Transfer-Encoding: chunked even when the request
 * says Connection: close; the raw body then carries hex chunk-size lines
 * that break JSON parsing. Rebuild the clean body when the headers
 * announce chunked encoding; any structural surprise keeps the original. */
fn http_dechunk(resp: &mut Vec<u8>) {
    if resp.len() < 4 {
        return;
    }
    let hdr_end = match resp.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(e) => e,
        None => return,
    };
    let hlen = hdr_end;
    let lc = resp[..hlen].to_ascii_lowercase();
    let te = match lc.windows(18).position(|w| w == b"transfer-encoding:") {
        Some(p) => p,
        None => return,
    };
    let chunked = lc[te..].windows(7).any(|w| w == *b"chunked");
    if !chunked {
        return;
    }

    let mut out: Vec<u8> = Vec::new();
    let mut r = hdr_end + 4;
    let end = resp.len();
    loop {
        /* chunk size in hex */
        let mut sz: usize = 0;
        let mut ndig = 0;
        while r < end && (resp[r] as char).is_ascii_hexdigit() {
            let v = if resp[r] > b'9' {
                (resp[r] | 32) - b'a' + 10
            } else {
                resp[r] - b'0'
            };
            sz = sz * 16 + v as usize;
            ndig += 1;
            r += 1;
        }
        if ndig == 0 {
            return; /* not chunk-shaped: keep the original */
        }
        while r < end && resp[r] != b'\n' {
            r += 1; /* skip chunk extensions */
        }
        if r >= end {
            return;
        }
        r += 1;
        if sz == 0 {
            break; /* last-chunk terminator */
        }
        if end - r < sz {
            return; /* truncated stream */
        }
        out.extend_from_slice(&resp[r..r + sz]);
        r += sz;
        while r < end && (resp[r] == b'\r' || resp[r] == b'\n') {
            r += 1;
        }
    }
    /* rebuild as <headers>\r\n\r\n<body> */
    let htot = hdr_end + 4;
    let mut nb: Vec<u8> = Vec::with_capacity(htot + out.len());
    nb.extend_from_slice(&resp[..htot]);
    nb.extend_from_slice(&out);
    *resp = nb;
}

/* The servers of the Jev-compatible protocol refuse what they cannot take
 * right now: 429 is a rate limit, 529 an overload, and laya answers 503.
 * The pauses stay inside spam_api_timeout, like the rest. Returns the
 * last response (its status may still be a refusal once the retries are
 * spent), or None as spam_http_post does. */
fn spam_http_post_retry(
    cfg: &Config,
    body: &str,
    t0: &Instant,
) -> Option<(Vec<u8>, i32)> {
    let mut pause = SPAM_RETRY_MS;
    let mut attempt = 0u32;
    loop {
        /* what is left of the timeout bounds this attempt */
        let mut left = cfg.spam_api_timeout as f64 - since_s(t0);
        if left < 0.05 {
            left = 0.05;
        }
        let (resp, status) = spam_http_post(cfg, body, left, t0)?;
        if status != 429 && status != 503 && status != 529 {
            return Some((resp, status));
        }
        let mut wait = retry_after_s(&resp) * 1000;
        if wait <= 0 {
            wait = pause as i64;
        }
        if wait > SPAM_RETRY_CAP_MS as i64 {
            wait = SPAM_RETRY_CAP_MS as i64;
        }
        if attempt >= SPAM_RETRY_MAX
            || since_s(t0) + wait as f64 / 1000.0 >= cfg.spam_api_timeout as f64
        {
            return Some((resp, status)); /* the caller fails open on it */
        }
        log::msg(
            log::INFO,
            format!(
                "spam: API busy (HTTP {}), retry {} of {} in {:.1}s",
                status,
                attempt + 1,
                SPAM_RETRY_MAX,
                wait as f64 / 1000.0
            ),
        );
        std::thread::sleep(Duration::from_millis(wait as u64));
        pause *= 2;
        attempt += 1;
    }
}

/* ------------------------------------------------------------------ */
/* classify                                                            */
/* ------------------------------------------------------------------ */

/* classify one received message via the configured API.
 * Some((decision, score)): 0 clean, 1 junk, 2 spam.
 * None when disabled/failed (caller delivers to INBOX — fail open). */
pub fn classify(cfg: &Config, msg: &[u8]) -> Option<(i32, f64)> {
    log::msg(
        log::DEBUG,
        format!(
            "spam: classify check (filter={} url={})",
            cfg.spam_filter, cfg.spam_api_url
        ),
    );
    if cfg.spam_filter == 0 || cfg.spam_api_url.is_empty() {
        return None; /* disabled: no check */
    }

    let t0 = Instant::now();
    let jev = cfg.spam_api_protocol == "jev";
    let body = if jev {
        jev_request(cfg, msg)?
    } else {
        openai_request(cfg, msg)?
    };

    let (mut resp, status) = if jev {
        spam_http_post_retry(cfg, &body, &t0)?
    } else {
        let left = cfg.spam_api_timeout as f64;
        spam_http_post(cfg, &body, left, &t0)?
    };

    http_dechunk(&mut resp);

    /* locate the body */
    let pbody = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| String::from_utf8_lossy(&resp[p + 4..]).into_owned());

    let rc = if jev {
        jev_decision(cfg, pbody.as_deref(), &resp, status)
    } else {
        openai_decision(pbody.as_deref(), &resp)
    };
    let (decision, score) = rc?;
    let proto = if cfg.spam_api_url.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    log::msg(
        log::INFO,
        format!(
            "spam: API decision {} (score {:.2}) via {} in {:.2}s",
            decision,
            score,
            proto,
            since_s(&t0)
        ),
    );
    Some((decision, score))
}