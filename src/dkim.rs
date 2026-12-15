/* dkim.rs - DKIM signing (RFC 6376) for outbound mail and key generation
 * (port of dkim.c).
 *
 * Algorithm: rsa-sha256, canonicalization relaxed/relaxed. The private key
 * lives at cfg.dkim_key (PEM); the public half is published by the
 * operator as a TXT record at "<selector>._domainkey.<domain>" (printed by
 * `rustmailctl dkim`). Signing is skipped silently when the key file is
 * absent, so outbound delivery works with or without DKIM configured.
 */
use std::fs;

use rand::rngs::OsRng;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::sha2::Sha256;
use rsa::signature::Signer;
use rsa::{RsaPrivateKey, RsaPublicKey};

use crate::config::Config;
use crate::util::{self, base64_encode, sha256};

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

/* relaxed header canonicalization into out: lowercase name, single SP
 * after ':', unfolding, WSP runs compressed, trailing WSP removed */
fn canon_header(line: &[u8], out: &mut Vec<u8>) {
    let colon = line.iter().position(|&c| c == b':');
    let name_len = colon.unwrap_or(line.len());
    for &c in &line[..name_len] {
        out.push(c.to_ascii_lowercase());
    }
    out.push(b':');
    let v = &line[colon.map(|c| c + 1).unwrap_or(0)..];
    let mut started = false;
    let mut pending = false;
    for &c in v {
        if c == b'\r' || c == b'\n' {
            continue; /* unfold */
        }
        if c == b' ' || c == b'\t' {
            pending = true;
            continue;
        }
        if pending && started {
            out.push(b' ');
        }
        pending = false;
        started = true;
        out.push(c);
    }
}

/* relaxed body canonicalization: per line compress WSP runs to one SP and
 * strip trailing WSP; interior empty lines survive; trailing empty lines
 * are dropped; a non-empty body keeps CRLF line endings */
fn canon_body(body: &[u8], out: &mut Vec<u8>) {
    let mut acc: Vec<u8> = Vec::new();
    let mut lines: Vec<(usize, usize)> = Vec::new(); /* (offset, len) */

    let len = body.len();
    let mut i = 0usize;
    while i <= len {
        let mut eol = i;
        while eol < len
            && !(eol + 1 < len && body[eol] == b'\r' && body[eol + 1] == b'\n')
            && body[eol] != b'\n'
        {
            eol += 1;
        }
        let s = acc.len();
        let mut started = false;
        let mut pending = false;
        for j in i..eol {
            let c = body[j];
            if c == b' ' || c == b'\t' {
                pending = true;
                continue;
            }
            if pending && started {
                acc.push(b' ');
            }
            pending = false;
            started = true;
            acc.push(c);
        }
        lines.push((s, acc.len() - s));
        if eol >= len {
            break;
        }
        i = if body[eol] == b'\r' { eol + 2 } else { eol + 1 };
    }

    /* drop trailing empty lines */
    while let Some(&(_, l)) = lines.last() {
        if l == 0 {
            lines.pop();
        } else {
            break;
        }
    }
    for &(o, l) in &lines {
        out.extend_from_slice(&acc[o..o + l]);
        out.extend_from_slice(b"\r\n");
    }
}

/* split the header block into logical (unfolded) headers */
fn split_headers(msg: &[u8], hlen: usize, max: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < hlen && out.len() < max {
        let start = i;
        /* one logical header: through all continuation lines */
        while i < hlen {
            let nl = match msg[i..hlen].iter().position(|&c| c == b'\n') {
                Some(p) => i + p,
                None => {
                    i = hlen;
                    break;
                }
            };
            i = nl + 1;
            if i >= hlen || (msg[i] != b' ' && msg[i] != b'\t') {
                break;
            }
        }
        if i > start {
            out.push((start, i - start));
        }
    }
    out
}

/* ------------------------------------------------------------------ */
/* signing                                                             */
/* ------------------------------------------------------------------ */

fn load_key(path: &str) -> Option<RsaPrivateKey> {
    let pem = fs::read_to_string(path).ok()?;
    if let Ok(k) = RsaPrivateKey::from_pkcs8_pem(&pem) {
        return Some(k);
    }
    if let Ok(k) = RsaPrivateKey::from_pkcs1_pem(&pem) {
        return Some(k);
    }
    None
}

const HLIST: [&str; 6] = ["from", "to", "subject", "date", "message-id", "mime-version"];

/* the header name of entry (off,len), lowercased; None when no ':' */
fn header_name(msg: &[u8], off: usize, len: usize) -> Option<String> {
    let hp = &msg[off..off + len];
    let nl = hp.iter().position(|&c| c == b':')?;
    if nl == 0 || nl >= len {
        return None;
    }
    Some(String::from_utf8_lossy(&hp[..nl]).to_ascii_lowercase())
}

/* sign: None = skipped (no key / no From:) or error — the caller sends
 * the message unsigned, like the C original's rc 1 / -1 */
pub fn sign(cfg: &Config, msg: &[u8]) -> Option<Vec<u8>> {
    let pkey = load_key(&cfg.dkim_key)?;
    let len = msg.len();

    /* one timestamp for both draft and final header — two reads straddling
     * a second boundary would invalidate the signature */
    let now = util::now();

    let hstart = util::find_blank_line(msg).unwrap_or(len);
    let ents = split_headers(msg, hstart as usize, 64);

    /* select the last instance of each h= name, in h= order */
    let mut tosign: Vec<u8> = Vec::new();
    let mut hnames: Vec<&str> = Vec::new();
    for h in HLIST.iter() {
        let found = ents
            .iter()
            .rev()
            .find(|&&(off, l)| header_name(msg, off, l).as_deref() == Some(h));
        if let Some(&(off, l)) = found {
            canon_header(&msg[off..off + l], &mut tosign);
            tosign.extend_from_slice(b"\r\n");
            hnames.push(h);
        }
    }
    let hval = hnames.join(":");
    if !hval.contains("from") {
        /* RFC 6376: From: must be signed; without it skip DKIM entirely */
        return None;
    }

    let mut body: Vec<u8> = Vec::new();
    canon_body(&msg[hstart..len], &mut body);
    let bh = base64_encode(&sha256(&body));

    /* draft DKIM-Signature with an empty b= tag */
    let draft = format!(
        concat!(
            "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n",
            "\td={}; s={}; t={};\r\n",
            "\th={};\r\n",
            "\tbh={};\r\n",
            "\tb="
        ),
        cfg.domain, cfg.dkim_selector, now, hval, bh
    );
    canon_header(draft.as_bytes(), &mut tosign); /* no trailing CRLF */

    let sk = SigningKey::<Sha256>::new(pkey);
    let sig: Box<[u8]> = sk.sign(&tosign).into();
    let b64sig = base64_encode(&sig);

    /* prepend the final header (b= folded every 60 chars) to the message */
    let mut out: Vec<u8> = Vec::with_capacity(draft.len() + b64sig.len() + len + 8);
    out.extend_from_slice(draft.as_bytes());
    for (q, &c) in b64sig.as_bytes().iter().enumerate() {
        out.push(c);
        if q % 60 == 59 && q + 1 < b64sig.len() {
            out.extend_from_slice(b"\r\n\t");
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(msg);
    Some(out)
}

/* ------------------------------------------------------------------ */
/* key generation (rustmailctl / the web UI)                           */
/* ------------------------------------------------------------------ */

/* generate a 2048-bit key at keypath and return the DNS TXT record */
pub fn keygen(keypath: &str, domain: &str, selector: &str) -> Option<String> {
    let mut rng = OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).ok()?;
    let pem = priv_key.to_pkcs8_pem(LineEnding::LF).ok()?;
    fs::write(keypath, pem.as_bytes()).ok()?;
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(keypath, fs::Permissions::from_mode(0o600));
    let pub_key = priv_key.to_public_key();
    let spki = pub_key.to_public_key_der().ok()?;
    Some(format!(
        "{}._domainkey.{}  TXT  \"v=DKIM1; k=rsa; p={}\"",
        selector,
        domain,
        base64_encode(spki.as_bytes())
    ))
}

/* the DNS TXT record value derived from an existing PEM key at keyPath
 * ("v=DKIM1; k=rsa; p=..."); None when missing/unparseable (web UI) */
pub fn txt_record(keypath: &str) -> Option<String> {
    let key = load_key(keypath)?;
    let pub_key: RsaPublicKey = key.to_public_key();
    let spki = pub_key.to_public_key_der().ok()?;
    Some(format!("v=DKIM1; k=rsa; p={}", base64_encode(spki.as_bytes())))
}