/* spamtext.rs - the readable text of a message, for the decision model
 * (port of spamtext.c). iconv → encoding_rs.
 *
 * spam_text_extract() builds what a mail client displays:
 *   - a header block: Subject/From/To/... first with their RFC 2047 words
 *     decoded, then the remaining headers except signatures and transport
 *     encoding, bounded to 4 KiB;
 *   - the text/plain parts, decoded and converted to UTF-8 — or the
 *     text/html parts with the markup stripped when there is no plain one;
 *   - one closing line naming the attachments that were left out.
 *
 * spam_fields_extract() hands the same message over as separate fields
 * (subject, from, body, the attachment line) for the Jev-compatible
 * protocol, kept to an estimated ST_STATE_TOKENS tokens.
 */
use crate::mime::MimeNode;

pub const ST_HDR_MAX: usize = 4096;
pub const ST_HDR_VAL_MAX: usize = 500;
pub const ST_HDR_LINE_MAX: usize = 300;
pub const ST_NOTE_RESERVE: usize = 300;
pub const ST_NOTE_ITEMS: usize = 5;
pub const ST_FIELDS_MAX: usize = 96;
pub const ST_FIELD_VAL_MAX: usize = 1024;
pub const ST_WORD_MAX: usize = 600;
pub const ST_TAG_SCAN: usize = 2048;
pub const ST_RAW_MIN: usize = 64;

pub const ST_STATE_TOKENS: usize = 900;
pub const ST_STATE_FIXED: usize = 25;
pub const ST_JEV_FIELD_MAX: usize = 240;
pub const ST_JEV_ATT_MAX: usize = 300;
pub const ST_ADDR_CHAR: usize = 45;
pub const ST_ADDR_FIXED: usize = 200;
pub const ST_RUN_MIN: usize = 12;
pub const ST_JEV_BODY_BYTES: usize = ST_STATE_TOKENS * 100 / 28 + 8;

/* ------------------------------------------------------------------ */
/* output buffer with a hard cap                                       */
/* ------------------------------------------------------------------ */

pub struct Out {
    pub buf: Vec<u8>,
    pub cap: usize,
    pub used: usize,
}

impl Out {
    pub fn new(cap: usize) -> Out {
        Out {
            buf: Vec::with_capacity(cap.min(65536)),
            cap,
            used: 0,
        }
    }
    /* a NUL would end the JSON string this text travels in; the other
     * control characters carry nothing a classifier can read */
    pub fn put(&mut self, s: &[u8]) {
        for &c in s {
            if self.used >= self.cap {
                break;
            }
            if c == 0 || (c < 0x20 && c != b'\t' && c != b'\n' && c != b'\r') {
                continue;
            }
            self.buf.push(c);
            self.used += 1;
        }
    }
    pub fn puts(&mut self, s: &str) {
        self.put(s.as_bytes());
    }
    pub fn fmt(&mut self, s: &str) {
        self.puts(s);
    }
}

/* ------------------------------------------------------------------ */
/* UTF-8                                                               */
/* ------------------------------------------------------------------ */

/* length of the valid UTF-8 sequence starting at s[0] (1..4), 0 when the
 * bytes there do not form one */
pub fn utf8_len(s: &[u8]) -> usize {
    if s.is_empty() {
        return 0;
    }
    let p0 = s[0];
    let (n, mut cp): (usize, u32);
    if p0 < 0x80 {
        return 1;
    } else if p0 & 0xE0 == 0xC0 {
        n = 2;
        cp = (p0 & 0x1F) as u32;
    } else if p0 & 0xF0 == 0xE0 {
        n = 3;
        cp = (p0 & 0x0F) as u32;
    } else if p0 & 0xF8 == 0xF0 {
        n = 4;
        cp = (p0 & 0x07) as u32;
    } else {
        return 0;
    }
    if s.len() < n {
        return 0;
    }
    for i in 1..n {
        if s[i] & 0xC0 != 0x80 {
            return 0;
        }
        cp = (cp << 6) | (s[i] & 0x3F) as u32;
    }
    if (n == 2 && cp < 0x80)
        || (n == 3 && cp < 0x800)
        || (n == 4 && cp < 0x10000)
        || cp > 0x10FFFF
        || (0xD800..=0xDFFF).contains(&cp)
    {
        return 0;
    }
    n
}

pub fn utf8_valid(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        let k = utf8_len(&s[i..]);
        if k == 0 {
            return false;
        }
        i += k;
    }
    true
}

/* copy the valid sequences, one '?' per byte that does not start one */
pub fn utf8_fix(s: &[u8], cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let k = utf8_len(&s[i..]);
        if k == 0 {
            if out.len() >= cap {
                break;
            }
            out.push(b'?');
            i += 1;
            continue;
        }
        if out.len() + k > cap {
            break;
        }
        out.extend_from_slice(&s[i..i + k]);
        i += k;
    }
    out
}

/* cut position n back to the start of the character it would split */
pub fn utf8_cut(s: &[u8], n: usize) -> usize {
    let mut n = n.min(s.len());
    while n > 0 && (s[n] & 0xC0) == 0x80 {
        n -= 1;
    }
    n
}

/* drop a character cut in half when the cap ended the buffer */
pub fn utf8_tail(s: &[u8], n: usize) -> usize {
    let mut k = n.min(s.len());
    let mut cont = 0;
    while k > 0 && (s[k - 1] & 0xC0) == 0x80 {
        k -= 1;
        cont += 1;
    }
    if k == 0 {
        return if cont != 0 { 0 } else { n };
    }
    let lead = s[k - 1];
    let need = if lead >= 0xF0 {
        3
    } else if lead >= 0xE0 {
        2
    } else if lead >= 0xC0 {
        1
    } else {
        0
    };
    if need != 0 && cont < need {
        k - 1
    } else {
        n
    }
}

/* decode one character: its length (1 for a byte that starts no sequence)
 * and its code point (0xFFFD for such a byte) */
fn utf8_next(s: &[u8]) -> (usize, u32) {
    let n = utf8_len(s);
    if n == 0 {
        return (1, 0xFFFD);
    }
    let p0 = s[0];
    let mut v: u32 = if n == 2 {
        (p0 & 0x1F) as u32
    } else if n == 3 {
        (p0 & 0x0F) as u32
    } else if n == 4 {
        (p0 & 0x07) as u32
    } else {
        p0 as u32
    };
    for i in 1..n {
        v = (v << 6) | (s[i] & 0x3F) as u32;
    }
    (n, v)
}

fn utf8_put(cp: u32, out: &mut Vec<u8>) -> usize {
    match char::from_u32(cp) {
        Some(c) => {
            let mut tmp = [0u8; 4];
            let s = c.encode_utf8(&mut tmp);
            out.extend_from_slice(s.as_bytes());
            s.len()
        }
        None => 0,
    }
}

/* CJK ideographs, kana and Hangul: scripts whose characters cost about
 * one token each */
fn is_cjk(cp: u32) -> bool {
    (0x2E80..=0x9FFF).contains(&cp)
        || (0xAC00..=0xD7AF).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFF00..=0xFFEF).contains(&cp)
        || (0x20000..=0x3FFFF).contains(&cp)
}

/* ------------------------------------------------------------------ */
/* token estimation (the laya-multilingual tokenizer's prices)         */
/* ------------------------------------------------------------------ */

const ST_NUM_PUNCT: &[u8] = b" \n-:./,%+#()$";

fn char_cost100(s: &[u8], n: usize, i: usize) -> usize {
    let c = s[i];
    if c >= 0x80 {
        /* one character, bounded by n (the stump loop truncates) */
        let (k, cp) = utf8_next(&s[i..n.min(s.len())]);
        return if k == 3 && (is_cjk(cp) || (0x2000..=0x2BFF).contains(&cp)) {
            100
        } else {
            k * 28
        };
    }
    if c.is_ascii_digit() {
        return 100;
    }
    if ST_NUM_PUNCT.contains(&c)
        && ((i > 0 && s[i - 1].is_ascii_digit()) || (i + 1 < n && s[i + 1].is_ascii_digit()))
    {
        return 100;
    }
    match c {
        b'\n' => {
            if i + 1 < n && s[i + 1] == b'\n' {
                200
            } else {
                100
            }
        }
        b'\r' => 100,
        b'\t' => {
            if i > 0 && (s[i - 1] == b' ' || s[i - 1] == b'\t') {
                200
            } else {
                100
            }
        }
        b' ' => {
            if (i > 0 && (s[i - 1] == b' ' || s[i - 1] == b'\t'))
                || (i + 1 < n && s[i + 1] == b'\n')
            {
                100
            } else {
                28
            }
        }
        b'"' | b'\\' => 56,
        _ => 28,
    }
}

fn is_run_char(c: u8) -> bool {
    c > 0x20 && c < 0x7f /* ASCII, and no space */
}

/* a run of ASCII characters without a space while it is being measured */
#[derive(Clone, Default)]
struct Run {
    r: usize,
    digits: usize,
    sum: usize,
    groups: usize,
    letter: bool,
    at: bool,
    link: bool,
    prev: bool, /* alnum */
}

fn run_add(u: &mut Run, s: &[u8], n: usize, k: usize) {
    let alnum = s[k].is_ascii_digit() || s[k].is_ascii_alphabetic();
    u.digits += s[k].is_ascii_digit() as usize;
    u.letter |= s[k].is_ascii_alphabetic();
    u.at |= s[k] == b'@';
    u.sum += char_cost100(s, n, k);
    u.groups += (u.r == 0 || alnum != u.prev) as usize;
    u.prev = alnum;
    u.r += 1;
    /* a link: a scheme, or "www." at the start */
    u.link |= (u.r >= 3 && k >= 2 && s[k] == b'/' && s[k - 1] == b'/' && s[k - 2] == b':')
        || (u.r == 4 && k >= 3 && s[k - 3..k + 1].eq_ignore_ascii_case(b"www."));
}

fn run_cost100(u: &Run) -> usize {
    if u.at || u.link {
        return u.digits * 100 + (u.r - u.digits) * ST_ADDR_CHAR + ST_ADDR_FIXED;
    }
    if u.r >= ST_RUN_MIN && u.digits > 0 && u.letter {
        return u.r * 100;
    }
    if u.sum > u.groups * 100 {
        u.sum
    } else {
        u.groups * 100
    }
}

/* the next piece of s at i: *len its length, the return value its cost in
 * hundredths of a token */
fn piece_cost100(s: &[u8], n: usize, i: usize) -> (usize, usize) {
    if is_run_char(s[i]) && (i == 0 || !is_run_char(s[i - 1])) {
        let mut u = Run::default();
        let mut j = i;
        while j < n && is_run_char(s[j]) {
            run_add(&mut u, s, n, j);
            j += 1;
        }
        return (u.r, run_cost100(&u));
    }
    let mut len = 1;
    if s[i] >= 0x80 {
        /* one character, all its bytes */
        len = utf8_next(&s[i..n.min(s.len())]).0;
    }
    (len, char_cost100(s, n, i))
}

pub fn est100(s: &[u8]) -> usize {
    let n = s.len();
    let mut t = 0;
    let mut i = 0;
    while i < n {
        let (k, c) = piece_cost100(s, n, i);
        t += c;
        i += k;
    }
    t
}

/* the longest prefix of s that costs at most budget100 hundredths of a
 * token, cut after a whole character */
pub fn fit_tokens(s: &[u8], budget100: usize) -> usize {
    let n = s.len();
    let mut i = 0;
    let mut t = 0;
    while i < n {
        let (k, c) = piece_cost100(s, n, i);
        if t + c > budget100 {
            /* a piece that does not fit whole: of a run, the stump of it
             * that does */
            let mut u = Run::default();
            while i < n && is_run_char(s[i]) {
                let mut v = u.clone();
                if v.r > 0 && i >= 1 {
                    v.sum += char_cost100(s, n, i - 1) - char_cost100(s, i, i - 1);
                }
                run_add(&mut v, s, i + 1, i);
                if t + run_cost100(&v) > budget100 {
                    break;
                }
                u = v;
                i += 1;
            }
            break;
        }
        t += c;
        i += k;
    }
    i
}

/* ------------------------------------------------------------------ */
/* charsets                                                            */
/* ------------------------------------------------------------------ */

/* lower-case, without quotes and whitespace; stops at the RFC 2231
 * language tag ("utf-8*en") and at a following parameter */
fn charset_norm(cs: &str) -> String {
    let mut out = String::new();
    for c in cs.chars() {
        if c == '"' || c == '\'' || c == ' ' || c == '\t' {
            continue;
        }
        if c == '*' || c == ';' {
            break;
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn is_utf8(cs: &str) -> bool {
    cs == "utf-8" || cs == "utf8"
}

fn is_latin1_family(cs: &str) -> bool {
    matches!(
        cs,
        "" | "us-ascii"
            | "ascii"
            | "iso-8859-1"
            | "iso8859-1"
            | "iso_8859-1"
            | "latin1"
            | "latin-1"
            | "ansi_x3.4-1968"
            | "cp819"
            | "ibm819"
    )
}

/* what iconv calls a few labels that need a superset (encoding_rs maps
 * most of them itself; these are the ones it does not) */
fn iconv_alias(cs: &str) -> Option<&'static str> {
    Some(match cs {
        "gb2312" | "gbk" | "gb_2312-80" | "csgb2312" | "iso-ir-58" | "cp936" => "gb18030",
        "ks_c_5601-1987" | "ks_c_5601" | "ksc5601" | "iso-ir-149" => "euc-kr",
        "windows-31j" => "shift_jis", /* encoding_rs has no "cp932" label */
        "ms_kanji" | "x-sjis" => "shift_jis",
        "unicode-1-1-utf-8" | "unicode-2-0-utf-8" => "utf-8",
        _ => return None,
    })
}

/* UTF-8 declared as ASCII / Latin-1 is common: keep it when it is valid
 * UTF-8, map the rest as Latin-1 like the charset says */
fn utf8_or_latin1(s: &[u8], cap: usize) -> Vec<u8> {
    if utf8_valid(s) {
        return utf8_fix(s, cap);
    }
    let mut out = Vec::new();
    for &c in s {
        if c < 0x80 {
            if out.len() >= cap {
                break;
            }
            out.push(c);
        } else {
            if out.len() + 2 > cap {
                break;
            }
            out.push(0xC0 | (c >> 6));
            out.push(0x80 | (c & 0x3F));
        }
    }
    out
}

/* convert bytes declared in `charset` to UTF-8 (at most cap bytes) */
pub fn to_utf8(charset: &str, input: &[u8], cap: usize) -> Vec<u8> {
    let cs = charset_norm(charset);
    if is_utf8(&cs) {
        return utf8_fix(input, cap);
    }
    if is_latin1_family(&cs) {
        return utf8_or_latin1(input, cap);
    }
    let label = iconv_alias(&cs).unwrap_or(cs.as_str());
    match encoding_rs::Encoding::for_label(label.as_bytes()) {
        Some(enc) => {
            let (cow, _, _) = enc.decode(input);
            let mut out = cow.as_bytes().to_vec();
            if out.len() > cap {
                out.truncate(cap);
            }
            out
        }
        None => utf8_fix(input, cap), /* unknown charset: keep valid UTF-8 */
    }
}

/* ------------------------------------------------------------------ */
/* transfer encodings and RFC 2047 words                               */
/* ------------------------------------------------------------------ */

fn st_b64val(c: u8) -> Option<i32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as i32),
        b'a'..=b'z' => Some((c - b'a') as i32 + 26),
        b'0'..=b'9' => Some((c - b'0') as i32 + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn st_hexval(c: u8) -> u32 {
    if c.is_ascii_digit() {
        (c - b'0') as u32
    } else {
        (c.to_ascii_lowercase() - b'a') as u32 + 10
    }
}

/* undo the transfer encoding of a part's body: at most `cap` bytes */
fn decode_te(n: &MimeNode, base: &[u8], cap: usize) -> Vec<u8> {
    let src = &base[n.body_off..n.body_off + n.body_len];
    let len = src.len();
    let mut out: Vec<u8> = Vec::new();
    let enc = n.encoding.to_ascii_uppercase();
    if enc == "BASE64" {
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        for &c in src {
            if out.len() >= cap {
                break;
            }
            if c == b'=' {
                break; /* padding */
            }
            if let Some(v) = st_b64val(c) {
                acc = (acc << 6) | v as u32;
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    out.push(((acc >> bits) & 0xFF) as u8);
                }
            }
        }
    } else if enc == "QUOTED-PRINTABLE" {
        let mut i = 0;
        while i < len && out.len() < cap {
            let mut c = src[i];
            if c == b'=' && i + 1 < len {
                if src[i + 1] == b'\r' && i + 2 < len && src[i + 2] == b'\n' {
                    i += 3; /* soft line break: "=CRLF" vanishes entirely */
                    continue;
                }
                if src[i + 1] == b'\n' || src[i + 1] == b'\r' {
                    i += 2; /* "=" before a lone line break */
                    continue;
                }
                if i + 2 < len && src[i + 1].is_ascii_hexdigit() && src[i + 2].is_ascii_hexdigit()
                {
                    c = (st_hexval(src[i + 1]) << 4 | st_hexval(src[i + 2])) as u8;
                    i += 2;
                }
            }
            out.push(c);
            i += 1;
        }
    } else {
        /* 7BIT / 8BIT / anything else: as is */
        let cpy = len.min(cap);
        out.extend_from_slice(&src[..cpy]);
    }
    out
}

/* decode one "=?charset?B|Q?text?=" word to UTF-8; empty when malformed */
fn decode_word(cs: &[u8], enc: u8, txt: &[u8], cap: usize) -> Vec<u8> {
    if cs.is_empty() || cs.len() >= 80 || txt.len() > ST_WORD_MAX {
        return Vec::new();
    }
    let mut raw: Vec<u8> = Vec::with_capacity(txt.len() + 4);
    let e = enc.to_ascii_uppercase();
    if e == b'B' {
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        for &c in txt {
            if c == b'=' {
                break; /* padding */
            }
            if let Some(v) = st_b64val(c) {
                acc = (acc << 6) | v as u32;
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    raw.push(((acc >> bits) & 0xFF) as u8);
                }
            }
        }
    } else if e == b'Q' {
        let mut i = 0;
        while i < txt.len() {
            let mut c = txt[i];
            if c == b'_' {
                c = b' ';
            } else if c == b'='
                && i + 2 < txt.len()
                && txt[i + 1].is_ascii_hexdigit()
                && txt[i + 2].is_ascii_hexdigit()
            {
                c = (st_hexval(txt[i + 1]) << 4 | st_hexval(txt[i + 2])) as u8;
                i += 2;
            }
            raw.push(c);
            i += 1;
        }
    } else {
        return Vec::new();
    }
    let norm = charset_norm(&String::from_utf8_lossy(cs));
    to_utf8(&norm, &raw, cap)
}

/* decode the RFC 2047 encoded words of a header value (unfolded) into
 * valid UTF-8 */
fn rfc2047_decode(input: &[u8], cap: usize) -> Vec<u8> {
    let n = input.len();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < n && out.len() + 4 < cap {
        if input[i] == b'=' && i + 1 < n && input[i + 1] == b'?' {
            /* =?charset?B|Q?text?= — Outlook folds a word before its
             * final "?=", so whitespace is allowed in between */
            let q1 = input[i + 2..]
                .iter()
                .position(|&c| c == b'?')
                .map(|p| i + 2 + p);
            /* enc = input[q1+1]; txt = q1+3 when input[q1+2] == '?' */
            let word_parts = q1.and_then(|q| {
                if q + 2 < n && input[q + 2] == b'?' {
                    Some((input[q + 1], q + 3))
                } else {
                    None
                }
            });
            if let Some((enc, txt_start)) = word_parts {
                /* the "?" and "=" that end the word */
                let mut close: Option<usize> = None;
                let mut eq: Option<usize> = None;
                let mut q = txt_start;
                while q + 1 < n {
                    if input[q] == b'?' {
                        let mut e = q + 1;
                        while e < n && (input[e] == b' ' || input[e] == b'\t') {
                            e += 1;
                        }
                        if e < n && input[e] == b'=' {
                            close = Some(q);
                            eq = Some(e);
                            break;
                        }
                    }
                    q += 1;
                }
                if let (Some(clo), Some(eq)) = (close, eq) {
                    let word = decode_word(
                        &input[i + 2..q1.unwrap()],
                        enc,
                        &input[txt_start..clo],
                        ST_WORD_MAX * 3 + 8,
                    );
                    if !word.is_empty() {
                        if out.len() + word.len() < cap {
                            out.extend_from_slice(&word);
                        }
                        i = eq + 1;
                        /* whitespace between two encoded words is not text
                         * (RFC 2047 6.2) */
                        let mut s = i;
                        while s < n && (input[s] == b' ' || input[s] == b'\t') {
                            s += 1;
                        }
                        if s + 1 < n && input[s] == b'=' && input[s + 1] == b'?' {
                            i = s;
                        }
                        continue;
                    }
                }
            }
        }
        let k = utf8_len(&input[i..]);
        if k == 0 {
            out.push(b'?');
            i += 1;
            continue;
        }
        if out.len() + k >= cap {
            break;
        }
        out.extend_from_slice(&input[i..i + k]);
        i += k;
    }
    out
}

/* ------------------------------------------------------------------ */
/* headers                                                             */
/* ------------------------------------------------------------------ */

struct HField {
    name: String,
    value: String, /* unfolded, truncated to ST_FIELD_VAL_MAX */
}

fn field_append(f: &mut HField, s: &[u8]) {
    let have = f.value.len();
    if have + 1 >= ST_FIELD_VAL_MAX {
        return;
    }
    f.value.push(' ');
    let sv = String::from_utf8_lossy(&s[..s.len().min(ST_FIELD_VAL_MAX - have - 1)]);
    f.value.push_str(&sv);
}

/* the fields of a header block, each with its continuation lines joined
 * by one space */
fn parse_fields(h: &[u8], hlen: usize, maxf: usize) -> Vec<HField> {
    let mut out: Vec<HField> = Vec::new();
    let mut cur: Option<usize> = None;
    let mut i = 0;
    while i < hlen && out.len() < maxf {
        let mut e = i;
        while e < hlen && h[e] != b'\n' {
            e += 1;
        }
        let mut le = e; /* end of the line, CRLF excluded */
        if le > i && h[le - 1] == b'\r' {
            le -= 1;
        }
        if le == i {
            break; /* blank line: end of the block */
        }
        if h[i] == b' ' || h[i] == b'\t' {
            /* continuation */
            if let Some(c) = cur {
                field_append(&mut out[c], &h[i..le]);
            }
            i = e + 1;
            continue;
        }
        cur = None;
        if let Some(colon) = h[i..le].iter().position(|&c| c == b':') {
            let nl = colon;
            if nl > 0 && nl < 64 {
                let mut vs = i + nl + 1;
                while vs < le && (h[vs] == b' ' || h[vs] == b'\t') {
                    vs += 1;
                }
                /* a field name is an ASCII token; anything else a damaged
                 * message put there would leave the text invalid UTF-8 */
                let name: String = h[i..i + nl]
                    .iter()
                    .map(|&c| {
                        if (0x21..=0x7E).contains(&c) {
                            c as char
                        } else {
                            '?'
                        }
                    })
                    .collect();
                let value = String::from_utf8_lossy(&h[vs..le]).into_owned();
                out.push(HField {
                    name,
                    value: value.chars().take(ST_FIELD_VAL_MAX).collect(),
                });
                cur = Some(out.len() - 1);
            }
        }
        i = e + 1;
    }
    out
}

const PRIO: [(&str, usize); 9] = [
    ("Subject", ST_HDR_VAL_MAX),
    ("From", ST_HDR_VAL_MAX),
    ("Reply-To", ST_HDR_VAL_MAX),
    ("To", ST_HDR_VAL_MAX),
    ("Cc", ST_HDR_VAL_MAX),
    ("Date", 120),
    ("Message-ID", 120),
    ("X-Mailer", 120),
    ("User-Agent", 160),
];

const SKIP: [&str; 11] = [
    "DKIM-Signature",
    "DomainKey-Signature",
    "ARC-Seal",
    "ARC-Message-Signature",
    "ARC-Authentication-Results",
    "Return-Path",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
    "Content-Disposition",
    "Content-ID",
];

fn emit_headers(o: &mut Out, fl: &[HField]) {
    let dec_cap = ST_HDR_VAL_MAX * 3 + 8;
    /* the headers a reader looks at first */
    for (name, vmax) in PRIO.iter() {
        if o.used >= o.cap {
            break;
        }
        for f in fl {
            if !f.name.eq_ignore_ascii_case(name) {
                continue;
            }
            let dec = rfc2047_decode(f.value.as_bytes(), dec_cap);
            let mut vn = dec.len();
            if vn > *vmax {
                vn = utf8_cut(&dec, *vmax);
            }
            o.fmt(&format!("{}: ", name));
            o.put(&dec[..vn]);
            o.put(b"\n");
            break;
        }
    }
    /* the rest in their original order; of the Received chain the two
     * hops closest to this server are enough */
    let mut received = 0;
    for f in fl {
        let listed = PRIO.iter().any(|(p, _)| f.name.eq_ignore_ascii_case(p))
            || SKIP.iter().any(|p| f.name.eq_ignore_ascii_case(p));
        if listed {
            continue;
        }
        if f.name.eq_ignore_ascii_case("Received") {
            received += 1;
            if received > 2 {
                continue;
            }
        }
        let dec = rfc2047_decode(f.value.as_bytes(), dec_cap);
        let mut vn = dec.len();
        if vn > ST_HDR_LINE_MAX {
            vn = utf8_cut(&dec, ST_HDR_LINE_MAX);
        }
        if o.used + f.name.len() + vn + 3 > o.cap {
            continue; /* no room for the whole line */
        }
        o.fmt(&format!("{}: ", f.name));
        o.put(&dec[..vn]);
        o.put(b"\n");
    }
}

/* one header field as a single line: RFC 2047 words decoded, line ends
 * and tabs turned into spaces, both ends trimmed */
fn field_text(fl: &[HField], name: &str, cap: usize) -> String {
    let mut o = Out::new(cap);
    let dec_cap = ST_HDR_VAL_MAX * 3 + 8;
    for f in fl {
        if !f.name.eq_ignore_ascii_case(name) {
            continue;
        }
        let dec = rfc2047_decode(f.value.as_bytes(), dec_cap);
        for &c in &dec {
            let c = if c == b'\r' || c == b'\n' || c == b'\t' { b' ' } else { c };
            o.put(&[c]);
        }
        break;
    }
    let mut used = utf8_tail(&o.buf, o.used);
    /* trim both ends */
    let mut b0 = 0;
    while b0 < used && (o.buf[b0] == b' ' || o.buf[b0] == b'\t') {
        b0 += 1;
    }
    while used > b0 && (o.buf[used - 1] == b' ' || o.buf[used - 1] == b'\t') {
        used -= 1;
    }
    String::from_utf8_lossy(&o.buf[b0..used]).into_owned()
}

/* ------------------------------------------------------------------ */
/* body text                                                           */
/* ------------------------------------------------------------------ */

/* value of `key` in the "; k=v; k2="v2"" tail of a header value */
fn param_get(v: &str, key: &str, cap: usize) -> String {
    let kl = key.len();
    let mut p = match v.find(';') {
        Some(p) => p,
        None => return String::new(),
    };
    let mut out = String::new();
    while p + 1 < v.len() {
        p += 1;
        while p < v.len() && (v.as_bytes()[p] == b' ' || v.as_bytes()[p] == b'\t' || v.as_bytes()[p] == b'\r' || v.as_bytes()[p] == b'\n')
        {
            p += 1;
        }
        let eq = match v[p..].find('=') {
            Some(e) => p + e,
            None => break,
        };
        /* value runs to an unquoted ';' */
        let mut end = eq + 1;
        let mut quoted = false;
        let vb = v.as_bytes();
        let mut i = end;
        while i < vb.len() {
            if vb[i] == b'"' && (i == eq + 1 || vb[i - 1] != b'\\') {
                quoted = !quoted;
            } else if vb[i] == b';' && !quoted {
                break;
            }
            i += 1;
            end = i;
        }
        if eq - p == kl && v[p..eq].eq_ignore_ascii_case(key) {
            let a = &v[eq + 1..end];
            let a = a.trim_end_matches([' ', '\t', '\r', '\n']);
            let a = a
                .strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .unwrap_or(a);
            out = a.chars().take(cap).collect();
            return out;
        }
        p = if end < v.len() { end } else { v.len() };
    }
    out
}

fn header_param(base: &[u8], n: &MimeNode, header: &str, key: &str, cap: usize) -> String {
    let v = crate::mime::header_get(base, n.hdr_off, n.hdr_len, header);
    param_get(&v, key, cap)
}

/* emit one byte of visible text: source whitespace becomes one space,
 * and never two line breaks in a row */
fn put_ws(out: &mut Vec<u8>, cap: usize, last: &mut u8, c: u8) {
    if out.len() >= cap {
        return;
    }
    if c == b' ' {
        if *last == b' ' || *last == b'\n' {
            return;
        }
    } else if c == b'\n' {
        if *last == b'\n' {
            return;
        }
        if *last == b' ' {
            out.pop(); /* no space before a line break */
        }
    }
    out.push(c);
    *last = if c >= 0x80 { b'x' } else { c };
}

fn is_block_tag(s: &[u8]) -> bool {
    const TAGS: [&str; 19] = [
        "br", "p", "div", "tr", "td", "th", "li", "table", "ul", "ol",
        "blockquote", "hr", "dd", "dt", "pre", "title", "head", "body", "html",
    ];
    for t in TAGS.iter() {
        if s.len() == t.len() && s.eq_ignore_ascii_case(t.as_bytes()) {
            return true;
        }
    }
    s.len() == 2 && s[0].to_ascii_lowercase() == b'h' && s[1].is_ascii_digit() && s[1] <= b'6' && s[1] >= b'1'
}

/* the character(s) an HTML entity stands for; None when it is not one */
fn entity(name: &str) -> Option<Vec<u8>> {
    let tab: [(&str, u32); 40] = [
        ("amp", b'&' as u32), ("lt", b'<' as u32), ("gt", b'>' as u32), ("quot", b'"' as u32),
        ("apos", b'\'' as u32), ("nbsp", b' ' as u32), ("ensp", b' ' as u32), ("emsp", b' ' as u32),
        ("thinsp", b' ' as u32),
        ("copy", 0xA9), ("reg", 0xAE), ("trade", 0x2122),
        ("hellip", 0x2026), ("ldots", 0x2026),
        ("mdash", 0x2014), ("ndash", 0x2013),
        ("lsquo", 0x2018), ("rsquo", 0x2019),
        ("ldquo", 0x201C), ("rdquo", 0x201D),
        ("laquo", 0xAB), ("raquo", 0xBB), ("middot", 0xB7),
        ("bull", 0x2022), ("deg", 0xB0), ("plusmn", 0xB1),
        ("times", 0xD7), ("divide", 0xF7), ("euro", 0x20AC),
        ("pound", 0xA3), ("yen", 0xA5), ("cent", 0xA2),
        ("sect", 0xA7), ("para", 0xB6), ("dagger", 0x2020),
        ("permil", 0x2030),
        ("zwnj", 0), ("zwj", 0), ("lrm", 0), ("rlm", 0),
    ];
    if name.starts_with('#') {
        let hex = name.as_bytes().get(1) == Some(&b'x') || name.as_bytes().get(1) == Some(&b'X');
        let rest = &name[if hex { 2 } else { 1 }..];
        let cp = if hex {
            u32::from_str_radix(rest, 16).ok()
        } else {
            rest.parse::<u32>().ok()
        }?;
        if cp > 0x10FFFF || (0xD800..=0xDFFF).contains(&cp) {
            return None;
        }
        let mut rep = Vec::new();
        utf8_put(cp, &mut rep);
        return Some(rep);
    }
    for (n, cp) in tab.iter() {
        if name.eq_ignore_ascii_case(n) {
            let mut rep = Vec::new();
            if *cp != 0 {
                utf8_put(*cp, &mut rep);
            }
            return Some(rep);
        }
    }
    None
}

/* the visible text of an HTML document (UTF-8 in and out) */
fn html_to_text(input: &[u8], cap: usize) -> Vec<u8> {
    let n = input.len();
    let mut out: Vec<u8> = Vec::new();
    let mut last: u8 = 0;
    let mut i = 0;
    while i < n && out.len() < cap {
        let c = input[i];
        if c == b'<' {
            if n - i >= 4 && input[i..i + 4].eq_ignore_ascii_case(b"<!--") {
                /* comment */
                let mut j = i + 4;
                while j + 2 < n && &input[j..j + 3] != b"-->" {
                    j += 1;
                }
                i = if j + 2 < n { j + 3 } else { n };
                continue;
            }
            let mut a = i + 1;
            let closing = a < n && input[a] == b'/';
            if closing {
                a += 1;
            }
            let mut b = a;
            while b < n && input[b].is_ascii_alphanumeric() {
                b += 1;
            }
            let nm = b - a;
            /* "<3", "<https://…>": markup starts with a letter and has a
             * delimiter after its name */
            if nm == 0
                || !input[a].is_ascii_alphabetic()
                || (b < n && !matches!(input[b], b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/'))
            {
                put_ws(&mut out, cap, &mut last, b'<');
                i += 1;
                continue;
            }
            let lim = (b + ST_TAG_SCAN).min(n);
            let gt = input[b..lim].iter().position(|&c| c == b'>').map(|p| b + p);
            let gt = match gt {
                Some(g) => g,
                None => {
                    /* no '>' in sight: plain text */
                    put_ws(&mut out, cap, &mut last, b'<');
                    i += 1;
                    continue;
                }
            };
            i = gt + 1;
            /* what script and style elements contain is not text either */
            if !closing
                && nm != 0
                && (input[a..a + nm].eq_ignore_ascii_case(b"script")
                    || input[a..a + nm].eq_ignore_ascii_case(b"style"))
            {
                let tag = &input[a..a + nm];
                let mut j = i;
                while j + 2 + nm <= n {
                    if input[j] == b'<'
                        && input[j + 1] == b'/'
                        && input[j + 2..j + 2 + nm].eq_ignore_ascii_case(tag)
                    {
                        let c2 = j + 2 + nm;
                        if c2 < n && !matches!(input[c2], b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')
                        {
                            j += 1;
                            continue;
                        }
                        let l2 = (c2 + ST_TAG_SCAN).min(n);
                        if let Some(p) = input[c2..l2].iter().position(|&c| c == b'>') {
                            i = c2 + p + 1;
                        }
                        break;
                    }
                    j += 1;
                }
                continue;
            }
            if is_block_tag(&input[a..a + nm]) {
                put_ws(&mut out, cap, &mut last, b'\n');
            }
            continue;
        }
        if c == b'&' {
            let mut k = 0;
            let mut rl: Option<Vec<u8>> = None;
            while k < 15 && i + 1 + k < n && input[i + 1 + k] != b';' && !input[i + 1 + k].is_ascii_whitespace() && input[i + 1 + k] != b'&'
            {
                k += 1;
            }
            if k > 0 && i + 1 + k < n && input[i + 1 + k] == b';' {
                let name = String::from_utf8_lossy(&input[i + 1..i + 1 + k]).into_owned();
                rl = entity(&name);
                if rl.is_some() {
                    i += k + 2; /* "&" name ";" */
                }
            }
            if rl.is_none() {
                /* a plain ampersand */
                rl = Some(vec![b'&']);
                i += 1;
            }
            for &t in rl.as_ref().unwrap() {
                put_ws(&mut out, cap, &mut last, t);
            }
            continue;
        }
        if c == b' ' || c == b'\t' || c == b'\r' || c == b'\n' {
            put_ws(&mut out, cap, &mut last, b' ');
            i += 1;
            continue;
        }
        put_ws(&mut out, cap, &mut last, c); /* UTF-8 bytes pass one by one */
        i += 1;
    }
    out
}

/* plain text as is, with line ends unified and at most one blank line in
 * a row; spaces are held back until something follows them */
fn plain_to_text(input: &[u8], cap: usize) -> Vec<u8> {
    let n = input.len();
    let mut out: Vec<u8> = Vec::new();
    let mut pending = 0usize;
    let mut nl = 0usize; /* line breaks emitted in a row */
    let mut i = 0;
    while i < n && out.len() < cap {
        let c = input[i];
        if c == b'\r' {
            i += 1; /* CRLF and a lone CR both end a line */
            continue;
        }
        if c == b'\n' {
            pending = 0;
            if nl < 2 {
                out.push(b'\n');
            }
            nl += 1;
            i += 1;
            continue;
        }
        if c == b' ' || c == b'\t' {
            if pending < 32 {
                pending += 1;
            }
            i += 1;
            continue;
        }
        while pending != 0 && out.len() < cap {
            out.push(b' ');
            pending -= 1;
        }
        if out.len() >= cap {
            break;
        }
        out.push(c);
        nl = 0;
        i += 1;
    }
    out
}

fn has_text(s: &[u8]) -> bool {
    s.iter().any(|&c| c > b' ')
}

/* ------------------------------------------------------------------ */
/* the MIME tree walk                                                  */
/* ------------------------------------------------------------------ */

struct Walk<'a> {
    base: &'a [u8],
    out: &'a mut Out,
    html: bool,             /* pass 2: take the text/html parts instead */
    nparts: usize,          /* text parts written */
    natt: usize,
    natt_more: usize,       /* attachments left out of the text */
    items: Vec<String>,
}

/* keep only what can be shown in the attachment line */
fn token_clean(s: &str, is_name: bool) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if is_name {
            if (c as u32) >= 0x80 {
                out.push(c); /* a name may be UTF-8 */
            } else if c < ' ' || c == '\x7f' || c == '"' || c == '[' || c == ']' || c == ';' {
                out.push('_');
            } else {
                out.push(c);
            }
        } else if c.is_ascii_alphanumeric() || c == '.' || c == '+' || c == '-' || c == '/' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    out
}

fn note_attachment(n: &MimeNode, w: &mut Walk) {
    if !n.content_id.is_empty() {
        return; /* inline resource of the HTML part */
    }
    if w.natt >= ST_NOTE_ITEMS {
        w.natt_more += 1;
        return;
    }
    let mut name = header_param(w.base, n, "Content-Disposition", "filename", 160);
    if name.is_empty() {
        name = header_param(w.base, n, "Content-Type", "name", 160);
    }
    let dec = rfc2047_decode(name.as_bytes(), ST_HDR_VAL_MAX * 3 + 8);
    let mut ln = dec.len();
    if ln > 60 {
        ln = utf8_cut(&dec, 60);
    }
    let nm = String::from_utf8_lossy(&dec[..ln]).into_owned();
    let typ = format!("{}/{}", n.ctype, n.subtype);
    let typ = token_clean(&typ, false);
    let nm = token_clean(&nm, true);
    let mut bytes = n.body_len as i64;
    /* the line break in front of the next boundary is not attachment data */
    if bytes > 0 && w.base[n.body_off + bytes as usize - 1] == b'\n' {
        bytes -= 1;
    }
    if bytes > 0 && w.base[n.body_off + bytes as usize - 1] == b'\r' {
        bytes -= 1;
    }
    if n.encoding.eq_ignore_ascii_case("BASE64") {
        bytes = bytes * 3 / 4; /* what the attachment decodes to */
    }
    let size = crate::util::human_size(bytes.max(0) as usize);
    let item = format!(
        "{}{}{} ({})",
        typ,
        if ln != 0 { " " } else { "" },
        nm,
        size
    );
    w.items.push(item.chars().take(239).collect());
    w.natt += 1;
}

/* decode one text part and append it to the body text */
fn emit_part(n: &MimeNode, w: &mut Walk) {
    let cap = w.out.cap - w.out.used;
    if cap < 16 {
        return; /* nothing worth starting */
    }
    let raw = decode_te(n, w.base, cap);
    let cs = header_param(w.base, n, "Content-Type", "charset", 80);
    let utf = to_utf8(&cs, &raw, cap * 3 + 8);
    let txt = if w.html {
        html_to_text(&utf, cap)
    } else {
        plain_to_text(&utf, cap)
    };
    let tn = utf8_tail(&txt, txt.len());
    if has_text(&txt[..tn]) {
        if w.nparts != 0 {
            w.out.put(b"\n\n");
        }
        w.nparts += 1;
        w.out.put(&txt[..tn]);
    }
}

fn walk(n: &MimeNode, w: &mut Walk) {
    if n.is_multipart {
        for c in &n.children {
            walk(c, w);
        }
        return;
    }
    if let Some(child) = &n.child {
        /* message/rfc822: a forwarded mail */
        walk(child, w);
        return;
    }
    let is_text = n.ctype.eq_ignore_ascii_case("text");
    let is_html = is_text && n.subtype.eq_ignore_ascii_case("html");
    if is_text {
        if is_html == w.html {
            emit_part(n, w);
        }
        return;
    }
    if !w.html {
        note_attachment(n, w); /* counted once, in the first pass */
    }
}

/* the message as a MIME tree. One that starts with the blank line that
 * should end the headers has no headers at all: it is one text part.
 * Returns None when the message cannot be parsed. */
fn parse_message(msg: &[u8]) -> Option<MimeNode> {
    if msg.is_empty() {
        return None;
    }
    if msg[0] == b'\n' || (msg[0] == b'\r' && msg.len() > 1 && msg[1] == b'\n') {
        let body_off = if msg[0] == b'\r' { 2 } else { 1 };
        return Some(MimeNode {
            is_multipart: false,
            ctype: "text".into(),
            subtype: "plain".into(),
            boundary: String::new(),
            encoding: "7BIT".into(),
            content_id: String::new(),
            hdr_off: 0,
            hdr_len: body_off,
            body_off,
            body_len: msg.len() - body_off,
            lines: 0,
            child: None,
            children: Vec::new(),
        });
    }
    crate::mime::mime_parse(msg, 0, msg.len())
}

/* ------------------------------------------------------------------ */
/* the two entry points                                                */
/* ------------------------------------------------------------------ */

pub fn text_extract(msg: &[u8], cap: usize) -> Vec<u8> {
    let mut out = Out::new(cap + 1);
    /* below ST_RAW_MIN there is no room to structure anything */
    let root = if cap >= ST_RAW_MIN {
        parse_message(msg)
    } else {
        None
    };
    let root = match root {
        Some(r) => r,
        None => {
            /* not parseable: the raw prefix */
            let n = msg.len().min(cap);
            let mut k = 0;
            while k < n && msg[k] != 0 {
                k += 1;
            }
            out.put(&msg[..k]);
            return out.buf;
        }
    };

    /* 1. the header block */
    let hmax = (cap / 2).min(ST_HDR_MAX);
    {
        let mut ho = Out::new(hmax);
        let fl = parse_fields(msg, root.hdr_len, ST_FIELDS_MAX);
        emit_headers(&mut ho, &fl);
        let tail = utf8_tail(&ho.buf, ho.used);
        out.put(&ho.buf[..tail]);
    }
    out.put(b"\n");

    /* 2. the body: the decoded text parts, in what the header block and
     *    the closing attachment line leave of the cap */
    let room = if cap > out.used + ST_NOTE_RESERVE + 16 {
        cap - out.used - ST_NOTE_RESERVE - 16
    } else {
        0
    };
    let mut body_txt: Vec<u8> = Vec::new();
    let mut natt = 0usize;
    let mut natt_more = 0usize;
    let mut items: Vec<String> = Vec::new();
    if room != 0 {
        let mut body_out = Out::new(room);
        {
            let mut w = Walk {
                base: msg,
                out: &mut body_out,
                html: false,
                nparts: 0,
                natt: 0,
                natt_more: 0,
                items: Vec::new(),
            };
            walk(&root, &mut w);
            if w.nparts == 0 {
                /* no plain text anywhere: the HTML then */
                w.html = true;
                walk(&root, &mut w);
            }
            natt = w.natt;
            natt_more = w.natt_more;
            items = w.items.clone();
        }
        /* trim leading whitespace; its cap may have cut a character */
        let tail = utf8_tail(&body_out.buf, body_out.used);
        let mut b0 = 0;
        while b0 < tail
            && (body_out.buf[b0] == b' '
                || body_out.buf[b0] == b'\t'
                || body_out.buf[b0] == b'\n'
                || body_out.buf[b0] == b'\r')
        {
            b0 += 1;
        }
        body_txt = body_out.buf[b0..tail].to_vec();
    }
    out.put(&body_txt);

    /* 3. what was left out */
    if natt != 0 {
        out.put(b"\n[attachments not shown: ");
        for (i, it) in items.iter().enumerate() {
            if i != 0 {
                out.put(b"; ");
            }
            out.puts(it);
        }
        if natt_more != 0 {
            out.fmt(&format!("; +{} more", natt_more));
        }
        out.put(b"]\n");
    }
    let tail = utf8_tail(&out.buf, out.used);
    out.buf.truncate(tail);
    out.buf
}

/* the message as fields (the Jev-compatible state) */
pub fn fields_extract(msg: &[u8]) -> (String, String, String, String) {
    let mut sub = String::new();
    let mut frm = String::new();
    let mut att = String::new();
    let mut ro = Out::new(ST_JEV_BODY_BYTES);

    let (natt, natt_more, items);
    if let Some(root) = parse_message(msg) {
        let fl = parse_fields(msg, root.hdr_len, ST_FIELDS_MAX);
        sub = field_text(&fl, "Subject", ST_JEV_FIELD_MAX);
        frm = field_text(&fl, "From", ST_JEV_FIELD_MAX);
        {
            let mut w = Walk {
                base: msg,
                out: &mut ro,
                html: false,
                nparts: 0,
                natt: 0,
                natt_more: 0,
                items: Vec::new(),
            };
            walk(&root, &mut w);
            if w.nparts == 0 {
                w.html = true;
                walk(&root, &mut w);
            }
            natt = w.natt;
            natt_more = w.natt_more;
            items = w.items.clone();
        }
    } else {
        /* not parseable: the raw prefix is all there is. A byte that
         * starts no character becomes '?', so the state stays valid UTF-8 */
        let mut i = 0;
        while i < msg.len() && ro.used < ro.cap && msg[i] != 0 {
            let k = utf8_len(&msg[i..]);
            if k != 0 {
                ro.put(&msg[i..i + k]);
                i += k;
            } else {
                ro.put(b"?");
                i += 1;
            }
        }
        natt = 0;
        natt_more = 0;
        items = Vec::new();
    }

    /* what was left out of the text */
    if natt != 0 {
        let mut ao = Out::new(ST_JEV_ATT_MAX);
        ao.put(b"[attachments not shown: ");
        for (i, it) in items.iter().enumerate() {
            if i != 0 {
                ao.put(b"; ");
            }
            ao.puts(it);
        }
        if natt_more != 0 {
            ao.fmt(&format!("; +{} more", natt_more));
        }
        ao.put(b"]");
        let tail = utf8_tail(&ao.buf, ao.used);
        att = String::from_utf8_lossy(&ao.buf[..tail]).into_owned();
    }

    /* the body takes what the other fields leave of the budget */
    let budget = ST_STATE_TOKENS * 100
        - ST_STATE_FIXED * 100
        - est100(sub.as_bytes())
        - est100(frm.as_bytes())
        - est100(att.as_bytes());
    let budget = budget.max(200 * 100);
    let mut used = utf8_tail(&ro.buf, ro.used);
    /* no leading or trailing whitespace */
    let mut b0 = 0;
    while b0 < used
        && (ro.buf[b0] == b' '
            || ro.buf[b0] == b'\t'
            || ro.buf[b0] == b'\n'
            || ro.buf[b0] == b'\r')
    {
        b0 += 1;
    }
    while used > b0
        && (ro.buf[used - 1] == b' '
            || ro.buf[used - 1] == b'\t'
            || ro.buf[used - 1] == b'\n'
            || ro.buf[used - 1] == b'\r')
    {
        used -= 1;
    }
    let kept = fit_tokens(&ro.buf[b0..used], budget);
    let body = String::from_utf8_lossy(&ro.buf[b0..b0 + kept]).into_owned();
    (sub, frm, body, att)
}