/* mime.rs - MIME structure parser used by IMAP BODYSTRUCTURE and BODY[part]
 * fetch (port of mime.c).
 *
 * A node covers a region of the original buffer (absolute offsets). For
 * multipart nodes the body is split on the boundary and each part is
 * parsed recursively; for message/rfc822 the body is parsed as an embedded
 * message (child).
 */

pub struct MimeNode {
    pub is_multipart: bool,
    pub ctype: String,
    pub subtype: String,
    pub boundary: String,
    pub encoding: String,
    pub content_id: String,
    pub hdr_off: usize, /* header region, includes terminating blank line */
    pub hdr_len: usize,
    pub body_off: usize,
    pub body_len: usize,
    pub lines: i64, /* body line count */
    pub child: Option<Box<MimeNode>>, /* embedded message (message/rfc822) */
    pub children: Vec<MimeNode>,      /* multipart parts */
}

const MIME_MAX_DEPTH: usize = 32; /* C-6: bound the recursion */

fn count_lines(base: &[u8], off: usize, len: usize) -> i64 {
    let mut lines = 0i64;
    for i in off..off + len {
        if base[i] == b'\n' {
            lines += 1;
        }
    }
    if len > 0 && base[off + len - 1] != b'\n' {
        lines += 1;
    }
    lines
}

/* Extract an unfolded header value from header region [hoff, hoff+hlen).
 * Continuation lines (leading space/tab) are joined with a single space. */
pub fn header_get(base: &[u8], hoff: usize, hlen: usize, name: &str) -> String {
    let namelen = name.len();
    let h = &base[hoff..hoff + hlen];
    let mut out = String::new();
    let mut i = 0usize;
    let mut matched = false;
    while i < hlen {
        /* find end of this line */
        let mut e = i;
        while e < hlen && h[e] != b'\n' {
            e += 1;
        }
        let linestart = i;
        let mut lineend = e; /* exclusive of '\n' */
        if lineend > linestart && h[lineend - 1] == b'\r' {
            lineend -= 1;
        }
        if lineend == linestart {
            /* blank line = end of headers */
            i = e + 1;
            if matched {
                break;
            }
            continue;
        }
        if !matched {
            if lineend - linestart > namelen
                && ci_eq(&h[linestart..linestart + namelen], name.as_bytes())
                && h[linestart + namelen] == b':'
            {
                matched = true;
                let mut vs = linestart + namelen + 1;
                while vs < lineend && (h[vs] == b' ' || h[vs] == b'\t') {
                    vs += 1;
                }
                out.push_str(
                    &String::from_utf8_lossy(&h[vs..lineend]),
                );
            }
        } else if h[linestart] == b' ' || h[linestart] == b'\t' {
            /* continuation */
            let mut vs = linestart;
            while vs < lineend && (h[vs] == b' ' || h[vs] == b'\t') {
                vs += 1;
            }
            out.push(' ');
            out.push_str(&String::from_utf8_lossy(&h[vs..lineend]));
        } else {
            matched = false;
        }
        i = e + 1;
    }
    out.trim().to_string()
}

fn ci_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.eq_ignore_ascii_case(b)
}

/* parse "type/sub; k=v; k2="v2"" into node fields */
fn parse_content_type(v: &str, n: &mut MimeNode) {
    n.ctype = "text".into();
    n.subtype = "plain".into();
    n.boundary.clear();
    if v.is_empty() {
        return;
    }
    let mut buf = v.to_string();
    let semi = buf.find(';');
    if let Some(si) = semi {
        buf.truncate(si);
    }
    let buf = buf.trim().to_ascii_lowercase();
    if let Some(slash) = buf.find('/') {
        n.subtype = buf[slash + 1..].trim().to_string();
        n.ctype = buf[..slash].trim().to_string();
    } else {
        n.ctype = buf.clone();
    }

    /* scan params for boundary */
    let semi_pos = match semi {
        Some(p) => p,
        None => return,
    };
    let params = &v[semi_pos + 1..];
    let mut p = params;
    loop {
        p = p.trim_start_matches([' ', '\t']);
        let eq = match p.find('=') {
            Some(e) => e,
            None => break,
        };
        let key = p[..eq].trim().to_ascii_lowercase();
        let mut val = &p[eq + 1..];
        /* value runs to an unquoted ';' */
        let mut end = 0usize;
        let mut inq = false;
        let vb = val.as_bytes();
        let mut i = 0;
        while i < vb.len() {
            if vb[i] == b'"' && (i == 0 || vb[i - 1] != b'\\') {
                inq = !inq;
            } else if vb[i] == b';' && !inq {
                break;
            }
            i += 1;
            end = i;
        }
        val = &val[..end.min(val.len())];
        let val = val.trim();
        /* strip quotes */
        let a = val.strip_prefix('"').unwrap_or(val);
        let a = a.strip_suffix('"').unwrap_or(a);
        if key == "boundary" {
            n.boundary = a.to_string();
        }
        if end >= vb.len() {
            break;
        }
        p = &p[eq + 1 + end..];
    }
}

fn mime_parse_d(base: &[u8], off: usize, rlen: usize, depth: usize) -> Option<MimeNode> {
    if off + rlen > base.len() {
        return None;
    }
    let mut n = MimeNode {
        is_multipart: false,
        ctype: String::new(),
        subtype: String::new(),
        boundary: String::new(),
        encoding: String::new(),
        content_id: String::new(),
        hdr_off: off,
        hdr_len: rlen,
        body_off: off + rlen,
        body_len: 0,
        lines: 0,
        child: None,
        children: Vec::new(),
    };
    /* find_blank_line() reports its hit relative to base+off: convert to an
     * ABSOLUTE offset once here */
    let rel = crate::util::find_blank_line(&base[off..off + rlen]);
    let body_start = match rel {
        Some(r) => off + r,
        None => off + rlen, /* fallback: headers only, no body */
    };
    n.hdr_off = off;
    n.hdr_len = body_start - off; /* includes terminating blank line */
    n.body_off = body_start;
    n.body_len = off + rlen - body_start;
    n.lines = if n.body_len != 0 {
        count_lines(base, n.body_off, n.body_len)
    } else {
        0
    };

    let ct = header_get(base, n.hdr_off, n.hdr_len, "Content-Type");
    parse_content_type(&ct, &mut n);
    let enc = header_get(base, n.hdr_off, n.hdr_len, "Content-Transfer-Encoding");
    let enc = enc.trim().to_string();
    n.encoding = if enc.is_empty() {
        "7BIT".into()
    } else {
        enc.to_ascii_uppercase()
    };
    n.content_id = header_get(base, n.hdr_off, n.hdr_len, "Content-ID")
        .trim()
        .to_string();

    if depth >= MIME_MAX_DEPTH {
        return Some(n); /* opaque leaf: headers parsed, body not expanded */
    }

    if n.ctype.eq_ignore_ascii_case("multipart") && !n.boundary.is_empty() && n.body_len > 0 {
        n.is_multipart = true;
        split_multipart(&mut n, base, depth);
    } else if n.ctype.eq_ignore_ascii_case("message")
        && n.subtype.eq_ignore_ascii_case("rfc822")
        && n.body_len > 0
    {
        n.child = mime_parse_d(base, n.body_off, n.body_len, depth + 1).map(Box::new);
    }
    Some(n)
}

/* split a multipart body into child nodes */
fn split_multipart(n: &mut MimeNode, base: &[u8], depth: usize) {
    let db = format!("--{}", n.boundary);
    let dlen = db.len();
    let off = n.body_off;
    let end = n.body_off + n.body_len;
    let mut in_part = false;
    let mut part_start = 0usize;

    let mut i = off;
    while i < end {
        let mut e = i;
        while e < base.len() && base[e] != b'\n' {
            e += 1;
        }
        let cs = i;
        let mut ce = e;
        if ce > cs && base[ce - 1] == b'\r' {
            ce -= 1;
        }
        let ll = ce - cs;
        if ll >= dlen && &base[cs..cs + dlen] == db.as_bytes() {
            let is_end = ll >= dlen + 2 && base[cs + dlen] == b'-' && base[cs + dlen + 1] == b'-';
            if in_part {
                let child = mime_parse_d(
                    base,
                    part_start,
                    if cs > part_start { cs - part_start } else { 0 },
                    depth + 1,
                );
                if let Some(c) = child {
                    n.children.push(c);
                }
                in_part = false;
            }
            if is_end {
                break;
            }
            in_part = true;
            part_start = e + 1;
        }
        if e >= base.len() {
            break;
        }
        i = e + 1;
    }
    if in_part {
        let child = mime_parse_d(
            base,
            part_start,
            if end > part_start { end - part_start } else { 0 },
            depth + 1,
        );
        if let Some(c) = child {
            n.children.push(c);
        }
    }
}

pub fn mime_parse(base: &[u8], off: usize, rlen: usize) -> Option<MimeNode> {
    mime_parse_d(base, off, rlen, 0)
}

/* walk a part path (1-based indices) */
pub fn find_part<'a>(root: &'a MimeNode, path: &[usize]) -> Option<&'a MimeNode> {
    let mut cur = root;
    for &idx in path {
        if idx < 1 {
            return None;
        }
        let next = if cur.is_multipart {
            if idx <= cur.children.len() {
                Some(&cur.children[idx - 1])
            } else {
                None
            }
        } else if let Some(child) = &cur.child {
            if idx == 1 {
                Some(child.as_ref())
            } else {
                None
            }
        } else {
            None
        };
        cur = next?;
    }
    Some(cur)
}

/* append matching (or non-matching when invert) header fields to out, with
 * the trailing blank line, per IMAP HEADER.FIELDS semantics */
pub fn header_fields_filter(
    base: &[u8],
    hoff: usize,
    hlen: usize,
    fields: &[&str],
    invert: bool,
    out: &mut Vec<u8>,
) {
    let h = &base[hoff..hoff + hlen];
    let mut i = 0usize;
    while i < hlen {
        let mut e = i;
        while e < hlen && h[e] != b'\n' {
            e += 1;
        }
        let linestart = i;
        let mut lineend = e;
        if lineend > linestart && h[lineend - 1] == b'\r' {
            lineend -= 1;
        }
        if lineend == linestart {
            /* blank line: stop (it is emitted by the caller) */
            break;
        }
        /* block = this line + continuations */
        let mut bend = e + 1; /* include newline */
        while bend < hlen && (h[bend] == b' ' || h[bend] == b'\t') {
            let mut e2 = bend;
            while e2 < hlen && h[e2] != b'\n' {
                e2 += 1;
            }
            bend = e2 + 1;
        }
        /* check match: field-name at line start followed by ':' */
        let mut match_ = false;
        for f in fields {
            let fl = f.len();
            if lineend - linestart > fl
                && ci_eq(&h[linestart..linestart + fl], f.as_bytes())
                && h[linestart + fl] == b':'
            {
                match_ = true;
                break;
            }
        }
        if match_ != invert && bend > i {
            out.extend_from_slice(&h[i..bend]);
        }
        i = if bend > i { bend } else { e + 1 };
    }
    out.extend_from_slice(b"\r\n");
}