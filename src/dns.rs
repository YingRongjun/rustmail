/* dns.rs - minimal MX resolver for outbound delivery (port of dns.c).
 *
 * Hand-rolled UDP queries against the nameservers listed in
 * /etc/resolv.conf — no resolver-library dependency. Handles the parts of
 * RFC 1035 that mail routing needs: label compression, MX records with
 * preference sorting, and the RFC 5321 §5.1 implicit-MX fallback (a domain
 * with no MX records is used directly as the mail host).
 */
use std::fs;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

const DNS_MAX_SERVERS: usize = 3;
const DNS_MSG_MAX: usize = 1024;
const DNS_TIMEOUT: Duration = Duration::from_millis(5000);

/* ------------------------------------------------------------------ */
/* name encoding / decoding                                            */
/* ------------------------------------------------------------------ */

/* append the wire-format question name; returns new offset or None */
fn enc_name(buf: &mut Vec<u8>, off: usize, name: &str) -> Option<usize> {
    let mut off = off;
    let mut p = name;
    loop {
        let dot = p.find('.');
        let (lab, rest) = match dot {
            Some(d) => (&p[..d], &p[d + 1..]),
            None => (p, ""),
        };
        if lab.is_empty() || lab.len() > 63 {
            return None;
        }
        buf.push(lab.len() as u8);
        buf.extend_from_slice(lab.as_bytes());
        off += 1 + lab.len();
        if rest.is_empty() {
            break;
        }
        p = rest;
    }
    buf.push(0);
    Some(off + 1)
}

/* skip a (possibly compressed) name starting at off; returns next offset */
fn skip_name(msg: &[u8], mut off: usize) -> Option<usize> {
    for _ in 0..16 {
        if off >= msg.len() {
            return None;
        }
        let c = msg[off];
        if c == 0 {
            return Some(off + 1);
        }
        if c & 0xC0 == 0xC0 {
            if off + 1 >= msg.len() {
                return None;
            }
            return Some(off + 2); /* pointer: name ends here */
        }
        off += 1 + c as usize;
    }
    None
}

/* decode a (possibly compressed) name; returns (name, next offset) */
fn decode_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end: Option<usize> = None;
    for _ in 0..16 {
        if off >= msg.len() {
            return None;
        }
        let c = msg[off];
        if c == 0 {
            if end.is_none() {
                end = Some(off + 1);
            }
            break;
        }
        if c & 0xC0 == 0xC0 {
            if off + 1 >= msg.len() {
                return None;
            }
            if end.is_none() {
                end = Some(off + 2);
            }
            off = (((c & 0x3F) as usize) << 8) | msg[off + 1] as usize;
            continue;
        }
        if off + 1 + c as usize > msg.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(&msg[off + 1..off + 1 + c as usize]));
        off += 1 + c as usize;
    }
    let end = end?;
    Some((out, end))
}

/* ------------------------------------------------------------------ */
/* resolver endpoints                                                  */
/* ------------------------------------------------------------------ */

fn load_nameservers() -> Vec<String> {
    let mut srv = Vec::new();
    let content = match fs::read_to_string("/etc/resolv.conf") {
        Ok(c) => c,
        Err(_) => return srv,
    };
    for ln in content.lines() {
        if srv.len() >= DNS_MAX_SERVERS {
            break;
        }
        let p = ln.trim_start_matches([' ', '\t']);
        if !p.starts_with("nameserver") {
            continue;
        }
        let p = p["nameserver".len()..]
            .trim_start_matches([' ', '\t']);
        let e = p
            .find(|c: char| c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '#')
            .unwrap_or(p.len());
        let host = &p[..e];
        if !host.is_empty() {
            srv.push(host.to_string());
        }
    }
    srv
}

fn dns_id() -> u16 {
    /* unpredictable transaction ID: an off-path spoofer must guess both
     * the ID and the kernel-assigned source port */
    let b = crate::util::random_bytes(2);
    ((b[0] as u16) << 8) | b[1] as u16
}

/* one UDP round trip; fills msg. Returns the RCODE or None.
 * Anti-spoofing: transaction ID must match, QR must be a response, the
 * datagram must come FROM the queried server, and the question section
 * must echo the name/type we asked (RFC 5452 checks). */
fn dns_query(
    server: &str,
    domain: &str,
    q: &[u8],
    id: u16,
) -> Option<(u8, Vec<u8>)> {
    let dst: SocketAddr = server
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 53))?;

    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(DNS_TIMEOUT)).ok()?;
    sock.send_to(q, dst).ok()?;

    let mut msg = vec![0u8; DNS_MSG_MAX];
    /* tolerate the occasional lost datagram: one re-send */
    for _ in 0..2 {
        let (n, from) = match sock.recv_from(&mut msg) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if n < 12 {
            continue;
        }
        let rid = ((msg[0] as u16) << 8) | msg[1] as u16;
        if rid != id {
            continue;
        }
        if msg[2] & 0x80 == 0 {
            continue; /* QR=0: this is a query, not an answer */
        }
        if from != dst {
            continue; /* not from the server we asked */
        }
        /* question section must echo our name/type/class */
        let (qecho, qend) = decode_name(&msg[..n], 12)?;
        if qend + 4 > n {
            continue;
        }
        if !qecho.eq_ignore_ascii_case(domain) {
            continue;
        }
        let qt = ((msg[qend] as u16) << 8) | msg[qend + 1] as u16;
        let qc = ((msg[qend + 2] as u16) << 8) | msg[qend + 3] as u16;
        if qt != 15 || qc != 1 {
            continue; /* not MX/IN echo */
        }
        return Some((msg[3] & 0x0F, msg[..n].to_vec()));
    }
    None
}

struct MxRec {
    pref: i64,
    host: String,
}

pub enum MxResult {
    /* domain does not exist (NXDOMAIN) */
    NotFound,
    /* resolver unreachable */
    Unreachable,
    /* hosts in MX priority order (implicit-MX fallback included) */
    Hosts(Vec<String>),
}

pub fn mx_lookup(domain: &str, maxh: usize) -> MxResult {
    let srv = load_nameservers();
    if srv.is_empty() {
        return MxResult::Unreachable;
    }

    let mut q = vec![0u8; 12];
    if enc_name(&mut q, 12, domain).is_none() {
        return MxResult::Unreachable;
    }
    let id = dns_id();
    q[0] = (id >> 8) as u8;
    q[1] = (id & 0xFF) as u8;
    q[2] = 0x01; /* RD */
    q[4] = 0;
    q[5] = 1; /* QDCOUNT = 1 */
    q.push(0);
    q.push(15); /* QTYPE = MX */
    q.push(0);
    q.push(1); /* QCLASS = IN */

    let mut recs: Vec<MxRec> = Vec::new();
    let mut rcode: Option<u8> = None;

    for s in &srv {
        let (rc, msg) = match dns_query(s, domain, &q, id) {
            Some(v) => v,
            None => continue, /* timeout / unreachable */
        };
        rcode = Some(rc);
        if rc == 3 {
            return MxResult::NotFound; /* NXDOMAIN */
        }
        if rc != 0 {
            continue; /* SERVFAIL etc: try next server */
        }

        /* walk the answer section */
        let mut off = match skip_name(&msg, 12) {
            Some(o) => o,
            None => continue,
        };
        if off + 4 > msg.len() {
            continue;
        }
        off += 4; /* QTYPE + QCLASS */
        let ancount = ((msg[6] as usize) << 8) | msg[7] as usize;
        for _ in 0..ancount {
            if recs.len() >= 16 {
                break;
            }
            off = match skip_name(&msg, off) {
                Some(o) => o,
                None => break,
            };
            if off + 10 > msg.len() {
                break;
            }
            let rtype = ((msg[off] as usize) << 8) | msg[off + 1] as usize;
            let rdlen = ((msg[off + 8] as usize) << 8) | msg[off + 9] as usize;
            off += 10;
            if off + rdlen > msg.len() {
                break;
            }
            if rtype == 15 && rdlen > 2 {
                /* MX: pref + name */
                let pref = ((msg[off] as i64) << 8) | msg[off + 1] as i64;
                match decode_name(&msg, off + 2) {
                    Some((host, _)) => {
                        recs.push(MxRec { pref, host });
                    }
                    None => break,
                }
            }
            off += rdlen;
        }
        break; /* got a usable answer */
    }

    if rcode.is_none() {
        return MxResult::Unreachable; /* no resolver reachable */
    }
    if recs.is_empty() {
        /* RFC 5321 implicit MX: the domain itself */
        if maxh < 1 {
            return MxResult::Hosts(Vec::new());
        }
        return MxResult::Hosts(vec![domain.to_string()]);
    }
    recs.sort_by_key(|r| r.pref);
    let n = recs.len().min(maxh);
    MxResult::Hosts(recs.iter().take(n).map(|r| r.host.clone()).collect())
}