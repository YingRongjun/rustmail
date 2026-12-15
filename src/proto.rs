/* proto.rs - the connection abstraction the protocol servers speak over
 * (replaces the C fd + OpenSSL SSL + RBuf trio).
 *
 * One ProtoConn per connection, owned by its thread: either a plain
 * TcpStream or a TlsStream (implicit TLS, or after a STARTTLS/STLS
 * upgrade). Reads are buffered like the C RBuf (8 KiB); a socket timeout
 * reads as EOF for the protocol loops, exactly like SO_RCVTIMEO did.
 */
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;

use crate::tls::TlsStream;

const RBUF_CAP: usize = 8192;

pub enum LineRes {
    /* a line, trailing CR/LF stripped */
    Line(Vec<u8>),
    /* end of stream (also: a line too long for the cap — the C original
     * treats -1 and -2 alike and hangs up) */
    Eof,
}

pub struct ProtoConn {
    stream: Option<TcpStream>,
    tls: Option<TlsStream>,
    rbuf: Vec<u8>,
    rpos: usize,
    peer: String,
    timeouts: Duration,
}

impl ProtoConn {
    pub fn plain(stream: TcpStream, peer: String, timeouts: Duration) -> ProtoConn {
        let _ = stream.set_read_timeout(Some(timeouts));
        let _ = stream.set_write_timeout(Some(timeouts));
        ProtoConn {
            stream: Some(stream),
            tls: None,
            rbuf: Vec::with_capacity(RBUF_CAP),
            rpos: 0,
            peer,
            timeouts,
        }
    }

    pub fn peer(&self) -> &str {
        &self.peer
    }

    pub fn tls_active(&self) -> bool {
        self.tls.is_some()
    }

    /* STARTTLS/STLS upgrade: handshake on the existing stream, then drop
     * the buffered plaintext (RFC 3207) */
    pub fn upgrade(&mut self, config: Arc<ServerConfig>) -> io::Result<()> {
        let stream = self
            .stream
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "already TLS"))?;
        let tls = TlsStream::accept(stream, config)?;
        tls.set_timeouts(self.timeouts);
        self.tls = Some(tls);
        self.discard_buffered();
        Ok(())
    }

    fn fill(&mut self) -> bool {
        /* returns true when rbuf holds unread bytes */
        if self.rpos < self.rbuf.len() {
            return true;
        }
        let mut tmp = vec![0u8; RBUF_CAP];
        let n = match self.tls.as_mut() {
            Some(t) => match t.read(&mut tmp) {
                Ok(n) => n,
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    return false
                }
                Err(_) => return false,
            },
            None => {
                let s = self.stream.as_mut().expect("stream moved");
                match s.read(&mut tmp) {
                    Ok(n) => n,
                    Err(ref e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut =>
                    {
                        return false
                    }
                    Err(_) => return false,
                }
            }
        };
        if n == 0 {
            return false;
        }
        self.rbuf.clear();
        self.rbuf.extend_from_slice(&tmp[..n]);
        self.rpos = 0;
        true
    }

    /* read one line, stripping trailing CRLF (also accepts bare LF).
     * None on EOF; a line of cap or more bytes is also None (the C
     * original returns -2 and its callers hang up on it). Lines may span
     * several reads — they are accumulated here, like the C RBuf does. */
    pub fn read_line(&mut self, cap: usize) -> LineRes {
        let mut acc: Vec<u8> = Vec::new();
        loop {
            if self.rpos < self.rbuf.len() {
                if let Some(rel) = self.rbuf[self.rpos..].iter().position(|&c| c == b'\n') {
                    let end = self.rpos + rel;
                    acc.extend_from_slice(&self.rbuf[self.rpos..end]);
                    self.rpos = end + 1;
                    if acc.last() == Some(&b'\r') {
                        acc.pop();
                    }
                    if acc.len() >= cap {
                        return LineRes::Eof;
                    }
                    return LineRes::Line(acc);
                }
                /* no newline yet: accumulate what we have */
                let take = self.rbuf.len() - self.rpos;
                if acc.len() + take >= cap {
                    self.rpos = self.rbuf.len();
                    return LineRes::Eof;
                }
                acc.extend_from_slice(&self.rbuf[self.rpos..]);
                self.rpos = self.rbuf.len();
            }
            if !self.fill() {
                /* EOF: a final chunk without newline is accepted, like C */
                if !acc.is_empty() {
                    if acc.last() == Some(&b'\r') {
                        acc.pop();
                    }
                    return LineRes::Line(acc);
                }
                return LineRes::Eof;
            }
        }
    }

    /* read exactly n raw bytes; None on EOF/error */
    pub fn read_bytes(&mut self, n: usize) -> Option<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        while out.len() < n {
            if self.rpos >= self.rbuf.len() && !self.fill() {
                return None;
            }
            let take = (self.rbuf.len() - self.rpos).min(n - out.len());
            out.extend_from_slice(&self.rbuf[self.rpos..self.rpos + take]);
            self.rpos += take;
        }
        Some(out)
    }

    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some(t) = self.tls.as_mut() {
            let mut off = 0;
            while off < data.len() {
                let n = t.write(&data[off..])?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero"));
                }
                off += n;
            }
            t.flush()
        } else {
            let s = self.stream.as_mut().expect("stream moved");
            s.write_all(data)
        }
    }

    pub fn write_str(&mut self, s: &str) -> io::Result<()> {
        self.write_all(s.as_bytes())
    }

    /* send data over the connection with POP3/SMTP dot-stuffing */
    pub fn write_stuffed(&mut self, data: &[u8]) -> io::Result<()> {
        let len = data.len();
        let mut i = 0;
        while i < len {
            let mut e = i;
            while e < len && data[e] != b'\n' {
                e += 1;
            }
            let mut linestart = i;
            while linestart < e && data[linestart] == b'\r' {
                linestart += 1; /* skip leading CRs for the dot check */
            }
            if linestart < e && data[linestart] == b'.' {
                self.write_all(b".")?;
            }
            self.write_all(&data[i..e])?;
            if e < len {
                self.write_all(b"\n")?;
                i = e + 1;
            } else {
                /* final line without newline: terminate it cleanly */
                self.write_all(b"\r\n")?;
                i = e;
            }
        }
        if len == 0 {
            self.write_all(b"\r\n")?;
        }
        Ok(())
    }

    /* drop buffered plaintext (after a STARTTLS/STLS upgrade) */
    pub fn discard_buffered(&mut self) {
        self.rbuf.clear();
        self.rpos = 0;
    }

    /* best-effort close_notify on the way out */
    pub fn close(&mut self) {
        if let Some(t) = self.tls.as_mut() {
            t.shutdown_quiet();
        }
    }

    /* implicit-TLS handshake before the protocol greeting (tls.c's
     * tls_accept_conn): returns false when the connection should close */
    pub fn implicit_handshake(
        &mut self,
        tls: &Option<Arc<ServerConfig>>,
        kind: &str,
        peer: &str,
    ) -> bool {
        match tls {
            Some(t) => match self.upgrade(t.clone()) {
                Ok(()) => {
                    crate::log::msg(crate::log::INFO, "tls: handshake ok");
                    crate::log::msg(
                        crate::log::INFO,
                        format!("{}: TLS session from {}", kind, peer),
                    );
                    true
                }
                Err(e) => {
                    /* the peer went away mid-handshake (scanners, the
                     * console's status checks): nothing is wrong at this
                     * end — INFO, not ERROR (tls.c's tls_peer_closed) */
                    let s = e.to_string();
                    if e.kind() == io::ErrorKind::UnexpectedEof
                        || e.kind() == io::ErrorKind::ConnectionReset
                        || e.kind() == io::ErrorKind::BrokenPipe
                        || s.contains("peer closed")
                        || s.contains("unexpected end")
                    {
                        crate::log::msg(
                            crate::log::INFO,
                            "tls: peer closed the connection during the handshake",
                        );
                    } else {
                        crate::log::msg(
                            crate::log::ERROR,
                            format!("tls: handshake failed: {}", e),
                        );
                    }
                    false
                }
            },
            None => false,
        }
    }
}

/* the peer address string of a freshly accepted stream */
pub fn peer_of(stream: &TcpStream) -> String {
    match stream.peer_addr() {
        Ok(a) => a.ip().to_string(),
        Err(_) => "unknown".to_string(),
    }
}