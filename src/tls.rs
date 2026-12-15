/* tls.rs - rustls-backed TLS support for the mail protocols (port of
 * tls.c, OpenSSL → rustls).
 *
 * Modes:
 *   - implicit TLS  : handshake before the protocol greeting (SMTPS/POP3S/IMAPS)
 *   - STARTTLS/STLS : plaintext first, handshake after the upgrade command
 *
 * The daemon holds one server config (created once from tls_cert/tls_key);
 * each connection runs in its own thread, so a per-connection TlsStream is
 * thread-local by construction.
 */
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerifier, ServerCertVerified};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, ServerConfig,
    ServerConnection, SignatureScheme,
};

const IO_BUF: usize = 16384;

/* ------------------------------------------------------------------ */
/* opportunistic client verifier (outbound relay STARTTLS)             */
/* ------------------------------------------------------------------ */

/* The C original connects without a verification callback: any
 * certificate is accepted, matching MTA practice. rustls 0.23 has no
 * built-in NoCertVerifier any more, so this is the same thing: the chain
 * is trusted as presented and the handshake signature is accepted. */
#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

/* ------------------------------------------------------------------ */
/* server config                                                       */
/* ------------------------------------------------------------------ */

/* load cert/key and prepare the server config; None when disabled or
 * misconfigured (the server keeps running plain, like tls.c) */
pub fn load_server_config(cert_path: &str, key_path: &str) -> Option<Arc<ServerConfig>> {
    if cert_path.is_empty() || key_path.is_empty() {
        return None;
    }
    let cert_file = File::open(cert_path).ok()?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if certs.is_empty() {
        return None;
    }
    let key_file = File::open(key_path).ok()?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader).ok()??;

    #[allow(deprecated)]
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .ok()?;
    crate::log::msg(
        crate::log::INFO,
        format!("tls: server context ready (cert={})", cert_path),
    );
    Some(Arc::new(config))
}

/* ------------------------------------------------------------------ */
/* client configs                                                      */
/* ------------------------------------------------------------------ */

/* the ring provider: TLS 1.2/1.3 only, like the C original (its
 * deprecation is about post-quantum KX groups, which cmail never had) */
#[allow(deprecated)]
fn client_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/* opportunistic client: accepts any certificate (the outbound relay) */
pub fn client_no_verify() -> Arc<ClientConfig> {
    let cfg = ClientConfig::builder_with_provider(client_provider())
        .with_safe_default_protocol_versions()
        .expect("safe default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
        .with_no_client_auth();
    Arc::new(cfg)
}

/* verifying client for the spam API: bundled Mozilla roots + hostname
 * check, like the C original's SSL_VERIFY_PEER + default paths */
pub fn client_webpki() -> Arc<ClientConfig> {
    let roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let cfg = ClientConfig::builder_with_provider(client_provider())
        .with_safe_default_protocol_versions()
        .expect("safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

/* ------------------------------------------------------------------ */
/* per-connection TLS stream                                           */
/* ------------------------------------------------------------------ */

enum Conn {
    Server(ServerConnection),
    Client(ClientConnection),
}

impl Conn {
    fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        match self {
            Conn::Server(c) => c.read_tls(rd),
            Conn::Client(c) => c.read_tls(rd),
        }
    }
    fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        match self {
            Conn::Server(c) => c.write_tls(wr),
            Conn::Client(c) => c.write_tls(wr),
        }
    }
    fn process_new_packets(&mut self) -> Result<(), rustls::Error> {
        match self {
            Conn::Server(c) => c.process_new_packets().map(|_| ()),
            Conn::Client(c) => c.process_new_packets().map(|_| ()),
        }
    }
    fn read_plain(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Server(c) => c.reader().read(buf),
            Conn::Client(c) => c.reader().read(buf),
        }
    }
    fn write_plain(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Server(c) => c.writer().write(buf),
            Conn::Client(c) => c.writer().write(buf),
        }
    }
    fn is_handshaking(&self) -> bool {
        match self {
            Conn::Server(c) => c.is_handshaking(),
            Conn::Client(c) => c.is_handshaking(),
        }
    }
    fn wants_write(&self) -> bool {
        match self {
            Conn::Server(c) => c.wants_write(),
            Conn::Client(c) => c.wants_write(),
        }
    }
    fn set_buffer_limit(&mut self) {
        match self {
            Conn::Server(c) => c.set_buffer_limit(None),
            Conn::Client(c) => c.set_buffer_limit(None),
        }
    }
    fn send_close_notify(&mut self) {
        match self {
            Conn::Server(c) => c.send_close_notify(),
            Conn::Client(c) => c.send_close_notify(),
        }
    }
}

fn tls_err(e: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

pub struct TlsStream {
    stream: TcpStream,
    conn: Conn,
    /* plaintext read buffer */
    rbuf: Vec<u8>,
    rpos: usize,
    eof: bool,
}

impl TlsStream {
    /* server-side handshake on an accepted stream */
    pub fn accept(stream: TcpStream, config: Arc<ServerConfig>) -> io::Result<TlsStream> {
        let conn = ServerConnection::new(config)
            .map(Conn::Server)
            .map_err(tls_err)?;
        let mut ts = TlsStream {
            stream,
            conn,
            rbuf: Vec::new(),
            rpos: 0,
            eof: false,
        };
        ts.conn.set_buffer_limit();
        ts.handshake()?;
        Ok(ts)
    }

    /* client-side handshake (STARTTLS on the outbound relay, spam API) */
    pub fn connect(
        stream: TcpStream,
        config: Arc<ClientConfig>,
        server_name: &str,
    ) -> io::Result<TlsStream> {
        let name = ServerName::try_from(server_name.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let conn = ClientConnection::new(config, name)
            .map(Conn::Client)
            .map_err(tls_err)?;
        let mut ts = TlsStream {
            stream,
            conn,
            rbuf: Vec::new(),
            rpos: 0,
            eof: false,
        };
        ts.conn.set_buffer_limit();
        ts.handshake()?;
        Ok(ts)
    }

    fn handshake(&mut self) -> io::Result<()> {
        let mut tmp = vec![0u8; IO_BUF];
        while self.conn.is_handshaking() {
            let n = match self.stream.read(&mut tmp) {
                Ok(n) => n,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "handshake timed out",
                    ))
                }
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed the connection during the handshake",
                ));
            }
            self.feed(&tmp[..n])?;
            while self.conn.wants_write() {
                if self.conn.write_tls(&mut self.stream)? == 0 {
                    break;
                }
            }
        }
        Ok(())
    }

    /* Feed n socket bytes into rustls and process them. The deframer
     * absorbs at most ~4 KiB per read_tls call (READ_SIZE), so a single
     * call would silently drop the rest of a 16 KiB chunk — loop until
     * the chunk is consumed, draining the decrypted plaintext in
     * between (an empty reader buffer is Err(WouldBlock), not Ok(0)). */
    fn feed(&mut self, chunk: &[u8]) -> io::Result<()> {
        let mut off = 0usize;
        let mut stalls = 0u32;
        while off < chunk.len() {
            self.drain_plaintext();
            match self.conn.read_tls(&mut &chunk[off..]) {
                Ok(got) => {
                    if got == 0 {
                        stalls += 1;
                    } else {
                        off += got;
                        stalls = 0;
                    }
                }
                Err(ref e)
                    if e.kind() == io::ErrorKind::Other
                        || e.kind() == io::ErrorKind::InvalidData =>
                {
                    /* "received plaintext buffer full" / "message buffer
                     * full": drain and process, then retry */
                    stalls += 1;
                }
                Err(e) => return Err(e),
            }
            if stalls > 16 {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "tls feed stalled",
                ));
            }
            self.process_packets()?;
        }
        self.process_packets()?;
        /* TLS 1.3 can coalesce application data with the Finished record:
         * whatever that final process decrypted must reach rbuf now, or the
         * caller's next read blocks on a socket that has no more data. */
        self.drain_plaintext();
        Ok(())
    }

    /* rustls → self.rbuf; ends at the first empty/WouldBlock reader */
    fn drain_plaintext(&mut self) {
        let mut tmp = [0u8; IO_BUF];
        loop {
            match self.conn.read_plain(&mut tmp) {
                Ok(0) => break,
                Ok(k) => self.rbuf.extend_from_slice(&tmp[..k]),
                Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    self.eof = true;
                    break;
                }
                Err(_) => break,
            }
        }
    }

    /* process decrypted records; a peer-gone error reads as EOF */
    fn process_packets(&mut self) -> io::Result<()> {
        match self.conn.process_new_packets() {
            Ok(_) => Ok(()),
            Err(e) => {
                let s = e.to_string();
                if s.contains("unexpected end of data")
                    || s.contains("peer closed")
                    || s.contains("Connection reset")
                {
                    self.eof = true;
                    Ok(())
                } else {
                    Err(tls_err(e))
                }
            }
        }
    }

    pub fn set_timeouts(&self, t: Duration) {
        let _ = self.stream.set_read_timeout(Some(t));
        let _ = self.stream.set_write_timeout(Some(t));
    }

    pub fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.peer_addr().ok()
    }

    /* feed the TLS layer until plaintext is available or the peer is done */
    fn fill(&mut self) -> io::Result<bool> {
        let mut tmp = vec![0u8; IO_BUF];
        loop {
            if self.rpos < self.rbuf.len() {
                return Ok(true);
            }
            if self.eof {
                return Ok(false);
            }
            /* plaintext already decrypted into the rustls reader (e.g. app
             * data coalesced with the handshake's Finished record) counts */
            self.drain_plaintext();
            if self.rpos < self.rbuf.len() {
                return Ok(true);
            }
            let n = match self.stream.read(&mut tmp) {
                Ok(n) => n,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    /* a socket timeout reads as EOF for the protocol loops,
                     * like the C original's SO_RCVTIMEO */
                    self.eof = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if n == 0 {
                self.eof = true;
                continue;
            }
            self.feed(&tmp[..n])?;
            self.drain_plaintext();
        }
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.fill()? {
            return Ok(0);
        }
        let n = (self.rbuf.len() - self.rpos).min(buf.len());
        buf[..n].copy_from_slice(&self.rbuf[self.rpos..self.rpos + n]);
        self.rpos += n;
        Ok(n)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.conn.write_plain(buf)?;
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut self.stream)? == 0 {
                break;
            }
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut self.stream)? == 0 {
                break;
            }
        }
        self.stream.flush()
    }
}

impl TlsStream {
    /* write everything, flushing the TLS layer */
    pub fn write_all_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        let mut off = 0;
        while off < data.len() {
            let n = self.write(&data[off..])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero"));
            }
            off += n;
        }
        self.flush()
    }

    /* best-effort close_notify */
    pub fn shutdown_quiet(&mut self) {
        self.conn.send_close_notify();
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut self.stream).is_err() {
                break;
            }
        }
        let _ = self.stream.flush();
    }

    /* discard buffered plaintext (after a STARTTLS/STLS upgrade) */
    pub fn discard_buffered(&mut self) {
        self.rbuf.clear();
        self.rpos = 0;
        self.eof = false;
    }
}