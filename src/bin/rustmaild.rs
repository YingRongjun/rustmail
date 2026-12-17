/* rustmaild.rs - the daemon: runs SMTP/POP3/IMAP listeners, thread-per-connection
 * (port of main.c; the C original forks, Rust threads — the per-connection
 * state and the connection accounting are the same).
 *
 * The daemon runs in the foreground; lifecycle management (backgrounding,
 * restart-on-crash, logging) is expected to be done by the systemd user
 * service (see systemd/rustmail.service). There is deliberately no -d option.
 *
 * Usage: rustmaild [-c config.json] [--service smtp|pop3|imap] [--max-conns N]
 */
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustls::ServerConfig;

use rustmail::config::{self, Config};
use rustmail::imap;
use rustmail::log;
use rustmail::outbound;
use rustmail::pop3;
use rustmail::proto::ProtoConn;
use rustmail::smtp;
use rustmail::tls;
use rustmail::util;

const MAX_TRACKED_IPS: usize = 1024;
const MAX_ACTIVE_CONNS_CAP: usize = 2048;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Smtp,
    Pop3,
    Imap,
}

impl Kind {
    fn timeout(self) -> std::time::Duration {
        match self {
            Kind::Smtp => smtp::TIMEOUT,
            Kind::Pop3 => pop3::TIMEOUT,
            Kind::Imap => imap::TIMEOUT,
        }
    }
}

#[derive(Clone, Copy)]
struct Service {
    port: i64,
    implicit_tls: bool,
    kind: Kind,
}

static RUN: AtomicBool = AtomicBool::new(true);

extern "C" fn on_signal(_sig: libc::c_int) {
    RUN.store(false, Ordering::Relaxed);
}

fn usage() {
    eprint!(
        "rustmaild - SMTP/POP3/IMAP mail server\n\
         usage: rustmaild [-c config.json] [--service smtp|pop3|imap]\n\
         \x20             [--max-conns N]\n\
         \x20 -c <file>    configuration file (default: config.json;\n\
         \x20              auto-generated with defaults if missing)\n\
         \x20 --service X  run only one service (smtp, pop3 or imap)\n\
         \x20 --max-conns N  test mode: serve connections sequentially in-process\n\
         \x20              (no threads) and exit after N\n\
         \x20 -h, --help   this help\n\
         The daemon runs in the foreground; use the systemd user service\n\
         (systemd/rustmail.service) to manage it in the background.\n"
    );
}

/* serve exactly one connection (the C child's whole job) */
fn serve_conn(
    stream: TcpStream,
    s: &Service,
    cfg: &Config,
    tls: &Option<Arc<ServerConfig>>,
) {
    let peer = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let mut conn = ProtoConn::plain(stream, peer, s.kind.timeout());
    match s.kind {
        Kind::Smtp => smtp::serve(&mut conn, cfg, tls, s.implicit_tls),
        Kind::Pop3 => pop3::serve(&mut conn, cfg, tls, s.implicit_tls),
        Kind::Imap => imap::serve(&mut conn, cfg, tls, s.implicit_tls),
    }
    conn.close();
}

fn main() {
    /* review 9: refuse to run a network-facing mail daemon as root */
    if unsafe { libc::geteuid() } == 0 {
        eprint!(
            "rustmaild: refusing to run as root\n\
             \x20 a network-facing mail daemon must not run with full root\n\
             \x20 privileges. Use the systemd user service (systemd/rustmail.service);\n\
             \x20 binding ports below 1024 is covered by the cap_net_bind_service\n\
             \x20 file capability (scripts/grant_bind.sh).\n"
        );
        std::process::exit(1);
    }

    let mut conf: Option<String> = None;
    let mut service: Option<String> = None;
    let mut max_conns: Option<i64> = None;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-c" if i + 1 < args.len() => {
                conf = Some(args[i + 1].clone());
                i += 2;
            }
            "--service" if i + 1 < args.len() => {
                service = Some(args[i + 1].clone());
                i += 2;
            }
            "--max-conns" if i + 1 < args.len() => {
                max_conns = args[i + 1].parse().ok();
                i += 2;
            }
            "-h" | "--help" => {
                usage();
                return;
            }
            _ => {
                usage();
                std::process::exit(1);
            }
        }
    }
    let conf = conf.unwrap_or_else(|| config::DEFAULT_CONFIG_FILE.to_string());

    /* config load: a missing default file is created with defaults; an
     * existing but unreadable or malformed config is never overwritten */
    let cfg = match Config::load(&conf) {
        Ok(c) => c,
        Err(config::LoadError::NotFound) if conf == config::DEFAULT_CONFIG_FILE => {
            log::msg(log::INFO, format!("config: {} not found, writing defaults", conf));
            let c = Config::defaults();
            if c.write(&conf).is_err() {
                eprintln!("rustmaild: cannot create {}", conf);
            }
            c
        }
        Err(config::LoadError::InvalidJson) => {
            eprintln!(
                "rustmaild: config file '{}' is not valid JSON — fix it (it will not be overwritten)",
                conf
            );
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("rustmaild: cannot load config file '{}' ({})", conf, e);
            std::process::exit(1);
        }
    };

    /* security policy: plaintext CLIENT ports are forbidden outright;
     * smtp_port=25 is the one exception (MX reception, STARTTLS) */
    if cfg.pop3_port > 0 || cfg.imap_port > 0 {
        eprint!(
            "rustmaild: refusing to start — plaintext client ports are forbidden\n\
             \x20       (pop3_port={} imap_port={}; both must be 0).\n\
             \x20       Serve POP3S/IMAPS via pop3s_port/imaps_port.\n\
             \x20       smtp_port=25 is allowed as the MX reception port (STARTTLS).\n",
            cfg.pop3_port, cfg.imap_port
        );
        std::process::exit(1);
    }

    log::set_level(if cfg.verbose != 0 { log::DEBUG } else { log::INFO });
    let _ = util::mkdir_p(&cfg.data_dir);

    /* per-source and global connection limits (review round 4) */
    let mut max_per_ip = cfg.max_conn_per_ip;
    if max_per_ip < 1 || max_per_ip > MAX_TRACKED_IPS as i64 {
        max_per_ip = MAX_TRACKED_IPS as i64;
    }
    let mut max_total = cfg.max_conns_total;
    if max_total < 1 || max_total > MAX_ACTIVE_CONNS_CAP as i64 {
        max_total = 64;
    }

    unsafe {
        libc::signal(
            libc::SIGTERM,
            on_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            on_signal as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let tls_cfg = tls::load_server_config(&cfg.tls_cert, &cfg.tls_key);
    if tls_cfg.is_none()
        && (cfg.smtps_port > 0 || cfg.pop3s_port > 0 || cfg.imaps_port > 0)
    {
        log::msg(
            log::ERROR,
            "tls: implicit TLS ports requested but the server context is not \
             available (check tls_cert/tls_key)",
        );
    }

    let cfg = Arc::new(cfg);

    /* the service list */
    let mut services: Vec<Service> = Vec::new();
    let all = service.is_none();
    let want = |s: &Option<String>, name: &str| all || s.as_deref() == Some(name);
    if want(&service, "smtp") && cfg.smtp_port > 0 {
        services.push(Service { port: cfg.smtp_port, implicit_tls: false, kind: Kind::Smtp });
    }
    if want(&service, "pop3") && cfg.pop3_port > 0 {
        services.push(Service { port: cfg.pop3_port, implicit_tls: false, kind: Kind::Pop3 });
    }
    if want(&service, "imap") && cfg.imap_port > 0 {
        services.push(Service { port: cfg.imap_port, implicit_tls: false, kind: Kind::Imap });
    }
    if tls_cfg.is_some() {
        if cfg.smtps_port > 0 {
            services.push(Service { port: cfg.smtps_port, implicit_tls: true, kind: Kind::Smtp });
        }
        if cfg.pop3s_port > 0 {
            services.push(Service { port: cfg.pop3s_port, implicit_tls: true, kind: Kind::Pop3 });
        }
        if cfg.imaps_port > 0 {
            services.push(Service { port: cfg.imaps_port, implicit_tls: true, kind: Kind::Imap });
        }
    }
    if let Some(s) = &service {
        if s != "smtp" && s != "pop3" && s != "imap" {
            eprintln!("rustmaild: unknown service '{}'", s);
            std::process::exit(1);
        }
    }
    if services.is_empty() {
        eprintln!(
            "rustmaild: no ports configured to listen on (smtp/pop3/imap/smtps/pop3s/imaps are all 0)"
        );
        std::process::exit(1);
    }

    /* listeners */
    let mut listeners: Vec<TcpListener> = Vec::new();
    for s in &services {
        let addr = if cfg.listen_addr.is_empty() || cfg.listen_addr == "0.0.0.0" {
            "0.0.0.0".to_string()
        } else {
            cfg.listen_addr.clone()
        };
        /* listen_addr is validated as an IpAddr (webui config check), so
         * parse it as such and build the SocketAddr from parts — string
         * concatenation + SocketAddr::parse mangles bare IPv6 literals
         * ("::1:143" is unparseable) */
        let ip: std::net::IpAddr = addr
            .parse()
            .unwrap_or_else(|e| {
                eprintln!("rustmaild: bad listen address {} ({})", addr, e);
                std::process::exit(1);
            });
        let sa = std::net::SocketAddr::new(ip, s.port as u16);
        match rustmail::util::bind_reuse(sa) {
            Ok(l) => listeners.push(l),
            Err(e) => {
                eprintln!("rustmaild: cannot listen on {}:{} ({})", cfg.listen_addr, s.port, e);
                std::process::exit(1);
            }
        }
    }
    let bound_ip = listeners[0]
        .local_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "?".to_string());
    for s in &services {
        log::msg(log::INFO, format!("rustmaild listening on {}:{}", bound_ip, s.port));
    }

    /* connection accounting (main.c's g_ipconn / g_child tables) */
    let ipcounts: Arc<Mutex<HashMap<IpAddr, u32>>> = Arc::new(Mutex::new(HashMap::new()));
    let total: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let out_n: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));

    let mut served: i64 = 0;
    let mut next_out_scan: i64 = 0; /* the first scan is due at once */

    while RUN.load(Ordering::Relaxed) {
        /* poll the listeners for up to 1s */
        let mut pfds: Vec<libc::pollfd> = listeners
            .iter()
            .map(|l| libc::pollfd {
                fd: l.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let r = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 1000) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }

        /* outbound delivery runner: every 10s hand due queue items to
         * worker threads (bounded) so a slow remote MX never blocks the
         * listeners */
        let now_s = util::now();
        if now_s >= next_out_scan {
            next_out_scan = now_s + 10;
            let room = 4i64 - out_n.load(Ordering::Relaxed) as i64;
            if room > 0 {
                let nd = room.min(8) as usize;
                let paths = outbound::scan_due(&cfg, nd);
                for path in paths {
                    if out_n.load(Ordering::Relaxed) >= 4 {
                        break;
                    }
                    out_n.fetch_add(1, Ordering::Relaxed);
                    let cfg2 = cfg.clone();
                    let out_n2 = out_n.clone();
                    let _ = std::thread::spawn(move || {
                        let _ = outbound::attempt(&cfg2, &path);
                        out_n2.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }

        for (idx, pfd) in pfds.iter().enumerate() {
            if pfd.revents & libc::POLLIN == 0 {
                continue;
            }
            let (stream, addr) = match listeners[idx].accept() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let rip = addr.ip();

            if let Some(n) = max_conns {
                /* test mode: sequential in-process serving (no threads) */
                serve_conn(stream, &services[idx], &cfg, &tls_cfg);
                served += 1;
                if served >= n {
                    RUN.store(false, Ordering::Relaxed);
                    break;
                }
                continue;
            }

            /* per-source / global concurrency limit — dropped at accept(),
             * before any protocol data is read */
            {
                let mut m = ipcounts.lock().unwrap();
                let cnt = m.get(&rip).copied().unwrap_or(0);
                if total.load(Ordering::Relaxed) >= max_total as usize || cnt >= max_per_ip as u32 {
                    continue; /* stream dropped: the connection is closed */
                }
                m.insert(rip, cnt + 1);
            }
            total.fetch_add(1, Ordering::Relaxed);

            let svc = services[idx];
            let cfg2 = cfg.clone();
            let tls2 = tls_cfg.clone();
            let ipcounts2 = ipcounts.clone();
            let total2 = total.clone();
            let _ = std::thread::spawn(move || {
                serve_conn(stream, &svc, &cfg2, &tls2);
                /* release the slots */
                if let Ok(mut m) = ipcounts2.lock() {
                    if let Some(c) = m.get_mut(&rip) {
                        if *c > 0 {
                            *c -= 1;
                        }
                    }
                }
                total2.fetch_sub(1, Ordering::Relaxed);
            });
        }
    }
    log::msg(log::INFO, "rustmaild stopped");
}