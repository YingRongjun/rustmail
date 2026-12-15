/* rustmailweb.rs - the web management UI (port of the Go webapp's main):
 * flags, the root/unit defaults, the TLS decision (C-8) and the listener.
 *
 * Usage: rustmailweb [-root <dir>] [-addr 0.0.0.0:8090] [-unit rustmail]
 */
use std::path::PathBuf;
use std::sync::Arc;

use rustmail::config::Config;
use rustmail::tls;
use rustmail::webui::{self, App};

fn usage() {
    eprint!(
        "rustmailweb - rustmail web management UI\n\
         usage: rustmailweb [-root <dir>] [-addr <host:port>] [-unit <name>]\n\
         \x20 -root <dir>  rustmail installation directory (default $HOME/rustmail)\n\
         \x20 -addr  <a:p>  HTTP listen address (default 0.0.0.0:8090)\n\
         \x20 -unit  <name>  systemd unit of the mail daemon (default rustmail)\n"
    );
}

fn main() {
    /* review 9: the web admin can restart services and change passwords —
     * running it as root turns any web-layer bug into a full machine
     * compromise, and root-owned files would break the user service */
    if unsafe { libc::geteuid() } == 0 {
        eprintln!(
            "rustmailweb: refusing to run as root — use the systemd user service \
             (systemd/rustmail-web.service)"
        );
        std::process::exit(1);
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut root: Option<String> = None;
    let mut addr = "0.0.0.0:8090".to_string();
    let mut unit = "rustmail".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-root" | "-addr" | "-unit" if i + 1 < args.len() => {
                let v = args[i + 1].clone();
                match args[i].as_str() {
                    "-root" => root = Some(v),
                    "-addr" => addr = v,
                    _ => unit = v,
                }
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
    let root = match root {
        Some(r) => PathBuf::from(r),
        None => {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join("rustmail")
        }
    };

    let app = Arc::new(App::new(root.clone(), unit.clone()));

    /* C-8: serve HTTPS with the mail server's certificate when available
     * so the management credentials never cross the network in the clear;
     * fall back to plain HTTP only when no certificate can be loaded. */
    let (cfg, _) = app.load_config();
    let resolve = |p: &str| -> PathBuf {
        let pb = PathBuf::from(p);
        if pb.is_absolute() {
            pb
        } else {
            root.join(pb)
        }
    };
    let cert = resolve(&cfg.tls_cert);
    let key = resolve(&cfg.tls_key);
    let tls_cfg = if cert.exists() && key.exists() {
        tls::load_server_config(
            &cert.display().to_string(),
            &key.display().to_string(),
        )
    } else {
        None
    };
    match tls_cfg.clone() {
        Some(_) => {
            app.cookie_secure.store(true, std::sync::atomic::Ordering::Relaxed);
            println!(
                "rustmailweb listening on https://{} (root={} unit={} auth=login)",
                addr,
                root.display(),
                unit
            );
        }
        None => {
            println!(
                "rustmailweb listening on http://{} WARNING: no TLS certificate found \
                 ({}) — credentials will travel in the clear",
                addr,
                root.display()
            );
        }
    }

    if let Err(e) = webui::run(app, &addr, tls_cfg) {
        eprintln!("{}", e);
        std::process::exit(1);
    }
    let _ = Config::defaults();
}