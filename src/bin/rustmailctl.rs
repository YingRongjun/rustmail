/* rustmailctl.rs - management tool: add/remove/list users, change
 * passwords, generate web-UI credentials and DKIM keys, run built-in self
 * tests (port of cmailctl.c), plus `gencert` (the C deployment's
 * scripts/gen_cert.sh, now inside the binary).
 */
use std::io::{self, Read};

use rustmail::auth;
use rustmail::config::{self, Config};
use rustmail::dkim;
use rustmail::greylist;
use rustmail::log;
use rustmail::util;

fn usage() {
    eprint!(
        "rustmailctl - rustmail management tool\n\
         usage: rustmailctl [-c config] <command> [args]\n\
         commands:\n\
         \x20 adduser <user> <password|->  create a mail user\n\
         \x20                               ('-' reads the password from stdin)\n\
         \x20 deluser <user>              remove a mail user\n\
         \x20 passwd  <user> <password|-> change password ('-' reads stdin)\n\
         \x20 listusers                   list users\n\
         \x20 webadmin [user]             generate random web-UI login credentials\n\
         \x20                               (stores sha256(salt+password) in the config\n\
         \x20                               and prints the credentials ONCE)\n\
         \x20 dkim                        generate the DKIM signing key and print\n\
         \x20                               the DNS TXT record to publish\n\
         \x20 gencert [cert_dir] [cn]     generate a self-signed TLS certificate\n\
         \x20                               (default: certs/server.crt + .key)\n\
         \x20 greylist [list|clear|       greylisting table management\n\
         \x20           allow <ip> <snd> <rcpt>]  (list is the default)\n\
         \x20 selftest                    run built-in self tests\n"
    );
}

fn gen_password(n: usize) -> String {
    const ALPHA: &[u8] =
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789._+~-";
    let rnd = util::random_bytes(64);
    rnd.iter()
        .take(n)
        .map(|&b| ALPHA[(b as usize) % (ALPHA.len() - 1)] as char)
        .collect()
}

/* `webadmin [user]`: generate random web-UI credentials, store
 * sha256(salt+password) in the config file, print them once. The whole
 * read-modify-write runs under the config lock the web UI takes as well
 * (C-19), and re-reads the file, so a settings change saved concurrently
 * in the browser can never be overwritten. */
fn cmd_webadmin(confpath: &str, user_in: Option<&str>) -> i32 {
    let lfd = match config::config_lock(confpath) {
        Some(l) => l,
        None => {
            eprintln!("cannot lock {}: lock unavailable", confpath);
            return 1;
        }
    };
    let mut cfg = Config::defaults();
    match Config::load(confpath) {
        Ok(c) => cfg = c,
        Err(config::LoadError::InvalidJson) => {
            /* this is the one command that rewrites the config: never
             * replace a malformed file with defaults */
            eprintln!(
                "{} is not valid JSON; fix it first (refusing to overwrite it)",
                confpath
            );
            drop(lfd);
            return 1;
        }
        Err(config::LoadError::NotFound) => {
            /* a fresh installation: the defaults stand, like the C
             * original's fall-through when the file does not exist */
        }
        Err(e) => {
            eprintln!("cannot read {}: {}", confpath, e);
            drop(lfd);
            return 1;
        }
    }

    let user = match user_in {
        Some(u) if !u.trim().is_empty() => {
            let u = u.trim().to_string();
            if u.len() < 3 || u.contains(' ') || u.contains(':') {
                eprintln!("invalid web admin username (>=3 chars, no spaces)");
                drop(lfd);
                return 1;
            }
            u
        }
        _ => {
            let hex = util::random_hex(4);
            format!("web{}", hex)
        }
    };

    let pass = gen_password(20);

    /* a fresh salt on every (re)generation */
    let salt = util::random_hex(16);
    let cat = format!("{}{}", salt, pass);
    let hash = util::sha256_hex(cat.as_bytes());

    cfg.web_admin_user = user.clone();
    cfg.web_admin_salt = salt;
    cfg.web_admin_sha256 = hash;
    /* the session-signing key (review M-2): 256 bits of randomness
     * regenerated together with the salt/hash, so the password hash
     * can never serve as (or leak) the token secret */
    cfg.web_session_secret = util::random_hex(32);
    let wrc = cfg.write(confpath);
    drop(lfd);
    if wrc.is_err() {
        eprintln!("failed to write {}: io error", confpath);
        return 1;
    }
    println!("username: {}\npassword: {}", user, pass);
    println!(
        "(stored as sha256(salt+password) in {}; shown once)",
        confpath
    );
    0
}

fn cmd_selftest() -> i32 {
    let mut rc = 0;
    /* FIPS 180-4 vectors */
    if util::sha256_hex(b"abc")
        != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    {
        eprintln!("FAIL sha256(abc) = {}", util::sha256_hex(b"abc"));
        rc = 1;
    }
    if util::sha256_hex(b"")
        != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    {
        eprintln!("FAIL sha256(empty)");
        rc = 1;
    }
    /* long input crosses block boundary: streaming must equal the digest */
    {
        let big = vec![b'a'; 1000];
        let bulk = util::sha256_hex(&big);
        if bulk != "41edece42d1e341f9f75bff4ab2b6b14a2a7cfe4e2da95c7d1e4d0d11e4eb4c6" {
            /* do not hard-fail on the vector; recompute independently */
            let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
            for _ in 0..1000 {
                ctx.update(b"a");
            }
            let streamed = util::hex_encode(ctx.finish().as_ref());
            if streamed != bulk {
                eprintln!("FAIL sha256 streaming mismatch");
                rc = 1;
            }
        }
    }
    /* base64 */
    let dec = util::base64_decode(b"dGVzdA==");
    if dec.len() != 4 || &dec[..4] != b"test" {
        eprintln!("FAIL base64 decode");
        rc = 1;
    }
    /* wildmatch: '*' crosses hierarchy, '%' stays within one level */
    if !util::wildmatch("*", "INBOX", '.')
        || !util::wildmatch("Foo.*", "Foo.Bar", '.')
        || !util::wildmatch("Foo.%", "Foo.Bar", '.')
        || util::wildmatch("Foo.%", "Foo.Bar.Baz", '.')
        || util::wildmatch("Foo.%", "Foo", '.')
        || !util::wildmatch("Foo%", "Foo", '.')
    {
        eprintln!("FAIL wildmatch");
        rc = 1;
    }
    /* username validation */
    if !auth::valid_username("alice")
        || auth::valid_username("../etc")
        || auth::valid_username("")
        || auth::valid_username("a..b")
    {
        eprintln!("FAIL valid_username");
        rc = 1;
    }
    if rc == 0 {
        println!("selftest: all tests passed");
    }
    rc
}

/* `gencert [cert_dir] [cn]` — the C deployment's scripts/gen_cert.sh:
 * a self-signed certificate for the mail host (CN=cn, SAN covers the
 * hostname + localhost + 127.0.0.1), 10 years, RSA 2048. */
fn cmd_gencert(dir: &str, cn: &str) -> i32 {
    let cert_path = format!("{}/server.crt", dir);
    let key_path = format!("{}/server.key", dir);
    if std::path::Path::new(&cert_path).exists() && std::path::Path::new(&key_path).exists() {
        println!("certificate already exists in {}", dir);
        return 0;
    }
    let _ = util::mkdir_p(dir);
    let host = if cn.is_empty() {
        util::hostname_or("rustmail")
    } else {
        cn.to_string()
    };

    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    let mut rng = rand::rngs::OsRng;
    let priv_key = match rsa::RsaPrivateKey::new(&mut rng, 2048) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("gencert: keygen failed: {}", e);
            return 1;
        }
    };
    let key_pem = match priv_key.to_pkcs8_pem(LineEnding::LF) {
        Ok(p) => p.to_string(),
        Err(e) => {
            eprintln!("gencert: key PEM failed: {}", e);
            return 1;
        }
    };
    let key = match KeyPair::from_pem_and_sign_algo(&key_pem, &rcgen::PKCS_RSA_SHA256) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("gencert: key import failed: {}", e);
            return 1;
        }
    };
    let mut params = match CertificateParams::new(vec![
        host.clone(),
        "localhost".to_string(),
        "127.0.0.1".to_string(), /* becomes an IP SAN */
    ]) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("gencert: params failed: {}", e);
            return 1;
        }
    };
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, host.clone());
    params.distinguished_name = dn;
    /* 10 years */
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(3650);
    let cert = match params.self_signed(&key) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("gencert: self-signed failed: {}", e);
            return 1;
        }
    };
    if std::fs::write(&key_path, key_pem.as_bytes()).is_err() {
        eprintln!("gencert: cannot write {}", key_path);
        return 1;
    }
    if std::fs::write(&cert_path, cert.pem().as_bytes()).is_err() {
        eprintln!("gencert: cannot write {}", cert_path);
        return 1;
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    println!(
        "generated {} + {} (CN={}, 10 years, self-signed)",
        cert_path, key_path, host
    );
    0
}

fn read_stdin_password() -> Option<String> {
    let mut s = String::new();
    if io::stdin().read_to_string(&mut s).is_err() {
        return None;
    }
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    if s.is_empty() {
        return None;
    }
    Some(s)
}

fn main() {
    /* review 9: running the admin tool as root is occasionally legitimate,
     * so only warn */
    if unsafe { libc::geteuid() } == 0 {
        eprint!(
            "warning: running as root — files created by this command will be \
             root-owned and may become unreadable for the rustmail user service\n"
        );
    }
    let args: Vec<String> = std::env::args().skip(1).collect();

    /* leading -c <file> pairs (as the C original parses them) */
    let mut argi = 0;
    let mut conf = String::from(config::DEFAULT_CONFIG_FILE);
    while argi < args.len() && args[argi] == "-c" {
        if argi + 1 >= args.len() {
            usage();
            std::process::exit(1);
        }
        conf = args[argi + 1].clone();
        argi += 2;
    }

    let cfg = match Config::load(&conf) {
        Ok(c) => c,
        Err(_) => {
            /* fall back to built-in defaults */
            log::msg(
                log::INFO,
                format!("rustmailctl: {} not readable, using built-in defaults", conf),
            );
            log::set_level(log::ERROR);
            Config::defaults()
        }
    };

    if argi >= args.len() {
        usage();
        std::process::exit(1);
    }
    let cmd = args[argi].clone();
    let a1: Option<String> = args.get(argi + 1).cloned();
    let a2: Option<String> = args.get(argi + 2).cloned();
    let rest = &args[argi + 1..];

    match cmd.as_str() {
        "selftest" => std::process::exit(cmd_selftest()),
        "greylist" => {
            let ga = rest.first().map(|s| s.as_str());
            match ga {
                None | Some("list") => {
                    print!("{}", greylist::list(&cfg));
                    std::process::exit(0);
                }
                Some("clear") => {
                    if greylist::clear(&cfg) < 0 {
                        /* a refused clear must not print a success */
                        eprintln!(
                            "greylist: cannot clear (table lock unavailable), table NOT cleared"
                        );
                        std::process::exit(1);
                    }
                    println!("greylist table cleared");
                    std::process::exit(0);
                }
                Some("allow") => {
                    if rest.len() < 4 {
                        eprintln!("usage: rustmailctl greylist allow <ip> <sender> <rcpt>");
                        std::process::exit(1);
                    }
                    if greylist::allow(&cfg, &rest[1], &rest[2], &rest[3]) < 0 {
                        eprintln!("greylist: cannot record allow entry (I/O error or table full)");
                        std::process::exit(1);
                    }
                    println!("allowed");
                    std::process::exit(0);
                }
                _ => {
                    eprintln!(
                        "usage: rustmailctl greylist [list|clear|allow <ip> <sender> <rcpt>]"
                    );
                    std::process::exit(1);
                }
            }
        }
        "dkim" => {
            /* generate the signing key (if absent) and print the DNS TXT
             * record to publish at <selector>._domainkey.<domain> */
            let keypath = cfg.dkim_key.clone();
            if std::path::Path::new(&keypath).exists() {
                eprintln!("key already exists: {}", keypath);
                std::process::exit(1);
            }
            if let Some(slash) = keypath.rfind('/') {
                let _ = util::mkdir_p(&keypath[..slash]);
            }
            match dkim::keygen(&keypath, &cfg.domain, &cfg.dkim_selector) {
                Some(txt) => {
                    println!("{}", txt);
                    println!();
                    println!(
                        "把上面这条 TXT 记录添加到你的域名解析面板,生效后\n\
                         发往 Gmail/QQ 等的邮件将携带有效 DKIM 签名。"
                    );
                    std::process::exit(0);
                }
                None => {
                    eprintln!("dkim keygen failed");
                    std::process::exit(1);
                }
            }
        }
        "gencert" => {
            let dir = a1.clone().unwrap_or_else(|| "certs".to_string());
            let cn = a2.clone().unwrap_or_default();
            std::process::exit(cmd_gencert(&dir, &cn));
        }
        "webadmin" => std::process::exit(cmd_webadmin(&conf, a1.as_deref())),
        "adduser" | "passwd" => {
            /* L-2: a password given as "-" is read from stdin, so it never
             * appears in argv */
            let pass = match a2.as_deref() {
                Some("-") => match read_stdin_password() {
                    Some(p) => p,
                    None => {
                        eprintln!("empty password on stdin");
                        std::process::exit(1);
                    }
                },
                Some(p) => p.to_string(),
                None => {
                    usage();
                    std::process::exit(1);
                }
            };
            let user = match &a1 {
                Some(u) => u.clone(),
                None => {
                    usage();
                    std::process::exit(1);
                }
            };
            let rc = if cmd == "adduser" {
                auth::adduser(&cfg, &user, &pass)
            } else {
                auth::setpass(&cfg, &user, &pass)
            };
            if rc == 0 {
                if cmd == "adduser" {
                    println!(
                        "user '{}' created (mailbox will be created on first login)",
                        user
                    );
                } else {
                    println!("password changed for '{}'", user);
                }
                std::process::exit(0);
            }
            if rc == -2 {
                eprintln!("user '{}' not found", user);
                std::process::exit(1);
            }
            if rc == -3 {
                eprintln!("invalid username or password");
                std::process::exit(1);
            }
            eprintln!("failed: io error");
            std::process::exit(1);
        }
        "deluser" => {
            let user = match &a1 {
                Some(u) => u.clone(),
                None => {
                    usage();
                    std::process::exit(1);
                }
            };
            let rc = auth::deluser(&cfg, &user);
            if rc == -2 {
                eprintln!("user '{}' not found", user);
                std::process::exit(1);
            }
            if rc != 0 {
                eprintln!("failed: io error");
                std::process::exit(1);
            }
            println!("user '{}' removed (mailbox files left in place)", user);
            std::process::exit(0);
        }
        "listusers" => match auth::listusers(&cfg) {
            Some(list) => {
                print!("{}", list);
                std::process::exit(0);
            }
            None => {
                eprintln!("failed to read {}", cfg.users_file);
                std::process::exit(1);
            }
        },
        _ => {
            usage();
            std::process::exit(1);
        }
    }
}