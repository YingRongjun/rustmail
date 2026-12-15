/* rustmail - an email server (SMTP/POP3/IMAP) in Rust.
 *
 * A faithful port of cmail (pure C): the same wire protocols, the same
 * Maildir++ storage layout, the same config.json schema, the same outbound
 * relay / greylisting / decision-model behaviour. The binaries are
 * rustmaild (the daemon), rustmailctl (the management tool) and
 * rustmailweb (the web management UI).
 *
 * lib.rs - shared modules for all three.
 */

pub mod auth;
pub mod authfail;
pub mod config;
pub mod dns;
pub mod dkim;
pub mod greylist;
pub mod imap;
pub mod log;
pub mod maildir;
pub mod mime;
pub mod outbound;
pub mod pop3;
pub mod proto;
pub mod smtp;
pub mod spam;
pub mod spamtext;
pub mod tls;
pub mod util;
pub mod webui;

/* logging macro: log_msg!(LOG_INFO, "fmt {}", x) */
#[macro_export]
macro_rules! log_msg {
    ($lvl:expr, $($arg:tt)+) => {
        $crate::log::msg($lvl, format!($($arg)+))
    };
}