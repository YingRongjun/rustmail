/* log.rs - simple timestamped stderr logging (port of log.c) */
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const ERROR: usize = 1;
pub const INFO: usize = 2;
pub const DEBUG: usize = 3;

static LEVEL: AtomicUsize = AtomicUsize::new(INFO);

pub fn set_level(lvl: usize) {
    LEVEL.store(lvl, Ordering::Relaxed);
}

pub fn level() -> usize {
    LEVEL.load(Ordering::Relaxed)
}

/* one timestamped line on stderr, like log.c */
pub fn msg(lvl: usize, text: impl Into<String>) {
    if lvl > LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let ts = crate::util::local_timestamp();
    let lv = match lvl {
        ERROR => "ERROR",
        DEBUG => "DEBUG",
        _ => "INFO ",
    };
    let mut err = std::io::stderr();
    let _ = writeln!(err, "{ts} [{lv}] {}", text.into());
}