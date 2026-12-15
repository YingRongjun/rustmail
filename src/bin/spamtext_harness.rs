/* spamtext_harness.rs - the extraction module straight on message files
 * (port of tests/spamtext_harness.c; test_spamtext.py builds and runs it).
 *
 *   spamtext_harness <cap> <message>...      spam_text_extract()
 *   spamtext_harness --fields <message>...   spam_fields_extract()
 *   spamtext_harness --est <budget> <text>...  the token estimate itself
 *
 * For every message one record goes to stdout, each value as 8 decimal
 * digits of length followed by the value itself (a length prefix, so a
 * message can contain any byte without confusing the reader): the text;
 * or, with --fields, subject, from, body and the attachment line.
 */
use std::io::Write;

use rustmail::spamtext;

fn put(out: &mut dyn Write, s: &str) -> std::io::Result<()> {
    write!(out, "{:08}", s.len())?;
    out.write_all(s.as_bytes())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        std::process::exit(2);
    }
    let fields = args[0] == "--fields";
    let est = args[0] == "--est";

    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    if est {
        /* --est <budget> <text>... : per text one line, what it costs in
         * hundredths of a token and how many bytes of it fit the budget */
        if args.len() < 3 {
            std::process::exit(2);
        }
        let budget: usize = args[1].parse().unwrap_or(0);
        for p in &args[2..] {
            let msg = match std::fs::read(p) {
                Ok(m) => m,
                Err(_) => std::process::exit(2),
            };
            let cost = spamtext::est100(&msg);
            let kept = spamtext::fit_tokens(&msg, budget);
            let _ = writeln!(out, "{} {}", cost, kept);
        }
        return;
    }

    let cap: usize = if fields {
        0
    } else {
        args.first().and_then(|s| s.parse().ok()).unwrap_or(0)
    };
    /* plain: args[0] is the cap and the messages follow; --fields: no cap */
    let first = 1;
    for p in &args[first..] {
        let msg = match std::fs::read(p) {
            Ok(m) => m,
            Err(_) => std::process::exit(2),
        };
        if fields {
            let (subject, from, body, atts) = spamtext::fields_extract(&msg);
            if put(&mut out, &subject).is_err()
                || put(&mut out, &from).is_err()
                || put(&mut out, &body).is_err()
                || put(&mut out, &atts).is_err()
            {
                std::process::exit(2);
            }
        } else {
            let text = spamtext::text_extract(&msg, cap);
            let s = String::from_utf8_lossy(&text).into_owned();
            if put(&mut out, &s).is_err() {
                std::process::exit(2);
            }
        }
    }
}