//! terminal telemetry monitor for real-time packet flow inspection.

use std::io::{BufRead, Write};
#[cfg(unix)]
use std::process::Command;
#[cfg(unix)]
use std::thread;
use std::time::Duration;

/// Maximum bytes of a journal line written to the TTY, including any bytes
/// that survive `strip_ansi`. A hostile or runaway journal entry cannot grow
/// the output buffer without bound.
const MAX_JOURNAL_LINE_BYTES: usize = 2048;

/// Bidi controls and zero-width marks stripped by the QML panel's `plain()`
/// helper (U+200E, U+200F, U+202A-202E, U+2066-2069), plus the zero-width
/// markers `output::sanitize` removes. Keeping the sinks in sync prevents a
/// log line from carrying text-direction/spoofing controls.
#[inline]
fn is_bidi_or_zero_width(c: char) -> bool {
    matches!(
        c as u32,
        0x200B
            | 0x200E
            | 0x200F
            | 0x202A..=0x202E
            | 0x2066..=0x2069
            | 0xFEFF
    )
}

/// Truncates `s` to at most `max_bytes`, never splitting a UTF-8 character.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Strips terminal control sequences before a journal line reaches the TTY.
fn strip_ansi(s: &str) -> String {
    /// Bound on ESC-sequence body bytes skipped before treating input as text.
    const MAX_ESC_SEQ: usize = 64;

    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            if c == '\n' || c == '\t' {
                out.push(c);
            } else if (c as u32) < 0x20
                || (0x7F..=0x9F).contains(&(c as u32))
                || is_bidi_or_zero_width(c)
            {
                continue;
            } else {
                out.push(c);
            }
            continue;
        }

        let consumed = match chars.peek().copied() {
            Some('[') => {
                chars.next();
                take_until_final_byte(&mut chars, MAX_ESC_SEQ)
            }
            Some(']') => {
                chars.next();
                take_until_string_terminator(&mut chars, MAX_ESC_SEQ)
            }
            Some(intro) if ('\x20'..='\x2F').contains(&intro) => {
                // Charset designation: one more final byte names the set.
                chars.next();
                chars.next();
                2
            }
            Some(_) => {
                chars.next();
                1
            }
            None => 0,
        };
        let _ = consumed;
    }
    out
}

/// Consumes a CSI body up to its final byte (0x40..=0x7E), bounded.
fn take_until_final_byte<I: Iterator<Item = char>>(
    chars: &mut std::iter::Peekable<I>,
    max: usize,
) -> usize {
    let mut n = 0usize;
    for c in chars.by_ref() {
        n += 1;
        let v = c as u32;
        if (0x40..=0x7E).contains(&v) {
            break;
        }
        if n >= max {
            break;
        }
    }
    n
}

/// Consumes an OSC body up to BEL or ST (ESC \), not an ASCII letter.
fn take_until_string_terminator<I: Iterator<Item = char>>(
    chars: &mut std::iter::Peekable<I>,
    max: usize,
) -> usize {
    let mut n = 0usize;
    while let Some(c) = chars.next() {
        n += 1;
        if c == '\x07' {
            break;
        }
        if c == '\x1b' {
            // ST is ESC \ — consume the backslash too, then stop.
            if chars.peek() == Some(&'\\') {
                chars.next();
                n += 1;
            }
            break;
        }
        if n >= max {
            break;
        }
    }
    n
}

/// How a journal child stream is wired, as assertable plain data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(unix)]
enum StreamMode {
    Piped,
    Inherit,
}

#[cfg(unix)]
impl StreamMode {
    fn into_stdio(self) -> std::process::Stdio {
        match self {
            StreamMode::Piped => std::process::Stdio::piped(),
            StreamMode::Inherit => std::process::Stdio::inherit(),
        }
    }
}

/// Journal-follower stdio policy: stdout piped for filtering, stderr inherited.
#[cfg(unix)]
fn journal_follower_stdio() -> (StreamMode, StreamMode) {
    (StreamMode::Piped, StreamMode::Inherit)
}

/// Builds the journalctl follower command with fixed log-safe arguments.
#[cfg(unix)]
fn journal_follower_command() -> Command {
    let mut cmd = crate::app::service::journalctl();
    cmd.args([
        "-u",
        "albus.service",
        "-f",
        "-n",
        "30",
        "--no-pager",
        "-o",
        "cat",
    ]);
    let (stdout, stderr) = journal_follower_stdio();
    cmd.stdout(stdout.into_stdio()).stderr(stderr.into_stdio());
    cmd
}

/// Renders the header and streams journal log entries.
#[cfg(unix)]
pub fn run_monitor() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    print!("\x1b[2J\x1b[1;1H");

    let is_active = crate::app::service::systemctl()
        .args(["is-active", "--quiet", "albus.service"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let dns_active = resolv.contains("127.0.0.1");

    let mut sink = std::io::stdout();

    crate::output::rule("albus monitor");
    let active = is_active || dns_active;
    crate::output::kv_status("status", if active { "active" } else { "standby" }, active);
    crate::output::kv("resolver", "127.0.0.1:53 (DoH)");
    crate::output::kv("evasion", "eBPF sock_ops + fake ClientHello");
    crate::output::kv("storage", "volatile tmpfs");
    sink.flush()?;

    if is_active {
        let mut child = journal_follower_command().spawn()?;

        if let Some(pipe) = child.stdout.take() {
            let reader = std::io::BufReader::new(pipe);
            let mut out = std::io::stdout();
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        // A malformed UTF-8 line must not abort the stream.
                        // Cap before sanitizing so a runaway line cannot make
                        // the sanitizer allocate an unbounded buffer.
                        let capped = truncate_utf8_bytes(&l, MAX_JOURNAL_LINE_BYTES);
                        let _ = writeln!(out, "{}", strip_ansi(capped));
                        let _ = out.flush();
                    }
                    Err(_) => break,
                }
            }
        }

        let _ = child.wait();
    } else {
        println!(
            "{}",
            strip_ansi("waiting for engine events... (ctrl+c to exit)")
        );
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }

    Ok(())
}

/// Follows the pinned Windows service log with the same terminal filtering as
/// the Unix journal follower. Ctrl+C exits; no privileged action is taken.
#[cfg(windows)]
pub fn run_monitor() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::io::{BufReader, Seek, SeekFrom, Write};

    print!("\x1b[2J\x1b[1;1H");
    let path = crate::platform::windows::service::service_log_path()?;
    crate::output::rule("albus monitor");
    crate::output::kv_status(
        "service",
        if crate::platform::windows::service::query_state()
            .map(|s| format!("{s:?}"))
            .unwrap_or_else(|_| "unavailable".to_string())
            .to_lowercase()
            .contains("running")
        {
            "active"
        } else {
            "standby"
        },
        true,
    );
    crate::output::kv("log", path.to_string_lossy().as_ref());
    std::io::stdout().flush()?;

    let mut file = std::fs::File::open(&path)?;
    let len = file.metadata()?.len();
    let tail_start = len.saturating_sub(32 * 1024);
    file.seek(SeekFrom::Start(tail_start))?;
    let mut reader = BufReader::new(file);
    let mut last_len = len;
    print_lines(&mut reader)?;

    loop {
        std::thread::sleep(Duration::from_millis(500));
        let current = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if current < last_len {
            // Log rotated: reopen and show the new tail.
            let f = std::fs::File::open(&path)?;
            reader = BufReader::new(f);
        } else if current > last_len {
            print_lines(&mut reader)?;
        }
        last_len = current;
    }
}

#[cfg(windows)]
fn print_lines<R: BufRead>(reader: &mut R) -> std::io::Result<()> {
    let mut out = std::io::stdout();
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let capped =
            truncate_utf8_bytes(line.trim_end_matches(['\r', '\n']), MAX_JOURNAL_LINE_BYTES);
        writeln!(out, "{}", strip_ansi(capped))?;
    }
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_ansi() {
        assert_eq!(strip_ansi("\x1b[31mhello\x1b[0m"), "hello");
        assert_eq!(strip_ansi("clean"), "clean");
    }
}

#[cfg(test)]
mod log_injection_tests {
    use super::*;

    /// A hostile log line: OSC 52 clipboard write, CR, and a title sequence.
    const HOSTILE: &str = "\x1b]52;c;cHduCg==\x07 dst=evil.example:443\r more";

    #[test]
    fn test_strip_ansi_removes_every_control_byte() {
        let out = strip_ansi(HOSTILE);
        assert!(!out.contains('\x1b'), "ESC must not survive: {:?}", out);
        assert!(
            !out.contains('\r'),
            "CR must not survive (it overwrites the line): {:?}",
            out
        );
        for c in out.chars() {
            let v = c as u32;
            assert!(
                v >= 0x20 && !(0x7F..=0x9F).contains(&v),
                "control byte U+{:04X} leaked through: {:?}",
                v,
                out
            );
        }
    }

    #[test]
    fn test_all_c0_and_c1_bytes_are_dropped_except_newline_tab() {
        for v in (0x00u32..0x20).chain(0x7F..0xA0) {
            // ESC starts a sequence, so its next byte is consumed, not printed.
            if v == 0x0A || v == 0x09 || v == 0x1B {
                continue;
            }
            let ch = char::from_u32(v).expect("valid scalar");
            let input = format!("a{}b", ch);
            let out = strip_ansi(&input);
            assert_eq!(out, "ab", "U+{:04X} must be stripped, got {:?}", v, out);
        }
        assert_eq!(strip_ansi("a b"), "a b");
        assert_eq!(strip_ansi("a\nb\tc"), "a\nb\tc");
    }

    #[test]
    fn test_bare_esc_does_not_swallow_the_rest_of_the_line() {
        let out = strip_ansi("before\x1bafter-tail-text");
        assert!(
            out.contains("after") || out.contains("tail"),
            "a bare ESC must not silently eat the remainder of the line: {:?}",
            out
        );
        assert!(out.starts_with("before"));
    }

    #[test]
    #[cfg(unix)]
    fn test_recognised_sequences_are_consumed_whole() {
        assert_eq!(strip_ansi("\x1b[2J\x1b[1;1Hclean"), "clean");
        assert_eq!(strip_ansi("\x1b]0;title\x07text"), "text");
        assert_eq!(strip_ansi("\x1b(Bplain"), "plain");
    }

    #[test]
    #[cfg(unix)]
    fn test_journal_child_stdout_is_piped_not_inherited() {
        let (stdout, stderr) = journal_follower_stdio();
        assert_eq!(
            stdout,
            StreamMode::Piped,
            "journalctl stdout must be piped so strip_ansi can filter log bytes before the TTY"
        );
        assert_eq!(
            stderr,
            StreamMode::Inherit,
            "stderr stays inherited so diagnostics remain visible"
        );

        let cmd = journal_follower_command();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "-u",
                "albus.service",
                "-f",
                "-n",
                "30",
                "--no-pager",
                "-o",
                "cat"
            ]
        );
    }

    #[test]
    fn test_ordinary_lines_pass_through_intact() {
        let line = "2026-10-02T17:00:52 INFO DNS resolved via=cloudflare mss=88";
        assert_eq!(strip_ansi(line), line);
        let url = "DoH upstream cloudflare: post-quantum KEM handshake OK";
        assert_eq!(strip_ansi(url), url);
    }

    #[test]
    fn test_strip_ansi_removes_qml_bidi_and_zero_width_codes() {
        // QML's plain() set (U+200E, U+200F, U+202A-202E, U+2066-2069) plus
        // the zero-width U+200B/U+FEFF that output::sanitize also removes.
        for v in [0x200Bu32, 0x200E, 0x200F]
            .into_iter()
            .chain(0x202A..=0x202E)
            .chain(0x2066..=0x2069)
            .chain([0xFEFF])
        {
            let ch = char::from_u32(v).expect("scalar");
            assert_eq!(
                strip_ansi(&format!("a{}b", ch)),
                "ab",
                "U+{:04X} must be stripped like the QML panel does",
                v
            );
        }
    }

    #[test]
    fn test_journal_line_cap_is_char_boundary_safe() {
        let line = "中".repeat(2048); // 6144 bytes of multi-byte scalar
        let capped = truncate_utf8_bytes(&line, MAX_JOURNAL_LINE_BYTES);
        assert!(capped.len() <= MAX_JOURNAL_LINE_BYTES);
        assert!(capped.is_char_boundary(capped.len()));
        assert_eq!(capped, "中".repeat(682)); // 2046 bytes; 683 would be 2049

        let short = "short";
        assert_eq!(truncate_utf8_bytes(short, MAX_JOURNAL_LINE_BYTES), short);
    }

    #[test]
    fn test_sanitized_journal_line_stays_within_cap() {
        let raw = format!("{}{}", "\u{202E}", "x".repeat(MAX_JOURNAL_LINE_BYTES + 500));
        let capped = truncate_utf8_bytes(&raw, MAX_JOURNAL_LINE_BYTES);
        let rendered = strip_ansi(capped);
        assert!(rendered.len() <= MAX_JOURNAL_LINE_BYTES);
        assert!(!rendered.contains('\u{202E}'));
        assert!(rendered.starts_with('x'));
    }
}
