//! Small terminal output helpers: colors, aligned rows and a spinner.

use std::fmt::{self as std_fmt, Debug};
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent};
use tracing_subscriber::registry::LookupSpan;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
const CYAN: &str = "\x1b[36m";
const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
static INJECT_WINDOW_START: AtomicU64 = AtomicU64::new(0);
static INJECT_COUNT: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
fn enable_ansi() {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_OUTPUT_HANDLE,
    };
    unsafe {
        let handle: HANDLE = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() {
            return;
        }
        let mut mode = 0u32;
        if GetConsoleMode(handle, &mut mode) != 0 {
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

#[cfg(not(windows))]
fn enable_ansi() {}

/// Enable colors once at startup. Safe to call repeatedly.
pub fn init() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(enable_ansi);
}

fn color() -> bool {
    init();
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn paint(code: &str, text: &str) -> String {
    if color() {
        format!("{}{}{}", code, text, RESET)
    } else {
        text.to_string()
    }
}

/// True for characters that must never reach the terminal from caller text:
/// C0/C1 controls (including ESC), bidi overrides and zero-width markers.
#[inline]
fn is_unsafe_char(c: char) -> bool {
    matches!(
        c as u32,
        0x00..=0x1F
            | 0x7F..=0x9F
            | 0x200B
            | 0x200E
            | 0x200F
            | 0x202A..=0x202E
            | 0x2066..=0x2069
            | 0xFEFF
    )
}

/// Sanitizes caller-supplied text before printing. ANSI color codes come from
/// the constants above and are added around the sanitized text, not through it.
fn sanitize(text: &str) -> String {
    text.chars().filter(|&c| !is_unsafe_char(c)).collect()
}

/// UTC wall clock in HH:MM:SS form, without a date crate.
pub fn clock_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Semantic verb for an event. Structured `event` fields win over the level.
pub fn verb_for_event(event: Option<&str>, level: Level) -> &'static str {
    match event {
        Some("inject") => "inject",
        Some("cache") => "cache",
        Some("dns") => "dns",
        Some("init") => "init",
        Some("guard") => "guard",
        _ => match level {
            Level::ERROR => "err",
            Level::WARN => "warn",
            Level::INFO => "info",
            Level::DEBUG => "debug",
            Level::TRACE => "trace",
        },
    }
}

/// One quiet event line. The verb is padded before colouring so ANSI codes
/// cannot break column alignment; the message is always sanitized.
pub fn quiet_event_line(clock: &str, verb: &str, message: &str) -> String {
    let code = match verb {
        "inject" | "dns" => CYAN,
        "init" | "cache" => GREEN,
        "warn" => YELLOW,
        "err" => RED,
        _ => DIM,
    };
    format!(
        "{}  {} {}",
        clock,
        paint(code, &format!("{verb:<7}")),
        sanitize(message)
    )
}

#[derive(Default)]
struct QuietFields {
    message: Option<String>,
    event: Option<String>,
}

impl Visit for QuietFields {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        match field.name() {
            "message" => self.message = Some(format!("{value:?}")),
            "event" => self.event = Some(format!("{value:?}")),
            _ => {}
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => self.message = Some(value.to_string()),
            "event" => self.event = Some(value.to_string()),
            _ => {}
        }
    }
}

/// tracing formatter that emits compact, level-free lines.
pub struct QuietFormat;

impl<S, N> FormatEvent<S, N> for QuietFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> tracing_subscriber::fmt::FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std_fmt::Result {
        let mut fields = QuietFields::default();
        event.record(&mut fields);
        let verb = verb_for_event(fields.event.as_deref(), *event.metadata().level());
        let message = fields.message.unwrap_or_default();
        writeln!(writer, "{}", quiet_event_line(&clock_now(), verb, &message))
    }
}

/// Installs the process-wide tracing subscriber: quiet by default, raw when
/// `--verbose` is requested. A second installation is ignored.
pub fn init_tracing(verbose: bool) {
    let level = if verbose { Level::DEBUG } else { Level::INFO };
    let builder = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_thread_ids(false);
    if verbose {
        let _ = tracing::subscriber::set_global_default(builder.finish());
    } else {
        let _ = tracing::subscriber::set_global_default(builder.event_format(QuietFormat).finish());
    }
}

fn rate_from_counts(count: u64, elapsed_secs: u64) -> u64 {
    count.checked_div(elapsed_secs).unwrap_or(0)
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Counts injection events without printing every packet.
pub fn note_inject() {
    let _ =
        INJECT_WINDOW_START.compare_exchange(0, now_millis(), Ordering::SeqCst, Ordering::SeqCst);
    INJECT_COUNT.fetch_add(1, Ordering::SeqCst);
}

/// Returns the rate once a second has elapsed, then resets the window.
pub fn flush_inject_rate(_now: Instant) -> Option<u64> {
    let start = INJECT_WINDOW_START.load(Ordering::SeqCst);
    if start == 0 {
        return None;
    }
    let now = now_millis();
    let elapsed = now.saturating_sub(start) / 1000;
    if elapsed == 0 {
        return None;
    }
    let count = INJECT_COUNT.swap(0, Ordering::SeqCst);
    if count == 0 {
        INJECT_WINDOW_START.store(0, Ordering::SeqCst);
        return None;
    }
    INJECT_WINDOW_START.store(now, Ordering::SeqCst);
    Some(rate_from_counts(count, elapsed))
}

/// Print a success line.
pub fn ok(message: &str) {
    let message = sanitize(message);
    println!("{}  {}", paint(GREEN, "✓"), message);
}

/// Print a warning line.
pub fn warn(message: &str) {
    let message = sanitize(message);
    println!("{}  {}", paint(YELLOW, "!"), message);
}

/// Print an error line to stderr.
pub fn err(message: &str) {
    let message = sanitize(message);
    eprintln!("{}  {}", paint(RED, "✗"), message);
}

/// Print an informational line.
pub fn info(message: &str) {
    let message = sanitize(message);
    println!("{}  {}", paint(CYAN, "›"), message);
}

/// Print an aligned label/value row.
pub fn kv(label: &str, value: &str) {
    let label = sanitize(label);
    let value = sanitize(value);
    println!("  {:<12} {}", paint(DIM, &label), value);
}

/// Print an aligned label/value row with a status dot.
pub fn kv_status(label: &str, value: &str, active: bool) {
    let label = sanitize(label);
    let value = sanitize(value);
    let dot = if active {
        paint(GREEN, "●")
    } else {
        paint(DIM, "○")
    };
    println!("  {:<12} {}  {}", paint(DIM, &label), value, dot);
}

/// Print a section rule with a title.
pub fn rule(title: &str) {
    let title = sanitize(title);
    println!(
        "\n{}  {}",
        paint(BOLD, &title),
        paint(DIM, "────────────────────────")
    );
}

/// Run a fallible operation with an animated spinner when attached to a TTY.
pub fn spinner<T, E>(message: &str, operation: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    let message = sanitize(message);
    if !color() {
        let result = operation();
        match &result {
            Ok(_) => ok(&message),
            Err(_) => err(&message),
        }
        return result;
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let label = message.clone();
    let worker = thread::spawn(move || {
        let mut index = 0usize;
        while !stop_thread.load(Ordering::Relaxed) {
            print!(
                "\r  {}{}  {}",
                paint(CYAN, FRAMES[index % FRAMES.len()]),
                RESET,
                label
            );
            let _ = std::io::stdout().flush();
            index += 1;
            thread::sleep(Duration::from_millis(80));
        }
        let _ = std::io::stdout().flush();
    });

    let result = operation();
    stop.store(true, Ordering::Relaxed);
    let _ = worker.join();
    print!("\r\x1b[2K");
    let _ = std::io::stdout().flush();

    match &result {
        Ok(_) => ok(&message),
        Err(_) => err(&message),
    }
    result
}

/// Run an infallible operation with an animated spinner.
pub fn spinner_ok<T>(message: &str, operation: impl FnOnce() -> T) -> T {
    spinner(message, || Ok::<T, ()>(operation())).expect("spinner_ok closure is infallible")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inject_rate_counts_only_last_window() {
        assert_eq!(rate_from_counts(128, 1), 128);
        assert_eq!(rate_from_counts(128, 0), 0);
    }

    #[test]
    fn flush_inject_rate_stops_after_an_empty_window() {
        note_inject();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(flush_inject_rate(std::time::Instant::now()), Some(1));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(
            flush_inject_rate(std::time::Instant::now()),
            None,
            "no inject 0/s heartbeat"
        );
    }

    #[test]
    fn flush_inject_rate_is_none_without_events() {
        assert_eq!(flush_inject_rate(std::time::Instant::now()), None);
    }

    #[test]
    fn quiet_event_line_aligns_verbs_without_level_or_target() {
        assert_eq!(
            quiet_event_line("12:04:31", "inject", "example.com:443 ttl=7"),
            "12:04:31  inject  example.com:443 ttl=7"
        );
        assert_eq!(
            quiet_event_line("12:04:32", "warn", "upstream retry"),
            "12:04:32  warn    upstream retry"
        );
    }

    #[test]
    fn quiet_event_line_sanitizes_text_and_is_plain_when_not_a_tty() {
        let line = quiet_event_line("12:04:31", "info", "a\u{202E}b\u{001B}[31m");
        assert!(!line.contains('\u{202E}'));
        assert!(!line.contains('\u{001B}'));
        assert_eq!(line, "12:04:31  info    ab[31m");
    }

    #[test]
    fn verb_mapping_prefers_structured_event_over_level() {
        use tracing::Level;
        assert_eq!(verb_for_event(Some("inject"), Level::INFO), "inject");
        assert_eq!(verb_for_event(Some("cache"), Level::INFO), "cache");
        assert_eq!(verb_for_event(None, Level::WARN), "warn");
        assert_eq!(verb_for_event(None, Level::ERROR), "err");
        assert_eq!(verb_for_event(None, Level::INFO), "info");
    }

    #[test]
    fn sanitize_removes_control_bidi_and_zero_width_chars() {
        let hostile = concat!(
            "a", "\u{0000}", "\u{0009}", "\u{000A}", "\u{001B}", "\u{001F}", "\u{007F}",
            "\u{0080}", "\u{009F}", "\u{200B}", "\u{200E}", "\u{200F}", "\u{202A}", "\u{202E}",
            "\u{2066}", "\u{2069}", "\u{FEFF}", "b",
        );
        assert_eq!(sanitize(hostile), "ab");
    }

    #[test]
    fn sanitize_preserves_ordinary_and_unicode_text() {
        let text = "albus status ✓ 127.0.0.1:53 ─── 中文";
        assert_eq!(sanitize(text), text);
    }

    #[test]
    fn sanitize_drops_c0_and_c1_except_nothing() {
        for v in (0x00u32..=0x1F).chain(0x7F..=0x9F) {
            let ch = char::from_u32(v).expect("scalar");
            let out = sanitize(&format!("x{}y", ch));
            assert_eq!(out, "xy", "U+{:04X} must be stripped", v);
        }
    }

    #[test]
    fn color_codes_are_added_after_sanitizing_caller_text() {
        // The constants carry ESC by design; they are never passed through the
        // sanitizer, which only sees caller-supplied message/label/value text.
        assert!(GREEN.starts_with('\x1b'));
        assert!(RESET.starts_with('\x1b'));
        assert!(!sanitize("\x1b[31mhostile").contains('\x1b'));
    }
}
