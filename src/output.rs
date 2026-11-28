//! Small terminal output helpers: colors, aligned rows and a spinner.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
const CYAN: &str = "\x1b[36m";
const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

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
    let dot = if active { paint(GREEN, "●") } else { paint(DIM, "○") };
    println!("  {:<12} {}  {}", paint(DIM, &label), value, dot);
}

/// Print a section rule with a title.
pub fn rule(title: &str) {
    let title = sanitize(title);
    println!("\n{}  {}", paint(BOLD, &title), paint(DIM, "────────────────────────"));
}

/// Run a fallible operation with an animated spinner when attached to a TTY.
pub fn spinner<T, E>(
    message: &str,
    operation: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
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
    spinner(message, || Ok::<T, ()>(operation())).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_removes_control_bidi_and_zero_width_chars() {
        let hostile = concat!(
            "a",
            "\u{0000}",
            "\u{0009}",
            "\u{000A}",
            "\u{001B}",
            "\u{001F}",
            "\u{007F}",
            "\u{0080}",
            "\u{009F}",
            "\u{200B}",
            "\u{200E}",
            "\u{200F}",
            "\u{202A}",
            "\u{202E}",
            "\u{2066}",
            "\u{2069}",
            "\u{FEFF}",
            "b",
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
