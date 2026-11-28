//! Windows console lifecycle guard.

use std::time::Duration;
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
};

const CTRL_C_EVENT: u32 = 0;

#[link(name = "kernel32")]
extern "system" {
    fn GenerateConsoleCtrlEvent(dwCtrlEvent: u32, dwProcessGroupId: u32) -> i32;
}

fn is_console_cleanup_event(event: u32) -> bool {
    matches!(
        event,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
    )
}

/// Installs the process-wide console control handler.
pub fn install_console_handler() {
    unsafe extern "system" fn handler(event: u32) -> i32 {
        if is_console_cleanup_event(event) {
            // 1. Latch DNS shutdown first: an in-flight leak-canary tick can no
            //    longer re-apply loopback DNS after the restore below.
            crate::platform::windows::dns::begin_shutdown();

            // 2. Ask the running engine to take its central shutdown path.
            //    Service mode has a stop channel; foreground mode listens for
            //    Ctrl+C, so feed that same signal from the console handler.
            crate::platform::windows::service::notify_service_stop();
            unsafe {
                GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
            }

            // 3. Windows terminates the process once this handler returns TRUE,
            //    so only fall back to the bounded out-of-band cleanup when the
            //    central path did not finish its restore in time. The engine's
            //    restore-failure fail-safe (leave listener alive) is untouched.
            if !crate::platform::windows::dns::wait_for_restore(Duration::from_millis(1_500)) {
                if let Err(e) = crate::dns::cleanup_system_dns() {
                    eprintln!(
                        "albus: failed to restore DNS during console shutdown: {}",
                        e
                    );
                }
            }
            return 1;
        }
        0
    }

    // On failure the normal Ctrl+C path still handles shutdown.
    unsafe {
        SetConsoleCtrlHandler(Some(handler), 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_close_logoff_and_shutdown_take_the_cleanup_branch() {
        assert!(is_console_cleanup_event(CTRL_CLOSE_EVENT));
        assert!(is_console_cleanup_event(CTRL_LOGOFF_EVENT));
        assert!(is_console_cleanup_event(CTRL_SHUTDOWN_EVENT));
        assert!(!is_console_cleanup_event(CTRL_C_EVENT));
    }
}
