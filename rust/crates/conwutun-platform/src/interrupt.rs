//! Process-scoped Ctrl+C/TERM handling for foreground commands, and network-local service cancellation.
//! Handlers never allocate, lock, access sockets or clean up resources. The
//! normal owner observes the flag and returns through its guards.
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
};
static REQUESTED: AtomicBool = AtomicBool::new(false);
static CLAIMED: AtomicBool = AtomicBool::new(false);

thread_local! {
    static STOP:std::cell::RefCell<Option<Box<dyn Fn()->bool>>>=const{std::cell::RefCell::new(None)};
}
/// Service workers never replace the host's signal handlers. Each blocking
/// worker owns its callback until it exits, including during unwinding.
pub fn with_cancel<T>(cancel: impl Fn() -> bool + 'static, work: impl FnOnce() -> T) -> T {
    struct Reset(Option<Box<dyn Fn() -> bool>>);
    impl Drop for Reset {
        fn drop(&mut self) {
            STOP.set(self.0.take());
        }
    }
    let _reset = Reset(STOP.replace(Some(Box::new(cancel))));
    work()
}
pub fn interrupted() -> bool {
    STOP.with_borrow(|cb| {
        cb.as_ref()
            .map_or_else(|| REQUESTED.load(Ordering::Relaxed), |f| f())
    })
}
pub struct Interrupt {
    #[cfg(target_os = "linux")]
    handlers: Vec<(i32, libc::sigaction)>,
}
#[cfg(target_os = "linux")]
extern "C" fn notice(_: i32) {
    REQUESTED.store(true, Ordering::Relaxed);
}
#[cfg(windows)]
unsafe extern "system" fn notice(event: u32) -> i32 {
    match event {
        0 | 1 => {
            REQUESTED.store(true, Ordering::Relaxed);
            1
        }
        _ => 0,
    }
}
impl Interrupt {
    pub fn install() -> io::Result<Self> {
        if CLAIMED.swap(true, Ordering::AcqRel) {
            return Err(io::Error::other("interrupt guard already active"));
        }
        REQUESTED.store(false, Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        {
            let mut scope = Self {
                handlers: Vec::with_capacity(2),
            };
            for sig in [libc::SIGINT, libc::SIGTERM] {
                // SAFETY: valid process-local dispositions, fixed static function.
                // sigemptyset initializes the mask. The prior action is restored
                // on normal return and also on partial installation.
                unsafe {
                    let mut next: libc::sigaction = std::mem::zeroed();
                    let mut old: libc::sigaction = std::mem::zeroed();
                    next.sa_sigaction = notice as *const () as libc::sighandler_t;
                    if libc::sigemptyset(&mut next.sa_mask) != 0
                        || libc::sigaction(sig, &next, &mut old) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    scope.handlers.push((sig, old));
                }
            }
            Ok(scope)
        }
        #[cfg(windows)]
        {
            // SAFETY: notice uses the Win32 handler ABI, static lifetime.
            if unsafe {
                windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(notice), 1)
            } == 0
            {
                CLAIMED.store(false, Ordering::Release);
                return Err(io::Error::last_os_error());
            }
            Ok(Self {})
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            Ok(Self {})
        }
    }
}
impl Drop for Interrupt {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        for (sig, old) in self.handlers.drain(..).rev() {
            // SAFETY: restore exactly the dispositions returned on install.
            unsafe {
                libc::sigaction(sig, &old, std::ptr::null_mut());
            }
        }
        #[cfg(windows)]
        // SAFETY: remove only the matching handler in this process.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(notice), 0);
        }
        CLAIMED.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restore_guard_after_cancel() -> io::Result<()> {
        let g = Interrupt::install()?;
        assert!(Interrupt::install().is_err());
        #[cfg(target_os = "linux")]
        // SAFETY: only deliver to this calling thread with its guard installed.
        unsafe {
            assert_eq!(libc::raise(libc::SIGINT), 0);
        }
        #[cfg(windows)]
        // SAFETY: invoke the flag-only callback directly, never the console group.
        unsafe {
            assert_eq!(notice(0), 1);
        }
        assert!(interrupted());
        drop(g);
        let _g = Interrupt::install()?;
        assert!(!interrupted());
        Ok(())
    }
}
