use super::*;
use std::{marker::PhantomData, ptr, rc::Rc};
use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0},
    System::Threading::*,
};

pub struct Timer(pub(super) HANDLE);
impl Timer {
    pub fn new() -> io::Result<Self> {
        // SAFETY: unnamed, non-inheritable timer. The caller owns the only handle.
        let h = unsafe {
            CreateWaitableTimerExW(
                ptr::null(),
                ptr::null(),
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE,
            )
        };
        if h.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(h))
        }
    }
    pub fn wait(&self, d: Duration) -> io::Result<()> {
        if d.is_zero() {
            return Ok(());
        }
        let due = -(d.as_nanos().div_ceil(100).min(i64::MAX as u128) as i64);
        // SAFETY: timer remains owned until Drop. Negative times are relative.
        if unsafe { SetWaitableTimer(self.0, &due, 0, None, ptr::null(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: one-shot, thread-local handle, no callback nor concurrent close.
        if unsafe { WaitForSingleObject(self.0, INFINITE) } != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
impl Drop for Timer {
    fn drop(&mut self) {
        // SAFETY: Drop runs once on a valid owned handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub struct Priority(i32, PhantomData<Rc<()>>);
impl Priority {
    pub fn scoped() -> io::Result<Self> {
        // SAFETY: the current thread pseudo-handle is borrowed, never closed.
        unsafe {
            let t = GetCurrentThread();
            let old = GetThreadPriority(t);
            if old == i32::MAX || SetThreadPriority(t, THREAD_PRIORITY_ABOVE_NORMAL) == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(old, PhantomData))
        }
    }
}
impl Drop for Priority {
    fn drop(&mut self) {
        // SAFETY: !Send prevents restoration on a different thread.
        unsafe {
            SetThreadPriority(GetCurrentThread(), self.0);
        }
    }
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryTimerResolution(max: *mut u32, min: *mut u32, current: *mut u32) -> i32;
}
/// Diagnostic only. These values do not predict actual dispatch latency.
pub fn resolution() -> Option<(u32, u32, u32)> {
    let (mut slow, mut fast, mut current) = (0, 0, 0);
    // SAFETY: three disjoint initialized out parameters for a read-only kernel query.
    (unsafe { NtQueryTimerResolution(&mut slow, &mut fast, &mut current) } >= 0)
        .then_some((slow, fast, current))
}

// The caller runs the profile in an otherwise idle, dedicated benchmark process.
#[link(name = "winmm")]
unsafe extern "system" {
    fn timeBeginPeriod(ms: u32) -> u32;
    fn timeEndPeriod(ms: u32) -> u32;
}
#[link(name = "avrt")]
unsafe extern "system" {
    fn AvSetMmThreadCharacteristicsW(task: *const u16, index: *mut u32) -> HANDLE;
    fn AvRevertMmThreadCharacteristics(task: HANDLE) -> i32;
}
#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(data: *mut OSVERSIONINFOW) -> i32;
}

pub fn snapshot() -> (u32, Option<(u32, u32)>) {
    // SAFETY: local buffer of exactly the size required by GetProcessInformation,
    // and the pseudo-handle returned by GetCurrentProcess is borrowed.
    unsafe {
        let mut power = PROCESS_POWER_THROTTLING_STATE {
            Version: 1,
            ControlMask: 0,
            StateMask: 0,
        };
        let proc = GetCurrentProcess();
        let available = GetProcessInformation(
            proc,
            ProcessPowerThrottling,
            (&mut power as *mut PROCESS_POWER_THROTTLING_STATE).cast(),
            size_of_val(&power) as u32,
        );
        (
            GetPriorityClass(proc),
            (available != 0).then_some((power.ControlMask, power.StateMask)),
        )
    }
}
pub struct Scope {
    period: bool,
    priority: Option<u32>,
    power: Option<PROCESS_POWER_THROTTLING_STATE>,
    task: HANDLE,
    _same_thread: PhantomData<Rc<()>>,
}
static SCOPED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
impl Scope {
    /// Acquire process-local knobs once; partial construction also restores them.
    pub fn enter(o: super::Options) -> io::Result<Self> {
        if SCOPED.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return Err(io::Error::other("timer scope already active"));
        }
        let mut guard = Self {
            period: false,
            priority: None,
            power: None,
            task: ptr::null_mut(),
            _same_thread: PhantomData,
        };
        let (class, power) = snapshot();
        // SAFETY: constants and sizes below are Win32 ABI values. No pointer escapes.
        // We only modify this process/thread, then undo each acquired operation.
        unsafe {
            let process = GetCurrentProcess();
            if o.normal && matches!(class, BELOW_NORMAL_PRIORITY_CLASS | IDLE_PRIORITY_CLASS) {
                if SetPriorityClass(process, NORMAL_PRIORITY_CLASS) == 0 {
                    return Err(io::Error::last_os_error());
                }
                guard.priority = Some(class);
            }
            if o.qos {
                let (ctrl, state) =
                    power.ok_or_else(|| io::Error::other("power state query unsupported"))?;
                let flags = PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                    | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
                let new = PROCESS_POWER_THROTTLING_STATE {
                    Version: 1,
                    ControlMask: ctrl | flags,
                    StateMask: state & !flags,
                };
                if SetProcessInformation(
                    process,
                    ProcessPowerThrottling,
                    (&new as *const PROCESS_POWER_THROTTLING_STATE).cast(),
                    size_of_val(&new) as u32,
                ) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                guard.power = Some(PROCESS_POWER_THROTTLING_STATE {
                    Version: 1,
                    ControlMask: ctrl,
                    StateMask: state,
                });
            }
            if o.period {
                // Stay off systems where timer period requests affect other processes.
                // OSVERSIONINFOW consists of 5 DWORDs followed by 128 UTF-16 units.
                let mut version = OSVERSIONINFOW::default();
                version.dwOSVersionInfoSize = size_of_val(&version) as u32;
                if RtlGetVersion(&mut version) != 0 || version.dwBuildNumber < 19041 {
                    return Err(io::Error::other("per-process timer period unsupported"));
                }
                if timeBeginPeriod(1) != 0 {
                    return Err(io::Error::other("timeBeginPeriod"));
                }
                guard.period = true;
            }
            if o.mmcss {
                let mut index = 0;
                let task = [71u16, 97, 109, 101, 115, 0];
                guard.task = AvSetMmThreadCharacteristicsW(task.as_ptr(), &mut index);
                if guard.task.is_null() {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(guard)
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        // SAFETY: each item is present only if its matching operation succeeded.
        unsafe {
            if !self.task.is_null() {
                AvRevertMmThreadCharacteristics(self.task);
            }
            if self.period {
                timeEndPeriod(1);
            }
            if let Some(ref power) = self.power {
                SetProcessInformation(
                    GetCurrentProcess(),
                    ProcessPowerThrottling,
                    (power as *const PROCESS_POWER_THROTTLING_STATE).cast(),
                    size_of_val(power) as u32,
                );
            }
            if let Some(class) = self.priority {
                SetPriorityClass(GetCurrentProcess(), class);
            }
        }
        SCOPED.store(false, std::sync::atomic::Ordering::Release);
    }
}
