use std::io;
use tokio::sync::oneshot;

pub fn watch(owner: u32) -> io::Result<oneshot::Receiver<()>> {
    let (sender, receiver) = oneshot::channel();
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
            fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }
        let handle = unsafe { OpenProcess(0x00100000, 0, owner) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // Move the numeric handle, not a non-Send raw pointer, into the monitor.
        let value = handle as usize;
        if let Err(error) = std::thread::Builder::new()
            .name("phantun-parent".into())
            .spawn(move || {
                let handle = value as *mut c_void;
                unsafe {
                    WaitForSingleObject(handle, u32::MAX);
                    CloseHandle(handle);
                }
                let _ = sender.send(());
            })
        {
            unsafe {
                CloseHandle(handle);
            }
            return Err(error);
        }
    }
    #[cfg(target_os = "linux")]
    {
        // The actual parent is checked on both sides of installing PDEATHSIG.
        if unsafe { libc::getppid() } as u32 != owner {
            return Err(io::Error::other("Phantun parent mismatch"));
        }
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::getppid() } as u32 != owner {
            return Err(io::Error::other("Phantun parent disappeared"));
        }
        std::thread::Builder::new()
            .name("phantun-parent".into())
            .spawn(move || {
                loop {
                    if unsafe { libc::getppid() } as u32 != owner {
                        let _ = sender.send(());
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
            })?;
    }
    Ok(receiver)
}
