use super::Engine;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time;

const DEBOUNCE: Duration = Duration::from_millis(400);
const ROUTE_RECHECK: Duration = Duration::from_secs(5);

#[derive(PartialEq, Eq)]
struct Snapshot([Option<(u32, IpAddr, Option<SocketAddr>)>; 2]);

async fn snapshot() -> Option<Snapshot> {
    tokio::task::spawn_blocking(|| {
        let targets = [
            SocketAddr::from(([1, 1, 1, 1], 443)),
            "[2606:4700:4700::1111]:443".parse().unwrap(),
        ];
        Snapshot(targets.map(|target| {
            crate::discovery::physical_route(target)
                .ok()
                .map(|route| (route.interface, route.source, route.gateway))
        }))
    })
    .await
    .ok()
}

pub(super) async fn monitor(engine: Arc<Engine>) {
    let mut native = native::Monitor::start();
    let mut fallback = time::interval(ROUTE_RECHECK);
    fallback.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut previous = snapshot().await;
    let mut suspended = native::suspended();
    loop {
        let mut resumed = tokio::select! {
            _ = engine.cancel.cancelled() => return,
            event = native.next() => event,
            _ = fallback.tick() => false,
        };
        let limit = time::Instant::now() + DEBOUNCE * 3;
        loop {
            let settle = (time::Instant::now() + DEBOUNCE).min(limit);
            if let Ok(event) = tokio::select! {
                _ = engine.cancel.cancelled() => return,
                result = time::timeout_at(settle, native.next()) => result,
            } {
                resumed |= event;
            }
            if time::Instant::now() >= settle {
                break;
            }
        }
        let elapsed_suspend = native::suspended();
        resumed |= elapsed_suspend.saturating_sub(suspended) > DEBOUNCE;
        suspended = elapsed_suspend;
        let current = snapshot().await;
        if changed(&previous, &current, resumed) {
            engine.physical_link_changed(resumed).await;
        }
        previous = current;
    }
}

fn changed(previous: &Option<Snapshot>, current: &Option<Snapshot>, resumed: bool) -> bool {
    resumed
        || current
            .as_ref()
            .is_some_and(|current| Some(current) != previous.as_ref())
}

#[cfg(target_os = "linux")]
mod native {
    use std::{
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        time::Duration,
    };
    use tokio::io::{Interest, unix::AsyncFd};

    pub(super) struct Monitor(Option<AsyncFd<OwnedFd>>);

    impl Monitor {
        pub(super) fn start() -> Self {
            Self(open().ok())
        }
        pub(super) async fn next(&mut self) -> bool {
            let Some(socket) = self.0.as_ref() else {
                return std::future::pending().await;
            };
            let mut buffer = [0u8; 8192];
            loop {
                let mut ready = match socket.readable().await {
                    Ok(ready) => ready,
                    Err(_) => {
                        self.0 = None;
                        return false;
                    }
                };
                match ready.try_io(|fd| {
                    let n = unsafe {
                        libc::recv(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0)
                    };
                    if n >= 0 {
                        Ok(())
                    } else {
                        Err(io::Error::last_os_error())
                    }
                }) {
                    Ok(Ok(())) => return false,
                    Ok(Err(error)) if error.raw_os_error() == Some(libc::ENOBUFS) => return false,
                    Ok(Err(_)) => {
                        drop(ready);
                        self.0 = None;
                        return false;
                    }
                    Err(_) => {}
                }
            }
        }
    }

    fn open() -> io::Result<AsyncFd<OwnedFd>> {
        let socket = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if socket < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { OwnedFd::from_raw_fd(socket) };
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as _;
        address.nl_groups = (libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV6_ROUTE) as _;
        if unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&address as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&address) as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // AsyncFd owns this nonblocking socket and keeps its descriptor open until deregistration.
        Ok(unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }?)
    }

    pub(super) fn suspended() -> Duration {
        let clock = |kind| {
            let mut stamp: libc::timespec = unsafe { std::mem::zeroed() };
            if unsafe { libc::clock_gettime(kind, &mut stamp) } == 0 {
                Duration::new(stamp.tv_sec as u64, stamp.tv_nsec as u32)
            } else {
                Duration::ZERO
            }
        };
        clock(libc::CLOCK_BOOTTIME).saturating_sub(clock(libc::CLOCK_MONOTONIC))
    }
}

#[cfg(windows)]
mod native {
    use std::{
        ffi::c_void,
        ptr,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };
    use tokio::sync::Notify;
    use windows_sys::Win32::{
        Foundation::HANDLE,
        NetworkManagement::IpHelper::{
            CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
            MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
            NotifyUnicastIpAddressChange,
        },
        Networking::WinSock::AF_UNSPEC,
    };

    #[derive(Default)]
    struct Signal {
        notify: Notify,
        resume: AtomicBool,
    }

    #[repr(C)]
    struct SuspendNotifications {
        callback: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> u32,
        context: *const c_void,
    }

    #[link(name = "PowrProf")]
    unsafe extern "system" {
        fn PowerRegisterSuspendResumeNotification(
            flags: u32,
            recipient: *const SuspendNotifications,
            handle: *mut HANDLE,
        ) -> u32;
        fn PowerUnregisterSuspendResumeNotification(handle: HANDLE) -> u32;
    }

    pub(super) struct Monitor {
        signal: Arc<Signal>,
        ip: [usize; 3],
        power: usize,
    }

    impl Monitor {
        pub(super) fn start() -> Self {
            let signal = Arc::new(Signal::default());
            let context = Arc::as_ptr(&signal).cast::<c_void>();
            let mut handles = [ptr::null_mut(); 3];
            let mut power = ptr::null_mut();
            // Each subscription borrows the heap allocation until its handle is unregistered.
            unsafe {
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(interface),
                    context,
                    false,
                    &mut handles[0],
                );
                NotifyRouteChange2(AF_UNSPEC, Some(route), context, false, &mut handles[1]);
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(address),
                    context,
                    false,
                    &mut handles[2],
                );
                let subscription = SuspendNotifications {
                    context,
                    callback: resume,
                };
                const DEVICE_NOTIFY_CALLBACK: u32 = 2;
                PowerRegisterSuspendResumeNotification(
                    DEVICE_NOTIFY_CALLBACK,
                    &subscription,
                    &mut power,
                );
            }
            Self {
                signal,
                ip: handles.map(|handle| handle as usize),
                power: power as usize,
            }
        }

        pub(super) async fn next(&mut self) -> bool {
            self.signal.notify.notified().await;
            self.signal.resume.swap(false, Ordering::AcqRel)
        }
    }

    impl Drop for Monitor {
        fn drop(&mut self) {
            for handle in self.ip.into_iter().filter(|handle| *handle != 0) {
                unsafe {
                    CancelMibChangeNotify2(handle as HANDLE);
                }
            }
            if self.power != 0 {
                unsafe {
                    PowerUnregisterSuspendResumeNotification(self.power as HANDLE);
                }
            }
        }
    }

    fn notify(context: *const c_void) {
        // Unregistration waits for in-flight callbacks and the owner holds the Arc until then.
        unsafe { &*context.cast::<Signal>() }.notify.notify_one();
    }
    unsafe extern "system" fn interface(
        context: *const c_void,
        _: *const MIB_IPINTERFACE_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        notify(context);
    }
    unsafe extern "system" fn route(
        context: *const c_void,
        _: *const MIB_IPFORWARD_ROW2,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        notify(context);
    }
    unsafe extern "system" fn address(
        context: *const c_void,
        _: *const MIB_UNICASTIPADDRESS_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        notify(context);
    }
    unsafe extern "system" fn resume(context: *mut c_void, kind: u32, _: *mut c_void) -> u32 {
        if matches!(kind, 7 | 18) {
            // PBT_APMRESUMESUSPEND and PBT_APMRESUMEAUTOMATIC
            unsafe { &*context.cast::<Signal>() }
                .resume
                .store(true, Ordering::Release);
            notify(context);
        }
        0
    }

    pub(super) fn suspended() -> Duration {
        Duration::ZERO
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_interface_events_are_ignored_until_the_route_or_resume_changes()
    -> anyhow::Result<()> {
        let start = Some(Snapshot([Some((2, "192.168.1.5".parse()?, None)), None]));
        let same = Some(Snapshot([Some((2, "192.168.1.5".parse()?, None)), None]));
        let moved = Some(Snapshot([Some((8, "192.168.1.5".parse()?, None)), None]));
        assert!(!changed(&start, &same, false));
        assert!(changed(&start, &same, true));
        assert!(changed(&start, &moved, false));
        assert_eq!(DEBOUNCE, Duration::from_millis(400));
        Ok(())
    }
}
