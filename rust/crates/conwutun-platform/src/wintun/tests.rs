// Windows lifecycle tests use real guards and local memory in place of driver
// objects. Never call CreateAdapter, StartSession or IP Helper with test data.
use super::*;

#[derive(Default)]
struct Calls {
    closed: Vec<&'static str>,
    ring: [u8; 16],
}

// SAFETY: The only call sites below use a pointer to a live, exclusively
// borrowed Calls. Neither callback stores a handle beyond the synchronous call.
unsafe extern "system" fn end(h: HANDLE) {
    unsafe { &mut *h.cast::<Calls>() }.closed.push("session");
}
unsafe extern "system" fn close(h: HANDLE) {
    unsafe { &mut *h.cast::<Calls>() }.closed.push("adapter");
}
unsafe extern "system" fn receive(h: HANDLE, n: *mut u32) -> *mut u8 {
    let state = unsafe { &mut *h.cast::<Calls>() };
    // SAFETY: Tun::read supplies the length pointer and copies at most n
    // bytes into a distinct caller-owned output buffer.
    unsafe { *n = state.ring.len() as u32 };
    state.ring.as_mut_ptr()
}
unsafe extern "system" fn allocate(h: HANDLE, n: u32) -> *mut u8 {
    let state = unsafe { &mut *h.cast::<Calls>() };
    if n as usize <= state.ring.len() {
        state.ring.as_mut_ptr()
    } else {
        ptr::null_mut()
    }
}
unsafe extern "system" fn release(h: HANDLE, p: *const u8) {
    let state = unsafe { &mut *h.cast::<Calls>() };
    state.closed.push(if ptr::eq(p, state.ring.as_ptr()) {
        "slot"
    } else {
        "wrong slot"
    });
}

#[test]
#[ignore = "requires CT1_WINTUN_DLL pointing to the pinned x64 distributable"]
fn partial_setup_and_ring_slots_release_only_owned_handles() -> io::Result<()> {
    let path = std::env::var_os("CT1_WINTUN_DLL").expect("set CT1_WINTUN_DLL");
    for stage in 0..=2 {
        let mut calls = Calls::default();
        let owned = ptr::from_mut(&mut calls).cast();
        {
            let mut tun = Tun {
                session: if stage == 2 { owned } else { ptr::null_mut() },
                read_event: ptr::null_mut(),
                adapter: if stage != 0 { owned } else { ptr::null_mut() },
                address: None,
                route: None,
                close,
                end,
                recv: receive,
                release,
                allocate,
                send: release,
                // Pin and unload the actual DLL, but never use its entry points.
                _lib: Library::load(std::path::Path::new(&path), DLL)?,
            };
            if stage == 2 {
                assert!(tun.write(&[]).is_err());
                assert!(tun.write(&[0; 1281]).is_err());
                assert_eq!(tun.write(&[42; 16])?, 16);
                let mut truncated = [0; 7];
                assert_eq!(tun.read(&mut truncated)?, 7);
                assert_eq!(truncated, [42; 7]);
            }
        }
        let expected: &[&str] = match stage {
            0 => &[],
            1 => &["adapter"],
            _ => &["slot", "slot", "session", "adapter"],
        };
        assert_eq!(calls.closed, expected);
    }
    Ok(())
}
