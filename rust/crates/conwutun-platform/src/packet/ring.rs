//! Optional paired observer for the same lab packets as recv(MSG_TRUNC).
//! The observer reads just the prefix. A separate, tuple-filtered media
//! socket can consume one complete bounded IP frame at a time.
use std::{
    io,
    os::fd::{AsRawFd, OwnedFd},
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering},
};
const SLOT: usize = 2048;
const SLOTS: usize = 512;
const CAP: usize = SLOT * SLOTS;
pub(crate) struct Ring {
    memory: NonNull<u8>,
    cursor: usize,
}
// SAFETY: unique mapping owner is transferred to the dedicated meter thread.
// There is no shared-reader API. Frames follow kernel/user ownership flags.
unsafe impl Send for Ring {}
fn option<T>(fd: &OwnedFd, name: i32, value: &T) -> io::Result<()> {
    // SAFETY: private callers provide only the two matching fixed C ABI structures.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            name,
            (value as *const T).cast(),
            size_of_val(value) as _,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
impl Ring {
    pub(crate) fn new(fd: &OwnedFd) -> io::Result<Self> {
        option(
            fd,
            libc::PACKET_VERSION,
            &(libc::tpacket_versions::TPACKET_V2 as libc::c_int),
        )?;
        let request = libc::tpacket_req {
            tp_block_size: 65536,
            tp_block_nr: (CAP / 65536) as u32,
            tp_frame_size: SLOT as u32,
            tp_frame_nr: SLOTS as u32,
        };
        option(fd, libc::PACKET_RX_RING, &request)?;
        // SAFETY: mapping exactly the requested RX ring through this owned FD.
        // Writes are restricted to the kernel/user ownership word.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                CAP,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(memory) = NonNull::new(p.cast::<u8>()) else {
            // SAFETY: mmap succeeded, but null is unusable for Rust references.
            unsafe {
                libc::munmap(p, CAP);
            }
            return Err(io::Error::other("null ring"));
        };
        Ok(Self { memory, cursor: 0 })
    }
    pub(crate) fn frame(&mut self, out: &mut [u8]) -> io::Result<usize> {
        // SAFETY: as in drain(), the cursor identifies one aligned slot.
        // No reference to packet data survives the release of tp_status.
        let p = unsafe { self.memory.as_ptr().add(self.cursor * SLOT) };
        let status = unsafe { AtomicU32::from_ptr(p.cast()) };
        if status.load(Ordering::Acquire) & libc::TP_STATUS_USER == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let h = p.cast::<libc::tpacket2_hdr>();
        let (n, cap, at) = unsafe {
            (
                (*h).tp_len as usize,
                (*h).tp_snaplen as usize,
                (*h).tp_net as usize,
            )
        };
        let valid = (libc::TPACKET2_HDRLEN..=SLOT).contains(&at)
            && cap == n
            && n <= SLOT - at
            && n <= out.len();
        if valid {
            // SAFETY: user-owned complete SOCK_DGRAM network frame, bounds above.
            unsafe {
                std::ptr::copy_nonoverlapping(p.add(at), out.as_mut_ptr(), n);
            }
        }
        status.store(0, Ordering::Release);
        self.cursor = (self.cursor + 1) % SLOTS;
        Ok(if valid { n } else { 0 })
    }
    pub(crate) fn drain(&mut self, port: u16, proto: u8) -> io::Result<(u64, u64)> {
        let mut stats = (0, 0);
        for _ in 0..128 {
            // SAFETY: mapping is page aligned and each slot is 2048-byte aligned.
            // The cursor is always reduced modulo SLOTS. The first word in the
            // TPACKET_V2 ABI is tp_status. Never hold a Rust reference to the
            // whole kernel-owned frame while using the atomic status word.
            let p = unsafe { self.memory.as_ptr().add(self.cursor * SLOT) };
            let status = unsafe { AtomicU32::from_ptr(p.cast()) };
            if status.load(Ordering::Acquire) & libc::TP_STATUS_USER == 0 {
                break;
            }
            let h = p.cast::<libc::tpacket2_hdr>();
            // SAFETY: the acquire above grants read ownership until release.
            let (n, available, net) =
                unsafe { ((*h).tp_len, (*h).tp_snaplen, (*h).tp_net as usize) };
            let valid = (libc::TPACKET2_HDRLEN..=SLOT - 24).contains(&net)
                && available >= 24
                && available as usize <= SLOT - net
                && n >= available;
            if valid {
                // SAFETY: this prefix lies inside a single retained frame and
                // is not used after ownership is released.
                let prefix = unsafe { std::slice::from_raw_parts(p.add(net), 24) };
                if super::matches_lab(prefix, proto, port) {
                    stats.0 += 1;
                    stats.1 += u64::from(n);
                }
            }
            status.store(0, Ordering::Release);
            self.cursor = (self.cursor + 1) % SLOTS;
            if !valid {
                return Err(io::Error::other("invalid RX ring descriptor"));
            }
        }
        Ok(stats)
    }
}
impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: the mapping has no escaping borrows. It is released before
        // the owning packet socket is closed, including on partial failure.
        unsafe {
            libc::munmap(self.memory.as_ptr().cast(), CAP);
        }
    }
}
