//! `LD_PRELOAD` pre-main handshake shim for ARGUS Linux samples.
//!
//! A constructor runs after the dynamic loader has relocated libc and before
//! the sample's `main`. When the launcher passes the one-shot inherited
//! socketpair descriptor (`ARGUS_PAUSE_FD`), the constructor writes a ready
//! byte and blocks in an interruptible `read` (state `S`). The launcher writes
//! the resume byte only after the worker has attached Frida and loaded the
//! trace script, then the constructor returns and the sample runs its real
//! `main`. Descendants inherit `LD_PRELOAD` and the env var but not the closed
//! descriptor, so they skip the handshake. No libc startup symbols are
//! interposed, keeping Frida injection compatible.

#![no_std]

use core::ffi::{c_int, c_void};
use core::panic::PanicInfo;

const F_GETFD: i32 = 1;
const EINTR: i32 = 4;

#[link(name = "c")]
unsafe extern "C" {
    fn getenv(name: *const u8) -> *mut u8;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, buffer: *mut c_void, count: usize) -> isize;
    fn write(fd: i32, buffer: *const c_void, count: usize) -> isize;
    fn __errno_location() -> *mut c_int;
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {}
}

fn parse_pause_fd() -> Option<i32> {
    // SAFETY: getenv returns a NUL-terminated string or null.
    let raw = unsafe { getenv(b"ARGUS_PAUSE_FD\0".as_ptr()) };
    if raw.is_null() {
        return None;
    }
    let mut fd = 0_i32;
    let mut cursor = raw;
    let mut digits = 0_u8;
    // SAFETY: bounded scan of the NUL-terminated environment value.
    unsafe {
        while *cursor != 0 {
            let byte = *cursor;
            if !byte.is_ascii_digit() || digits >= 6 {
                return None;
            }
            fd = fd * 10 + i32::from(byte - b'0');
            digits += 1;
            cursor = cursor.add(1);
        }
    }
    if digits == 0 || fd <= 2 {
        return None;
    }
    Some(fd)
}

extern "C" fn argus_pause_init() {
    let Some(fd) = parse_pause_fd() else {
        return;
    };
    // SAFETY: check that the inherited high-numbered descriptor is valid,
    // then perform the one-shot launcher handshake before the real main.
    unsafe {
        if fcntl(fd, F_GETFD) < 0 {
            return;
        }
        let ready = b'R';
        let _ = write(fd, (&ready as *const u8).cast(), 1);
        let mut byte = 0_u8;
        loop {
            let read_bytes = read(fd, (&mut byte as *mut u8).cast(), 1);
            if read_bytes >= 0 {
                break;
            }
            if *__errno_location() != EINTR {
                break;
            }
        }
        let _ = close(fd);
    }
}

#[used]
#[unsafe(link_section = ".init_array")]
static ARGUS_PAUSE_INIT: extern "C" fn() = argus_pause_init;
