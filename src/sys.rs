//! The few Linux calls Rust's standard library doesn't offer: signals, limits, Landlock and seccomp. Declared here, nowhere else.

#![allow(non_camel_case_types)]
use std::ffi::{c_char, c_int, c_long};

pub type sigset_t = [u64; 16];
pub const SIGHUP: c_int = 1;
pub const SIGINT: c_int = 2;
pub const SIGKILL: c_int = 9;
pub const SIGPIPE: c_int = 13;
pub const SIGTERM: c_int = 15;
pub const SIG_BLOCK: c_int = 0;
pub const SIG_SETMASK: c_int = 2;
pub const SIG_DFL: usize = 0;
pub const SIG_IGN: usize = 1;
pub const SIGXFSZ: c_int = 25;

/// A file-size limit set by the operator must give a failed write, not end the process with its votes set: so the
/// checker ignores SIGXFSZ, and a failed write takes the path that clears. The box puts it back before the program runs.
pub fn ignore_file_size_signal() {
    unsafe {
        signal(SIGXFSZ, SIG_IGN);
    }
}

extern "C" {
    pub fn sigemptyset(set: *mut sigset_t) -> c_int;
    pub fn sigaddset(set: *mut sigset_t, sig: c_int) -> c_int;
    pub fn pthread_sigmask(how: c_int, set: *const sigset_t, old: *mut sigset_t) -> c_int;
    pub fn sigwait(set: *const sigset_t, sig: *mut c_int) -> c_int;
    pub fn signal(sig: c_int, handler: usize) -> usize;
    pub fn kill(pid: c_int, sig: c_int) -> c_int;
    pub fn getuid() -> u32;
    pub fn getppid() -> c_int;
    pub fn geteuid() -> u32;
    pub fn syscall(n: c_long, ...) -> c_long;
    pub fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn dup2(a: c_int, b: c_int) -> c_int;
    pub fn prctl(option: c_int, ...) -> c_int;
    pub fn setrlimit(res: c_int, rlim: *const [u64; 2]) -> c_int;
    pub fn getrlimit(res: c_int, rlim: *mut [u64; 2]) -> c_int;
    pub fn execve(path: *const c_char, argv: *const *const c_char, envp: *const *const c_char) -> c_int;
    pub fn _exit(code: c_int) -> !;
}

/// Block the stop signals in this thread and every thread started after it; one thread then waits for them with sigwait.
pub fn block_stop_signals() -> sigset_t {
    let mut s: sigset_t = [0; 16];
    unsafe {
        sigemptyset(&mut s);
        for x in [SIGTERM, SIGHUP, SIGINT] {
            sigaddset(&mut s, x);
        }
        pthread_sigmask(SIG_BLOCK, &s, std::ptr::null_mut());
    }
    s
}

pub fn wait_for_signal(s: &sigset_t) -> c_int {
    let mut sig: c_int = 0;
    unsafe {
        sigwait(s, &mut sig);
    }
    sig
}

/// the program and anything it started: it runs in a process group of its own
pub fn kill_group(pid: i32) {
    if pid > 0 {
        unsafe {
            kill(-pid, SIGKILL);
        }
    }
}

pub fn kill_hard(pid: i32) {
    if pid > 0 {
        unsafe {
            kill(pid, SIGKILL);
        }
    }
}
