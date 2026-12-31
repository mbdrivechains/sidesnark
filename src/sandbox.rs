//! sidesnark box <cpu seconds> <memory MB> <program>: run a sidechain's rules program with nothing but stdin and stdout.
//! No root needed. Landlock: it can read only itself, the system's C libraries and /dev/urandom, and
//! write nothing. seccomp: no sockets, no new processes, no signals to others. Empty environment, no other open files. Time is limited
//! in seconds, where a final version must count steps, and neither the clock nor randomness is hidden (the C++ libraries use both at
//! start-up).

use crate::sys::*;
use std::ffi::{c_int, c_long, CString};

const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
const SYS_LANDLOCK_ADD_RULE: c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;
const SYS_CLOSE_RANGE: c_long = 436;
const LANDLOCK_CREATE_RULESET_VERSION: c_long = 1;
const LANDLOCK_RULE_PATH_BENEATH: c_long = 1;
const FS_EXECUTE: u64 = 1 << 0;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
const FS_IOCTL_DEV: u64 = 1 << 15;
const O_WRONLY: c_int = 1;
const O_ACCMODE: u32 = 3;
const O_CREAT: u32 = 0o100;
const O_TRUNC: u32 = 0o1000;
const O_APPEND: u32 = 0o2000;
const O_CLOEXEC: c_int = 0o2000000;
const O_PATH: c_int = 0o10000000;
const PR_SET_NO_NEW_PRIVS: c_int = 38;
const PR_SET_SECCOMP: c_int = 22;
const PR_SET_PDEATHSIG: c_int = 1;
const SECCOMP_MODE_FILTER: c_long = 2;
const RET_ALLOW: u32 = 0x7fff0000;
const RET_KILL_PROCESS: u32 = 0x80000000;
const RET_ERRNO: u32 = 0x00050000;
const EACCES: u32 = 13;
const EPERM: u32 = 1;
const ENOENT: i32 = 2;
const AUDIT_ARCH_X86_64: u32 = 0xc000003e;
const RLIMIT_CPU: c_int = 0;
const RLIMIT_FSIZE: c_int = 1;
const RLIMIT_CORE: c_int = 4;
const RLIMIT_NOFILE: c_int = 7;
const RLIMIT_MEMLOCK: c_int = 8;
const RLIMIT_AS: c_int = 9;
// BPF
const LD_W_ABS: u16 = 0x00 | 0x00 | 0x20;
const JMP_JEQ_K: u16 = 0x05 | 0x10;
const JMP_JSET_K: u16 = 0x05 | 0x40;
const RET_K: u16 = 0x06;
// seccomp_data: nr at 0, arch at 4, args at 16
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const fn off_arg(i: u32) -> u32 {
    16 + 8 * i
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}
#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter { code, jt: 0, jf: 0, k }
}
fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// The box's own messages go on stdout, where the checker reads them: stderr is /dev/null by the time most could fail
fn say(s: &str) {
    use std::io::Write;
    let mut o = std::io::stdout();
    let _ = o.write_all(format!("sandbox: {}\n", s).as_bytes());
    let _ = o.flush();
}

fn die(what: &str) -> ! {
    let e = std::io::Error::last_os_error();
    say(&format!("{}: {}", what, e));
    unsafe { _exit(125) }
}

pub const CORE_HELP: &str = "the hard core-dump limit is 0 and crashes go to a handler program (core_pattern starts with |), so a \
crashing program's memory could reach it: raise the hard core limit to 1 or more (systemd LimitCORE=1, docker --ulimit core=1)";

pub const CORE_SOCKET_HELP: &str = "crashes go to a socket (core_pattern starts with @), where no core limit stops them, so a crashing \
program's memory could reach its handler: send crashes to a file, or to a handler program with the hard core limit at 1 or more";

pub const CORE_UNREADABLE: &str = "can't read /proc/sys/kernel/core_pattern, so it can't tell where crashes go: make it readable";

/// The core limit the box sets. 1 where it can: the kernel ignores 0 when crashes go to a handler program, and reads 1
/// as "no core at all" there. A hard limit of 0 can't be raised to 1, so 0, unless crashes go to a handler program: then
/// neither works, and the box refuses. Crashes sent to a socket ('@' or '@@') ignore the limit whatever it is, so the box always
/// refuses there.
pub fn core_limit(hard: u64, pattern: &str) -> Result<u64, &'static str> {
    if pattern.starts_with('@') {
        Err(CORE_SOCKET_HELP)
    } else if hard >= 1 {
        Ok(1)
    } else if pattern.starts_with('|') {
        Err(CORE_HELP)
    } else {
        Ok(0)
    }
}

/// the hard core limit, and core_pattern (None if it can't be read)
fn core_now() -> (u64, Option<String>) {
    let mut l = [0u64; 2];
    let hard = if unsafe { getrlimit(RLIMIT_CORE, &mut l) } == 0 { l[1] } else { 0 };
    (hard, std::fs::read_to_string("/proc/sys/kernel/core_pattern").ok())
}

/// For the checker at start-up, whatever box it uses: the same rule, so it stops with a clear message rather than giving CANTTELL
/// for every block. Only on Linux, where the file exists.
pub fn core_dump_risk() -> Option<String> {
    if !cfg!(target_os = "linux") || !std::path::Path::new("/proc/sys/kernel/core_pattern").exists() {
        return None;
    }
    match core_now() {
        (_, None) => Some(CORE_UNREADABLE.to_string()),
        (hard, Some(pattern)) => core_limit(hard, &pattern).err().map(|s| s.to_string()),
    }
}

/// C's atoi: optional sign and leading digits, the rest ignored.
fn atoi(s: &str) -> i64 {
    let b = s.trim_start().as_bytes();
    let (neg, mut i) = match b.first() {
        Some(b'-') => (true, 1),
        Some(b'+') => (false, 1),
        _ => (false, 0),
    };
    let mut v: i64 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        v = v.wrapping_mul(10).wrapping_add((b[i] - b'0') as i64);
        i += 1;
    }
    (if neg { -v } else { v }) as i32 as i64
}

fn lim(r: c_int, v: u64) {
    let l = [v, v];
    if unsafe { setrlimit(r, &l) } != 0 {
        die("setrlimit");
    }
}

fn allow(rs: c_int, path: &str, dir: bool) {
    let p = CString::new(path).expect("no NUL");
    let fd = unsafe { open(p.as_ptr(), O_PATH | O_CLOEXEC) };
    if fd < 0 {
        if std::io::Error::last_os_error().raw_os_error() == Some(ENOENT) {
            return;
        }
        die(path);
    }
    let a = PathBeneath { allowed_access: FS_READ_FILE | FS_EXECUTE | if dir { FS_READ_DIR } else { 0 }, parent_fd: fd };
    if unsafe { syscall(SYS_LANDLOCK_ADD_RULE, rs as c_long, LANDLOCK_RULE_PATH_BENEATH, &a as *const PathBeneath, 0 as c_long) } != 0 {
        die("landlock rule");
    }
    unsafe {
        close(fd);
    }
}

fn ok(nr: u32) -> [SockFilter; 2] {
    [jump(JMP_JEQ_K, nr, 0, 1), stmt(RET_K, RET_ALLOW)]
}

/// Linux on x86_64 only: the filter below checks that architecture and its call numbers
pub const REVIEWED: bool = cfg!(all(target_os = "linux", target_arch = "x86_64"));

pub fn run(args: &[String]) -> i32 {
    if !REVIEWED {
        say("no reviewed locked box for this platform (only Linux on x86_64)");
        return 125;
    }
    if args.len() != 3 {
        say("usage: sidesnark box <cpu s> <MB> <program>");
        return 125;
    }
    // root could raise its own limits and write where Landlock is all that stops it
    if unsafe { getuid() == 0 || geteuid() == 0 } {
        say("won't run as root");
        return 125;
    }
    // a checker that dies mid-run takes the program with it: the parent-death signal, then a check that the parent didn't die first, and
    // that the checker that started the box (BOX_PARENT) is still there
    let first = unsafe { getppid() };
    if unsafe { prctl(PR_SET_PDEATHSIG, SIGKILL as c_long, 0 as c_long, 0 as c_long, 0 as c_long) } != 0 {
        die("pdeathsig");
    }
    let gone = |p: c_int| p <= 0 || unsafe { kill(p, 0) } != 0;
    let checker = std::env::var("BOX_PARENT").ok().and_then(|p| p.parse::<c_int>().ok());
    if unsafe { getppid() } != first || checker.map(gone).unwrap_or(false) {
        say("the checker ended before the program began");
        return 125;
    }
    // read before Landlock, which would hide /proc; a pattern it can't read means it can't tell where crashes go, so it refuses
    let (hard, pattern) = core_now();
    let core = match pattern.ok_or(CORE_UNREADABLE).and_then(|p| core_limit(hard, &p)) {
        Ok(v) => v,
        Err(m) => {
            say(m);
            return 125;
        }
    };
    // every right this kernel can take away, not only the first version's: truncating came in version 3
    let abi = unsafe { syscall(SYS_LANDLOCK_CREATE_RULESET, std::ptr::null::<u64>(), 0 as c_long, LANDLOCK_CREATE_RULESET_VERSION) };
    let handled: u64 = ((FS_MAKE_SYM << 1) - 1)
        | if abi >= 2 { FS_REFER } else { 0 }
        | if abi >= 3 { FS_TRUNCATE } else { 0 }
        | if abi >= 5 { FS_IOCTL_DEV } else { 0 };
    let attr: u64 = handled;
    let rs = unsafe { syscall(SYS_LANDLOCK_CREATE_RULESET, &attr as *const u64, 8 as c_long, 0 as c_long) } as c_int;
    if rs < 0 {
        die("landlock");
    }
    allow(rs, &args[2], false);
    allow(rs, "/usr/lib/x86_64-linux-gnu", true);
    allow(rs, "/usr/lib64", true);
    allow(rs, "/etc/ld.so.cache", false);
    allow(rs, "/dev/urandom", false);
    let devnull = CString::new("/dev/null").unwrap();
    let null = unsafe { open(devnull.as_ptr(), O_WRONLY) };
    if null < 0 || unsafe { dup2(null, 2) } < 0 {
        die("null");
    }
    if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1 as c_long, 0 as c_long, 0 as c_long, 0 as c_long) } != 0 {
        die("no_new_privs");
    }
    if unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, rs as c_long, 0 as c_long) } != 0 {
        die("restrict");
    }
    if unsafe { syscall(SYS_CLOSE_RANGE, 3 as c_long, !0u32 as c_long, 0 as c_long) } != 0 {
        die("close_range");
    }
    lim(RLIMIT_CPU, atoi(&args[0]) as u64);
    lim(RLIMIT_AS, (atoi(&args[1]) as u64).wrapping_shl(20));
    lim(RLIMIT_FSIZE, 0);
    lim(RLIMIT_CORE, core); // core_limit(): 1, or 0 where the hard limit is 0 and no handler program takes crashes
    lim(RLIMIT_NOFILE, 16);
    lim(RLIMIT_MEMLOCK, 0); // nothing locked in memory
    // Rust's runtime ignores SIGPIPE, and the checker ignores SIGXFSZ; an ignored signal survives execve: put both back as the
    // C version leaves them
    unsafe {
        signal(SIGPIPE, SIG_DFL);
        signal(SIGXFSZ, SIG_DFL);
        let empty: sigset_t = [0; 16];
        pthread_sigmask(SIG_SETMASK, &empty, std::ptr::null_mut());
    }
    let mut f: Vec<SockFilter> = vec![
        stmt(LD_W_ABS, OFF_ARCH),
        jump(JMP_JEQ_K, AUDIT_ARCH_X86_64, 1, 0),
        stmt(RET_K, RET_KILL_PROCESS),
        stmt(LD_W_ABS, OFF_NR),
    ];
    // read write close fstat newfstatat lseek mmap mprotect munmap mremap madvise brk rt_sigaction rt_sigprocmask rt_sigreturn pread64
    // access execve arch_prctl futex set_tid_address set_robust_list rseq getrandom clock_gettime gettimeofday getpid gettid uname
    // sched_getaffinity sysinfo readlink poll mlock getuid exit exit_group
    for nr in [
        0u32, 1, 3, 5, 262, 8, 9, 10, 11, 25, 28, 12, 13, 14, 15, 17, 21, 59, 158, 202, 218, 273, 334, 318, 228, 96, 39, 186, 63, 204, 99, 89, 7, 149, 102,
        60, 231,
    ] {
        f.extend_from_slice(&ok(nr));
    }
    // openat for reading only: Landlock before version 3 lets a read-only open with O_TRUNC empty a file
    f.extend_from_slice(&[
        jump(JMP_JEQ_K, 257, 0, 4),
        stmt(LD_W_ABS, off_arg(2)),
        jump(JMP_JSET_K, O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND, 1, 0),
        stmt(RET_K, RET_ALLOW),
        stmt(RET_K, RET_ERRNO | EACCES),
    ]);
    // reading its own limits only: this call can also change them, or another program's
    f.extend_from_slice(&[
        jump(JMP_JEQ_K, 302, 0, 7),
        stmt(LD_W_ABS, off_arg(0)),
        jump(JMP_JEQ_K, 0, 0, 5),
        stmt(LD_W_ABS, off_arg(2)),
        jump(JMP_JEQ_K, 0, 0, 3),
        stmt(LD_W_ABS, off_arg(2) + 4),
        jump(JMP_JEQ_K, 0, 0, 1),
        stmt(RET_K, RET_ALLOW),
        stmt(RET_K, RET_ERRNO | EPERM),
    ]);
    let prog = SockFprog { len: f.len() as u16, filter: f.as_ptr() };
    if unsafe { prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog as *const SockFprog, 0 as c_long, 0 as c_long) } != 0 {
        die("seccomp");
    }
    let path = CString::new(args[2].as_str()).expect("no NUL");
    let argv = [path.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null()];
    unsafe {
        execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
        _exit(126)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn atoi_is_cs() {
        assert_eq!(super::atoi("60"), 60);
        assert_eq!(super::atoi("60.5"), 60);
        assert_eq!(super::atoi("-1"), -1);
        assert_eq!(super::atoi("x"), 0);
    }
    /// 1 wherever the hard limit allows it; 0 under a hard 0 unless a handler program takes crashes; then a refusal
    #[test]
    fn core_limit() {
        let pipe = "|/usr/share/apport/apport -p%p\n";
        assert_eq!(super::core_limit(u64::MAX, pipe), Ok(1));
        assert_eq!(super::core_limit(1, pipe), Ok(1));
        assert_eq!(super::core_limit(1, "core\n"), Ok(1));
        assert_eq!(super::core_limit(0, "core\n"), Ok(0));
        assert_eq!(super::core_limit(0, "/var/crash/core.%p\n"), Ok(0));
        assert_eq!(super::core_limit(0, pipe), Err(super::CORE_HELP));
        // a socket ignores the limit, whatever it is
        assert_eq!(super::core_limit(u64::MAX, "@/run/x\n"), Err(super::CORE_SOCKET_HELP));
        assert_eq!(super::core_limit(1, "@/run/x\n"), Err(super::CORE_SOCKET_HELP));
        assert_eq!(super::core_limit(0, "@@/run/x\n"), Err(super::CORE_SOCKET_HELP));
    }
}
