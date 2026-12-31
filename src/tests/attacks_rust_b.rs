//! Attacks on the sandbox, the processes and the threads, set B. Each test asserts what should happen, and each failed before its
//! fix.
//!
//! The rules programs here are small C programs, compiled with gcc when the test runs. Where a test needs the real locked box it uses
//! target/release/sidesnark: build it first (`cargo build --release --offline -j2`).

use super::units_a::talking_to_the_rules_program::{chmod, open_box, pinned, T};
use super::*;
use crate::mmr::Mmr;
use crate::enforcer::NULL_HASH;
use crate::rules::{Rules, RulesCfg, ASK_WAIT, MAX_REPLY};
use std::process::{Command, Stdio};
use std::time::Instant;

/// the release binary: $SIDESNARK, else the release build in $CARGO_TARGET_DIR or ./target
fn release_bin() -> String {
    std::env::var("SIDESNARK").unwrap_or_else(|_| format!("{}/release/sidesnark", std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| format!("{}/target", env!("CARGO_MANIFEST_DIR")))))
}

/// compile a C program (static, so the locked box needs nothing but the file itself)
fn cprog(d: &str, name: &str, src: &str) -> String {
    let c = format!("{}/{}.c", d, name);
    let p = format!("{}/{}", d, name);
    std::fs::write(&c, src).unwrap();
    let ok = Command::new("gcc").args(["-O1", "-static", "-o", &p, &c]).stderr(Stdio::null()).status().unwrap().success();
    assert!(ok, "gcc failed for {}", c);
    p
}

/// the real locked box: target/release/sidesnark box, through a two-line wrapper (the "sandbox" setting takes <cpu> <MB> <program>)
fn real_box(d: &str) -> Option<String> {
    let bc = release_bin();
    if !std::path::Path::new(&bc).exists() {
        return None;
    }
    let p = format!("{}/realbox", d);
    std::fs::write(&p, format!("#!/bin/sh\nexec '{}' box \"$@\"\n", bc)).unwrap();
    chmod(&p, 0o755);
    Some(p)
}

fn rcfg(t: &T, program: &str, sandbox: String, cpu: f64, mb: &str) -> RulesCfg {
    RulesCfg {
        program: program.into(),
        program_sha256: pinned(program),
        sandbox: Some(sandbox),
        network: "n".into(),
        family: "f".into(),
        args: vec![],
        cpu_seconds: cpu,
        cpu_text: format!("{}", cpu),
        memory_mb: mb.into(),
        last_height: 1000,
        crash: format!("{}/crash.job", t.d),
        save: None,
        max_reply: MAX_REPLY,
    }
}

/// The miner's own enforcer, slow to answer "events" (as it is for a long window of peg events: the checker allows it 90 s,
/// enforcer.rs timeout_for). Everything else goes to the stand-in chain.
struct SlowEvents<'a> {
    inner: &'a dyn Rpc,
    delay: f64,
    calls: AtomicUsize,
}
impl Rpc for SlowEvents<'_> {
    fn call(&self, service: &str, m: &str, req: &Value) -> Result<Value, CallFailed> {
        if m == "GetTwoWayPegData" {
            self.calls.fetch_add(1, Ordering::SeqCst);
            sleep(self.delay);
            return Ok(obj(vec![]));
        }
        self.inner.call(service, m, req)
    }
}

/// C: read the job up to its "go" line
const READ_JOB: &str = r#"
#include <poll.h>
#include <string.h>
#include <unistd.h>
static void read_job(void) {
    char b[1 << 16], tail[4] = {0};
    for (;;) {
        ssize_t n = read(0, b, sizeof b);
        if (n <= 0) return;
        char w[8 + sizeof b];
        memcpy(w, tail, 4);
        memcpy(w + 4, b, n);
        if (memmem(w, 4 + n, "\ngo\n", 4)) return;
        memcpy(tail, w + n, 4);
    }
}
static void put(const char *s, size_t n) {
    while (n) { ssize_t k = write(1, s, n); if (k <= 0) _exit(3); s += k; n -= k; }
}
"#;

fn vm(field: &str) -> usize {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find(|l| l.starts_with(field)).unwrap().split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() * 1024
}

/// While the checker waits for the enforcer's answer to one question, the reader thread keeps taking everything the program
/// writes into an unbounded channel (rules.rs 201-214). MAX_REPLY (8 MB) is only counted when talk() takes a piece out (rules.rs 246),
/// which it can't do while it is inside answer(). So a program that asks one slow question and then writes makes the CHECKER hold all
/// of it: the box's memory limit (here 64 MB) doesn't apply to the checker, and on a real enforcer a long window takes up to 90 s.
/// Here: a 3 s answer and 256 MB of output (the test is capped so it can't hurt the machine; nothing stops a real program).
#[test]
fn bcr_b_1_reader_queue_unbounded() {
    if !alone(module_path!(), "bcr_b_1_reader_queue_unbounded") {
        return; // it measures the process's peak memory, and resets it
    }
    let t = T::new();
    let src = format!(
        "{}\nint main(void) {{ read_job(); const char *q = \"ASK events {} {}\\n\"; put(q, strlen(q));\n\
         static char b[1 << 16]; memset(b, 'x', sizeof b); for (int i = 0; i < 4096; i++) put(b, sizeof b);\n\
         poll(0, 0, -1); return 0; }}\n",
        READ_JOB, NULL_HASH, t.m
    );
    let p = cprog(&t.d, "flood", &src);
    let sandbox = real_box(&t.d).unwrap_or_else(|| open_box(&t.d));
    let c = rcfg(&t, &p, sandbox, 20.0, "64");
    let slow = SlowEvents { inner: &t.c, delay: 3.0, calls: AtomicUsize::new(0) };
    std::fs::write("/proc/self/clear_refs", "5").unwrap(); // the peak starts again from now
    let before = vm("VmRSS:");
    let v = Rules { cfg: c }.run(&Mmr::default().add(b"\x01"), &[4; 64], &t.m, b"\x05", b"\x07", &t.e, &slow).unwrap();
    let grew = vm("VmHWM:").saturating_sub(before);
    assert_eq!(slow.calls.load(Ordering::SeqCst), 1, "the program's question reached the enforcer");
    assert_eq!(v.word, "CANTTELL", "{:?}", v);
    assert!(
        grew < 8 * MAX_REPLY,
        "the checker's own memory grew by {} MB for a program boxed at 64 MB (MAX_REPLY is {} MB): the reader thread queues without limit",
        grew >> 20,
        MAX_REPLY >> 20
    );
}

/// ASK_WAIT is meant to cap how long one run can wait for the enforcer (rules.rs 59: "seconds of waiting for the enforcer's
/// answers one run may add to the program's time"). But it only caps how far the deadline moves (rules.rs 270-272): the lines of one
/// piece of output are all answered before the deadline is looked at again (rules.rs 253-286), so a program that writes many ASK
/// lines at once makes the checker ask them all. Here 46 different questions (one window per eCash block) at 3 s an answer; the run
/// must end by 4*cpu + 5 + ASK_WAIT (+ one answer in flight). (Whitespace variants of one question, "events  a b", also count as new
/// questions to the cache, rules.rs 262, while answer() splits on whitespace: so any program has 200 + block/32 of them. This test
/// doesn't lean on that, so it passes only with a real deadline check.) SLOW: about 140 s now, about 130 s once fixed.
#[test]
fn bcr_b_2_asks_overrun_the_deadline() {
    let c = Chain::new();
    c.add(60, &[], "");
    let mut e = Ecash::new(130);
    e.sync(&c).unwrap();
    let m = e.chain[50].clone();
    let t = T { c, e, m, d: tmpdir(), cfg: None };
    let mut lines = String::new();
    for i in 0..46 {
        lines.push_str(&format!("ASK events {} {}\\n", NULL_HASH, t.e.chain[i]));
    }
    let src = format!(
        "{}\nint main(void) {{ read_job(); const char *q = \"{}\"; put(q, strlen(q)); poll(0, 0, -1); return 0; }}\n",
        READ_JOB, lines
    );
    let p = cprog(&t.d, "asks", &src);
    assert!(lines.len() < 1 << 16, "all in one piece of output");
    let cpu = 0.01; // the open box: no CPU limit, just the checker's own clock
    let cfg = rcfg(&t, &p, open_box(&t.d), cpu, "64");
    let slow = SlowEvents { inner: &t.c, delay: 3.0, calls: AtomicUsize::new(0) };
    let t0 = Instant::now();
    let v = Rules { cfg }.run(&Mmr::default().add(b"\x01"), &[4; 64], &t.m, b"\x05", b"\x07", &t.e, &slow).unwrap();
    let took = t0.elapsed().as_secs_f64();
    let bound = 4.0 * cpu + 5.0 + ASK_WAIT + slow.delay + 1.0;
    assert_eq!(v.word, "CANTTELL", "{:?}", v);
    assert!(took <= bound, "one run took {:.0} s and {} answers; it may take {:.0} s at most", took, slow.calls.load(Ordering::SeqCst), bound);
}

/// The box sets no parent-death signal, and nothing else ends the rules program when the checker dies without its own say
/// (SIGKILL, the OOM killer, a reader thread stuck on a full pipe, a panic inside talk()): a program that sleeps uses no CPU, so RLIMIT_CPU never ends it either,
/// and it lives on with up to its memory_mb (mlock is allowed, and RLIMIT_MEMLOCK is inherited). Each restart that meets the same
/// block leaves one more. Here a shell stands in for the checker and is SIGKILLed; the boxed program must be gone a second later.
/// Needs target/release/sidesnark.
#[test]
fn bcr_b_3_box_outlives_a_killed_checker() {
    let d = tmpdir();
    let bc = release_bin();
    assert!(std::path::Path::new(&bc).exists(), "build the release binary first: {}", bc);
    let sleeper = cprog(&d, "sleeper", "#include <poll.h>\nint main(void) { poll(0, 0, -1); return 0; }\n");
    let mut parent = Command::new("sh")
        .args(["-c", "\"$0\" box 5 64 \"$1\" </dev/null >/dev/null 2>&1 & echo $!; exec sleep 60", &bc, &sleeper])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    {
        use std::io::BufRead;
        std::io::BufReader::new(parent.stdout.take().unwrap()).read_line(&mut line).unwrap();
    }
    let boxed: i32 = line.trim().parse().unwrap();
    sleep(0.5);
    let exe = std::fs::read_link(format!("/proc/{}/exe", boxed)).map(|p| p.display().to_string()).unwrap_or_default();
    assert!(exe.ends_with("/sleeper"), "the box became the program: {}", exe);
    parent.kill().unwrap(); // SIGKILL: the checker gets no say
    let _ = parent.wait();
    sleep(1.0);
    let state = std::fs::read_to_string(format!("/proc/{}/stat", boxed)).ok();
    let alive = state.as_ref().map(|s| !s.contains(") Z ")).unwrap_or(false);
    if alive {
        crate::sys::kill_hard(boxed); // our own process, by its pid
    }
    assert!(!alive, "the boxed program (pid {}) is still running a second after its checker was killed", boxed);
}

fn threads() -> usize {
    std::fs::read_dir("/proc/self/task").unwrap().count()
}

/// talk() ends a run by killing its direct child only (rules.rs 291) and then waits for that child alone (rules.rs 294). A
/// "sandbox" setting is a command (required on every platform but Linux x86_64), and one that starts the
/// program as a child of its own instead of exec'ing it (as a shell script without exec does, or a sandbox with a supervisor) leaves
/// the program running after the run, still holding the stdout pipe: the reader thread never sees the end and waits for ever, and the
/// writer too if the program doesn't read. Each run leaves one program, one or two threads and their pipe ends; a stop
/// (main.rs 464) misses the program the same way. Assert: after the run the program is gone and no thread of the run is left.
#[test]
fn bcr_b_4_forking_sandbox_leaks_program_and_threads() {
    if !alone(module_path!(), "bcr_b_4_forking_sandbox_leaks_program_and_threads") {
        return; // it counts every thread of the process
    }
    let t = T::new();
    let src = format!("{}\nint main(void) {{ read_job(); put(\"VALID\\nEND\\n\", 10); poll(0, 0, -1); return 0; }}\n", READ_JOB);
    let p = cprog(&t.d, "lingers", &src);
    let wrapper = format!("{}/forkbox", t.d);
    std::fs::write(&wrapper, "#!/bin/sh\n\"$3\"\n").unwrap(); // a sandbox that supervises its program rather than becoming it
    chmod(&wrapper, 0o755);
    let c = rcfg(&t, &p, wrapper, 0.25, "64");
    let before = threads();
    let t0 = Instant::now();
    let v = Rules { cfg: c }.run(&Mmr::default().add(b"\x01"), &[4; 64], &t.m, b"\x05", b"\x07", &t.e, &t.c).unwrap();
    let took = t0.elapsed().as_secs_f64();
    sleep(0.5);
    let after = threads();
    // find the program by its path among our own processes
    let mut alive = vec![];
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        if let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() {
            if std::fs::read_link(format!("/proc/{}/exe", pid)).map(|x| x.display().to_string() == p).unwrap_or(false) {
                alive.push(pid);
            }
        }
    }
    for &pid in &alive {
        crate::sys::kill_hard(pid); // our own leftovers, by pid
    }
    sleep(0.2);
    assert_eq!(v.word, "CANTTELL", "it never ended its output: {:?} after {:.1} s", v, took);
    assert!(alive.is_empty() && after <= before, "after the run: the program still running as {:?}, threads {} -> {}", alive, before, after);
}

extern "C" {
    fn inotify_init1(flags: std::ffi::c_int) -> std::ffi::c_int;
    fn inotify_add_watch(fd: std::ffi::c_int, path: *const std::ffi::c_char, mask: u32) -> std::ffi::c_int;
}

/// A known gap, kept as a reproducer. The pin is checked on the program's path (rules.rs 113: read and hash) and the program is then started by the same path
/// (rules.rs 164/170 -> sandbox.rs 113 and 234, which open and exec whatever the path names by then). Whoever can replace the file
/// between the two runs a program that was never pinned, for one run, and puts the pinned one back before the next check: the
/// checker never notices. That program decides what is valid (rule 1). Here a watcher replaces the file the moment the pin check
/// closes it, as an inotify watcher on the miner's machine could. Assert: the program that runs is the pinned one.
#[test]
#[ignore = "a known gap: a reproducer, run with --ignored"]
fn bcr_b_5_pin_checked_by_path_then_run_by_path() {
    use std::os::fd::FromRawFd;
    let t = T::new();
    let pinned_prog = cprog(&t.d, "pinned", &format!("{}\nint main(void) {{ read_job(); put(\"INVALID the pinned program\\n\", 27); return 0; }}\n", READ_JOB));
    let fake = cprog(&t.d, "fake", &format!("{}\nint main(void) {{ read_job(); put(\"VALID\\nEND\\n\", 10); return 0; }}\n", READ_JOB));
    let sandbox = real_box(&t.d).unwrap_or_else(|| open_box(&t.d));
    let c = rcfg(&t, &pinned_prog, sandbox, 5.0, "64");
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    let (pp, ff) = (pinned_prog.clone(), fake.clone());
    let watcher = std::thread::spawn(move || {
        let fd = unsafe { inotify_init1(0) };
        assert!(fd >= 0);
        let cp = std::ffi::CString::new(pp.as_str()).unwrap();
        assert!(unsafe { inotify_add_watch(fd, cp.as_ptr(), 0x10 /* IN_CLOSE_NOWRITE */) } >= 0);
        let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
        ready_tx.send(()).unwrap();
        let mut b = [0u8; 4096];
        let _ = f.read(&mut b); // the pin check has read the file and closed it
        std::fs::rename(&ff, &pp).unwrap();
    });
    ready_rx.recv().unwrap();
    let v = Rules { cfg: c }.run(&Mmr::default().add(b"\x01"), &[4; 64], &t.m, b"\x05", b"\x07", &t.e, &t.c).unwrap();
    watcher.join().unwrap();
    assert_ne!(v.word, "VALID", "a program that was never pinned judged the block: {:?}", v);
}

/// RLIMIT_CORE 0 (sandbox.rs 183) stops a core FILE, but when the machine's core_pattern is a pipe (Ubuntu: apport, as root;
/// others: systemd-coredump) the kernel ignores the limit and hands every crash of the boxed program to that handler, unless the limit
/// is exactly 1 (fs/coredump.c: "RLIMIT_CORE is set to 1, aborting core"). And the box lets the program exec the system's ld.so on
/// itself (EXECUTE on all of /usr/lib/x86_64-linux-gnu, sandbox.rs 162), after which it IS a packaged executable: apport then writes
/// its core dump to /var/crash (seen on a test machine, with an earlier box) and, where crash reports are
/// sent, sends it out. Writing nothing and reaching nothing outside the box (rule 5) has a hole the size of a root crash handler.
/// Assert: inside the box, a crash can't reach a pipe core handler. Needs target/release/sidesnark. The program doesn't crash.
#[test]
fn bcr_b_6_crash_reaches_the_core_handler() {
    let d = tmpdir();
    let bc = release_bin();
    assert!(std::path::Path::new(&bc).exists(), "build the release binary first: {}", bc);
    let p = cprog(&d, "corelimit", "#include <stdio.h>\n#include <sys/resource.h>\n#include <sys/syscall.h>\n#include <unistd.h>\nint main(void) { struct rlimit r; syscall(302, 0, RLIMIT_CORE, 0, &r); printf(\"%llu\\n\", (unsigned long long)r.rlim_cur); return 0; }\n");
    let out = Command::new(&bc).args(["box", "5", "64", &p]).stdin(Stdio::null()).output().unwrap();
    let limit: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().expect("the boxed program said its core limit");
    let pattern = std::fs::read_to_string("/proc/sys/kernel/core_pattern").unwrap_or_default();
    if pattern.starts_with('|') {
        assert_eq!(limit, 1, "core_pattern is a pipe ({}), and the boxed program's core limit is {}: its crashes go to that handler", pattern.trim(), limit);
    } else {
        assert!(limit <= 1, "core files: limit {}", limit);
    }
}
