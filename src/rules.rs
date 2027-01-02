//! Judging a block. One boundary, two ways behind it: re-run the sidechain's pinned rules program in the sandbox
//! (built), or check a published proof that the same program gave the answer (to come, once a FreeBank proof exists). Both give the
//! same Verdict.

use crate::enforcer::{CallFailed, Ecash, Rpc, Stop};
use crate::json::{self, hexv, int, obj};
use crate::mmr::Mmr;
use crate::util::{hex, monotonic, plain, sha};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

/// word: VALID INVALID CANTTELL MISSING REFUSED. For VALID, lines holds what followed it (ending in END); otherwise rest says why.
#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    pub word: String,
    pub rest: String,
    pub lines: Vec<String>,
}
impl Verdict {
    pub fn no(word: &str, rest: &str) -> Verdict {
        Verdict { word: word.into(), rest: rest.into(), lines: vec![] }
    }
    pub fn valid(lines: Vec<String>) -> Verdict {
        Verdict { word: "VALID".into(), rest: String::new(), lines }
    }
}

/// The boundary. `mmr` holds the parent's branch of checked headers, `state` the parent's fingerprint.
pub trait Judge {
    fn check_pin(&self) -> Result<(), Stop>;
    /// Err only for a Stop: the pinned program changed under the checker, and the operator must look.
    fn run(&mut self, mmr: &Mmr, state: &[u8], m: &str, block: &[u8], evidence: &[u8], eca: &Ecash, enf: &dyn Rpc) -> Result<Verdict, Stop>;
    /// the most bytes the program may answer, from the data file (Format::max_reply): a chain whose state is large gets more
    fn limit_reply(&mut self, _bytes: usize) {}
}

#[derive(Clone, Debug)]
pub struct RulesCfg {
    pub program: String,
    pub program_sha256: String,
    pub sandbox: Option<String>,
    pub network: String,
    pub family: String,
    pub args: Vec<String>,
    pub cpu_seconds: f64,
    pub cpu_text: String,
    pub memory_mb: String,
    pub last_height: i64,
    pub crash: String,
    /// "rules": {"save": "<folder>"}, a debugging aid: every job the rules program runs is written to <folder>/<n>.job, n being its
    /// "headers" count: what the program was sent (all but the closing "go") and every line it answered, so a block can be run again
    /// by hand. Off unless set. The folder must exist, a failed write is ignored, and each file holds the block and its evidence in
    /// hex, so it needs room. Only the rules program's jobs: not the second opinion's or a verifier's.
    pub save: Option<String>,
    /// the most bytes the program may answer: MAX_REPLY unless the data file's kind needs more (limit_reply)
    pub max_reply: usize,
}

pub const MAX_ASKS: usize = 200;
pub const MAX_REPLY: usize = 8 << 20;
/// what each line of the answer kept costs against the cap, on top of its bytes: a String's own header and the allocator's smallest
/// block. An empty line costs the program one byte and the checker far more, so many short lines can't hold many times the cap
pub const LINE_COST: usize = 64;
pub const BYTES_PER_ASK: usize = 32; // FreeBank asks once per deposit, and each deposit's record names its eCash block
pub const MAX_ANSWERS: usize = 64 << 20; // bytes of answers in one run, repeats included
pub const MAX_QUEUED: usize = 1 << 20; // answers not yet read when it asks again: FreeBank reads each answer before its next question
pub const ASK_WAIT: f64 = 120.0; // seconds of waiting for the enforcer's answers one run may add to the program's time
pub const RANGE: u64 = 2016; // headers in one answer
pub const HEADERS: usize = 2016; // headers in one run, plus 12 for each 41 bytes of block: 11 for each input's time lock

/// The rules program running now, so a stop can end it before the votes are cleared.
pub static CHILD: AtomicI32 = AtomicI32::new(0);
/// Held while a program is started and named in CHILD. A stop takes it and never lets go, so no program starts after it and none is
/// left running unnamed
pub static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The locked box is reviewed for Linux on x86_64 only: its seccomp filter checks that architecture and its call numbers. Elsewhere the
/// checker needs another sandbox named in its settings, reviewed for that platform
pub fn platform_ok(sandbox: &Option<String>, reviewed: bool) -> Result<(), Stop> {
    if sandbox.is_none() && !reviewed {
        return Err(Stop("this platform has no reviewed locked box (only Linux on x86_64 has one): name a sandbox reviewed for it in the settings".into()));
    }
    Ok(())
}

pub struct Rules {
    pub cfg: RulesCfg,
}

/// Only questions about eCash up to the block being judged, so every miner gets the same answers.
/// secs: the most the enforcer may take, so a question can't wait past the run's own time. mmr: the parent's headers
pub fn answer(q: &str, upto: usize, eca: &Ecash, enf: &dyn Rpc, secs: f64, mmr: Option<&Mmr>) -> String {
    let q: Vec<&str> = {
        let v: Vec<&str> = q.split_whitespace().collect();
        if v.is_empty() {
            vec![""]
        } else {
            v
        }
    };
    let known = |h: &str| eca.pos.get(h).map(|&p| p <= upto).unwrap_or(false);
    // plain ASCII digits, fewer than 19, so it fits an i64
    let num = |x: &str| -> Option<u64> { if !x.is_empty() && x.len() < 19 && x.bytes().all(|c| c.is_ascii_digit()) { x.parse().ok() } else { None } };
    if q[0] == "headers" && q.len() == 3 {
        if let (Some(m), Some(a), Some(b)) = (mmr, num(q[1]), num(q[2])) {
            if 1 <= a && a <= b && b <= m.n && b - a < RANGE {
                let mut out = String::from("OK ");
                for i in a - 1..b {
                    match m.leaf(i) {
                        Some((h, _)) => out.push_str(&hex(h)),
                        None => return "UNKNOWN".into(),
                    }
                }
                let sib = m.leaf(b - 1).map(|x| x.1).unwrap_or_default();
                if !sib.is_empty() {
                    out.push(' ');
                    out.push_str(&hex(&sib.concat()));
                }
                return out;
            }
        }
    }
    if q[0] == "l1" && q.len() == 2 {
        return if known(q[1]) { eca.pos[q[1]].to_string() } else { "NONE".into() };
    }
    if q[0] == "l1at" && q.len() == 2 {
        return match num(q[1]) {
            // get(): a pins job at start runs before any eCash sync, when the chain is still empty
            Some(h) if h as usize <= upto => eca.chain.get(h as usize).cloned().unwrap_or_else(|| "NONE".into()),
            _ => "NONE".into(),
        };
    }
    if q[0] == "events" && q.len() == 3 && known(q[2]) && (known(q[1]) || q[1] == crate::enforcer::NULL_HASH) {
        let req = obj(vec![("sidechainId", int(eca.slot)), ("endBlockHash", hexv(q[2])), ("startBlockHash", hexv(q[1]))]);
        return match enf.call_within("ValidatorService", "GetTwoWayPegData", &req, secs) {
            Ok(v) => format!("OK {}", json::dump(&v)),
            Err(CallFailed(e)) => format!("ERR {}", e.replace('\n', " ")),
        };
    }
    if q[0] == "commitment" && q.len() == 2 && known(q[1]) {
        return match &eca.info[q[1]].commit {
            Some(c) => format!("YES {}", hex(c)),
            None => "NONE".into(),
        };
    }
    if q[0] == "time" && q.len() == 2 && known(q[1]) {
        return eca.info[q[1]].time.to_string();
    }
    "UNKNOWN".into()
}

impl Judge for Rules {
    fn limit_reply(&mut self, bytes: usize) {
        self.cfg.max_reply = bytes;
    }

    fn check_pin(&self) -> Result<(), Stop> {
        platform_ok(&self.cfg.sandbox, crate::sandbox::REVIEWED)?;
        let d = std::fs::read(&self.cfg.program).map_err(|e| Stop(format!("can't read the rules program: {}", e)))?;
        if hex(&sha(&d)) != self.cfg.program_sha256 {
            return Err(Stop("the rules program is not the one you pinned".into()));
        }
        Ok(())
    }

    fn run(&mut self, mmr: &Mmr, state: &[u8], m: &str, block: &[u8], evidence: &[u8], eca: &Ecash, enf: &dyn Rpc) -> Result<Verdict, Stop> {
        self.check_pin()?;
        Ok(self.exchange(mmr, state, m, block, "evidence", evidence, eca, enf))
    }
}

impl Rules {
    /// One job and its answer, the pin unchecked (the caller checks it). `key` names the last input: "evidence" for the rules program,
    /// "proof" for a proof system's verifier (proofs.rs), whose job is otherwise the rules program's, line for line.
    #[allow(clippy::too_many_arguments)]
    pub fn exchange(&self, mmr: &Mmr, state: &[u8], m: &str, block: &[u8], key: &str, data: &[u8], eca: &Ecash, enf: &dyn Rpc) -> Verdict {
        let upto = eca.pos[m];
        let c = &self.cfg;
        let mut job: Vec<String> = vec![format!("network {}", c.network), format!("family {}", c.family)];
        job.extend(c.args.iter().map(|a| format!("arg {}", a)));
        job.push(format!("state {}", hex(state)));
        job.push(format!("headers {} {}", mmr.n, hex(&mmr.root())));
        job.push(format!("peaks {}", hex(&mmr.peaks().concat())));
        job.push(format!("l1 {} {}", upto, m));
        job.push(format!("block {}", hex(block)));
        job.push(format!("{} {}", key, hex(data)));
        job.push("go".into());
        job.push(String::new());
        let (v, said, code) = self.talk(&job, upto, block.len(), eca, enf, mmr, false);
        if let Some(dir) = &c.save {
            let mut t = job[..job.len() - 1].join("\n");
            for x in &said {
                t.push('\n');
                t.push_str(x);
            }
            t.push('\n');
            let _ = std::fs::write(format!("{}/{}.job", dir, mmr.n), t); // a debugging aid: never a reason to stop
        }
        v.unwrap_or_else(|| Verdict::no("CANTTELL", &format!("the program died (exit {})", code)))
    }

    /// A verifier's pins job (proofs.rs): `pins`, `go`. Ok(the text after "PINS "), or Err(what it said instead).
    pub fn pins(&self, eca: &Ecash, enf: &dyn Rpc) -> Result<String, String> {
        let job = vec!["pins".to_string(), "go".to_string(), String::new()];
        let (v, _, code) = self.talk(&job, 0, 0, eca, enf, &Mmr::default(), true);
        match v {
            Some(v) if v.word == "PINS" => Ok(v.rest),
            Some(v) => Err(format!("{} {}", v.word, v.rest).trim().to_string()),
            None => Err(format!("the program died (exit {})", code)),
        }
    }
}

/// what the program said, or why it was stopped
enum Said {
    Lines(Vec<String>),
    Stopped(Verdict),
}

impl Rules {
    /// -> (the verdict, or None if the program said nothing; the answers it was given; its exit code)
    /// pins: a verifier's pins job, where `PINS <text>` is the answer
    #[allow(clippy::too_many_arguments)]
    fn talk(&self, job: &[String], upto: usize, block_len: usize, eca: &Ecash, enf: &dyn Rpc, mmr: &Mmr, pins: bool) -> (Option<Verdict>, Vec<String>, i32) {
        let c = &self.cfg;
        let mut cmd = match &c.sandbox {
            Some(s) => {
                let mut k = Command::new(s);
                k.args([c.cpu_text.as_str(), c.memory_mb.as_str(), c.program.as_str()]);
                // Command puts back only SIGPIPE: the checker ignores SIGXFSZ and blocks the stop signals, and both survive execve.
                // Give the sandbox setting what the built-in box gives the program. Only async-signal-safe calls.
                unsafe {
                    std::os::unix::process::CommandExt::pre_exec(&mut k, || {
                        crate::sys::signal(crate::sys::SIGXFSZ, crate::sys::SIG_DFL);
                        let empty: crate::sys::sigset_t = [0; 16];
                        crate::sys::pthread_sigmask(crate::sys::SIG_SETMASK, &empty, std::ptr::null_mut());
                        Ok(())
                    });
                }
                k
            }
            None => {
                // the running image, even after the file on disk is replaced: current_exe() would then name "... (deleted)"
                let mut k = Command::new("/proc/self/exe");
                k.args(["box", c.cpu_text.as_str(), c.memory_mb.as_str(), c.program.as_str()]);
                k
            }
        };
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).env_clear();
        // the box checks that its checker is still there before it starts the program; and the program, with anything a sandbox setting
        // starts, is a process group of its own, so all of it goes when the run ends
        cmd.env("BOX_PARENT", std::process::id().to_string());
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let started = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        let mut p = match cmd.spawn() {
            Ok(p) => p,
            Err(e) => return (Some(Verdict::no("CANTTELL", &format!("the program didn't start: {}", e))), vec![], -1),
        };
        CHILD.store(p.id() as i32, Ordering::SeqCst);
        drop(started);
        let mut stdin = p.stdin.take().expect("piped");
        let mut stdout = p.stdout.take().expect("piped");
        // the writer: what is still to send, written as the program reads it; never a copy per write
        let written = Arc::new(AtomicUsize::new(0));
        let (wtx, wrx) = mpsc::channel::<Vec<u8>>();
        {
            let written = written.clone();
            std::thread::spawn(move || {
                for piece in wrx {
                    for part in piece.chunks(1 << 16) {
                        if stdin.write_all(part).is_err() {
                            return;
                        }
                        written.fetch_add(part.len(), Ordering::SeqCst);
                    }
                }
            });
        }
        // the reader: a few pieces ahead at most, so while talk() waits for the enforcer the pipe fills and the program waits too;
        // and nothing read past MAX_REPLY
        let (rtx, rrx) = mpsc::sync_channel::<Vec<u8>>(4);
        let max_reply = c.max_reply;
        std::thread::spawn(move || {
            let mut b = vec![0u8; 1 << 16];
            let mut total = 0usize;
            loop {
                match stdout.read(&mut b) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        total += n;
                        if rtx.send(b[..n].to_vec()).is_err() || total > max_reply {
                            return;
                        }
                    }
                }
            }
        });
        let mut queued = 0usize;
        let send = |b: Vec<u8>, queued: &mut usize| {
            *queued += b.len();
            let _ = wtx.send(b);
        };
        // each job piece on its own, so a 32 MB eCash list isn't copied into one more buffer
        for (i, l) in job.iter().enumerate() {
            let mut b = l.as_bytes().to_vec();
            if i + 1 < job.len() {
                b.push(b'\n');
            }
            send(b, &mut queued);
        }
        let mut end = monotonic() + 4.0 * c.cpu_seconds + 5.0;
        let mut buf: Vec<u8> = Vec::new();
        let mut seen = 0usize;
        let mut lines: Vec<String> = vec![];
        let mut said: Vec<String> = vec![];
        let (mut asks, mut size, mut sent, mut waited) = (0usize, 0usize, 0usize, 0.0f64);
        let mut known: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let cap = MAX_ASKS + block_len / BYTES_PER_ASK; // a question asked again costs nothing, and big blocks may ask more
        // headers it may still be sent, and bytes of header answers kept for the crash file
        let (mut heads, mut kept) = ((HEADERS + block_len * 12 / 41) as i64, 0usize);
        let outcome: Said = 'talk: loop {
            let left = end - monotonic();
            if left <= 0.0 {
                break 'talk Said::Stopped(Verdict::no("CANTTELL", "the program ran too long"));
            }
            let d = match rrx.recv_timeout(Duration::from_secs_f64(left)) {
                Ok(d) => d,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break 'talk Said::Lines(std::mem::take(&mut lines)),
            };
            size += d.len();
            buf.extend_from_slice(&d);
            if size > max_reply {
                break 'talk Said::Stopped(Verdict::no("CANTTELL", "the program said too much"));
            }
            // searched from where the last search ended, not from the start, so a long reply is read through once
            let mut from = 0usize;
            while let Some(nl) = buf[from.max(seen)..].iter().position(|&x| x == b'\n').map(|i| i + from.max(seen)) {
                let l = plain(&buf[from..nl]);
                from = nl + 1;
                seen = 0;
                if let Some(q) = l.strip_prefix("ASK ") {
                    // each question against the deadline, not only each piece of output
                    let left = end - monotonic();
                    if left <= 0.0 {
                        break 'talk Said::Stopped(Verdict::no("CANTTELL", "the program ran too long"));
                    }
                    // the question as answer() reads it: other spacing makes no new question
                    let q = q.split_whitespace().collect::<Vec<_>>().join(" ");
                    let q = q.as_str();
                    let unread = queued - written.load(Ordering::SeqCst);
                    if unread > MAX_QUEUED {
                        break 'talk Said::Stopped(Verdict::no("CANTTELL", "the program asks without reading its answers"));
                    }
                    if q.starts_with("headers ") {
                        // its own budget, and not kept for a repeat: it may be large
                        asks += 1;
                        if asks > cap {
                            break 'talk Said::Stopped(Verdict::no("CANTTELL", "the program asked too much"));
                        }
                        let a = answer(q, upto, eca, enf, 0.0, Some(mmr));
                        if a.starts_with("OK ") {
                            // as answer() read it: an OK answer means two numbers, a <= b
                            let p: Vec<u64> = q.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
                            heads -= if p.len() == 2 && p[0] <= p[1] { (p[1] - p[0] + 1) as i64 } else { i64::MAX };
                        }
                        if heads < 0 {
                            break 'talk Said::Stopped(Verdict::no("CANTTELL", "the program asked for too many headers"));
                        }
                        kept += a.len();
                        let mut b = a.clone().into_bytes();
                        b.push(b'\n');
                        said.push(if kept < MAX_REPLY { a } else { "OK (not kept: too many headers to keep for the crash file)".into() });
                        send(b, &mut queued);
                        continue;
                    }
                    if !known.contains_key(q) {
                        asks += 1;
                        if asks > cap {
                            break 'talk Said::Stopped(Verdict::no("CANTTELL", "the program asked too much"));
                        }
                        let t = monotonic();
                        let a = answer(q, upto, eca, enf, left + (ASK_WAIT - waited), None);
                        known.insert(q.to_string(), a);
                        let dt = (monotonic() - t).min(ASK_WAIT - waited); // the program can't run while it waits
                        waited += dt;
                        end += dt;
                    }
                    let a = known[q].clone();
                    sent += a.len() + 1;
                    if sent > MAX_ANSWERS {
                        break 'talk Said::Stopped(Verdict::no("CANTTELL", "the program asked for too much"));
                    }
                    let mut b = a.clone().into_bytes();
                    b.push(b'\n');
                    said.push(a);
                    send(b, &mut queued);
                } else {
                    lines.push(l);
                    size += LINE_COST;
                    if size > max_reply {
                        break 'talk Said::Stopped(Verdict::no("CANTTELL", "the program said too much"));
                    }
                }
            }
            buf.drain(..from);
            seen = buf.len();
        };
        drop(wtx);
        crate::sys::kill_group(p.id() as i32);
        let _ = p.kill();
        // before it is reaped: its id can't be reused while it is unreaped, so a stop never kills another process
        CHILD.store(0, Ordering::SeqCst);
        let code = match p.wait() {
            Ok(s) => {
                use std::os::unix::process::ExitStatusExt;
                s.code().unwrap_or_else(|| -s.signal().unwrap_or(0))
            }
            Err(_) => -1,
        };
        let mut lines = match outcome {
            Said::Stopped(v) => return (Some(v), said, code),
            Said::Lines(l) => l,
        };
        if lines.is_empty() {
            // to find out why, away from the miner; each piece written on its own, no copy of the whole
            if let Ok(mut o) = std::fs::File::create(&c.crash) {
                for x in job[..job.len() - 1].iter().chain(said.iter()) {
                    let _ = o.write_all(x.as_bytes());
                    let _ = o.write_all(b"\n");
                }
            }
            return (None, said, code);
        }
        if code == 125 && lines[0].starts_with("sandbox: ") {
            // the box's own reason, on stdout
            let why: String = lines[0]["sandbox: ".len()..].chars().take(300).collect();
            return (Some(Verdict::no("CANTTELL", &format!("the locked box didn't start the program: {}", why))), said, code);
        }
        if pins {
            if let Some(p) = lines[0].strip_prefix("PINS ") {
                let p: String = p.chars().take(300).collect();
                return (Some(Verdict::no("PINS", &p)), said, code);
            }
        }
        if lines[0] == "VALID" {
            if lines.last().map(|x| x.as_str()) == Some("END") {
                lines.remove(0); // moved, not copied
                return (Some(Verdict::valid(lines)), said, code);
            }
            return (Some(Verdict::no("CANTTELL", "the program's answer was cut short")), said, code);
        }
        let (w, rest) = match lines[0].split_once(' ') {
            Some((w, r)) => (w.to_string(), r.to_string()),
            None => (lines[0].clone(), String::new()),
        };
        if ["INVALID", "CANTTELL", "MISSING", "REFUSED"].contains(&w.as_str()) {
            let rest: String = rest.chars().take(300).collect();
            return (Some(Verdict::no(&w, &rest)), said, code);
        }
        (Some(Verdict::no("CANTTELL", "the program talks nonsense")), said, code)
    }
}
