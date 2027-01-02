//! Attacks, set D: the reply a rules program may send, known mode's vote on a bundle someone else
//! listed first, and the heartbeat of a program of several chains after one failed cycle. Each test asserts what should happen and
//! accepts any safe fix.

use super::units_a::talking_to_the_rules_program::{open_box, pinned, T};
use super::units_multi::{ME, MS};
use super::*;
use crate::group::Group;
use crate::known::{write_rec, KNOWN, NONE};
use crate::mmr::Mmr;
use crate::rules::{Rules, RulesCfg, MAX_REPLY};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};

// ---------------------------------------------------------------- the reply's lines

fn cprog(d: &str, name: &str, src: &str) -> String {
    let c = format!("{}/{}.c", d, name);
    let p = format!("{}/{}", d, name);
    std::fs::write(&c, src).unwrap();
    let ok = Command::new("gcc").args(["-O1", "-static", "-o", &p, &c]).stderr(Stdio::null()).status().unwrap().success();
    assert!(ok, "gcc failed for {}", c);
    p
}

fn vm(field: &str) -> usize {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find(|l| l.starts_with(field)).unwrap().split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() * 1024
}

/// The reply is capped by its bytes (max_reply), but the checker keeps each line as its own String: 24 bytes of header for an empty
/// line, which costs the program one byte, and a VALID answer is then copied whole. So a program (or verifier) that answers VALID with
/// a few MB of empty lines makes the checker hold many times the cap; with Thunder's cap (2 x state_max + MAX_REPLY) that is GBs, in
/// a process with no memory limit of its own. Here half the FreeBank cap (4 MB of newlines); the checker's own memory must grow by
/// less than 8 x MAX_REPLY, as for the reader queue (set B). A fix may refuse the reply or keep it cheaply.
#[test]
fn a_reply_of_short_lines_stays_within_the_cap() {
    if !alone(module_path!(), "a_reply_of_short_lines_stays_within_the_cap") {
        return; // it measures the process's peak memory, and resets it
    }
    let t = T::new();
    let n = MAX_REPLY / 2;
    let src = format!(
        "#include <string.h>\n#include <unistd.h>\n\
         static void put(const char *s, size_t n) {{ while (n) {{ ssize_t k = write(1, s, n); if (k <= 0) _exit(3); s += k; n -= k; }} }}\n\
         int main(void) {{ char b[1 << 16]; for (;;) {{ ssize_t k = read(0, b, sizeof b); if (k <= 0) break; if (memmem(b, k, \"\\ngo\\n\", 4)) break; }}\n\
         put(\"VALID\\n\", 6); static char nl[1 << 16]; memset(nl, '\\n', sizeof nl);\n\
         for (size_t left = {}; left; ) {{ size_t k = left < sizeof nl ? left : sizeof nl; put(nl, k); left -= k; }}\n\
         put(\"END\\n\", 4); return 0; }}\n",
        n
    );
    let p = cprog(&t.d, "lines", &src);
    let c = RulesCfg {
        program: p.clone(),
        program_sha256: pinned(&p),
        sandbox: Some(open_box(&t.d)),
        network: "n".into(),
        family: "f".into(),
        args: vec![],
        cpu_seconds: 20.0,
        cpu_text: "20".into(),
        memory_mb: "64".into(),
        last_height: 1000,
        crash: format!("{}/crash.job", t.d),
        save: None,
        max_reply: MAX_REPLY,
    };
    std::fs::write("/proc/self/clear_refs", "5").unwrap(); // the peak starts again from now
    let before = vm("VmRSS:");
    let v = Rules { cfg: c }.run(&Mmr::default().add(b"\x01"), &[4; 64], &t.m, b"\x05", b"\x07", &t.e, &t.c);
    let grew = vm("VmHWM:").saturating_sub(before);
    eprintln!("verdict {:?}; the checker grew by {} MB", v.as_ref().map(|v| v.word.clone()), grew >> 20);
    assert!(
        grew < 8 * MAX_REPLY,
        "the checker's own memory grew by {} MB for a reply of {} MB of empty lines (MAX_REPLY is {} MB): each line is kept as its own String",
        grew >> 20,
        n >> 20,
        MAX_REPLY >> 20
    );
}

// ---------------------------------------------------------------- known mode: a bundle someone else listed first

const A: &[u8] = b"bundle a";

fn id(t: &[u8]) -> String {
    hex(&sha2(t))
}

/// one chain in known mode, the enforcer at KNOWN with slots 2 and 130 active; up (as after a clean restore) or down as every start
/// begins, with NONE set (as its start leaves it)
fn known(up: bool) -> (World, Checker) {
    let mut w = World::new();
    w.cfg.known = true;
    w.cfg.template_addr = Some("127.0.0.1:1".into());
    let mut c = w.checker();
    c.known.as_mut().unwrap().templates = Box::new(Enf(w.e.clone()));
    {
        let mut e = w.e.borrow_mut();
        e.policy = if up { KNOWN.into() } else { NONE.into() };
        e.held = vec![(2, "aa".into()), (130, "bb".into())];
    }
    let dir = c.dir.clone();
    let kn = c.known.as_mut().unwrap();
    kn.up = up;
    kn.rec.down = if up { None } else { Some("starting".into()) };
    write_rec(&dir, &kn.rec).unwrap();
    (w, c)
}

/// t listed on eCash by someone else (a pool without SideSnark, or anyone who puts its M3 in a block first): pending at the enforcer,
/// and in eCash's newest block, but never handed to this enforcer, so it doesn't store it
fn listed_by_another(w: &World, c: &mut Checker, t: &[u8]) {
    w.e.borrow_mut().props = vec![id(t)];
    let k = "listed by another".to_string();
    c.eca.chain.push(k.clone());
    c.eca.info.insert(k, Info { time: 0, commit: None, events: vec![(id(t), "submitted".into())] });
}

/// what the enforcer's next block does for slot 130, from its template's coinbase as the stand-in builds it: Some(bundle) it backs
fn next_block_backs(w: &World) -> Option<String> {
    let e = w.e.borrow();
    let stored = e.stored_now();
    let first = |f: &dyn Fn(&String) -> bool| e.props.iter().find(|m| f(m)).cloned();
    match first(&|m| e.acks.contains(m)) {
        Some(m) => Some(m),
        None if e.policy.ends_with("_KNOWN") => first(&|m| stored.contains(m)),
        None if e.policy.ends_with("_ALL") => e.props.first().cloned(),
        None => None,
    }
}

/// Known mode hands a bundle to the enforcer only before eCash lists it (known.rs known_hand: "once eCash has listed it, never
/// again"), and KNOWN backs only what the enforcer stored. So when anyone else lists the bundle this checker judges valid first, the
/// enforcer never stores it, KNOWN backs nothing for it, and fault() takes "backs nothing" as clean: known mode stays up and abstains
/// on that bundle for good, saying only an info line. Both ways in: up when the other listing comes, and a restart that finds it
/// listed (down, it acks it by ID; the restore removes that ack and sets KNOWN). After 10 polls the enforcer's next block must back
/// it, by any means that backs nothing else (a hand-over of the listed bundle, or an ack by ID kept as its own).
#[test]
fn known_mode_backs_a_valid_bundle_someone_else_listed_first() {
    let mut stuck = vec![];
    for (how, up) in [("up when another pool lists it", true), ("a restart that finds it listed", false)] {
        let (w, mut c) = known(up);
        listed_by_another(&w, &mut c, A);
        let mut got = vec![];
        for _ in 0..10 {
            got.push(c.known_vote(Some(sha2(A)), Some(A)).map_err(|e| e.0));
        }
        let backs = next_block_backs(&w);
        if !up {
            assert!(c.known.as_ref().unwrap().up, "{}: set-up: known mode came back (a clean restore)", how);
        }
        assert!(backs.is_none() || backs == Some(id(A)), "{}: the next block backs {:?}, not the valid bundle", how, backs);
        if backs != Some(id(A)) || got.last() != Some(&Ok(true)) {
            stuck.push(format!("{}: next block backs {:?}; last votes {:?}", how, backs, &got[7..]));
        }
    }
    assert!(stuck.is_empty(), "known mode abstains on a valid bundle someone else listed first:\n{}", stuck.join("\n"));
}

/// If the enforcer won't keep what it is asked (the hand-over or ack accepted but not kept), "listed, not backed" can't be cured
/// by the checker. It must not stay quiet: an ALARM within 20 polls, or cycles that fail (so the watchdog acts).
#[test]
fn listed_but_never_backed_is_an_alarm() {
    let (w, mut c) = known(true);
    listed_by_another(&w, &mut c, A);
    let a = id(A);
    w.e.borrow_mut().hook = Some(Box::new(move |m, _, b, st| {
        if m == "ProposeWithdrawalBundle" || m == "SetWithdrawalBundleAck" {
            st.proposed.clear();
            st.acks.retain(|x| *x != a);
        }
        b
    }));
    let mut failed = 0;
    for _ in 0..20 {
        if c.known_vote(Some(sha2(A)), Some(A)).is_err() {
            failed += 1;
        }
    }
    assert_eq!(next_block_backs(&w), None, "set-up: the enforcer never backs it");
    let said = alarms(&c, "");
    assert!(said > 0 || failed > 0, "20 polls of a valid bundle listed and never backed: no ALARM, and every cycle finished");
}

// ---------------------------------------------------------------- the heartbeat of several chains after a failed cycle

/// the enforcer with these calls refused while `off` is set, and every call while `down`; and, while `armed`, the first call through it
/// notes whether the heartbeat file is there
struct Spy {
    e: ME,
    down: Rc<Cell<bool>>,
    off: Rc<Cell<bool>>,
    refuse: &'static [&'static str],
    armed: Rc<Cell<bool>>,
    hb: String,
    saw: Rc<Cell<Option<bool>>>,
}
impl Rpc for Spy {
    fn call(&self, sv: &str, m: &str, req: &Value) -> Result<Value, CallFailed> {
        if self.armed.get() {
            self.armed.set(false);
            self.saw.set(Some(Path::new(&self.hb).exists()));
        }
        if self.down.get() || (self.off.get() && self.refuse.contains(&m)) {
            return Err(CallFailed("refused".into()));
        }
        self.e.call(sv, m, req)
    }
}

fn ms() -> MS {
    MS {
        policy: "WITHDRAWAL_BUNDLE_POLICY_ALL".into(),
        acks: vec![],
        props: BTreeMap::new(),
        proposed: vec![],
        stored: vec![],
        calls: vec![],
        ack_policy: "ACK_ALL_PROPOSALS_POLICY_NEW_SLOTS".into(),
        sc_acks: vec![],
        sc_props: vec![],
        held: vec![(2, "aa".into()), (130, "bb".into())],
        tip: "ab".repeat(32),
    }
}
fn world(slot: i64, gdir: &str) -> World {
    let mut w = World::shaped(&FMT.replace("\"slot\": 130", &format!("\"slot\": {}", slot)), 2, 2, 3);
    w.cfg.slot = slot;
    w.cfg.gdir = gdir.to_string();
    w
}
fn chk(w: &World, enf: Box<dyn Rpc>) -> Checker {
    w.s.borrow_mut().runs = 0;
    let mut c = Checker::new(w.cfg.clone(), enf, Box::new(R { s: w.s.clone() }), true).ok().unwrap();
    w.seams(&mut c);
    c.load().ok().expect("load");
    c.sync().unwrap();
    c
}

/// Two chains in one program (slot 130, then slot 2), ack mode, each with a bundle made, buried and listed on eCash. Each chain's
/// enforcer is a Spy. Chain 2's refuses its vote calls while `off` (its vote, then the abstain that would make the failure safe, so the
/// cycle fails after both chains' judging, group.rs vote_all), and notes the heartbeat at its first call once armed (its follow stage:
/// nothing before it asks chain 2's enforcer in a cycle).
struct Two {
    w: [World; 2],
    tips: [H32; 2],
    down: Rc<Cell<bool>>,
    off: Rc<Cell<bool>>,
    armed: Rc<Cell<bool>>,
    saw: Rc<Cell<Option<bool>>>,
    gdir: String,
    g: Group,
}
impl Two {
    fn new() -> Two {
        let gdir = tmpdir();
        let w = [world(130, &gdir), world(2, &gdir)];
        let e = Rc::new(RefCell::new(ms()));
        let (down, off, armed, saw) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)), Rc::new(Cell::new(false)), Rc::new(Cell::new(None)));
        let hb = format!("{}/heartbeat", gdir);
        const VOTE: &[&str] = &["GetWithdrawalBundleProposals", "GetBlockProducerState"];
        let f = |off: &Rc<Cell<bool>>, armed: &Rc<Cell<bool>>| Box::new(Spy { e: ME(e.clone()), down: down.clone(), off: off.clone(), refuse: VOTE, armed: armed.clone(), hb: hb.clone(), saw: saw.clone() });
        let never = Rc::new(Cell::new(false));
        let mut cs = vec![chk(&w[0], f(&never, &never)), chk(&w[1], f(&off, &armed))];
        // eCash comes through the enforcer too: while it is down, following eCash fails as well (the stand-in's eCash is a seam)
        for c in cs.iter_mut() {
            let mut inner = c.sync_fn.take().unwrap();
            let d = down.clone();
            c.sync_fn = Some(Box::new(move |e: &mut Ecash| if d.get() { Err(CallFailed("the enforcer is down".into())) } else { inner(e) }));
        }
        let g = Group::new(cs, true);
        let mut t = Two { w, tips: [[0; 32]; 2], down, off, armed, saw, gdir, g };
        for (i, tag) in [(0, "a"), (1, "b")] {
            let (w, c) = (&t.w[i], &mut t.g.cs[i]);
            let tip = run(w, c, w.g, 4);
            let tip = w.make(tip, tag);
            t.tips[i] = run(w, c, tip, 3);
        }
        for (sl, tag) in [(130, "a"), (2, "b")] {
            e.borrow_mut().props.entry(sl).or_default().push(hex(&m6(tag)));
        }
        t
    }
    fn tick(&self) {
        for w in &self.w {
            let st = w.s.borrow().step;
            w.tick(st);
        }
    }
    fn heartbeat(&self) -> String {
        format!("{}/heartbeat", self.gdir)
    }
    /// new blocks on both chains, judged by the next cycle (the catch-up after a failure or a restart)
    fn grow(&mut self, n: usize) {
        for i in 0..2 {
            for _ in 0..n {
                self.tips[i] = self.w[i].block(self.tips[i]);
            }
        }
    }
}

/// After any failed cycle a program of several chains beats only at the end of the next one (group.rs cycle_all: the beat after each
/// chain waits on cs[0].ok, the last cycle's result). The watchdog's wait is meant to be per chain (main.rs sizes `need` by the
/// slowest chain, and each chain's budget is watchdog_seconds / 2 by default), so two chains catching up at full budgets after a
/// routine enforcer restart trip the watchdog while healthy: every vote cleared, and known mode down until a restart. In the cycle
/// after a failure, a chain whose stages all went well this cycle must beat before the next chain starts judging.
#[test]
fn the_cycle_after_a_failure_beats_per_chain() {
    // a failure in the vote, after both chains' judging
    let mut t = Two::new();
    t.tick();
    t.g.cycle().ok().expect("set-up: a cycle that finishes");
    assert!(Path::new(&t.heartbeat()).exists(), "set-up: a finished cycle beats");
    t.off.set(true);
    t.tick();
    let r = t.g.cycle();
    assert!(r.is_err(), "set-up: the refused calls fail the cycle");
    // the enforcer answers again; both chains have blocks to judge
    t.off.set(false);
    t.grow(3);
    t.tick();
    let _ = std::fs::remove_file(t.heartbeat());
    t.armed.set(true);
    t.g.cycle().ok().expect("set-up: the recovery cycle finishes");
    assert!(t.saw.get().is_some(), "set-up: chain 2's follow stage asked its enforcer");
    assert!(Path::new(&t.heartbeat()).exists(), "set-up: the recovery cycle beat at its end");
    assert_eq!(
        t.saw.get(),
        Some(true),
        "the cycle after a failure didn't beat after chain 1's judging: with two chains at full budgets the watchdog clears while healthy"
    );
}

/// The other side, for any fix of the one above: a cycle that fails at the same later stage every time must still stop beating
/// (after a bounded number of cycles in a row), or the watchdog never clears while no cycle finishes. Here 12 failing cycles in a
/// row; the last two must not write the heartbeat.
#[test]
fn a_cycle_failing_at_the_same_stage_still_stops_the_heartbeat() {
    let mut t = Two::new();
    t.tick();
    t.g.cycle().ok().expect("set-up: a cycle that finishes");
    t.off.set(true);
    let mut beat = vec![];
    for n in 1..=12 {
        let _ = std::fs::remove_file(t.heartbeat());
        t.grow(1);
        t.tick();
        assert!(t.g.cycle().is_err(), "set-up: failing cycle {} failed", n);
        beat.push(Path::new(&t.heartbeat()).exists());
    }
    assert!(!beat[10] && !beat[11], "12 cycles in a row failing in the vote still write the heartbeat: {:?}", beat);
}

/// The bound on beats after failed cycles, at a routine enforcer restart: the enforcer down for FAILED_BEATS + 2 polls (every call
/// refused, eCash too, so each cycle fails before any judging), then back, with both chains catching up. Tied to the constant, so
/// raising it is no fix. Those failures judged nothing, so they must not use up the beats after a failure: the catch-up cycle beats
/// after chain 1's judging, before chain 2's starts. (While it is down no cycle judges, so none beats, and a long outage still lets
/// the watchdog clear.)
#[test]
fn the_catch_up_after_an_enforcer_outage_beats_per_chain() {
    let mut t = Two::new();
    t.tick();
    t.g.cycle().ok().expect("set-up: a cycle that finishes");
    t.down.set(true);
    let outage = crate::checker::FAILED_BEATS + 2;
    for n in 1..=outage {
        let _ = std::fs::remove_file(t.heartbeat());
        t.tick();
        assert!(t.g.cycle().is_err(), "set-up: poll {} with the enforcer down fails", n);
        assert!(!Path::new(&t.heartbeat()).exists() || n == 1, "poll {} with the enforcer down wrote the heartbeat", n);
    }
    t.down.set(false);
    t.grow(3);
    t.tick();
    let _ = std::fs::remove_file(t.heartbeat());
    t.armed.set(true);
    t.g.cycle().ok().expect("set-up: the catch-up cycle finishes");
    assert!(t.saw.get().is_some(), "set-up: chain 2's follow stage asked its enforcer");
    assert_eq!(
        t.saw.get(),
        Some(true),
        "the catch-up after a {}-poll enforcer outage didn't beat after chain 1's judging: the outage's failures used up the beats",
        outage
    );
}
