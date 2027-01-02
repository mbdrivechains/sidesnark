//! Attacks on the fail-safe backstops, set C: the heartbeat the watchdog reads, and known mode checking what KNOWN backs. Each test
//! asserts what should happen, and each failed before its fix.
//!
//! The watchdog clears every vote when the heartbeat goes stale, so a cycle that can't finish must not refresh it, and a cycle that
//! finishes must not leave KNOWN on without checking a template, time after time.

use super::units_multi::{ME, MS};
use super::*;
use crate::group::Group;
use crate::known::{write_rec, KNOWN};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;

/// the enforcer with one call refused while `off` is set: that method, for that slot (or every slot)
struct Flaky {
    e: ME,
    off: Rc<Cell<bool>>,
    m: &'static str,
    slot: Option<i64>,
}
impl Rpc for Flaky {
    fn call(&self, sv: &str, m: &str, req: &Value) -> Result<Value, CallFailed> {
        let sl = req.get("sidechainId").or_else(|| req.get("sidechainNumber")).and_then(|x| x.as_int());
        if self.off.get() && m == self.m && (self.slot.is_none() || sl == self.slot) {
            return Err(CallFailed("refused".into()));
        }
        self.e.call(sv, m, req)
    }
}

/// the multi-slot stand-in as units_multi starts it: slots 2 and 130 active, ack policy NEW_SLOTS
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
fn world(slot: i64, gdir: &str, known: bool) -> World {
    let mut w = World::shaped(&FMT.replace("\"slot\": 130", &format!("\"slot\": {}", slot)), 2, 2, 3);
    w.cfg.slot = slot;
    w.cfg.gdir = gdir.to_string();
    if known {
        w.cfg.known = true;
        w.cfg.template_addr = Some("127.0.0.1:1".into());
    }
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

/// Two chains in one program (slot 130, then slot 2), each with bundle "a" / "b" made and buried and listed on eCash, so each backs
/// it. Every enforcer call goes through Flaky(m, slot); templates too when known.
struct Two {
    w: [World; 2],
    e: Rc<RefCell<MS>>,
    off: Rc<Cell<bool>>,
    gdir: String,
    g: Group,
}
impl Two {
    fn new(known: bool, m: &'static str, slot: Option<i64>) -> Two {
        let gdir = tmpdir();
        let w = [world(130, &gdir, known), world(2, &gdir, known)];
        let e = Rc::new(RefCell::new(ms()));
        let off = Rc::new(Cell::new(false));
        let f = || Box::new(Flaky { e: ME(e.clone()), off: off.clone(), m, slot });
        let cs = vec![chk(&w[0], f()), chk(&w[1], f())];
        let mut g = Group::new(cs, true);
        if known {
            g.cs[0].known.as_mut().unwrap().templates = f();
        }
        let mut t = Two { w, e, off, gdir, g };
        for (i, tag) in [(0, "a"), (1, "b")] {
            let (w, c) = (&t.w[i], &mut t.g.cs[i]);
            let tip = run(w, c, w.g, 4);
            let tip = w.make(tip, tag);
            run(w, c, tip, 3);
        }
        for (sl, tag) in [(130, "a"), (2, "b")] {
            t.e.borrow_mut().props.entry(sl).or_default().push(hex(&m6(tag)));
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
    /// main.rs's loop while the enforcer keeps refusing: the cycle again at each poll (the eCash tip hasn't moved, so a failed
    /// cycle never set `seen`). At each poll the state must be safe without the watchdog (`safe`: that chain abstains, or KNOWN is
    /// off), or the cycle must fail without writing the heartbeat, so the watchdog clears. The first failing poll may still beat:
    /// its follow stage began after a cycle that finished.
    fn keeps_failing(&mut self, what: &str, safe: &dyn Fn(&Two) -> bool) {
        self.off.set(true);
        for n in 1..5 {
            if n >= 2 {
                let _ = std::fs::remove_file(self.heartbeat());
            }
            self.tick();
            let r = self.g.cycle();
            if safe(self) {
                continue;
            }
            assert!(r.is_err(), "{}: poll {}: the cycle finished, so it beat, while the refused call left an unchecked vote in place", what, n);
            if n >= 2 {
                assert!(
                    !Path::new(&self.heartbeat()).exists(),
                    "{}: failing cycle {} in a row wrote the heartbeat, so the watchdog never clears while no cycle finishes",
                    what,
                    n
                );
            }
        }
    }
}

#[test]
fn one_slots_refused_vote_call_stops_the_heartbeat() {
    // ack mode: slot 2's GetWithdrawalBundleProposals (asked in its vote, after both chains' judging) refused; slot 130's calls answer
    let mut t = Two::new(false, "GetWithdrawalBundleProposals", Some(2));
    t.tick();
    t.g.cycle().ok().expect("set-up: a cycle that finishes");
    assert_eq!(t.e.borrow().acks.len(), 2, "set-up: both chains back their bundle");
    assert!(Path::new(&t.heartbeat()).exists(), "set-up: a finished cycle beats");
    // safe without the watchdog: slot 2 abstains (its ack removed) while it can't vote
    t.keeps_failing("ack mode, slot 2's vote call refused", &|t| !t.e.borrow().acks.iter().any(|a| a.0 == 2));
}

#[test]
fn a_template_server_that_keeps_refusing_stops_the_heartbeat_with_several_chains() {
    // known mode, up: then the template server refuses every getblocktemplate while gRPC answers
    let mut t = Two::new(true, "getblocktemplate", None);
    {
        let mut e = t.e.borrow_mut();
        e.policy = KNOWN.into();
        e.proposed = vec![(130, hex(&m6("a"))), (2, hex(&m6("b")))];
    }
    {
        let k = t.g.cs[0].known.as_mut().unwrap();
        k.rec.handed = vec![hex(&m6("a")), hex(&m6("b"))];
        k.rec.down = Some("starting".into());
        write_rec(&t.gdir, &k.rec).unwrap();
    }
    t.tick();
    t.g.cycle().ok().expect("set-up: a cycle that finishes");
    assert!(t.g.cs[0].known.as_ref().unwrap().up, "set-up: both chains clean, so KNOWN came back");
    assert_eq!(t.e.borrow().policy, KNOWN, "set-up: KNOWN set");
    assert!(Path::new(&t.heartbeat()).exists(), "set-up: a finished cycle beats");
    // safe without the watchdog: KNOWN off while it can't check a template
    t.keeps_failing("known mode, template server refusing", &|t| t.e.borrow().policy != KNOWN);
}

/// one chain in known mode, up (as after a clean restore), the enforcer at KNOWN
fn known_up() -> (World, Checker) {
    let mut w = World::new();
    w.cfg.known = true;
    w.cfg.template_addr = Some("127.0.0.1:1".into());
    let mut c = w.checker();
    c.known.as_mut().unwrap().templates = Box::new(Enf(w.e.clone()));
    {
        let mut e = w.e.borrow_mut();
        e.policy = KNOWN.into();
        e.held = vec![(2, "aa".into()), (130, "bb".into())];
    }
    let dir = c.dir.clone();
    let kn = c.known.as_mut().unwrap();
    kn.up = true;
    kn.rec.down = None;
    write_rec(&dir, &kn.rec).unwrap();
    (w, c)
}

#[test]
fn known_mode_never_stays_up_unchecked_time_after_time() {
    // a template that never builds on the enforcer's tip (its validator behind its node), or leaves previousblockhash out: every
    // look says "eCash moved, look again". Once is fine; without end, KNOWN stays on with no check while each cycle finishes (and
    // beats), so even the watchdog never acts. After 30 such cycles in a row it must be down, or its cycles must fail.
    let mut stayed = vec![];
    for how in ["another tip", "left out"] {
        let (w, mut c) = known_up();
        w.e.borrow_mut().stored = vec!["5a".repeat(32)]; // a stranger's bundle, stored: what the check exists to catch
        let how2 = how.to_string();
        w.e.borrow_mut().hook = Some(Box::new(move |m, _, b, _| {
            let mut b = b?;
            if m == "getblocktemplate" {
                if how2 == "another tip" {
                    set(&mut b, "previousblockhash", s(&"ef".repeat(32)));
                } else {
                    del(&mut b, "previousblockhash");
                }
            }
            Ok(b)
        }));
        let a: &[u8] = b"bundle a";
        let mut unchecked = 0;
        if how == "another tip" {
            // set-up: the first look is an ordinary "look again" (a fix may go down at once on a template with no previousblockhash)
            assert!(c.known_vote(Some(sha2(a)), Some(a)).is_ok(), "{}: set-up", how);
            assert!(c.known.as_ref().unwrap().up && c.known_recheck(), "{}: set-up: the look said 'look again'", how);
            unchecked = 1;
        }
        for _ in unchecked..30 {
            match c.known_vote(Some(sha2(a)), Some(a)) {
                Ok(_) if c.known.as_ref().unwrap().up => unchecked += 1,
                _ => break,
            }
        }
        if unchecked >= 30 {
            stayed.push(how);
        }
    }
    assert!(stayed.is_empty(), "30 finished cycles in a row with KNOWN on and no template it could check: {:?}", stayed);
}

#[test]
fn a_template_server_that_stops_answering_takes_known_mode_down() {
    // one chain, known mode up; the template server refuses every getblocktemplate while gRPC answers. KNOWN must not stay on
    // without a check until the watchdog happens to clear: known mode goes down, as when the template doesn't read.
    let (w, mut c) = known_up();
    w.e.borrow_mut().hook = Some(Box::new(|m, _, b, _| if m == "getblocktemplate" { Err(CallFailed("refused".into())) } else { b }));
    let a: &[u8] = b"bundle a";
    let mut looks = 0;
    for _ in 0..30 {
        let _ = c.known_vote(Some(sha2(a)), Some(a));
        looks += 1;
        if !c.known.as_ref().unwrap().up {
            break;
        }
    }
    let asked = w.e.borrow().calls.iter().filter(|(m, _)| m == "getblocktemplate").count();
    assert!(asked > 0, "set-up: it asked for a template");
    assert!(!c.known.as_ref().unwrap().up, "known mode still up after {} refused looks", looks);
    assert_ne!(w.e.borrow().policy, KNOWN, "the enforcer still at KNOWN after {} refused looks", looks);
}
