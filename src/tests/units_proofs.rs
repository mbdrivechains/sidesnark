//! The proof slot (proofs.rs). Stand-in verifiers: agree, lie,
//! forge, crash, refuse, wrong pins, a missing proof, and two in "decide" that disagree. The World's tests use stand-ins behind the
//! Verify boundary; the tests in `programs` run real stand-in verifier programs through the same talk as the rules program.

use super::*;
use crate::checker::Fail;
use crate::config::Cfg;
use crate::json::int;
use crate::proofs::{Counts, Outcome, Record, Verifier, Verify, TEST_REVIEWED};
use crate::rules::Rules;
use crate::util::wall;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Act {
    /// the proof shows what the rules program says
    Agree,
    /// VALID, with a fingerprint the re-run never gives
    Lie,
    /// VALID for a block that breaks the rules (as the re-run would answer if it didn't)
    Forge,
    /// the verifier died
    Crash,
    /// the seal doesn't verify
    Refuse,
}

/// what a stand-in prover publishes for one block
pub fn proof_bytes(name: &str, m: &str) -> Vec<u8> {
    format!("proof {} {}", name, m).into_bytes()
}

/// the stand-in rules program's answer, not counted as a run of it. forge: as if the block kept the rules
fn truth(s: &Rc<RefCell<W>>, mmr: &Mmr, state: &[u8], m: &str, blk: &[u8], forge: bool) -> Verdict {
    let bh = s.borrow().f.block_hash(&blk[..136.min(blk.len())]);
    let was = s.borrow().blocks[&bh].self_ok;
    if forge {
        s.borrow_mut().blocks.get_mut(&bh).unwrap().self_ok = true;
    }
    let v = judge(s, mmr, state, m, blk, b"e");
    let mut w = s.borrow_mut();
    w.runs -= 1;
    w.blocks.get_mut(&bh).unwrap().self_ok = was;
    v
}

pub struct V {
    s: Rc<RefCell<W>>,
    name: String,
    pins: String,
    act: Rc<RefCell<Act>>,
    runs: Rc<RefCell<usize>>,
}
impl Verify for V {
    fn check_pin(&self) -> Result<(), Stop> {
        Ok(())
    }
    fn pins(&mut self, _: &Ecash, _: &dyn Rpc) -> Result<String, String> {
        Ok(self.pins.clone())
    }
    fn run(&mut self, mmr: &Mmr, state: &[u8], m: &str, blk: &[u8], proof: &[u8], _: &Ecash, _: &dyn Rpc) -> Result<Verdict, Stop> {
        *self.runs.borrow_mut() += 1;
        if proof != proof_bytes(&self.name, m).as_slice() {
            return Ok(Verdict::no("REFUSED", "the journal names another job"));
        }
        let act = *self.act.borrow();
        Ok(match act {
            Act::Agree => truth(&self.s, mmr, state, m, blk, false),
            Act::Crash => Verdict::no("CANTTELL", "the program died (exit 1)"),
            Act::Refuse => Verdict::no("REFUSED", "the seal doesn't verify"),
            Act::Forge => truth(&self.s, mmr, state, m, blk, true),
            Act::Lie => {
                let v = truth(&self.s, mmr, state, m, blk, true);
                Verdict::valid(v.lines.iter().map(|x| if x.starts_with("state ") { format!("state {}", hex(&[0xee; 64])) } else { x.clone() }).collect())
            }
        })
    }
}

/// a World whose settings name proof systems (name, role), with stand-in verifiers
pub struct P {
    pub w: World,
    pub names: Vec<String>,
    pub acts: Vec<Rc<RefCell<Act>>>,
    pub vruns: Vec<Rc<RefCell<usize>>>,
    pub pins: Vec<String>,
}
pub fn settings(dir: &str, mode: &str, systems: &[(&str, &str)]) -> Value {
    let mut j = world_cfg(dir, 2, 2, 3);
    let list = systems.iter().map(|(n, r)| obj(vec![("name", s(n)), ("verifier", s("/dev/null")), ("verifier_sha256", s(&format!("v-{}", n))), ("pins", s(&format!("pins-{}", n))), ("role", s(r))])).collect();
    let ack = systems.iter().map(|(n, _)| s(&format!("v-{}", n))).collect();
    set(&mut j, "proofs", obj(vec![("mode", s(mode)), ("systems", Value::Arr(list)), ("proof_first_ack", Value::Arr(ack))]));
    j
}
impl P {
    pub fn new(mode: &str, systems: &[(&str, &str)]) -> P {
        let mut w = World::new();
        TEST_REVIEWED.with(|t| t.borrow_mut().extend(systems.iter().map(|(n, _)| format!("v-{}", n))));
        w.cfg = Cfg::from_json(&settings(&w.dir, mode, systems)).unwrap();
        P {
            w,
            names: systems.iter().map(|x| x.0.to_string()).collect(),
            acts: systems.iter().map(|_| Rc::new(RefCell::new(Act::Agree))).collect(),
            vruns: systems.iter().map(|_| Rc::new(RefCell::new(0))).collect(),
            pins: systems.iter().map(|(n, _)| format!("pins-{}", n)).collect(),
        }
    }
    /// the real checker, its verifiers swapped for stand-ins, started as main.rs starts it
    pub fn checker(&self) -> Checker {
        let mut c = self.w.checker();
        for (i, sys) in c.systems.iter_mut().enumerate() {
            sys.v = Box::new(V { s: self.w.s.clone(), name: self.names[i].clone(), pins: self.pins[i].clone(), act: self.acts[i].clone(), runs: self.vruns[i].clone() });
        }
        c.start_proofs().ok().expect("started");
        c
    }
    pub fn act(&self, i: usize, a: Act) {
        *self.acts[i].borrow_mut() = a;
    }
    pub fn vruns(&self, i: usize) -> usize {
        *self.vruns[i].borrow()
    }
    /// publish these systems' proofs of a block
    pub fn prove(&self, bh: H32, names: &[&str]) {
        let m = self.w.l1(bh);
        for n in names {
            self.w.put_file(&format!("{}.{}.proof", m, n), proof_bytes(n, &m));
        }
    }
    /// a block with every system's proof
    pub fn block(&self, p: H32) -> H32 {
        let b = self.w.block(p);
        self.prove(b, &self.names.iter().map(|x| x.as_str()).collect::<Vec<_>>());
        b
    }
    pub fn make(&self, p: H32, tag: &str) -> H32 {
        let b = self.w.make(p, tag);
        self.prove(b, &self.names.iter().map(|x| x.as_str()).collect::<Vec<_>>());
        b
    }
    /// its evidence held back, so only a proof can settle it for now
    pub fn no_evidence(&self, bh: H32) -> H32 {
        self.w.take_file(&format!("{}.evd", self.w.l1(bh)));
        bh
    }
    pub fn evidence(&self, bh: H32) {
        self.w.put_file(&format!("{}.evd", self.w.l1(bh)), b"e".to_vec());
    }
}

/// a cycle without the enforcer: follow, the background re-run, decide
pub fn plook(c: &mut Checker, w: &World) -> (Option<H32>, String) {
    let st = w.s.borrow().step;
    w.tick(st);
    c.sync().unwrap();
    c.follow(None).unwrap();
    c.rerun_proven().unwrap();
    let (a, _, why) = c.decide();
    (a, why)
}
/// (match, mismatch, missing, refused, failed)
pub fn n(c: &Checker, i: usize) -> (u64, u64, u64, u64, u64) {
    let k = c.counts_of(i).cloned().unwrap_or_default();
    (k.matched, k.mismatched, k.missing, k.refused, k.failed)
}
fn stop_of(r: Result<Checker, Fail>) -> String {
    match r {
        Err(Fail::Stop(e)) => e,
        Err(e) => panic!("not a stop: {:?}", e),
        Ok(_) => panic!("started"),
    }
}

// ---------------------------------------------------------------- re-run, the default
#[test]
fn rerun_ignores_the_list() {
    let p = P::new("re-run", &[("a", "decide")]);
    let mut c = p.checker();
    assert!(c.systems.is_empty(), "no system runs in re-run");
    let t = p.block(p.w.g);
    let t = p.make(t, "b");
    let t = p.block(t);
    let t = p.block(t);
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!((a, c.tip(), p.w.runs(), p.vruns(0)), (Some(m6("b")), t, 4, 0), "{}", why);
    let st = c.proofs_status();
    assert_eq!(st.get("mode").and_then(|x| x.as_str()), Some("re-run"));
    assert!(!std::path::Path::new(&format!("{}/proofs.json", p.w.dir)).exists(), "no record in re-run");
}

// ---------------------------------------------------------------- both: the re-run decides, every system is compared
#[test]
fn both_agree_counts_matches() {
    let p = P::new("both", &[("a", "compare"), ("b", "decide")]);
    let mut c = p.checker();
    let mut t = p.w.g;
    for _ in 0..2 {
        t = p.block(t);
        plook(&mut c, &p.w);
    }
    t = p.make(t, "b");
    plook(&mut c, &p.w);
    for _ in 0..2 {
        t = p.block(t);
        plook(&mut c, &p.w);
    }
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!((a, c.tip(), p.w.runs()), (Some(m6("b")), t, 5), "{}", why);
    assert_eq!((n(&c, 0), n(&c, 1), p.vruns(0), p.vruns(1)), ((5, 0, 0, 0, 0), (5, 0, 0, 0, 0), 5, 5), "both systems checked every block once");
    assert!(c.proven.is_empty() && c.deciders().next().is_none(), "in both, no proof decides");
}

#[test]
fn both_a_lie_alarms_and_voting_goes_on() {
    let p = P::new("both", &[("a", "compare")]);
    let mut c = p.checker();
    let t = p.block(p.w.g);
    let t = p.make(t, "b");
    plook(&mut c, &p.w);
    p.act(0, Act::Lie);
    let t = p.block(t);
    plook(&mut c, &p.w);
    p.act(0, Act::Forge);
    let x = p.w.bad(t); // breaks the rules: the proof says VALID
    p.prove(x, &["a"]);
    plook(&mut c, &p.w);
    p.act(0, Act::Agree);
    let t = p.block(t);
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!((a, c.tip(), c.halt.clone()), (Some(m6("b")), t, None), "the re-run decides: {}", why);
    assert_eq!(n(&c, 0), (3, 2, 0, 0, 0));
    assert_eq!(alarms(&c, "disagrees with the re-run"), 2);
    assert_eq!(alarms(&c, "The re-run decides, so voting goes on"), 2);
    assert!(c.bad.contains_key(&p.w.l1(x)), "the re-run's INVALID stands");
}

#[test]
fn both_crash_refuse_missing_are_counted() {
    let p = P::new("both", &[("a", "compare"), ("b", "compare"), ("c", "compare")]);
    p.act(0, Act::Crash);
    p.act(1, Act::Refuse);
    let mut c = p.checker();
    let mut t = p.w.g;
    for _ in 0..3 {
        t = p.w.block(t);
        p.prove(t, &["a", "b"]); // "c" publishes nothing
        plook(&mut c, &p.w);
    }
    t = p.w.make(t, "b");
    p.prove(t, &["a", "b"]);
    plook(&mut c, &p.w);
    for _ in 0..2 {
        t = p.w.block(t);
        p.prove(t, &["a", "b"]);
        plook(&mut c, &p.w);
    }
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!((a, c.tip(), c.halt.clone()), (Some(m6("b")), t, None), "{}", why);
    assert_eq!((n(&c, 0), n(&c, 1), n(&c, 2)), ((0, 0, 0, 0, 6), (0, 0, 0, 6, 0), (0, 0, 6, 0, 0)));
    assert_eq!(alarms(&c, "refused the proof"), 1, "one ALARM a day for a system's refusals, every one counted");
    p.w.tick(crate::proofs::ALARM_EVERY);
    t = p.w.block(t);
    p.prove(t, &["a", "b"]);
    plook(&mut c, &p.w);
    assert_eq!((alarms(&c, "refused the proof"), n(&c, 1).3), (2, 7), "the next day, another");
    assert_eq!(kinds(&c).iter().filter(|k| *k == "ALARM").count(), 2, "a crash or a missing proof is no ALARM");
}

// ---------------------------------------------------------------- refused at start
#[test]
fn proof_first_refused_at_start() {
    let w = World::new();
    let mk = |j: &Value| Checker::new(Cfg::from_json(j).unwrap(), Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true);
    let j = settings(&w.dir, "proof first", &[("x", "decide")]);
    let e = stop_of(mk(&j));
    assert!(e.contains("no real verifier exists yet"), "no reviewed verifier exists: {}", e);
    TEST_REVIEWED.with(|t| t.borrow_mut().push("v-x".into()));
    assert!(mk(&j).is_ok(), "the test-only switch, and the acknowledgement");
    let mut j2 = j.clone();
    set(at(&mut j2, "proofs"), "proof_first_ack", Value::Arr(vec![s("v-other")]));
    let e = stop_of(mk(&j2));
    assert!(e.contains("proof_first_ack") && e.contains("five conditions"), "{}", e);
    let j3 = settings(&w.dir, "proof first", &[("x", "compare")]);
    assert!(stop_of(mk(&j3)).contains("\"role\": \"decide\""));
    // a chain whose header names no bundle: proof first can't make it vote sooner
    let nob = format!(r#"{{"kind": "thunder", "slot": 130, "name": "thunder", "genesis": "{}", "state_max_bytes": 1000}}"#, GEN);
    let d = tmpdir();
    let mut j4 = world_cfg_for(&nob, &d, 2, 2, 3);
    set(&mut j4, "proofs", j.get("proofs").unwrap().clone());
    set(&mut j4, "propose", Value::Bool(false));
    let e = stop_of(mk(&j4));
    assert!(e.contains("FreeBank's kind") && e.contains("use \"both\""), "{}", e);
    // settings that don't read
    for (k, v) in [
        ("mode", s("proof-first")),
        ("systems", parse(r#"[{"name": "A", "verifier": "v", "verifier_sha256": "x", "pins": "p"}]"#)),
        ("systems", parse(r#"[{"name": "a", "verifier": "v", "verifier_sha256": "x", "pins": "p", "extra": 1}]"#)),
        ("systems", parse(r#"[{"name": "a", "verifier": "v", "verifier_sha256": "x", "pins": "p", "role": "judge"}]"#)),
        ("systems", parse(r#"[{"name": "a", "verifier": "v", "verifier_sha256": "x", "pins": "p"}, {"name": "a", "verifier": "v", "verifier_sha256": "x", "pins": "p"}]"#)),
        ("max_bytes", int(0)),
        ("proof_first_ack", parse("[1]")),
        ("mode_typo", s("both")),
    ] {
        let mut b = j.clone();
        set(at(&mut b, "proofs"), k, v);
        assert!(Cfg::from_json(&b).is_err(), "refused: {} {}", k, crate::json::dump(b.get("proofs").unwrap()));
    }
    assert!(Cfg::from_json(&settings(&w.dir, "both", &[])).is_err(), "both needs a proof system");
    let mut b = j.clone();
    set(&mut b, "proofs", Value::Null);
    assert_eq!(Cfg::from_json(&b).unwrap().proofs.mode, crate::proofs::Mode::Rerun, "no \"proofs\": re-run");
}

#[test]
fn wrong_pins_stop_at_start() {
    let mut p = P::new("both", &[("a", "compare")]);
    p.pins[0] = "pins-a, but another build".into();
    let mut c = p.w.checker();
    c.systems[0].v = Box::new(V { s: p.w.s.clone(), name: "a".into(), pins: p.pins[0].clone(), act: p.acts[0].clone(), runs: p.vruns[0].clone() });
    match c.start_proofs() {
        Err(Fail::Stop(e)) => assert!(e.contains("other pins") && e.contains("another build"), "{}", e),
        _ => panic!("pins that aren't the settings' must stop the start"),
    }
}

// ---------------------------------------------------------------- proof first
#[test]
fn proof_first_votes_before_the_rerun() {
    let p = P::new("proof first", &[("a", "decide")]);
    let mut c = p.checker();
    let mut all = vec![];
    let mut t = p.w.g;
    for i in 0..6 {
        t = p.no_evidence(if i == 2 { p.make(t, "b") } else { p.block(t) });
        all.push(t);
        plook(&mut c, &p.w);
    }
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!((a, c.tip(), p.w.runs(), c.proven.len()), (Some(m6("b")), t, 0, 6), "taken on proofs, backed before any re-run: {}", why);
    let st = c.proofs_status();
    assert_eq!(st.get("taken_on_proofs").and_then(|x| x.as_int()), Some(6));
    assert!(st.get("rerun_behind").and_then(|x| x.as_int()).is_some());
    // the evidence comes: each block is re-run in the background, oldest first, and matches its proof
    for b in &all {
        p.evidence(*b);
    }
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!((a, c.proven.len(), p.w.runs(), n(&c, 0)), (Some(m6("b")), 0, 6, (6, 0, 0, 0, 0)), "{}", why);
    assert_eq!(c.halt, None);
}

#[test]
fn proof_first_a_lie_stops_the_vote_and_the_pin_never_decides_again() {
    let p = P::new("proof first", &[("a", "decide")]);
    let mut c = p.checker();
    let t = p.block(p.w.g);
    let t = p.make(t, "b");
    let t = p.block(t);
    plook(&mut c, &p.w);
    assert_eq!((c.tip(), c.proven.len(), n(&c, 0)), (t, 0, (3, 0, 0, 0, 0)), "taken on proofs, then re-run in the same cycle");
    p.act(0, Act::Lie);
    let x = p.block(t);
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!(a, None);
    assert!(why.contains("disagrees with the re-run"), "{}", why);
    assert_eq!(alarms(&c, "It never decides again"), 1);
    assert_eq!(n(&c, 0), (3, 1, 0, 0, 0));
    assert!(c.counts_of(0).unwrap().dropped.is_some() && !c.deciding(0));
    c.save().ok().unwrap();
    // a restart: the record holds the mark, so "a" is only compared; the lied block was kept out of the record and is re-run
    p.act(0, Act::Agree);
    let mut c2 = p.checker();
    assert!(c2.deciders().next().is_none());
    assert!(!c2.blocks.contains_key(&x), "the block taken on the lie is judged again");
    let runs = p.w.runs();
    let (a, why) = plook(&mut c2, &p.w);
    assert_eq!((a, c2.tip(), p.w.runs() - runs, c2.proven.len()), (Some(m6("b")), x, 1, 0), "re-run at once, and the re-run decides: {}", why);
    assert_eq!(n(&c2, 0), (4, 1, 0, 0, 0), "and still compared");
    let rec = Record::load(&p.w.dir).unwrap();
    assert_eq!(rec.all.len(), 1);
    assert!(rec.all[0].dropped.as_deref().unwrap_or("").contains("a mismatch at height 4"));
    // a new pin starts a new record, and may decide again
    let mut p2 = p;
    p2.pins[0] = "pins-a, fixed".into();
    let mut j = settings(&p2.w.dir, "proof first", &[("a", "decide")]);
    let e = arr_mut(at(at(&mut j, "proofs"), "systems"));
    set(&mut e[0], "pins", s("pins-a, fixed"));
    p2.w.cfg = Cfg::from_json(&j).unwrap();
    let c3 = p2.checker();
    assert!(c3.deciding(0), "a new pin decides");
    assert_eq!(Record::load(&p2.w.dir).unwrap().all.len(), 2, "the old pin's record is kept");
}

#[test]
fn proof_first_a_forged_valid_for_a_bad_block() {
    let p = P::new("proof first", &[("a", "decide")]);
    let mut c = p.checker();
    let t = p.block(p.w.g);
    plook(&mut c, &p.w);
    p.act(0, Act::Forge);
    let x = p.w.bad(t);
    p.prove(x, &["a"]);
    p.no_evidence(x);
    plook(&mut c, &p.w);
    assert_eq!((c.tip(), c.proven.len(), c.halt.clone()), (x, 1, None), "taken on the forged proof, for now");
    p.evidence(x);
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!(a, None);
    assert!(why.contains("disagrees with the re-run") && why.contains("INVALID"), "{}", why);
    assert_eq!((c.proven.len(), n(&c, 0)), (1, (1, 1, 0, 0, 0)), "it stays out of the record");
    c.save().ok().unwrap();
    let c2 = p.checker();
    assert!(!c2.blocks.contains_key(&x));
}

#[test]
fn proof_first_missing_refused_or_failed_means_a_rerun_now() {
    let p = P::new("proof first", &[("a", "decide")]);
    let mut c = p.checker();
    let t = p.w.block(p.w.g); // no proof
    plook(&mut c, &p.w);
    assert_eq!((c.tip(), p.w.runs(), c.proven.len(), n(&c, 0)), (t, 1, 0, (0, 0, 1, 0, 0)));
    p.act(0, Act::Refuse);
    let t = p.block(t);
    plook(&mut c, &p.w);
    assert_eq!((c.tip(), p.w.runs(), c.proven.len(), n(&c, 0)), (t, 2, 0, (0, 0, 1, 1, 0)));
    assert_eq!(alarms(&c, "refused the proof"), 1);
    p.act(0, Act::Crash);
    let t = p.block(t);
    plook(&mut c, &p.w);
    assert_eq!((c.tip(), p.w.runs(), c.proven.len(), n(&c, 0)), (t, 3, 0, (0, 0, 1, 1, 1)));
    // a proof that says INVALID: checked by the re-run at once, never alone
    p.act(0, Act::Agree);
    let x = p.w.bad(t);
    p.prove(x, &["a"]);
    plook(&mut c, &p.w);
    assert_eq!((c.tip(), p.w.runs(), c.bad.contains_key(&p.w.l1(x)), n(&c, 0)), (t, 4, true, (1, 0, 1, 1, 1)));
    assert_eq!(c.halt, None);
}

#[test]
fn proof_first_two_deciders_that_disagree() {
    let p = P::new("proof first", &[("a", "decide"), ("b", "decide")]);
    p.act(1, Act::Lie);
    let mut c = p.checker();
    let t = p.block(p.w.g);
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!(a, None);
    assert_eq!(alarms(&c, "disagree about the block at height 1"), 1, "{}", why);
    assert_eq!((c.tip(), p.w.runs(), c.proven.len()), (t, 1, 0), "the block was re-run at once");
    assert_eq!((n(&c, 0), n(&c, 1)), ((1, 0, 0, 0, 0), (0, 1, 0, 0, 0)), "the one that differs from the re-run is the mismatch");
    assert!(c.deciding(0) && !c.deciding(1));
    assert!(c.halt.is_some());
}

#[test]
fn proof_first_two_deciders_one_proof_missing() {
    let p = P::new("proof first", &[("a", "decide"), ("b", "decide")]);
    let mut c = p.checker();
    let t = p.w.block(p.w.g);
    p.prove(t, &["a"]);
    plook(&mut c, &p.w);
    assert_eq!((c.tip(), p.w.runs(), c.proven.len(), c.halt.clone()), (t, 1, 0, None), "a vote needs both proofs: re-run now");
    assert_eq!((n(&c, 0), n(&c, 1)), ((1, 0, 0, 0, 0), (0, 0, 1, 0, 0)));
    let t = p.no_evidence(p.block(t));
    plook(&mut c, &p.w);
    assert_eq!((c.tip(), c.proven.len()), (t, 1), "both proofs, agreeing: taken");
}

#[test]
fn proof_first_no_vote_when_the_rerun_falls_a_week_behind() {
    let p = P::new("proof first", &[("a", "decide")]);
    let mut c = p.checker();
    let mut all = vec![];
    let mut t = p.w.g;
    for i in 0..5 {
        t = p.no_evidence(if i == 1 { p.make(t, "b") } else { p.block(t) });
        all.push(t);
    }
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!(a, Some(m6("b")), "{}", why);
    let b0 = c.behind().unwrap();
    for _ in 0..crate::proofs::RERUN_LAG - b0 {
        p.w.ecash();
    }
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!(a, Some(m6("b")), "1,008 behind: still backed ({})", why);
    p.w.ecash();
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!(a, None);
    assert!(why.contains("background re-run is 1009 eCash blocks behind"), "{}", why);
    assert_eq!(c.in_doubt.as_deref(), Some(why.as_str()));
    for b in &all {
        p.evidence(*b);
    }
    let (a, why) = plook(&mut c, &p.w);
    assert_eq!((a, c.proven.len()), (Some(m6("b")), 0), "re-run: backed again ({})", why);
}

#[test]
fn blocks_taken_on_proofs_stay_out_of_the_record() {
    let p = P::new("proof first", &[("a", "decide")]);
    let mut c = p.checker();
    let t = p.block(p.w.g);
    plook(&mut c, &p.w); // re-run in the same cycle
    let u = p.no_evidence(p.block(t));
    let v = p.no_evidence(p.block(u));
    plook(&mut c, &p.w);
    assert_eq!((c.tip(), c.proven.len()), (v, 2));
    c.save().ok().unwrap();
    let mut c2 = p.checker();
    assert!(c2.loaded && c2.blocks.contains_key(&t) && !c2.blocks.contains_key(&u) && !c2.blocks.contains_key(&v), "only the re-run block is in the record");
    plook(&mut c2, &p.w);
    assert_eq!((c2.tip(), c2.proven.len()), (v, 2), "taken again on their proofs after the restart");
}

// ---------------------------------------------------------------- the record and status.json
#[test]
fn status_and_record_show_each_systems_counts() {
    let p = P::new("both", &[("a", "compare"), ("b", "decide")]);
    p.act(1, Act::Crash);
    let mut c = p.checker();
    let mut t = p.w.g;
    for _ in 0..3 {
        t = p.block(t);
        plook(&mut c, &p.w);
    }
    let st = c.proofs_status();
    let sys = st.get("systems").and_then(|x| x.as_arr()).unwrap().clone();
    let get = |i: usize, k: &str| sys[i].get(k).cloned().unwrap();
    assert_eq!(st.get("mode").and_then(|x| x.as_str()), Some("both"));
    assert_eq!(st.get("five_conditions_met"), Some(&Value::Bool(false)));
    assert_eq!((get(0, "name"), get(0, "role"), get(0, "match"), get(0, "verifier_sha256"), get(0, "pins")), (s("a"), s("compare"), int(3), s("v-a"), s("pins-a")));
    assert_eq!((get(1, "role"), get(1, "deciding"), get(1, "failed"), get(1, "match")), (s("decide"), Value::Bool(false), int(3), int(0)));
    assert!(get(0, "since").as_int().unwrap() > 0);
    c.precord.save().unwrap();
    let rec = Record::load(&p.w.dir).unwrap();
    let k: Vec<&Counts> = rec.all.iter().collect();
    assert_eq!((k.len(), k[0].matched, k[1].failed, k[0].since <= wall() as i64), (2, 3, 3, true));
    // a record that can't be read stops the start: it holds which pins may no longer decide
    std::fs::write(format!("{}/proofs.json", p.w.dir), "{").unwrap();
    let r = Checker::new(p.w.cfg.clone(), Box::new(Enf(p.w.e.clone())), Box::new(R { s: p.w.s.clone() }), true);
    assert!(stop_of(r).contains("can't read the proof record"));
}

#[test]
fn a_settings_change_while_running_is_an_alarm() {
    let p = P::new("both", &[("a", "compare")]);
    let mut c = p.checker();
    let f = format!("{}/settings.json", p.w.dir);
    std::fs::write(&f, "{\"a\": 1}").unwrap();
    c.settings = Some((f.clone(), hex(&sha(b"{\"a\": 1}"))));
    c.watch_settings();
    assert_eq!(alarms(&c, "settings file changed"), 0);
    std::fs::write(&f, "{\"a\": 2}").unwrap();
    c.watch_settings();
    c.watch_settings();
    assert_eq!(alarms(&c, "settings file changed"), 1, "once for each new content");
    std::fs::write(&f, "{\"a\": 3}").unwrap();
    c.watch_settings();
    assert_eq!(alarms(&c, "settings file changed"), 2);
}

// ---------------------------------------------------------------- real verifier programs, through the rules program's talk
mod programs {
    use super::*;
    use crate::tests::units_a::talking_to_the_rules_program::{open_box, pinned, script, T};

    fn verifier(t: &T, body: &str) -> Verifier {
        let p = script(&t.d, body);
        Verifier { name: "a".into(), r: Rules { cfg: t.cfg_for(&p, 20.0) } }
    }
    fn mmr() -> Mmr {
        Mmr::default().add(b"\x01\x02").add(b"\x03")
    }

    /// the verifier's job is the rules program's, line for line, with the evidence swapped for the proof; and it asks eCash the same
    #[test]
    fn the_job_is_the_rules_job_with_the_proof() {
        let t = T::new();
        let echo = "say('VALID')\nfor l in J: say('job ' + l[:60])\nsay('ask ' + ask('l1at 2'))\nsay('END')";
        let p = script(&t.d, echo);
        let rv = Rules { cfg: t.cfg_for(&p, 20.0) }.run(&mmr(), &[4; 64], &t.m, b"\x05\x06", b"\x07", &t.e, &t.c).unwrap();
        let pv = verifier(&t, echo).run(&mmr(), &[4; 64], &t.m, b"\x05\x06", b"\x08\x09", &t.e, &t.c).unwrap();
        assert_eq!((rv.word.as_str(), pv.word.as_str(), rv.lines.len(), pv.lines.len()), ("VALID", "VALID", 12, 12));
        let diff: Vec<(String, String)> = rv.lines.iter().zip(&pv.lines).filter(|(a, b)| a != b).map(|(a, b)| (a.clone(), b.clone())).collect();
        assert_eq!(diff, vec![("job evidence 07".to_string(), "job proof 0809".to_string())]);
        assert_eq!(rv.lines[10], format!("ask {}", t.e.chain[2]), "the same eCash answer as the rules program gets");
    }

    #[test]
    fn pins_and_each_outcome() {
        let t = T::new();
        let mut v = verifier(&t, "say('PINS risc0-3.2.0 image 4b8e' if J == ['pins', 'go'] else 'REFUSED not a pins job')");
        assert!(v.check_pin().is_ok());
        assert_eq!(v.pins(&t.e, &t.c), Ok("risc0-3.2.0 image 4b8e".to_string()));
        let mut dies = verifier(&t, "sys.exit(3)");
        assert_eq!(dies.pins(&t.e, &t.c), Err("the program died (exit 3)".to_string()));
        let run = |v: &mut Verifier| crate::proofs::outcome(v.run(&mmr(), &[4; 64], &t.m, b"\x05\x06", b"\x08", &t.e, &t.c).unwrap());
        // a PINS answer is no verdict in a block's job: nonsense, so failed
        assert!(matches!(run(&mut v), Outcome::Refused(r) if r == "not a pins job"));
        assert!(matches!(run(&mut verifier(&t, "say('PINS x')")), Outcome::Failed(f) if f.contains("talks nonsense")));
        assert!(matches!(run(&mut dies), Outcome::Failed(f) if f.contains("died")));
        assert!(matches!(run(&mut verifier(&t, "say('REFUSED the seal does not verify')")), Outcome::Refused(r) if r == "the seal does not verify"));
        assert!(matches!(run(&mut verifier(&t, "say('INVALID breaks a rule')")), Outcome::Said(x) if x == Verdict::no("INVALID", "breaks a rule")));
        assert!(matches!(run(&mut verifier(&t, "say('VALID'); say('height 1'); say('END')")), Outcome::Said(x) if x.lines == ["height 1", "END"]));
        assert!(matches!(run(&mut verifier(&t, "say('CANTTELL out of time')")), Outcome::Failed(_)));
        // the rules program's own talk is unchanged: PINS from it is nonsense too
        let p = script(&t.d, "say('PINS x')");
        let rv = Rules { cfg: t.cfg_for(&p, 20.0) }.run(&mmr(), &[4; 64], &t.m, b"\x05", b"\x07", &t.e, &t.c).unwrap();
        assert_eq!(rv, Verdict::no("CANTTELL", "the program talks nonsense"));
        // a verifier changed under the checker: a stop, before and during the run
        let mut w = verifier(&t, "say('REFUSED x')");
        std::fs::write(&w.r.cfg.program, "#!/bin/sh\necho VALID\n").unwrap();
        assert!(w.check_pin().unwrap_err().0.contains("not the one you pinned"));
        assert!(w.run(&mmr(), &[4; 64], &t.m, b"\x05", b"\x08", &t.e, &t.c).is_err());
    }

    /// a World started as main.rs starts it, with a real verifier program: its pins checked at start
    #[test]
    fn a_real_verifier_at_start() {
        let mut w = World::new();
        let ob = open_box(&w.dir);
        let pv = script(&w.dir, "say('PINS risc0-3.2.0 image 4b8e' if J == ['pins', 'go'] else 'REFUSED no')");
        let mk = |w: &World, pins: &str, sha256: &str| -> Value {
            let mut j = settings(&w.dir, "both", &[("a", "compare")]);
            set(at(&mut j, "rules"), "sandbox", s(&ob));
            let e = arr_mut(at(at(&mut j, "proofs"), "systems"));
            set(&mut e[0], "verifier", s(&pv));
            set(&mut e[0], "verifier_sha256", s(sha256));
            set(&mut e[0], "pins", s(pins));
            j
        };
        let start = |w: &World| -> Result<Vec<String>, Fail> { Checker::new(w.cfg.clone(), Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true)?.start_proofs() };
        w.cfg = Cfg::from_json(&mk(&w, "risc0-3.2.0 image 4b8e", &pinned(&pv))).unwrap();
        let notes = start(&w).ok().unwrap();
        assert!(notes.iter().any(|x| x.contains("its record starts now")), "{:?}", notes);
        let notes = start(&w).ok().unwrap();
        assert!(notes.iter().any(|x| x.contains("its record since")), "{:?}", notes);
        w.cfg = Cfg::from_json(&mk(&w, "risc0-3.2.0 image 0000", &pinned(&pv))).unwrap();
        assert!(matches!(start(&w), Err(Fail::Stop(e)) if e.contains("other pins")));
        w.cfg = Cfg::from_json(&mk(&w, "risc0-3.2.0 image 4b8e", "00")).unwrap();
        assert!(matches!(start(&w), Err(Fail::Stop(e)) if e.contains("not the one you pinned")));
    }
}
