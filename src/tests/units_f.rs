//! Folder sources read only plain files, the record's base after a restart, the multi-chain beat after a failed cycle, and known
//! mode's own ack by ID.
use super::*;
use crate::checker::read_plain_file;

// ---------------------------------------------------------------- a folder source reads plain files only, without waiting
#[test]
fn a_pipe_named_like_a_block_is_skipped_without_waiting() {
    let d = tmpdir();
    let fifo = format!("{}/ab.blk", d);
    let ok = std::process::Command::new("mkfifo").arg(&fifo).status().map(|s| s.success()).unwrap_or(false);
    assert!(ok, "mkfifo");
    let t = std::time::Instant::now();
    assert_eq!(read_plain_file(&fifo, 100), None, "a FIFO is no block");
    assert!(t.elapsed().as_secs_f64() < 2.0, "and it doesn't wait for a writer");
    std::fs::write(format!("{}/cd.blk", d), b"block").unwrap();
    assert_eq!(read_plain_file(&format!("{}/cd.blk", d), 100).unwrap(), b"block");
    std::os::unix::fs::symlink(format!("{}/cd.blk", d), format!("{}/ef.blk", d)).unwrap();
    assert_eq!(read_plain_file(&format!("{}/ef.blk", d), 100).unwrap(), b"block", "a link to a plain file is read");
    std::fs::create_dir(format!("{}/gh.blk", d)).unwrap();
    assert_eq!(read_plain_file(&format!("{}/gh.blk", d), 100), None, "a folder is no block");
    assert_eq!(read_plain_file(&format!("{}/none.blk", d), 100), None);
    std::fs::write(format!("{}/big.blk", d), vec![7u8; 50]).unwrap();
    assert_eq!(read_plain_file(&format!("{}/big.blk", d), 10).unwrap().len(), 11, "at most cap + 1 bytes, so fetch can tell it's too big");
}

// ---------------------------------------------------------------- the record's base, and record blocks eCash doesn't show after a restart
fn grow(w: &World, c: &mut Checker, tip: H32, n: usize) -> H32 {
    let mut t = tip;
    for _ in 0..n {
        t = run(w, c, t, 1);
        c.save().unwrap();
    }
    t
}

#[test]
fn an_enforcer_behind_a_cut_record_pauses_and_carries_on_once_it_catches_up() {
    let w = World::new();
    let mut c = w.checker();
    c.keep = 4;
    let t = grow(&w, &mut c, w.g, 12);
    let base = c.base.expect("set-up: cut");
    assert!(!c.blocks.contains_key(&w.g), "set-up: the empty ledger went with the cut");
    // the enforcer reindexes: its eCash chain ends below the block that committed to the base
    let saved = w.chain();
    let m = c.blocks[&base].l1.clone().unwrap();
    let p = saved.iter().position(|x| *x == m).unwrap();
    w.drop_last(saved.len() - p);
    let mut c2 = w.checker();
    c2.keep = 4;
    let (a, why) = look(&mut c2, &w); // no panic: the base stands in for the tip
    assert_eq!(a, None);
    assert!(why.contains("doesn't show the record's oldest kept block"), "{}", why);
    assert!(c2.in_doubt.is_some(), "known mode goes down, ack mode backs nothing");
    c2.save().unwrap();
    // it catches up
    w.s.borrow_mut().chain = saved;
    let (_, why) = look(&mut c2, &w);
    assert!(c2.in_doubt.is_none(), "{}", why);
    assert_eq!(c2.tip(), t);
    assert!(c2.unchecked.is_empty(), "the base and the blocks above it are live again");
    let k = w.block(t);
    look(&mut c2, &w);
    assert_eq!(c2.tip(), k, "and new blocks are judged");
}

#[test]
fn a_record_block_whose_ecash_block_went_away_while_stopped_gets_no_children() {
    let w = World::new();
    let mut c = w.checker();
    let t = grow(&w, &mut c, w.g, 3);
    // while the checker is stopped, eCash reorganises away the block that committed to t; a restarted checker's enforcer reports only
    // its current chain, so nothing shows the block was ever there
    let m = w.l1(t);
    w.remove(&m);
    w.s.borrow_mut().info.remove(&m);
    let mut c2 = w.checker();
    assert!(c2.unchecked.contains(&t), "set-up: its eCash block wasn't shown at the restart");
    let runs = w.runs();
    let k = w.block(t); // someone with the BMM wins builds on the dead block
    look(&mut c2, &w);
    assert!(!c2.blocks.contains_key(&k));
    assert_eq!(c2.why.get(&w.l1(k)).map(|x| x.as_str()), Some("its parent is a record block eCash hasn't shown since the restart"), "{:?}", c2.why);
    assert_eq!(w.runs(), runs, "its child isn't judged");
    assert_ne!(c2.tip(), k);
}

// ---------------------------------------------------------------- several chains: after a failed cycle, each chain's judging still beats, a few times
#[test]
fn after_a_failed_cycle_each_chains_judging_beats_for_a_few_cycles_only() {
    use super::units_multi::Two;
    let mut t = Two::new(false);
    t.bundles();
    t.list(130, "a");
    t.list(2, "b");
    t.tick();
    t.g.cycle().ok().unwrap();
    let beat = format!("{}/heartbeat", t.gdir);
    // while slot 2's block is judged, is there a beat from slot 130's judging in this cycle?
    let seen: Rc<RefCell<Vec<bool>>> = Rc::new(RefCell::new(vec![]));
    let (s1, sn, b) = (t.w[1].s.clone(), seen.clone(), beat.clone());
    t.w[1].over(Box::new(move |h, st, m, blk, evd| {
        sn.borrow_mut().push(std::path::Path::new(&b).exists());
        judge(&s1, h, st, m, blk, evd)
    }));
    // every cycle now fails after the judging: its status can't be written
    let stj = format!("{}/status.json", t.gdir);
    std::fs::remove_file(&stj).unwrap();
    std::fs::create_dir(&stj).unwrap();
    for _ in 0..5 {
        for i in 0..2 {
            let tip = t.w[i].last_block();
            t.w[i].block(tip);
        }
        t.tick();
        let _ = std::fs::remove_file(&beat);
        assert!(t.g.cycle().is_err(), "set-up: the cycle fails after the judging");
    }
    // the first cycle follows one that ran to its end; the next FAILED_BEATS - 1 follow failed ones and still beat; then none
    let n = crate::checker::FAILED_BEATS as usize;
    let mut want = vec![true; n];
    want.extend(vec![false; 5 - n]);
    assert_eq!(*seen.borrow(), want);
    assert!(!std::path::Path::new(&beat).exists(), "and no beat at the end of a failed cycle");
    assert_eq!(t.g.cs[0].fails, 5);
    // a cycle that runs to its end beats again, and resets the count
    std::fs::remove_dir(&stj).unwrap();
    t.tick();
    t.g.cycle().ok().unwrap();
    assert!(std::path::Path::new(&beat).exists());
    assert_eq!((t.g.cs[0].ok, t.g.cs[0].fails), (true, 0));
}

// ---------------------------------------------------------------- known mode's own ack by ID
use crate::known::{at_start, read_rec, write_rec, Rec, KNOWN, NONE, UNBACKED_POLLS, UNCHECKED_MAX};

const KA: &[u8] = b"bundle a";
const KB: &[u8] = b"bundle b";
fn kid(t: &[u8]) -> String {
    hex(&sha2(t))
}
/// one chain in known mode, up, the enforcer at KNOWN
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
/// listed on eCash by someone else: pending at the enforcer, never handed to it
fn listed(w: &World, c: &mut Checker, ts: &[&[u8]]) {
    w.e.borrow_mut().props = ts.iter().map(|t| kid(t)).collect();
    let k = format!("listed {}", c.eca.chain.len());
    c.eca.chain.push(k.clone());
    c.eca.info.insert(k, Info { time: 0, commit: None, events: ts.iter().map(|t| (kid(t), "submitted".to_string())).collect() });
}
fn own(c: &Checker) -> Vec<(i64, String)> {
    c.known.as_ref().unwrap().rec.acked.clone()
}
fn up(c: &Checker) -> bool {
    c.known.as_ref().unwrap().up
}

#[test]
fn known_mode_acks_by_id_a_bundle_someone_else_listed_and_takes_it_off_when_the_want_changes() {
    let (w, mut c) = known_up();
    listed(&w, &mut c, &[KA, KB]);
    assert!(!c.known_vote(Some(sha2(KA)), Some(KA)).unwrap(), "not backed yet at the look");
    assert_eq!(w.e.borrow().acks, vec![kid(KA)], "acked by ID in the same cycle");
    assert_eq!(own(&c), vec![(130, kid(KA))]);
    assert_eq!(read_rec(&c.cfg.gdir).unwrap().unwrap().acked, vec![(130, kid(KA))], "written before the ack");
    assert!(c.known_vote(Some(sha2(KA)), Some(KA)).unwrap(), "backed from the next look");
    assert_eq!(w.e.borrow().acks, vec![kid(KA)], "kept while still wanted, not taken for a stranger's");
    // the want moves to b: a's ack comes off before the look, b's goes on after it
    c.known_vote(Some(sha2(KB)), Some(KB)).unwrap();
    assert_eq!(w.e.borrow().acks, vec![kid(KB)]);
    assert_eq!(own(&c), vec![(130, kid(KB))]);
    // nothing wanted: off
    c.known_vote(None, None).unwrap();
    assert!(w.e.borrow().acks.is_empty() && own(&c).is_empty());
    assert!(up(&c));
    assert_eq!(alarms(&c, ""), 0, "{:?}", c.heard);
    assert!(w.e.borrow().proposed.is_empty(), "nothing handed over once listed");
}

#[test]
fn a_strangers_ack_takes_known_mode_down_and_its_own_passes_to_ack_mode() {
    let (w, mut c) = known_up();
    listed(&w, &mut c, &[KA, KB]);
    c.known_vote(Some(sha2(KA)), Some(KA)).unwrap();
    assert_eq!(own(&c), vec![(130, kid(KA))], "set-up");
    w.e.borrow_mut().acks.push(kid(KB));
    c.known_vote(Some(sha2(KA)), Some(KA)).unwrap();
    assert!(!up(&c), "down");
    assert_eq!(w.e.borrow().policy, NONE);
    assert_eq!(alarms(&c, "someone added a vote"), 1, "only the stranger's: {:?}", c.heard);
    assert_eq!(w.e.borrow().acks, vec![kid(KA)], "the stranger's removed; its own kept by ack mode, as it still wants it");
    assert!(own(&c).is_empty() && read_rec(&c.cfg.gdir).unwrap().unwrap().acked.is_empty(), "ack mode owns it now");
    c.known_vote(Some(sha2(KA)), Some(KA)).unwrap();
    assert_eq!(alarms(&c, "someone added a vote"), 1, "ack mode takes it for its own");
}

#[test]
fn a_cached_template_may_show_a_removed_own_ack_for_a_while_only() {
    for moved in [false, true] {
        let (w, mut c) = known_up();
        listed(&w, &mut c, &[KA, KB]);
        c.known_vote(Some(sha2(KA)), Some(KA)).unwrap();
        c.known_vote(Some(sha2(KA)), Some(KA)).unwrap();
        // the template server answers from a cache, still backing a
        let cached = w.e.borrow_mut().answer("getblocktemplate", &obj(vec![])).unwrap();
        w.e.borrow_mut().hook = Some(Box::new(move |m, _, b, _| if m == "getblocktemplate" { Ok(cached.clone()) } else { b }));
        if moved {
            // eCash moved on after the removal: the template was rebuilt, and one still backing a is a fault
            c.known_vote(None, None).unwrap();
            assert!(up(&c), "the look right after the removal passes");
            c.eca.chain.push("next".into());
            c.known_vote(None, None).unwrap();
            assert!(!up(&c), "a rebuilt template backing the removed ack");
            continue;
        }
        for i in 0..UNCHECKED_MAX {
            c.known_vote(None, None).unwrap();
            assert!(up(&c), "look {} passes", i + 1);
            assert!(c.known_recheck(), "and asks for another look at the next poll");
        }
        c.known_vote(None, None).unwrap();
        assert!(!up(&c), "past UNCHECKED_MAX looks it is a fault");
        assert!(w.e.borrow().acks.is_empty(), "the ack itself came off at once");
    }
}

#[test]
fn a_failed_removal_makes_no_new_ack() {
    let (w, mut c) = known_up();
    listed(&w, &mut c, &[KA, KB]);
    c.known_vote(Some(sha2(KA)), Some(KA)).unwrap();
    // the removal is refused, and not applied
    w.e.borrow_mut().hook = Some(Box::new(|m, r, b, st| {
        if m == "SetWithdrawalBundleAck" && r.get("ack") == Some(&Value::Bool(false)) {
            let x = r.get("m6id").unwrap().get("hex").unwrap().as_str().unwrap().to_string();
            if !st.acks.contains(&x) {
                st.acks.push(x);
            }
            return Err(CallFailed("refused".into()));
        }
        b
    }));
    assert!(c.known_vote(Some(sha2(KB)), Some(KB)).is_err(), "the cycle fails");
    assert_eq!(w.e.borrow().acks, vec![kid(KA)], "no ack for b while a's is still there");
    assert_eq!(own(&c), vec![(130, kid(KA))], "the record keeps a's, to try again");
    w.e.borrow_mut().hook = None;
    c.known_vote(Some(sha2(KB)), Some(KB)).unwrap();
    assert_eq!(w.e.borrow().acks, vec![kid(KB)]);
    assert_eq!(own(&c), vec![(130, kid(KB))]);
    // one already gone counts as removed
    w.e.borrow_mut().acks.clear();
    c.known_vote(Some(sha2(KA)), Some(KA)).unwrap();
    assert_eq!((w.e.borrow().acks.clone(), own(&c)), (vec![kid(KA)], vec![(130, kid(KA))]));
    assert!(up(&c));
}

#[test]
fn an_own_ack_whose_answer_was_lost_is_no_strangers_at_a_restart() {
    for recorded in [true, false] {
        let (w, mut c) = known_up();
        let dir = c.cfg.gdir.clone();
        listed(&w, &mut c, &[KA]);
        // the record says a was acked; the checker died before the answer came, and the ack was applied
        w.e.borrow_mut().acks = vec![kid(KA)];
        let rec = Rec { acked: if recorded { vec![(130, kid(KA))] } else { vec![] }, ..Rec::default() };
        write_rec(&dir, &rec).unwrap();
        let said = at_start(&Enf(w.e.clone()), &Enf(w.e.clone()), &dir, 130).ok().unwrap();
        let r = read_rec(&dir).unwrap().unwrap();
        if recorded {
            assert!(said.is_empty(), "{:?}", said);
            assert!(r.bad.is_empty(), "its own ack isn't a stranger's bundle");
        } else {
            assert_eq!(r.bad, vec![kid(KA)], "without the record it can't tell");
        }
        assert!(r.acked.is_empty(), "a start hands its acks to ack mode");
        assert!(r.down.is_some());
    }
}

#[test]
fn a_handed_bundle_known_doesnt_back_gets_the_ack_by_id_after_a_few_looks_then_an_alarm() {
    let (w, mut c) = known_up();
    c.known.as_mut().unwrap().rec.handed.push(kid(KA));
    listed(&w, &mut c, &[KA]);
    // the enforcer lost what was handed over: KNOWN backs nothing for a
    for i in 1..UNBACKED_POLLS {
        c.known_vote(Some(sha2(KA)), Some(KA)).unwrap();
        assert!(w.e.borrow().acks.is_empty(), "look {}: KNOWN should back its own", i);
    }
    c.known_vote(Some(sha2(KA)), Some(KA)).unwrap();
    assert_eq!(w.e.borrow().acks, vec![kid(KA)], "then the ack by ID");
    assert!(c.known_vote(Some(sha2(KA)), Some(KA)).unwrap());
    // an enforcer that drops every ack: an ALARM by twice that
    w.e.borrow_mut().hook = Some(Box::new(|m, _, b, st| {
        if m == "SetWithdrawalBundleAck" {
            st.acks.clear();
        }
        b
    }));
    w.e.borrow_mut().acks.clear();
    for _ in 0..2 * UNBACKED_POLLS {
        c.known_vote(Some(sha2(KA)), Some(KA)).unwrap();
    }
    assert_eq!(alarms(&c, "still doesn't back bundle"), 1, "said once: {:?}", c.heard);
    assert!(up(&c), "an ALARM only: no vote is wrong");
}

// ---------------------------------------------------------------- an enforcer down for a while, then two chains catching up
/// the enforcer refusing every call while `off`; once `armed`, the first call through it notes whether the heartbeat is there
struct Down {
    e: super::units_multi::ME,
    off: Rc<std::cell::Cell<bool>>,
    armed: Rc<std::cell::Cell<bool>>,
    hb: String,
    saw: Rc<std::cell::Cell<Option<bool>>>,
}
impl Rpc for Down {
    fn call(&self, sv: &str, m: &str, req: &Value) -> Result<Value, CallFailed> {
        if self.armed.get() {
            self.armed.set(false);
            self.saw.set(Some(std::path::Path::new(&self.hb).exists()));
        }
        if self.off.get() {
            return Err(CallFailed("connection refused".into()));
        }
        self.e.call(sv, m, req)
    }
}

#[test]
fn cycles_that_fail_while_the_enforcer_is_down_dont_use_up_the_catch_ups_beats() {
    use super::units_multi::{ME, MS};
    use std::cell::Cell;
    let gdir = tmpdir();
    let world = |slot: i64| {
        let mut w = World::shaped(&FMT.replace("\"slot\": 130", &format!("\"slot\": {}", slot)), 2, 2, 3);
        w.cfg.slot = slot;
        w.cfg.gdir = gdir.clone();
        w
    };
    let w = [world(130), world(2)];
    let e = Rc::new(RefCell::new(MS::new()));
    let (off, armed, saw) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)), Rc::new(Cell::new(None)));
    let hb = format!("{}/heartbeat", gdir);
    let never = Rc::new(Cell::new(false));
    let mk = |w: &World, armed: &Rc<Cell<bool>>| {
        w.s.borrow_mut().runs = 0;
        let enf = Box::new(Down { e: ME(e.clone()), off: off.clone(), armed: armed.clone(), hb: hb.clone(), saw: saw.clone() });
        let mut c = Checker::new(w.cfg.clone(), enf, Box::new(R { s: w.s.clone() }), true).ok().unwrap();
        w.seams(&mut c);
        // the test world reads eCash through a stand-in: it fails with the enforcer, as the real read does
        let mut inner = c.sync_fn.take().unwrap();
        let off2 = off.clone();
        c.sync_fn = Some(Box::new(move |x: &mut Ecash| if off2.get() { Err(CallFailed("connection refused".into())) } else { inner(x) }));
        c.load().ok().expect("load");
        c.sync().unwrap();
        c
    };
    let mut g = crate::group::Group::new(vec![mk(&w[0], &never), mk(&w[1], &armed)], true);
    let mut tips = [w[0].g, w[1].g];
    for (i, tag) in [(0, "a"), (1, "b")] {
        let t = run(&w[i], &mut g.cs[i], w[i].g, 4);
        let t = w[i].make(t, tag);
        tips[i] = run(&w[i], &mut g.cs[i], t, 3);
    }
    for (sl, tag) in [(130, "a"), (2, "b")] {
        e.borrow_mut().props.entry(sl).or_default().push(hex(&m6(tag)));
    }
    let tick = |w: &[World; 2]| {
        for x in w {
            let st = x.s.borrow().step;
            x.tick(st);
        }
    };
    tick(&w);
    g.cycle().ok().expect("set-up: a cycle that finishes");
    // the enforcer restarts: 5 polls that fail before any judging
    off.set(true);
    for _ in 0..5 {
        tick(&w);
        assert!(g.cycle().is_err(), "set-up: a cycle with the enforcer down fails");
    }
    assert_eq!((g.cs[0].ok, g.cs[0].fails), (false, 0), "none of them counts");
    // it answers again; both chains have blocks to catch up on
    off.set(false);
    for i in 0..2 {
        for _ in 0..3 {
            tips[i] = w[i].block(tips[i]);
        }
    }
    tick(&w);
    let _ = std::fs::remove_file(&hb);
    armed.set(true);
    g.cycle().ok().expect("set-up: the catch-up finishes");
    assert_eq!(saw.get(), Some(true), "the catch-up beat after chain 1's judging, before chain 2's");
}

#[test]
fn a_start_removes_what_a_crash_left_of_its_own_files_only() {
    let w = World::new();
    let dir = w.dir.clone();
    let dead = "4194303"; // above the kernel's default pid_max: no live process has it
    let live = std::process::id().to_string(); // this process: at a start, nothing of its own is mid-write
    let ours = [format!("state.tmp{}.0.17", dead), format!("ecash_top.tmp{}.3.9", dead), format!("holder.tmp{}.1.1", live), format!("known.tmp{}.2.5", dead), format!("guard.tmp{}.0.1", dead), format!("proofs.json.tmp{}.0.1", dead)];
    let others = ["state.tmp1.2".to_string(), "state.bak".to_string(), "notes.tmp4194303.0.1".to_string(), format!("known.tmp{}.0.1", 1), "state.tmpx.1.2".to_string()];
    for n in ours.iter().chain(others.iter()) {
        std::fs::write(format!("{}/{}", dir, n), b"half").unwrap();
    }
    let _c = w.checker();
    let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.contains(".tmp") || n.ends_with(".bak")).collect();
    left.sort();
    let mut want = others.to_vec();
    want.sort();
    assert_eq!(left, want, "its own names' leftovers go; others stay, and so does a live writer's (pid 1 here)");
}
