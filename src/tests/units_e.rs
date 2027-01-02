//! The record's size, a parent whose eCash block went away, the takeover guard when its record or a later call fails, and the
//! checks made at start.
use super::*;
use crate::checker::{Fail, KEEP};
use crate::util::disp;
use std::os::unix::fs::MetadataExt;

fn state(w: &World) -> Vec<u8> {
    std::fs::read(format!("{}/state", w.dir)).unwrap()
}
fn headers_len(w: &World) -> u64 {
    std::fs::metadata(format!("{}/headers", w.dir)).map(|m| m.len()).unwrap_or(0)
}
fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|x| *x == needle).count()
}
/// a block on the tip, judged, and the record saved, as each cycle ends
fn grow(w: &World, c: &mut Checker, tip: H32, n: usize) -> H32 {
    let mut t = tip;
    for _ in 0..n {
        t = run(w, c, t, 1);
        c.save().unwrap();
    }
    t
}

// ---------------------------------------------------------------- the record keeps a bundle once, and only the blocks it needs
#[test]
fn the_record_stays_one_size_once_the_chain_outgrows_what_it_keeps() {
    assert!(KEEP > crate::checker::WINDOW as i64, "a bundle still pending is named by kept blocks");
    let w = World::new();
    let mut c = w.checker();
    c.keep = 8;
    let t = grow(&w, &mut c, w.g, 2);
    let t = w.make(t, "big one");
    let t = grow(&w, &mut c, t, 18);
    let (s1, h1) = (state(&w), headers_len(&w));
    let t = grow(&w, &mut c, t, 40);
    let (s2, h2) = (state(&w), headers_len(&w));
    let tx = hex(&bundle_tx("big one"));
    assert!(tx.len() > 98_000);
    assert_eq!(count(&s2, tx.as_bytes()), 1, "the bundle once, not once a block");
    assert!(s2.len() < tx.len() + 12_000, "{} bytes", s2.len());
    assert!((s1.len() as i64 - s2.len() as i64).abs() <= 16, "{} then {} bytes", s1.len(), s2.len());
    assert_eq!(h2 - h1, 40 * (4 + 136), "only the headers grow, by one each block");
    assert_eq!(c.blocks.len() as i64, c.keep + 2, "the kept blocks, the tip's among them, and the base");
    assert_eq!(look(&mut c, &w).0, Some(m6("big one")), "it still backs the bundle, made long before its base");
    let _ = t;
}

#[test]
fn an_unchanged_record_isnt_written_again() {
    let w = World::new();
    let mut c = w.checker();
    let t = grow(&w, &mut c, w.g, 3);
    let ino = || std::fs::metadata(format!("{}/state", w.dir)).unwrap().ino();
    let before = ino();
    c.save().unwrap();
    look(&mut c, &w); // a poll with nothing new
    c.save().unwrap();
    assert_eq!(ino(), before, "not written again");
    grow(&w, &mut c, t, 1);
    assert_ne!(ino(), before, "written once a block comes");
}

#[test]
fn a_cut_record_carries_on_after_a_restart() {
    let w = World::new();
    let mut c = w.checker();
    c.keep = 6;
    let t = grow(&w, &mut c, w.g, 3);
    let t = w.make(t, "big two");
    let t = grow(&w, &mut c, t, 20);
    let mut c2 = w.checker();
    c2.keep = 6;
    let runs = w.runs(); // each checker counts its own
    assert_eq!(c2.blocks, c.blocks, "the same blocks, the base among them, with the same headers behind each");
    assert_eq!((c2.tip(), c2.base), (c.tip(), c.base));
    assert_eq!(look(&mut c2, &w).0, Some(m6("big two")));
    assert_eq!(w.runs(), runs, "no cut block is fetched or judged again");
    // and on: a later cut adds to the same headers file
    let t = grow(&w, &mut c2, t, 7);
    let mut c3 = w.checker();
    assert_eq!(c3.blocks, c2.blocks);
    assert_eq!(look(&mut c3, &w).0, Some(m6("big two")));
    let _ = t;
}

#[test]
fn headers_left_from_a_cut_that_never_reached_the_record_are_cut_off() {
    let w = World::new();
    let mut c = w.checker();
    c.keep = 4;
    let t = grow(&w, &mut c, w.g, 10);
    // as if a cut added its headers and the checker died before the record that names them was written
    let f = format!("{}/headers", w.dir);
    let mut d = std::fs::read(&f).unwrap();
    d.extend_from_slice(&[7; 300]);
    std::fs::write(&f, d).unwrap();
    let mut c2 = w.checker();
    c2.keep = 4;
    assert_eq!(c2.blocks, c.blocks);
    grow(&w, &mut c2, t, 5);
    let c3 = w.checker();
    assert_eq!(c3.blocks, c2.blocks, "the next cut wrote where the base's headers end");
}

#[test]
fn headers_that_dont_fit_the_record_mean_starting_again() {
    for damage in ["cut short", "a header changed", "gone"] {
        let w = World::new();
        let mut c = w.checker();
        c.keep = 4;
        grow(&w, &mut c, w.g, 10);
        let f = format!("{}/headers", w.dir);
        let mut d = std::fs::read(&f).unwrap();
        match damage {
            "cut short" => d.truncate(d.len() - 3),
            "a header changed" => d[10] ^= 1,
            _ => d.clear(),
        }
        if damage == "gone" {
            std::fs::remove_file(&f).unwrap();
        } else {
            std::fs::write(&f, d).unwrap();
        }
        let c2 = w.checker();
        assert_eq!(c2.blocks.len(), 1, "{}: the empty ledger", damage);
        assert_eq!(alarms(&c2, "its record can't be trusted"), 1, "{}", damage);
    }
}

#[test]
fn a_block_whose_parent_is_below_the_base_waits_and_is_never_judged() {
    let w = World::new();
    let mut c = w.checker();
    c.keep = 4;
    let t = grow(&w, &mut c, w.g, 3);
    let old = t;
    let t = grow(&w, &mut c, t, 10);
    assert!(!c.blocks.contains_key(&old), "set-up: cut");
    let runs = w.runs();
    let f = w.block(old); // a branch from a block below the base
    look(&mut c, &w);
    assert!(!c.blocks.contains_key(&f));
    assert_eq!(c.why.get(&w.l1(f)).map(|x| x.as_str()), Some(crate::checker::PARENT));
    assert_eq!(w.runs(), runs, "nothing below the base is fetched to judge it");
    let _ = t;
}

// ---------------------------------------------------------------- a parent whose eCash block went away
#[test]
fn a_block_on_a_parent_whose_ecash_block_was_reorganised_away_is_refused() {
    let w = World::new();
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, 3);
    let m = w.l1(t);
    w.remove(&m); // eCash drops the block that committed to t; it still knows it
    let k = w.block(t);
    look(&mut c, &w);
    assert!(!c.blocks.contains_key(&k));
    assert_eq!(c.why.get(&w.l1(k)).map(|x| x.as_str()), Some("its parent's eCash block was reorganised away"));
    assert_eq!(c.tip(), w.parent(t));
}

#[test]
fn a_parent_whose_ecash_block_the_enforcer_never_showed_isnt_taken_for_dead() {
    let w = World::new();
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, 3);
    let m = w.l1(t);
    // older than the enforcer's first block (or not synced yet): eCash has never shown it to this checker
    w.remove(&m);
    w.s.borrow_mut().info.remove(&m);
    c.eca.info.remove(&m);
    let k = w.block(t);
    look(&mut c, &w);
    assert!(c.blocks.contains_key(&k), "judged as any other block");
}

// ---------------------------------------------------------------- a record block is checked only against the chain it follows
#[test]
fn a_record_block_with_another_time_is_refused() {
    let w = World::new();
    let mut c = w.checker();
    run(&w, &mut c, w.g, 3);
    c.save().unwrap();
    // the last block's header with its time changed and its hash made to fit: the time isn't in the commitment
    let f = format!("{}/state", w.dir);
    let d = std::fs::read(&f).unwrap();
    let nl = d.iter().position(|&x| x == b'\n').unwrap();
    let mut j = json::parse_bytes(&d[nl + 1..]).unwrap();
    {
        let b = arr_mut(arr_mut(at(&mut j, "blocks")).last_mut().unwrap());
        let mut h = unhex(b[1].as_str().unwrap());
        h[68] ^= 1;
        b[0] = s(&disp(&sha2(&h)));
        b[1] = s(&hex(&h));
    }
    let t = json::dump(&j);
    std::fs::write(&f, cat(&[hex(&sha(t.as_bytes())).as_bytes(), b"\n", t.as_bytes()])).unwrap();
    let c2 = w.checker();
    assert_eq!(c2.blocks.len(), 1);
    assert_eq!(alarms(&c2, "a block eCash never committed to"), 1);
}

// ---------------------------------------------------------------- answers to the rules program
#[test]
fn an_ecash_height_it_doesnt_hold_yet_is_none() {
    let e = crate::enforcer::Ecash::new(130);
    let w = World::new();
    let enf = Enf(w.e.clone());
    for q in ["l1at 0", "l1at 5"] {
        assert_eq!(crate::rules::answer(q, 10, &e, &enf, 1.0, None), "NONE", "{}", q);
    }
}

// ---------------------------------------------------------------- folders, at start
#[test]
fn one_folder_by_two_spellings_is_refused() {
    let d = tmpdir();
    let cfg = |a: &str, b: &str| parse(&format!(r#"{{"dir": "{d}", "chains": [{{"slot": 2, "format": "x", "dir": "{a}"}}, {{"slot": 9, "format": "x", "dir": "{b}"}}]}}"#));
    for (a, b) in [(format!("{}/a", d), format!("{}/./a", d)), (format!("{}/a", d), format!("{}//a/", d)), (format!("{}/a", d), format!("{}/b/../a", d))] {
        let r = crate::config::per_chain(&cfg(&a, &b));
        let shown = match &r {
            Err(e) => e.0.clone(),
            Ok(_) => "accepted".into(),
        };
        // ".." is left to the check on disk at start (a link can make it another folder)
        if b.contains("..") {
            continue;
        }
        assert!(shown.contains("is the top-level one or another chain's"), "{} and {}: {}", a, b, shown);
    }
}

#[test]
fn one_folder_by_a_link_is_refused_at_start() {
    let w1 = World::new();
    let w2 = World::new();
    let mut c1 = w1.checker();
    let mut c2 = w2.checker();
    let g = tmpdir(); // the program's own folder, apart from both chains'
    c1.cfg.gdir = g.clone();
    c2.cfg.gdir = g;
    // the second chain's folder is a link to the first's
    let link = format!("{}/link", tmpdir());
    std::os::unix::fs::symlink(&c1.dir, &link).unwrap();
    c2.dir = link;
    let cs = vec![c1, c2];
    let e = crate::one_folder_each(&cs).unwrap_err();
    assert!(e.contains("/link) is slot 130's folder: each chain keeps its own record"), "{}", e);
}

// ---------------------------------------------------------------- the takeover guard
mod guard {
    use super::*;
    const ALL: &str = "ACK_ALL_PROPOSALS_POLICY_ALL";
    const NEW: &str = "ACK_ALL_PROPOSALS_POLICY_NEW_SLOTS";
    fn g() -> (World, Checker) {
        let w = World::new();
        let c = w.checker();
        {
            let mut e = w.e.borrow_mut();
            e.held = vec![(130, "aa".into())];
            e.ack_policy = ALL.into();
            e.sc_props = vec![(130, "11".repeat(32), 40, 100)];
        }
        (w, c)
    }

    /// a call or answer that fails after the guard's reads leaves it just as unable to tell: off ALL, as when a read fails
    #[test]
    fn a_failure_after_its_reads_holds_new_slots() {
        let (w, mut c) = g();
        w.e.borrow_mut().hook = Some(Box::new(|m, _, b, _| {
            let mut b = b?;
            if m == "GetBlockProducerState" {
                set(&mut b, "explicitAcks", parse(r#"[{"sidechainNumber": "x"}]"#));
            }
            Ok(b)
        }));
        assert!(matches!(c.guard(), Err(Fail::Call(_))));
        assert_eq!(w.e.borrow().ack_policy, NEW);
        assert_eq!(alarms(&c, "can't tell whether a takeover of slot 130 is pending"), 1);
    }

    /// its record can't be written: off ALL all the same, and the run ends saying ALL is the operator's to put back
    #[test]
    fn a_record_it_cant_write_still_leaves_all() {
        for engaged in [true, false] {
            let (w, mut c) = g();
            std::fs::create_dir_all(format!("{}/guard", w.dir)).unwrap(); // a folder where its record goes
            if !engaged {
                w.e.borrow_mut().hook = Some(Box::new(|m, _, b, _| if m == "GetSidechainProposals" { Err(CallFailed("refused".into())) } else { b }));
            }
            let r = c.guard();
            assert_eq!(w.e.borrow().ack_policy, NEW, "engaged {}", engaged);
            match r {
                Err(Fail::Crash(e)) => assert!(e.contains("set ALL again by hand"), "{}", e),
                _ => panic!("engaged {}: the run goes on without its record", engaged),
            }
        }
    }

    /// the guard runs first in a cycle: a cycle whose sidechain stage fails still guards
    #[test]
    fn a_cycle_that_fails_still_guards() {
        let (w, mut c) = g();
        c.sync_fn = Some(Box::new(|_e: &mut crate::enforcer::Ecash| Err(CallFailed("refused".into()))));
        let _ = c.cycle();
        assert_eq!(w.e.borrow().ack_policy, NEW);
        assert_eq!(alarms(&c, "a takeover of slot 130 is proposed"), 1);
    }
}
