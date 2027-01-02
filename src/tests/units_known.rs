//! Known mode (known.rs): reading the enforcer's template, the one rule, going down with the record first, ack mode while down, coming
//! back at a restart once clean, the start check, and handing over. The stand-in enforcer models KNOWN, M3 and M4 as the enforcer
//! builds them (EnfS::coinbase).

use super::*;
use crate::format::Kind;
use crate::known::{at_start, down_at, fault, output_scripts, read_rec, seen, write_rec, Rec, Seen, KNOWN, NONE, RECOVER_BLOCKS, RESTORE_MAX, RESTORE_WINDOW};
use crate::util::disp;

const ALL: &str = "WITHDRAWAL_BUNDLE_POLICY_ALL";
const A: &[u8] = b"bundle a";
const B: &[u8] = b"bundle b";

fn id(t: &[u8]) -> String {
    hex(&sha2(t))
}
/// a stranger's bundle. Its ID sorts before A's (70a8eb78...), so its M3 comes first: the stand-in proposes the lowest one
fn x() -> String {
    "5a".repeat(32)
}

struct K {
    w: World,
    c: Checker,
}
impl K {
    /// a checker in known mode, down as every start begins, with the enforcer at KNOWN and slots 2 and 130 active
    fn new() -> K {
        let mut w = World::new();
        w.cfg.known = true;
        w.cfg.template_addr = Some("127.0.0.1:1".into());
        let mut k = K { c: w.checker(), w };
        k.c.known.as_mut().unwrap().templates = Box::new(Enf(k.w.e.clone()));
        let mut e = k.w.e.borrow_mut();
        e.policy = KNOWN.into();
        e.held = vec![(2, "aa".into()), (130, "bb".into())];
        drop(e);
        k.c.known.as_mut().unwrap().rec.down = Some("starting".into());
        write_rec(&k.c.dir, &k.c.known.as_ref().unwrap().rec).unwrap(); // as at_start leaves it
        k
    }
    /// up: as after a clean restore
    fn up() -> K {
        let mut k = K::new();
        let dir = k.c.dir.clone();
        let kn = k.c.known.as_mut().unwrap();
        kn.up = true;
        kn.rec.down = None;
        write_rec(&dir, &kn.rec).unwrap();
        k
    }
    /// again, as a restarted checker on the same folder and enforcer
    fn restart(&mut self) {
        let mut c = self.w.checker();
        c.known.as_mut().unwrap().templates = Box::new(Enf(self.w.e.clone()));
        self.c = c;
    }
    fn e(&self) -> std::cell::RefMut<'_, EnfS> {
        self.w.e.borrow_mut()
    }
    /// (the enforcer's bundle policy, its explicit acks)
    fn pa(&self) -> (String, Vec<String>) {
        let e = self.w.e.borrow();
        (e.policy.clone(), e.acks.clone())
    }
    fn vote(&mut self, tx: Option<&[u8]>) -> Result<bool, CallFailed> {
        let want = tx.map(sha2);
        self.c.known_vote(want, tx)
    }
    fn rec(&self) -> Rec {
        read_rec(&self.c.dir).unwrap().unwrap_or_default()
    }
    fn up_now(&self) -> bool {
        self.c.known.as_ref().unwrap().up
    }
    fn calls(&self, m: &str) -> usize {
        self.w.e.borrow().calls.iter().filter(|(n, _)| n == m).count()
    }
    fn sets(&self, p: &str) -> usize {
        self.w.e.borrow().calls.iter().filter(|(n, r)| n == "SetWithdrawalBundlePolicy" && r.get("policy").and_then(|x| x.as_str()) == Some(p)).count()
    }
    /// as if it had handed t over: stored by the enforcer, in its record
    fn handed(&mut self, t: &[u8]) {
        self.e().proposed.push(parse(&format!(r#"{{"sidechainId": 130, "transaction": "{}"}}"#, crate::checker::base64(t))));
        self.c.known.as_mut().unwrap().rec.handed.push(id(t));
    }
    /// every NONE it sets comes after its record says down
    fn record_first(&mut self) {
        let dir = self.c.dir.clone();
        self.e().hook = Some(Box::new(move |m, req, b, _| {
            if m == "SetWithdrawalBundlePolicy" && req.get("policy").and_then(|p| p.as_str()) == Some(NONE) {
                assert!(read_rec(&dir).unwrap().unwrap().down.is_some(), "NONE before the record says down");
            }
            if m == "ProposeWithdrawalBundle" {
                let t = unbase64(req.get("transaction").unwrap().as_str().unwrap());
                assert!(read_rec(&dir).unwrap().unwrap().handed.contains(&id(&t)), "a hand-over before the record has it");
            }
            b
        }));
    }
    /// a bundle eCash settled, in its newest block
    fn settled(&mut self, h: &str, how: &str) {
        let k = format!("settled {}", h);
        self.c.eca.chain.push(k.clone());
        self.c.eca.info.insert(k, Info { time: 0, commit: None, events: vec![(h.to_string(), how.into())] });
    }
}

// ---------------------------------------------------------------- reading the coinbase
fn m3(slot: u8, h: &str) -> Vec<u8> {
    cat(&[b"\x6a\x25\xd4\x5a\xa9\x43", &[slot], &unhex(h)])
}
fn m4(kind: u8, votes: &[u8]) -> Vec<u8> {
    let d = cat(&[b"\xd7\x7d\x17\x76", &[kind], votes]);
    cat(&[&[0x6a, d.len() as u8], &d])
}

#[test]
fn reads_outputs_with_or_without_witness() {
    let mut e = EnfS::new();
    e.held = vec![(130, "bb".into())];
    e.policy = ALL.into();
    e.props = vec![x()];
    for sw in [true, false] {
        e.segwit = sw;
        let o = output_scripts(&e.coinbase()).unwrap();
        assert_eq!(o.len(), 2, "witness {}: the payout and the M4", sw);
        assert_eq!(o[1], m4(1, &[0]));
    }
    let tx = e.coinbase();
    assert!(output_scripts(&tx[..tx.len() - 1]).is_err(), "cut short");
    assert!(output_scripts(&cat(&[&tx, b"\x00"])).is_err(), "a byte after the end");
    assert!(output_scripts(&cat(&[b"\x01\x00\x00\x00\x00\x02", &tx[6..]])).is_err(), "a zero input count that isn't a witness marker");
    assert!(output_scripts(b"\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff").is_err(), "a count past the end");
}

#[test]
fn finds_its_slots_vote_and_proposal() {
    let (p, q) = ("01".repeat(32), "02".repeat(32));
    let pend = vec![p.clone(), q.clone()];
    let act = [2i64, 130, 131];
    let pay = b"\x76\xa9".to_vec();
    // its byte is the second: slot 2 comes first in GetSidechains' order
    let s1 = seen(&[pay.clone(), m4(1, &[0, 1, 0xff])], 130, &act, &pend).unwrap();
    assert_eq!(s1, Seen { backs: Some(q.clone()), alarm: false, proposes: vec![] });
    let s2 = seen(&[m4(2, &[0xff, 0xff, 0, 0, 1, 0])], 130, &act, &pend).unwrap();
    assert_eq!(s2.backs, Some(p.clone()), "two bytes each, little-endian");
    assert_eq!(seen(&[m4(1, &[0, 0xff, 1])], 130, &act, &pend).unwrap(), Seen::default(), "abstains");
    assert!(seen(&[m4(1, &[0xff, 0xfe, 0xff])], 130, &act, &pend).unwrap().alarm);
    assert!(seen(&[m4(2, &[0xff, 0xff, 0xfe, 0xff, 0xff, 0xff])], 130, &act, &pend).unwrap().alarm);
    // M3s: its slot's only, and a script of any other shape is no message
    let s3 = seen(&[m3(130, &p), m3(2, &q), cat(&[&m3(130, &q), b"\x00"]), cat(&[b"\x6a\x4c\x25", &m3(130, &q)[2..]])], 130, &act, &pend).unwrap();
    assert_eq!(s3.proposes, vec![p.clone(), q.clone()], "the last is the same message pushed with OP_PUSHDATA1");
    // not active: no vote of its own to read
    assert_eq!(seen(&[m4(1, &[0, 0, 0])], 130, &[1, 2, 3], &pend).unwrap(), Seen::default());
    // what doesn't read
    assert!(seen(&[m4(1, &[0, 0])], 130, &act, &pend).is_err(), "too few votes");
    assert!(seen(&[m4(2, &[0, 0, 0, 0, 0])], 130, &act, &pend).is_err(), "an odd number of bytes");
    assert!(seen(&[m4(0, &[])], 130, &act, &pend).is_err(), "repeat-previous: the enforcer never makes it");
    assert!(seen(&[m4(3, &[])], 130, &act, &pend).is_err(), "leading-by-50");
    for k in [0, 3] {
        assert!(seen(&[m4(k, &[0xff, 0, 0xff])], 130, &act, &pend).is_err(), "kind {}, even with a byte for each slot", k);
    }
    assert!(seen(&[m4(1, &[0xff, 2, 0xff])], 130, &act, &pend).is_err(), "an upvote past the end of the pending list");
    assert!(seen(&[m4(1, &[0xff, 0xff, 0xff]), m4(1, &[0xff, 0xff, 0xff])], 130, &act, &pend).is_err(), "two M4s");
}

#[test]
fn the_one_rule() {
    let (w, o) = ("01".repeat(32), "02".repeat(32));
    let sn = |b: Option<&str>, p: &[&str], alarm: bool| Seen { backs: b.map(|x| x.to_string()), alarm, proposes: p.iter().map(|x| x.to_string()).collect() };
    assert_eq!(fault(&sn(Some(&w), &[], false), Some(&w)), None);
    assert_eq!(fault(&sn(None, &[&w], false), Some(&w)), None, "proposing the bundle it judges valid");
    assert_eq!(fault(&sn(None, &[], false), Some(&w)), None, "a missing vote breaks nothing");
    assert_eq!(fault(&sn(None, &[], false), None), None);
    assert_eq!(fault(&sn(Some(&o), &[], false), Some(&w)).unwrap().1, Some(o.clone()));
    assert_eq!(fault(&sn(Some(&w), &[], false), None).unwrap().1, Some(w.clone()), "backing what it no longer judges valid");
    assert_eq!(fault(&sn(None, &[&o], false), Some(&w)).unwrap().1, Some(o.clone()));
    assert_eq!(fault(&sn(None, &[&w], false), None).unwrap().1, Some(w.clone()));
    assert!(fault(&sn(None, &[], true), Some(&w)).is_some(), "an alarm");
}

#[test]
fn its_record() {
    let d = tmpdir();
    assert_eq!(read_rec(&d), Ok(None));
    let r = Rec { down: Some("why".into()), bad: vec![x()], handed: vec!["01".repeat(32), "02".repeat(32)], acked: vec![(130, "03".repeat(32)), (2, "04".repeat(32))] };
    write_rec(&d, &r).unwrap();
    assert_eq!(read_rec(&d), Ok(Some(r)));
    let up = Rec { down: None, ..Rec::default() };
    write_rec(&d, &up).unwrap();
    assert_eq!(read_rec(&d), Ok(Some(up)));
    // a record from before own acks reads, with none
    std::fs::write(format!("{}/known", d), r#"{"down": null, "bad": [], "handed": []}"#).unwrap();
    assert_eq!(read_rec(&d), Ok(Some(Rec::default())));
    for bad in [r#"{"down": null, "bad": []}"#, r#"{"down": 1, "bad": [], "handed": []}"#, r#"{"down": null, "bad": ["XX"], "handed": []}"#, r#"{"down": null, "bad": [], "handed": [], "more": 1}"#, r#"{"down": null, "bad": [], "handed": [], "acked": [[130]]}"#, r#"{"down": null, "bad": [], "handed": [], "acked": [[300, "0303030303030303030303030303030303030303030303030303030303030303"]]}"#, r#"{"down": null, "bad": [], "handed": [], "acked": [[2, "0303030303030303030303030303030303030303030303030303030303030303"], [2, "0404040404040404040404040404040404040404040404040404040404040404"]]}"#, "nonsense"] {
        std::fs::write(format!("{}/known", d), bad).unwrap();
        assert!(read_rec(&d).is_err(), "{}", bad);
    }
}

#[test]
fn its_settings() {
    let d = tmpdir();
    let mut c = world_cfg_for(FMT, &d, 2, 2, 3);
    assert!(!Cfg::from_json(&c).unwrap().known, "ack mode unless it says so");
    set(&mut c, "bundle_mode", s("known"));
    assert!(Cfg::from_json(&c).unwrap_err().0.contains("needs \"template_addr\""));
    set(&mut c, "template_addr", s("127.0.0.1:8122"));
    set(&mut c, "propose", Value::Bool(false));
    let k = Cfg::from_json(&c).unwrap();
    assert!(k.known && k.propose && k.template_addr.as_deref() == Some("127.0.0.1:8122"), "known mode always hands over");
    assert!(crate::config::is_known(&c));
    set(&mut c, "bundle_mode", s("ack"));
    assert!(!Cfg::from_json(&c).unwrap().known);
    set(&mut c, "bundle_mode", s("Known"));
    assert!(Cfg::from_json(&c).is_err());
    set(&mut c, "bundle_mode", Value::Bool(true));
    assert!(Cfg::from_json(&c).is_err());
}

// ---------------------------------------------------------------- up
#[test]
fn backs_what_it_judges_valid() {
    let mut k = K::up();
    k.record_first();
    assert!(!k.vote(Some(A)).unwrap(), "not listed yet");
    assert_eq!((k.e().proposed.len(), k.rec().handed.clone()), (1, vec![id(A)]), "handed over, the record first");
    assert!(!k.vote(Some(A)).unwrap(), "proposed (M3), not listed yet: still up");
    assert!(k.up_now());
    k.e().props = vec![id(A)];
    assert!(k.vote(Some(A)).unwrap(), "listed and backed");
    assert!(k.up_now());
    assert_eq!((k.sets(NONE), k.pa()), (0, (KNOWN.to_string(), vec![])));
    assert_eq!(alarms(&k.c, ""), 0);
    // two-byte votes, no witness, and other slots after its own
    k.e().two_bytes = true;
    k.e().segwit = false;
    k.e().held.push((131, "cc".into()));
    assert!(k.vote(Some(A)).unwrap());
}

#[test]
fn a_strangers_bundle_ahead_of_its_own_sends_it_down() {
    let mut k = K::up();
    k.handed(A);
    k.e().stored = vec![x()];
    k.e().props = vec![x(), id(A)];
    k.record_first();
    assert!(k.vote(Some(A)).unwrap(), "down, then ack mode backs its own by ID");
    assert!(!k.up_now());
    let r = k.rec();
    assert!(r.down.as_ref().unwrap().contains("would back bundle"), "{:?}", r.down);
    assert_eq!(r.bad, vec![x()]);
    assert_eq!(k.pa(), (NONE.to_string(), vec![id(A)]));
    assert_eq!(alarms(&k.c, "for every sidechain"), 1);
}

#[test]
fn a_strangers_bundle_not_yet_listed_sends_it_down() {
    let mut k = K::up();
    k.e().stored = vec![x()];
    k.record_first();
    assert!(!k.vote(Some(A)).unwrap());
    assert!(!k.up_now());
    assert!(k.rec().down.unwrap().contains("would propose bundle"));
    assert_eq!(k.rec().bad, vec![x()]);
    assert_eq!(k.e().proposed.len(), 1, "ack mode still hands its own over, the record first");
    assert_eq!(k.rec().handed, vec![id(A)]);
}

/// a theft found after the hand-over: the bundle it handed over is no longer the one it judges valid
#[test]
fn a_bundle_it_no_longer_judges_valid_sends_it_down() {
    for want in [None, Some(B)] {
        let mut k = K::up();
        k.handed(A);
        k.e().props = vec![id(A)];
        k.record_first();
        k.vote(want).unwrap();
        assert!(!k.up_now(), "{:?}", want);
        assert_eq!(k.rec().bad, vec![id(A)]);
        assert_eq!(k.e().policy, NONE);
        assert!(k.e().acks.is_empty(), "ack mode backs nothing it doesn't judge valid");
    }
}

#[test]
fn doubt_sends_it_down() {
    let mut k = K::up();
    k.c.in_doubt = Some("the sidechain switched to another branch".into());
    k.record_first();
    k.vote(None).unwrap();
    assert!(!k.up_now());
    assert!(k.rec().down.unwrap().contains("in doubt: the sidechain switched"));
    assert_eq!(k.e().policy, NONE);
    assert_eq!(k.calls("getblocktemplate"), 0, "no need to look");
}

#[test]
fn a_policy_it_didnt_set() {
    for (p, sets) in [(ALL, 1), ("WITHDRAWAL_BUNDLE_POLICY_ALARM", 1), (NONE, 0)] {
        let mut k = K::up();
        k.e().policy = p.into();
        k.record_first();
        k.vote(Some(A)).unwrap();
        assert!(!k.up_now(), "{}", p);
        assert_eq!((k.sets(NONE), k.e().policy.clone()), (sets, NONE.to_string()), "{}: a NONE someone else set is left as it is", p);
        assert!(k.rec().down.is_some());
    }
}

#[test]
fn a_strangers_ack_is_removed_and_takes_known_mode_down() {
    // a stranger re-adding an ack every round must not keep KNOWN up unchecked
    let mut k = K::up();
    k.e().acks = vec![x()];
    k.e().props = vec![x()];
    k.vote(Some(A)).unwrap();
    assert!(k.e().acks.is_empty());
    assert_eq!(alarms(&k.c, "someone added a vote"), 1);
    assert!(!k.up_now(), "a stranger's ack is a doubt: down");
    assert_eq!(k.e().policy, NONE);
}

#[test]
fn ecash_moving_while_it_reads_means_again() {
    for how in ["tip", "template"] {
        let mut k = K::up();
        k.e().stored = vec![x()]; // would send it down, if it looked
        let how2 = how.to_string();
        k.e().hook = Some(Box::new(move |m, _, b, e| {
            let mut b = b?;
            if m == "getblocktemplate" {
                if how2 == "tip" {
                    e.tip = "cd".repeat(32);
                } else {
                    set(&mut b, "previousblockhash", s(&"ef".repeat(32)));
                }
            }
            Ok(b)
        }));
        assert!(!k.vote(Some(A)).unwrap());
        assert!(k.up_now() && k.c.known_recheck(), "{}", how);
        assert!(k.e().proposed.is_empty(), "{}: nothing handed over unchecked", how);
    }
}

#[test]
fn a_template_that_doesnt_read_sends_it_down() {
    for bad in ["zz", "0100", ""] {
        let mut k = K::up();
        let b2 = bad.to_string();
        k.e().hook = Some(Box::new(move |m, _, b, _| {
            let mut b = b?;
            if m == "getblocktemplate" {
                if b2.is_empty() {
                    del(&mut b, "coinbasetxn");
                } else {
                    set(&mut b, "coinbasetxn", obj(vec![("data", s(&b2))]));
                }
            }
            Ok(b)
        }));
        k.vote(Some(A)).unwrap();
        assert!(!k.up_now(), "{:?}", bad);
        assert!(k.rec().down.unwrap().contains("template doesn't read"));
    }
}

#[test]
fn a_template_server_that_doesnt_answer_takes_it_down() {
    // while up, a template server that doesn't answer is no check: down at once (NONE), as the restore path treats it, not a failed
    // cycle that leaves KNOWN on until the watchdog
    let mut k = K::up();
    k.e().hook = Some(Box::new(|m, _, b, _| if m == "getblocktemplate" { Err(CallFailed("refused".into())) } else { b }));
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    assert_eq!(k.sets(NONE), 1);
    assert!(k.rec().down.unwrap().contains("can't look at the enforcer's template"));
}

#[test]
fn down_a_template_server_that_doesnt_answer_costs_only_the_restore() {
    let mut k = K::new();
    k.e().policy = NONE.into();
    k.handed(A);
    k.e().props = vec![id(A)];
    k.e().hook = Some(Box::new(|m, _, b, _| if m == "getblocktemplate" { Err(CallFailed("refused".into())) } else { b }));
    assert!(k.vote(Some(A)).unwrap(), "ack mode backs its bundle, and the cycle goes on");
    assert!(!k.up_now());
    assert_eq!(k.pa(), (NONE.to_string(), vec![id(A)]));
    assert_eq!(alarms(&k.c, "can't look at the enforcer's template"), 1);
}

#[test]
fn the_watchdogs_none_is_named() {
    let mut k = K::up();
    assert_eq!(down_at(&k.c.dir, "no sign of the checker: the watchdog set NONE"), None);
    k.e().policy = NONE.into();
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    assert!(k.rec().down.unwrap().contains("while this checker was up (no sign of the checker"));
    assert_eq!(k.sets(NONE), 0);
}

#[test]
fn hands_over_now_and_then_the_record_first() {
    let mut k = K::up();
    k.record_first();
    let mut n = vec![];
    for i in 0..7 {
        k.vote(Some(A)).unwrap();
        n.push(k.e().proposed.len());
        let m = format!("x{}", i);
        k.c.eca.chain.push(m.clone());
        k.c.eca.info.insert(m, Info { time: 0, commit: None, events: vec![] });
    }
    assert_eq!(n, vec![1, 1, 1, 2, 2, 2, 3]);
    assert_eq!(k.rec().handed, vec![id(A)], "once in the record");
    // never once eCash has had it
    for ev in ["submitted", "failed", "succeeded"] {
        let mut k = K::up();
        k.settled(&id(A), ev);
        k.vote(Some(A)).unwrap();
        assert!(k.e().proposed.is_empty(), "{}", ev);
    }
}

#[test]
fn a_hand_over_that_fails_ends_nothing() {
    for stored in [true, false] {
        let mut k = K::up();
        k.e().hook = Some(Box::new(move |m, _, b, e| {
            if m == "ProposeWithdrawalBundle" {
                if !stored {
                    e.proposed.clear();
                }
                return Err(CallFailed("deadline exceeded".into()));
            }
            b
        }));
        assert!(!k.vote(Some(A)).unwrap(), "stored {}: no error, the cycle goes on", stored);
        assert_eq!(alarms(&k.c, "failed: deadline exceeded. It tries again in 3 blocks"), 1);
        assert_eq!(k.rec().handed, vec![id(A)], "in the record all the same");
        k.e().hook = None;
        k.vote(Some(A)).unwrap();
        assert!(k.up_now(), "stored {}: its own bundle, proposed or not, isn't a stranger's", stored);
        assert_eq!(k.e().proposed.len(), stored as usize, "and not again before 3 blocks");
    }
}

#[test]
fn no_record_no_hand_over() {
    for up in [true, false] {
        let mut k = if up { K::up() } else { K::new() };
        k.e().policy = if up { KNOWN.into() } else { NONE.into() };
        // a folder where the record goes: every write of it fails (its temporary files have names of their own)
        let f = format!("{}/known", k.c.dir);
        let _ = std::fs::remove_file(&f);
        std::fs::create_dir_all(&f).unwrap();
        k.vote(Some(A)).unwrap();
        assert!(k.e().proposed.is_empty(), "up {}", up);
        assert!(alarms(&k.c, "record can't be written") >= 1);
    }
}

#[test]
fn settled_bundles_leave_its_lists() {
    let mut k = K::up();
    k.handed(A);
    k.c.known.as_mut().unwrap().rec.bad = vec![x()];
    k.settled(&id(A), "succeeded");
    k.settled(&x(), "failed");
    k.e().settled = vec![id(A), x()];
    write_rec(&k.c.dir, &k.c.known.as_ref().unwrap().rec).unwrap();
    k.vote(None).unwrap();
    assert_eq!((k.rec().handed.len(), k.rec().bad.len()), (0, 0), "on disk");
    let r = &k.c.known.as_ref().unwrap().rec;
    assert_eq!((r.handed.len(), r.bad.len()), (0, 0), "and in memory");
}

#[test]
fn says_where_it_stands() {
    let mut k = K::up();
    k.handed(A);
    k.e().props = vec![id(A)];
    k.vote(Some(A)).unwrap();
    let st = k.c.known_status();
    assert_eq!(st.get("state").unwrap().as_str(), Some("up"));
    assert_eq!(st.get("backs").unwrap().as_str(), Some(&disp(&sha2(A))[..16]));
    k.e().stored = vec![x()];
    k.vote(Some(B)).unwrap();
    let st = k.c.known_status();
    assert_eq!(st.get("state").unwrap().as_str(), Some("down"));
    assert!(st.get("why").unwrap().as_str().unwrap().contains("would"));
    // every bundle the template backs or proposes that it doesn't judge valid: its own A (it wants B now) and the stranger's
    assert_eq!(st.get("bad").unwrap().as_arr().unwrap().len(), 2);
    let mut w = World::new();
    w.cfg.known = false;
    assert_eq!(w.checker().known_status(), Value::Null);
}

// ---------------------------------------------------------------- down, and coming back
#[test]
fn comes_back_once_clean() {
    let mut k = K::new();
    k.e().policy = NONE.into(); // as its start left it
    k.handed(A);
    k.e().props = vec![id(A)];
    k.record_first();
    assert!(k.vote(Some(A)).unwrap());
    assert!(k.up_now());
    assert_eq!(k.pa(), (KNOWN.to_string(), vec![]), "KNOWN, and no ack of its own left to hide what KNOWN backs");
    assert_eq!(k.rec().down, None);
    assert_eq!(alarms(&k.c, ""), 0);
}

#[test]
fn stays_down_while_a_bad_bundle_is_pending_or_proposed() {
    for pending in [true, false] {
        let mut k = K::new();
        k.e().policy = NONE.into();
        k.c.known.as_mut().unwrap().rec.bad = vec![x()];
        k.e().stored = vec![x()];
        k.e().props = if pending { vec![x()] } else { vec![] };
        k.vote(Some(A)).unwrap();
        assert!(!k.up_now(), "pending {}", pending);
        assert_eq!(k.sets(KNOWN), 0);
        // it fails on eCash: KNOWN comes back
        k.settled(&x(), "failed");
        k.e().settled = vec![x()];
        k.e().props = vec![];
        k.vote(Some(A)).unwrap();
        assert!(k.up_now(), "pending {}", pending);
    }
}

#[test]
fn a_restore_that_finds_a_stranger_goes_down_again() {
    let mut k = K::new();
    k.e().policy = NONE.into();
    k.e().stored = vec![x()];
    k.e().props = vec![x()];
    k.record_first();
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    assert_eq!((k.sets(KNOWN), k.e().policy.clone()), (1, NONE.to_string()), "KNOWN for one look, then NONE");
    assert_eq!(k.rec().bad, vec![x()]);
    k.vote(Some(A)).unwrap();
    assert_eq!(k.sets(KNOWN), 1, "not again while the stranger's bundle is pending");
}

#[test]
fn once_down_it_stays_down_until_clean_blocks_or_a_restart() {
    let mut k = K::up();
    k.e().stored = vec![x()];
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    k.e().stored.clear();
    for _ in 0..3 {
        k.vote(Some(A)).unwrap();
    }
    assert!(!k.up_now());
    assert_eq!(k.sets(KNOWN), 0);
    // someone puts KNOWN back by hand: ack mode puts NONE back, loudly
    k.e().policy = KNOWN.into();
    k.vote(Some(A)).unwrap();
    assert_eq!(k.e().policy, NONE);
    assert_eq!(alarms(&k.c, "someone changed the enforcer's voting policy"), 1);
    k.restart();
    assert!(!k.up_now(), "a start begins down");
    k.vote(Some(A)).unwrap();
    assert!(k.up_now(), "and comes back once clean");
}

#[test]
fn a_restore_it_cant_check_goes_back_to_none() {
    let mut k = K::new();
    k.e().policy = NONE.into();
    k.e().hook = Some(Box::new(|m, _, b, e| {
        if m == "GetWithdrawalBundleProposals" && e.policy == KNOWN {
            e.tip = "cd".repeat(32); // eCash moves while it looks after setting KNOWN
        }
        b
    }));
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    assert_eq!((k.sets(KNOWN), k.e().policy.clone()), (1, NONE.to_string()), "not left at KNOWN unchecked");
    assert!(k.c.known_recheck());
    assert!(k.rec().down.is_some());
    assert_eq!(alarms(&k.c, "someone changed the enforcer's voting policy"), 0, "its own KNOWN, set back by itself, is nobody else's change");
    k.e().hook = None;
    k.vote(Some(A)).unwrap();
    assert!(k.up_now(), "and again at the next poll");
}

#[test]
fn no_restore_in_doubt() {
    let mut k = K::new();
    k.e().policy = NONE.into();
    k.c.in_doubt = Some("paused".into());
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    assert_eq!(k.sets(KNOWN), 0);
}

// ---------------------------------------------------------------- the start and the ends
#[test]
fn at_start_it_finds_strangers() {
    // its own handed bundle is not a stranger's; another is, backed or proposed
    let w = World::new();
    let e = Enf(w.e.clone());
    w.e.borrow_mut().held = vec![(130, "bb".into())];
    w.e.borrow_mut().policy = KNOWN.into();
    write_rec(&w.dir, &Rec { down: None, bad: vec![], handed: vec![id(A)], ..Rec::default() }).unwrap();
    w.e.borrow_mut().proposed.push(parse(&format!(r#"{{"sidechainId": 130, "transaction": "{}"}}"#, crate::checker::base64(A))));
    w.e.borrow_mut().props = vec![id(A)];
    let said = at_start(&e, &e, &w.dir, 130).unwrap();
    assert!(said.is_empty(), "{:?}", said);
    let r = read_rec(&w.dir).unwrap().unwrap();
    assert!(r.down.unwrap().starts_with("starting") && r.bad.is_empty());
    w.e.borrow_mut().stored = vec![x(), "6b".repeat(32)];
    w.e.borrow_mut().props = vec![x(), id(A)];
    let said = at_start(&e, &e, &w.dir, 130).unwrap();
    assert_eq!(said.len(), 2, "{:?}", said);
    assert!(said[0].contains("didn't hand over, and its next block would back it"), "{}", said[0]);
    assert!(said[1].contains("would propose it"), "{}", said[1]);
    assert_eq!(read_rec(&w.dir).unwrap().unwrap().bad, vec![x(), "6b".repeat(32)]);
    // under NONE what it stores doesn't show: no look
    let n = w.e.borrow().calls.iter().filter(|(m, _)| m == "getblocktemplate").count();
    w.e.borrow_mut().policy = NONE.into();
    at_start(&e, &e, &w.dir, 130).unwrap();
    assert_eq!(w.e.borrow().calls.iter().filter(|(m, _)| m == "getblocktemplate").count(), n);
    // a record that doesn't read: said, and a new one
    std::fs::write(format!("{}/known", w.dir), "nonsense").unwrap();
    let said = at_start(&e, &e, &w.dir, 130).unwrap();
    assert!(said[0].contains("can't be read"));
    assert!(read_rec(&w.dir).unwrap().unwrap().down.is_some());
    // a template it can't read doesn't hold the start up (KNOWN would stay meanwhile): it starts down, and says so
    w.e.borrow_mut().policy = KNOWN.into();
    write_rec(&w.dir, &Rec::default()).unwrap();
    w.e.borrow_mut().hook = Some(Box::new(|m, _, b, _| if m == "getblocktemplate" { Err(CallFailed("refused".into())) } else { b }));
    let said = at_start(&e, &e, &w.dir, 130).unwrap();
    assert!(said.len() == 1 && said[0].contains("can't check the enforcer's template at start (refused): starting at NONE"), "{:?}", said);
    assert!(read_rec(&w.dir).unwrap().unwrap().down.unwrap().starts_with("starting"));
    // the enforcer itself not answering: NONE can't be set either, so the caller waits
    w.e.borrow_mut().hook = Some(Box::new(|m, _, b, _| if m == "GetBlockProducerState" { Err(CallFailed("refused".into())) } else { b }));
    assert!(at_start(&e, &e, &w.dir, 130).is_err());
}

#[test]
fn a_restarted_checker_reads_what_the_start_found() {
    let mut k = K::new();
    k.e().stored = vec![x()];
    k.e().props = vec![x()];
    at_start(&Enf(k.w.e.clone()), &Enf(k.w.e.clone()), &k.c.dir, 130).unwrap();
    k.e().policy = NONE.into(); // the start's clearing
    k.restart();
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    assert_eq!(k.sets(KNOWN), 0, "refused: no KNOWN while the stranger's bundle is pending");
}

#[test]
fn an_end_says_down_first() {
    let d = tmpdir();
    assert_eq!(down_at(&d, "stopped"), None);
    assert_eq!(read_rec(&d).unwrap().unwrap().down.as_deref(), Some("stopped"));
    assert_eq!(down_at(&d, "the watchdog"), None);
    assert_eq!(read_rec(&d).unwrap().unwrap().down.as_deref(), Some("stopped"), "an earlier down is kept");
    write_rec(&d, &Rec { down: None, bad: vec![x()], handed: vec![id(A)], ..Rec::default() }).unwrap();
    down_at(&d, "the watchdog");
    assert_eq!(read_rec(&d).unwrap().unwrap(), Rec { down: Some("the watchdog".into()), bad: vec![x()], handed: vec![id(A)], ..Rec::default() }, "its lists kept");
    std::fs::write(format!("{}/known", d), "nonsense").unwrap();
    assert!(down_at(&d, "x").unwrap().contains("can't be read"));
    assert!(crate::known::note(&d).contains("stays at NONE"));
}

// ---------------------------------------------------------------- deciding says when it is in doubt
#[test]
fn deciding_says_when_it_is_in_doubt() {
    let w = World::new();
    let mut c = w.checker();
    let tip = w.block(w.g);
    look(&mut c, &w);
    assert_eq!(c.in_doubt, None);
    c.halt = Some("halted".into());
    c.decide();
    assert_eq!(c.in_doubt.as_deref(), Some("halted"));
    c.halt = None;
    c.decide();
    assert_eq!(c.in_doubt, None, "each decision starts clear");
    let _ = tip;
    // the sidechain switches to another branch
    let w = World::new();
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, 5);
    let b = w.block(w.parent(t));
    w.block(b);
    look(&mut c, &w);
    assert_eq!(c.in_doubt.as_deref(), Some("the sidechain switched to another branch"));
    look(&mut c, &w);
    assert_eq!(c.in_doubt.as_deref(), Some("the sidechain switched to another branch"), "kept until a cycle that saw it ends");
    c.switched = None; // as a cycle's end does
    look(&mut c, &w);
    assert_eq!(c.in_doubt, None, "then clear");
    // a hidden branch could catch up with the one its bundle is on (as units_b's lead: three matched, min_lead 2)
    let w = World::new();
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, 5);
    let t = w.make(t, "b");
    let t = run(&w, &mut c, t, 2);
    assert!(look(&mut c, &w).0.is_some());
    w.hidden(t);
    assert!(look(&mut c, &w).0.is_some() && c.in_doubt.is_none(), "one hidden commitment: still two clear");
    w.hidden(t);
    assert!(look(&mut c, &w).0.is_none());
    assert!(c.in_doubt.as_deref().unwrap_or("").starts_with("paused: a hidden branch"), "{:?}", c.in_doubt);
}

// ---------------------------------------------------------------- where the template comes from, saying why while down, Thunder's kind
#[test]
fn a_restore_waits_until_the_template_shows_what_it_set() {
    // a template server that isn't this enforcer's: here one at ALL, which votes for the first pending bundle whatever this checker set
    for listed in [false, true] {
        let mut k = K::new();
        k.e().policy = NONE.into();
        k.e().props = if listed { vec![x(), id(A)] } else { vec![x()] };
        k.e().hook = Some(Box::new(|m, _, b, e| {
            if m != "getblocktemplate" {
                return b;
            }
            let (p, a) = (e.policy.clone(), e.acks.clone());
            e.policy = ALL.into();
            e.acks.clear();
            let cb = e.coinbase();
            e.policy = p;
            e.acks = a;
            let mut b = b?;
            set(&mut b, "coinbasetxn", obj(vec![("data", s(&hex(&cb)))]));
            Ok(b)
        }));
        assert_eq!(k.vote(Some(A)).unwrap(), listed, "ack mode meanwhile");
        assert!(!k.up_now(), "listed {}", listed);
        assert_eq!(k.sets(KNOWN), 0, "KNOWN not even tried");
        assert_eq!(alarms(&k.c, "template_addr must be this enforcer's template server"), 1);
        let st = k.c.known_status();
        assert!(st.get("until").unwrap().as_str().unwrap().contains(if listed { "where this checker set its ack for" } else { "where this checker set no vote" }), "{:?}", st);
        k.vote(Some(A)).unwrap();
        assert_eq!(alarms(&k.c, "template_addr must be"), 1, "said once");
        k.e().hook = None;
        assert_eq!(k.vote(Some(A)).unwrap(), false, "its own ack goes before KNOWN, and KNOWN backs nothing it didn't store");
        assert!(k.up_now(), "back once the template shows what it set");
        assert_eq!(k.c.known_status().get("until"), Some(&Value::Null));
    }
}

#[test]
fn down_it_says_why_each_cycle() {
    let lines = |k: &K| -> Vec<String> { k.c.heard.as_ref().unwrap().iter().filter(|(_, t)| t.starts_with("known mode: down (")).map(|(_, t)| t.clone()).collect() };
    let mut k = K::up();
    k.e().stored = vec![x()];
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    assert_eq!(lines(&k).len(), 0, "the cycle it goes down, its ALARM says why");
    for i in 1..=3 {
        k.vote(Some(A)).unwrap();
        assert_eq!(lines(&k).len(), i, "one line a cycle");
    }
    let l = lines(&k).pop().unwrap();
    assert!(l.contains("would propose bundle") && l.contains("tries to put KNOWN back after 6 clean eCash blocks"), "{}", l);
    let st = k.c.known_status();
    assert!(st.get("why").unwrap().as_str().unwrap().contains("would propose bundle"));
    assert!(st.get("until").unwrap().as_str().unwrap().contains("tries to put KNOWN back after 6 clean eCash blocks"));
    // restarted: what keeps it down now, each cycle, until it is clean
    k.restart();
    k.vote(Some(A)).unwrap();
    let l = lines(&k).pop().unwrap();
    assert!(l.contains("bundles it didn't judge valid are pending or proposed"), "{}", l);
    assert!(k.c.known_status().get("until").unwrap().as_str().unwrap().contains("didn't judge valid"));
    k.e().stored.clear();
    k.settled(&x(), "failed");
    k.vote(Some(A)).unwrap();
    assert!(k.up_now());
    assert_eq!(lines(&k).len(), 1, "no line once up");
    assert_eq!(k.c.known_status().get("until"), Some(&Value::Null));
}

/// a chain it may not hand bundles over for, set by hand on a FreeBank chain: Thunder's kind (no bundle field; units_thunder.rs has a
/// real Thunder data file), an unknown kind whose header does name a bundle (the allow-list refuses what it doesn't know), and
/// FreeBank's kind with no bundle field (both conditions are needed)
fn refused() -> Vec<(Kind, bool, &'static str)> {
    vec![(Kind::Thunder, false, "kind is Thunder"), (Kind::Other("unknown"), true, "kind is Other(\"unknown\")"), (Kind::FreeBank, false, "headers don't name its bundle")]
}
fn heard(c: &Checker, x: &str) -> usize {
    c.heard.as_ref().unwrap().iter().filter(|(_, t)| t.contains(x)).count()
}
fn new_ecash_block(c: &mut Checker) {
    let m = format!("x{}", c.eca.chain.len());
    c.eca.chain.push(m.clone());
    c.eca.info.insert(m, Info { time: 0, commit: None, events: vec![] });
}

#[test]
fn known_mode_hands_over_only_for_freebanks_kind() {
    assert!(K::up().c.f.kind == Kind::FreeBank && K::up().c.f.header_names_bundle, "every data file so far");
    for (kind, field, why) in refused() {
        let mut k = K::up();
        k.c.f.kind = kind;
        k.c.f.header_names_bundle = field;
        for _ in 0..4 {
            assert!(!k.vote(Some(A)).unwrap());
            new_ecash_block(&mut k.c);
        }
        assert!(k.e().proposed.is_empty() && k.rec().handed.is_empty() && k.calls("ProposeWithdrawalBundle") == 0, "{}", why);
        assert!(k.up_now(), "{}: the check still runs", why);
        assert_eq!(heard(&k.c, why), 1, "{}: said once", why);
        assert_eq!(alarms(&k.c, ""), 0, "{}: a refusal on purpose, no ALARM (not \"its record can't be written\")", why);
        // down, ack mode doesn't hand it over either; once someone else has it pending, it is backed by explicit ack
        k.c.known.as_mut().unwrap().may_restore = false;
        k.e().policy = NONE.into();
        k.vote(Some(A)).unwrap();
        assert_eq!(k.calls("ProposeWithdrawalBundle"), 0, "{}", why);
        k.e().props = vec![id(A)];
        assert!(k.vote(Some(A)).unwrap(), "{}", why);
        assert_eq!(k.pa(), (NONE.to_string(), vec![id(A)]), "{}", why);
    }
    // FreeBank's kind, with its bundle field: handed over (backs_what_it_judges_valid has the rest)
    let mut k = K::up();
    k.vote(Some(A)).unwrap();
    assert_eq!(k.calls("ProposeWithdrawalBundle"), 1);
    assert_eq!(heard(&k.c, "hands the enforcer no bundle"), 0);
}

#[test]
fn the_stranger_guard_still_runs_on_a_refused_chain() {
    for (kind, field, why) in refused() {
        let mut k = K::up();
        k.c.f.kind = kind;
        k.c.f.header_names_bundle = field;
        k.record_first();
        k.e().stored = vec![x()];
        k.e().props = vec![x()];
        k.vote(Some(A)).unwrap();
        assert!(!k.up_now(), "{}: KNOWN would back a stranger's bundle: down", why);
        assert_eq!((k.e().policy.clone(), k.rec().bad.clone()), (NONE.to_string(), vec![x()]), "{}", why);
        assert!(k.rec().down.unwrap().contains("would back bundle"), "{}", why);
        // and a restart keeps it down while the stranger is pending
        k.restart();
        k.c.f.kind = kind;
        k.c.f.header_names_bundle = field;
        k.vote(Some(A)).unwrap();
        assert!(!k.up_now() && k.sets(KNOWN) == 0, "{}", why);
    }
}

/// ack mode with propose set, for a chain it may not hand bundles over for: a stop at start (checker.rs, propose_stop), not a quiet
/// partial run. Known mode runs on (known_mode_hands_over_only_for_freebanks_kind); ack mode without propose too
#[test]
fn ack_mode_propose_stops_for_any_kind_but_freebanks() {
    let w = World::new();
    assert!(!w.cfg.known && w.cfg.propose);
    let fmt = Format::new(&crate::json::parse(FMT).unwrap()).unwrap();
    for (kind, field, why) in refused() {
        let mut f = fmt.clone();
        f.kind = kind;
        f.header_names_bundle = field;
        let m = crate::checker::propose_stop(&w.cfg, &f).unwrap_or_else(|| panic!("{}: no stop", why));
        assert!(m.contains(why) && m.contains("\"propose\" must be false") && m.contains("own nodes propose its bundles"), "{}", m);
        let mut quiet = w.cfg.clone();
        quiet.propose = false;
        assert_eq!(crate::checker::propose_stop(&quiet, &f), None, "{}: without propose it runs", why);
        let mut known = w.cfg.clone();
        known.known = true;
        assert_eq!(crate::checker::propose_stop(&known, &f), None, "{}: known mode runs, handing nothing over", why);
    }
    assert_eq!(crate::checker::propose_stop(&w.cfg, &fmt), None);
    // FreeBank's kind, with its bundle field: proposed, again after propose_every
    let mut c = w.checker();
    for _ in 0..4 {
        assert!(!c.vote(Some(sha2(A)), Some(A)).unwrap());
        new_ecash_block(&mut c);
    }
    assert_eq!(w.e.borrow().proposed.len(), 2);
    assert_eq!(heard(&c, "hands the enforcer no bundle"), 0);
}

// ---------------------------------------------------------------- the record, kept right
#[test]
fn a_bundle_that_failed_then_came_back_stays_bad() {
    let mut k = K::up();
    k.c.known.as_mut().unwrap().rec.bad = vec![x()];
    k.settled(&x(), "failed");
    k.settled(&x(), "submitted"); // stored and listed again: its last word isn't settled
    write_rec(&k.c.dir, &k.c.known.as_ref().unwrap().rec).unwrap();
    k.vote(None).unwrap();
    assert_eq!(k.rec().bad, vec![x()], "on disk");
    assert_eq!(k.c.known.as_ref().unwrap().rec.bad, vec![x()], "and in memory");
}

#[test]
fn going_up_checks_again_at_the_next_poll() {
    let mut k = K::new();
    k.e().policy = NONE.into();
    k.handed(A);
    k.e().props = vec![id(A)];
    assert!(k.vote(Some(A)).unwrap());
    assert!(k.up_now());
    let kn = k.c.known.as_ref().unwrap();
    assert!(kn.recheck, "the template read right after setting KNOWN may predate it: read again");
    assert_eq!(kn.unchecked, 0);
}

#[test]
fn a_refused_hand_over_isnt_remembered() {
    let mut k = K::up();
    k.e().policy = KNOWN.into();
    let f = format!("{}/known", k.c.dir);
    let _ = std::fs::remove_file(&f);
    std::fs::create_dir_all(&f).unwrap();
    k.vote(Some(A)).unwrap();
    assert!(k.e().proposed.is_empty());
    assert!(!k.c.known.as_ref().unwrap().rec.handed.contains(&id(A)), "not in memory either, so the next try writes it first");
    std::fs::remove_dir(&f).unwrap();
    for _ in 0..8 {
        k.w.ecash(); // it tries again after propose_every eCash blocks
        k.c.sync().unwrap();
        let _ = k.vote(Some(A));
        if !k.e().proposed.is_empty() {
            break;
        }
    }
    assert_eq!(k.e().proposed.len(), 1, "handed over once the record can be written");
    assert!(k.rec().handed.contains(&id(A)), "and the record says so");
}

#[test]
fn nothing_written_once_a_stop_begins() {
    if !alone(module_path!(), "nothing_written_once_a_stop_begins") {
        return;
    }
    let mut k = K::up();
    let before = k.rec().handed;
    k.c.known.as_mut().unwrap().rec.handed.push(x());
    crate::checker::STOPPING.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(!k.c.known_keep(), "the stop's own record is the last word");
    assert_eq!(k.rec().handed, before);
}

/// How long known mode's prune takes on a mainnet-length eCash chain, with the most bundles it remembers. Run by hand:
/// cargo test --release -- --ignored --nocapture prune_on_a_mainnet_length_chain
#[test]
#[ignore]
fn prune_on_a_mainnet_length_chain() {
    let mut k = K::up();
    let n = 1_000_000usize;
    let chain: Vec<String> = (0..n).map(|i| format!("{:064x}", i)).collect();
    let mut info = std::collections::HashMap::new();
    for (i, m) in chain.iter().enumerate() {
        // an event in one block in a hundred, for a bundle it doesn't remember
        let events = if i % 100 == 0 { vec![(format!("{:064x}", i + 7), "submitted".to_string())] } else { vec![] };
        info.insert(m.clone(), Info { time: 0, commit: None, events });
    }
    k.c.eca.chain = chain;
    k.c.eca.info = info;
    let kn = k.c.known.as_mut().unwrap();
    kn.rec.handed = (0..crate::known::HANDED_MAX).map(|i| format!("{:064x}", u64::MAX - i as u64)).collect();
    kn.rec.bad = vec![x()];
    let t = std::time::Instant::now();
    k.c.known_prune();
    let one_pass = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    let _ = k.c.eca.history(&unhex(&x()));
    let per_id = t.elapsed().as_secs_f64();
    eprintln!("prune, one pass: {:.3} s; the old way (one pass a bundle, {} bundles): about {:.1} s", one_pass, crate::known::HANDED_MAX + 1, per_id * (crate::known::HANDED_MAX + 1) as f64);
    assert_eq!(k.c.known.as_ref().unwrap().rec.handed.len(), crate::known::HANDED_MAX, "none settled, none dropped");
}

// ---------------------------------------------------------------- coming back by itself after a down while running
/// n new eCash blocks, with a vote after each
fn blocks(k: &mut K, n: i64) {
    for _ in 0..n {
        new_ecash_block(&mut k.c);
        k.vote(Some(A)).unwrap();
    }
}
fn until(k: &K) -> String {
    k.c.known_status().get("until").and_then(|u| u.as_str()).unwrap_or("").to_string()
}
fn restores(k: &K) -> usize {
    k.c.known.as_ref().unwrap().restores.len()
}

#[test]
fn a_fault_while_up_comes_back_by_itself_after_clean_blocks() {
    let mut k = K::up();
    k.e().stored = vec![x()];
    k.record_first();
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    assert_eq!(alarms(&k.c, "puts KNOWN back by itself after 6 clean eCash blocks, once clean (at most 3 times in 144 blocks)"), 1);
    k.e().stored.clear();
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now(), "not at once");
    let h = k.c.eca.height();
    assert!(until(&k).contains(&format!("tries to put KNOWN back after 6 clean eCash blocks, at eCash {}", h + RECOVER_BLOCKS)), "{}", until(&k));
    blocks(&mut k, RECOVER_BLOCKS - 1);
    assert!(!k.up_now());
    assert_eq!(k.sets(KNOWN), 0);
    blocks(&mut k, 1);
    assert!(k.up_now(), "{}", until(&k));
    assert_eq!((k.sets(KNOWN), restores(&k)), (1, 1));
    assert_eq!(k.rec().down, None);
    assert_eq!(k.c.known_status().get("until"), Some(&Value::Null));
}

#[test]
fn doubt_while_waiting_starts_the_count_again() {
    let mut k = K::up();
    k.c.in_doubt = Some("the sidechain switched to another branch".into());
    k.vote(None).unwrap();
    assert!(!k.up_now());
    k.c.in_doubt = None;
    k.vote(Some(A)).unwrap();
    blocks(&mut k, RECOVER_BLOCKS - 2);
    k.c.in_doubt = Some("paused".into());
    new_ecash_block(&mut k.c);
    k.vote(None).unwrap();
    assert!(until(&k).contains("a chain is in doubt, so the count starts again"), "{}", until(&k));
    k.c.in_doubt = None;
    k.vote(Some(A)).unwrap();
    blocks(&mut k, RECOVER_BLOCKS - 1);
    assert!(!k.up_now(), "counted again from the end of the doubt");
    assert_eq!(k.sets(KNOWN), 0);
    blocks(&mut k, 1);
    assert!(k.up_now());
}

#[test]
fn the_watchdogs_none_comes_back_by_itself() {
    let mut k = K::up();
    down_at(&k.c.dir, "no sign of the checker: the watchdog set NONE");
    k.e().policy = NONE.into();
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    assert_eq!(alarms(&k.c, "puts KNOWN back by itself"), 1);
    k.vote(Some(A)).unwrap();
    blocks(&mut k, RECOVER_BLOCKS);
    assert!(k.up_now());
}

#[test]
fn someone_elses_policy_or_ack_keeps_it_down_until_a_restart() {
    for how in [ALL, NONE, "ack"] {
        let mut k = K::up();
        if how == "ack" {
            k.e().acks = vec![x()];
            k.e().props = vec![x()];
        } else {
            k.e().policy = how.into();
        }
        k.vote(Some(A)).unwrap();
        assert!(!k.up_now(), "{}", how);
        assert_eq!(alarms(&k.c, "puts KNOWN back only after a restart, once clean: someone else changed the enforcer's votes"), 1, "{}", how);
        k.e().props = vec![];
        blocks(&mut k, 3 * RECOVER_BLOCKS);
        assert!(!k.up_now(), "{}", how);
        assert_eq!(k.sets(KNOWN), 0, "{}", how);
        assert!(until(&k).contains("only at a restart"), "{}: {}", how, until(&k));
        k.restart();
        k.vote(Some(A)).unwrap();
        assert!(k.up_now(), "{}: a restart puts it back once clean", how);
    }
}

#[test]
fn someone_else_changing_its_votes_while_it_waits_makes_it_for_good() {
    for how in [KNOWN, ALL, "ack"] {
        let mut k = K::up();
        k.e().stored = vec![x()];
        k.vote(Some(A)).unwrap();
        k.e().stored.clear();
        k.vote(Some(A)).unwrap();
        blocks(&mut k, 2);
        if how == "ack" {
            k.e().acks = vec![x()];
        } else {
            k.e().policy = how.into();
        }
        k.vote(Some(A)).unwrap();
        assert_eq!(alarms(&k.c, "while it was down: KNOWN comes back only at a restart"), 1, "{}", how);
        assert!(k.e().acks.is_empty() && k.e().policy == NONE, "{}: ack mode undid it", how);
        blocks(&mut k, 3 * RECOVER_BLOCKS);
        assert!(!k.up_now(), "{}", how);
        assert_eq!(k.sets(KNOWN), 0, "{}", how);
    }
}

#[test]
fn after_three_restores_in_a_day_the_next_down_lasts_until_a_restart() {
    let mut k = K::up();
    for round in 0..=RESTORE_MAX {
        k.e().stored = vec![x()];
        k.vote(Some(A)).unwrap();
        assert!(!k.up_now(), "round {}", round);
        k.e().stored.clear();
        k.vote(Some(A)).unwrap();
        blocks(&mut k, RECOVER_BLOCKS);
        assert_eq!(k.up_now(), round < RESTORE_MAX, "round {}: {}", round, until(&k));
    }
    assert_eq!(alarms(&k.c, "puts KNOWN back only after a restart, once clean: it went down again after 3 restores within 144 eCash blocks"), 1);
    assert!(until(&k).contains("only at a restart"), "{}", until(&k));
    assert_eq!(k.sets(KNOWN), RESTORE_MAX);
    k.restart();
    k.vote(Some(A)).unwrap();
    assert!(k.up_now(), "a restart puts it back once clean");
}

#[test]
fn restores_older_than_the_window_drop_out() {
    let mut k = K::up();
    for _ in 0..RESTORE_MAX {
        k.e().stored = vec![x()];
        k.vote(Some(A)).unwrap();
        k.e().stored.clear();
        k.vote(Some(A)).unwrap();
        blocks(&mut k, RECOVER_BLOCKS);
        assert!(k.up_now());
    }
    blocks(&mut k, RESTORE_WINDOW);
    assert!(k.up_now(), "up meanwhile");
    k.e().stored = vec![x()];
    k.vote(Some(A)).unwrap();
    assert_eq!(alarms(&k.c, "puts KNOWN back by itself"), RESTORE_MAX + 1, "the old restores no longer count");
    k.e().stored.clear();
    k.vote(Some(A)).unwrap();
    blocks(&mut k, RECOVER_BLOCKS);
    assert!(k.up_now());
    assert_eq!(restores(&k), 1);
}

#[test]
fn a_restore_whose_check_finds_trouble_waits_the_whole_count_again() {
    let mut k = K::up();
    k.e().stored = vec![x()];
    k.vote(Some(A)).unwrap();
    k.e().stored.clear();
    k.vote(Some(A)).unwrap();
    blocks(&mut k, RECOVER_BLOCKS - 1);
    // the look after setting KNOWN shows KNOWN backing a stranger's bundle (stored and listed just then, unseen before setting KNOWN)
    let y = hex(&sha2(b"another stranger"));
    let yy = y.clone();
    k.e().hook = Some(Box::new(move |m, _, b, e| {
        if m == "SetWithdrawalBundlePolicy" && e.policy == KNOWN && !e.stored.contains(&yy) {
            e.stored.push(yy.clone());
            e.props.insert(0, yy.clone());
        }
        b
    }));
    blocks(&mut k, 1);
    assert!(!k.up_now());
    assert_eq!(k.sets(KNOWN), 1);
    assert!(k.rec().bad.contains(&y));
    k.e().hook = None;
    k.e().stored.clear();
    k.e().props.clear();
    k.vote(Some(A)).unwrap();
    blocks(&mut k, RECOVER_BLOCKS - 1);
    assert_eq!(k.sets(KNOWN), 1, "no second try before the count is whole again");
    blocks(&mut k, 1);
    assert!(k.up_now(), "{}", until(&k));
    assert_eq!(restores(&k), 1);
}

// ---------------------------------------------------------------- lost answers and a record it can't write
/// down while running, and the count of clean blocks one short
fn down_one_short(k: &mut K) {
    k.e().stored = vec![x()];
    k.vote(Some(A)).unwrap();
    k.e().stored.clear();
    k.vote(Some(A)).unwrap();
    blocks(k, RECOVER_BLOCKS - 1);
}

#[test]
fn a_known_whose_answer_was_lost_is_its_own() {
    let mut k = K::up();
    down_one_short(&mut k);
    // the restore's KNOWN is applied, but its answer is lost: the cycle fails
    k.e().hook = Some(Box::new(|m, req, b, _| {
        if m == "SetWithdrawalBundlePolicy" && req.get("policy").and_then(|p| p.as_str()) == Some(KNOWN) {
            Err(CallFailed("deadline exceeded".into()))
        } else {
            b
        }
    }));
    new_ecash_block(&mut k.c);
    assert!(k.vote(Some(A)).is_err());
    assert_eq!(k.e().policy, KNOWN, "applied");
    k.e().hook = None;
    k.vote(Some(A)).unwrap();
    assert_eq!(alarms(&k.c, "while it was down"), 0, "its own KNOWN is nobody else's");
    assert_eq!(alarms(&k.c, "someone changed the enforcer's voting policy"), 0);
    assert_eq!(heard(&k.c, "whose answer was lost, is set back to NONE"), 1);
    if !k.up_now() {
        k.vote(Some(A)).unwrap();
    }
    assert!(k.up_now(), "{}", until(&k));
}

#[test]
fn its_own_ack_whose_answer_was_lost_isnt_a_strangers() {
    let mut k = K::up();
    k.e().stored = vec![x()];
    k.vote(Some(A)).unwrap();
    k.e().stored.clear();
    k.e().props = vec![id(A)];
    // ack mode's ack for the bundle it wants was applied, but its answer was lost, and the abstain that follows (which takes its
    // acks off) failed too: the enforcer holds the ack, and ack mode's own list doesn't
    k.e().acks = vec![id(A)];
    assert!(!k.c.set.as_ref().map(|s| s.contains(&id(A))).unwrap_or(false), "set-up: not in its own list");
    k.vote(Some(A)).unwrap();
    assert_eq!(alarms(&k.c, "while it was down"), 0, "the same vote from anyone changes nothing");
    blocks(&mut k, RECOVER_BLOCKS);
    assert!(k.up_now(), "{}", until(&k));
}

#[test]
fn a_restore_whose_template_call_fails_waits_the_whole_count_again() {
    let mut k = K::up();
    down_one_short(&mut k);
    k.e().hook = Some(Box::new(|m, _, b, e| if m == "getblocktemplate" && e.policy == KNOWN { Err(CallFailed("refused".into())) } else { b }));
    blocks(&mut k, 1);
    assert!(!k.up_now());
    assert_eq!((k.sets(KNOWN), k.e().policy.clone()), (1, NONE.to_string()));
    for _ in 0..3 {
        k.vote(Some(A)).unwrap();
    }
    assert_eq!(k.sets(KNOWN), 1, "not a KNOWN at every poll");
    k.e().hook = None;
    blocks(&mut k, RECOVER_BLOCKS - 1);
    assert_eq!(k.sets(KNOWN), 1);
    blocks(&mut k, 1);
    assert!(k.up_now(), "{}", until(&k));
    assert_eq!(restores(&k), 1, "only the completed restore counts");
}

#[test]
fn a_restore_whose_record_cant_be_written_stays_down() {
    let mut k = K::up();
    down_one_short(&mut k);
    let f = format!("{}/known", k.c.cfg.gdir);
    std::fs::remove_file(&f).unwrap();
    std::fs::create_dir_all(format!("{}/in-the-way", f)).unwrap(); // the record's place taken: writing it fails
    new_ecash_block(&mut k.c);
    k.vote(Some(A)).unwrap();
    assert!(!k.up_now());
    assert_eq!(k.e().policy, NONE, "KNOWN set back");
    assert!(k.c.known.as_ref().unwrap().rec.down.is_some(), "it still holds down, as the disk says");
    assert!(until(&k).contains("its record can't be written"), "{}", until(&k));
    assert!(alarms(&k.c, "its record can't be written") >= 1);
    std::fs::remove_dir_all(&f).unwrap();
    k.vote(Some(A)).unwrap();
    blocks(&mut k, RECOVER_BLOCKS - 1);
    assert!(!k.up_now(), "the whole count again");
    blocks(&mut k, 1);
    assert!(k.up_now(), "{}", until(&k));
    assert_eq!(k.rec().down, None);
}

/// one round as cycle() runs it: the operator's override applied to what the check decided, then known mode's vote
fn with_override(k: &mut K) {
    let o = crate::overrides::read(&k.c.cfg.gdir);
    k.c.in_doubt = None;
    let (w, t, _) = crate::overrides::apply(&mut k.c, &o, Some(sha2(A)), Some(A.to_vec()), String::new());
    k.c.known_vote(w, t.as_deref()).unwrap();
}

#[test]
fn the_operators_override_takes_it_down_until_it_is_gone_and_blocks_are_clean() {
    use std::os::unix::fs::PermissionsExt;
    let mut k = K::up();
    std::fs::set_permissions(&k.c.cfg.gdir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = format!("{}/{}", k.c.cfg.gdir, crate::overrides::FILE);
    std::fs::write(&p, r#"{"130": {"never": ["00000000000000000000000000000000000000000000000000000000000000aa"], "why": "the vote"}}"#).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    k.record_first();
    with_override(&mut k);
    assert!(!k.up_now(), "any entry for the chain, even one that changes nothing now");
    assert_eq!(k.e().policy, NONE);
    assert!(k.rec().down.unwrap().contains("in doubt: the operator's override covers this chain"));
    assert_eq!(alarms(&k.c, "puts KNOWN back by itself"), 1, "not sticky: {:?}", k.c.heard);
    for _ in 0..3 * RECOVER_BLOCKS {
        new_ecash_block(&mut k.c);
        with_override(&mut k);
    }
    assert!(!k.up_now(), "down while the override is there");
    assert_eq!(k.sets(KNOWN), 0);
    std::fs::remove_file(&p).unwrap();
    with_override(&mut k);
    for _ in 0..RECOVER_BLOCKS - 1 {
        new_ecash_block(&mut k.c);
        with_override(&mut k);
    }
    assert!(!k.up_now(), "the count starts once it is gone");
    new_ecash_block(&mut k.c);
    with_override(&mut k);
    assert!(k.up_now(), "{:?}", until(&k));
}
