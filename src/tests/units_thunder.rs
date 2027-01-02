//! Thunder's kind (format.rs, Kind::Thunder): the checker's own paths for it, with a stand-in for the rules program. The real program
//! is tested against Thunder's own node separately, in a container; here only what the shared checker does with its
//! answers: the header and its eCash block, the state on disk, several live bundles, the record.

use super::*;
use crate::blake3::blake3;
use crate::checker::{in_order, live, Fail, Live};
use crate::format::{zero_inputs, Kind, MOST_STATE};
use crate::rules::{Judge, Rules, Verdict, MAX_REPLY};
use crate::state::KEPT_BELOW_TIP;
use crate::util::disp;
use std::cell::Cell;

pub fn tfmt(state_max: usize) -> String {
    format!(r#"{{"kind": "thunder", "slot": 130, "name": "thunder", "genesis": "{}", "state_max_bytes": {}}}"#, GEN, state_max)
}

/// a Thunder bundle as eCash votes on it: version 2, no inputs, the fee mark, the inputs mark, one payment, lock time
pub fn tbundle(tag: &str) -> Vec<u8> {
    let t = sha(tag.as_bytes());
    cat(&[b"\x02\x00\x00\x00", b"\x00", b"\x03", &[0; 8], b"\x0a\x6a\x08", &[0; 8], &[0; 8], b"\x22\x6a\x20", &t, &1000u64.to_le_bytes(), b"\x19\x76\xa9\x14", &t[..20], b"\x88\xac", &[0; 4]])
}

/// Thunder's header: merkle root, the parent (an option), the eCash block before its own (raw order), one root
fn thdr(prev: Option<H32>, prev_main: &str, salt: u64) -> Vec<u8> {
    let p = match prev {
        None => vec![0u8],
        Some(p) => cat(&[&[1u8], &p]),
    };
    cat(&[&sha(&salt.to_le_bytes()), &p, &raw(prev_main).unwrap(), &1u32.to_le_bytes(), &[7; 32]])
}

/// a block of the stand-in Thunder chain; heights and bundles as the checker counts them (Thunder's own heights are one less)
#[derive(Clone)]
struct TB {
    parent: H32,
    height: i64,
    header: Vec<u8>,
    m: String,
    bundles: Vec<(String, i64, i64, Vec<u8>)>,
    state: Vec<u8>,
    ok: bool,
}

#[derive(Default)]
struct TS {
    blocks: HashMap<H32, TB>,
    /// what the stand-in says for a block instead of the truth: its answer's lines
    lines: HashMap<H32, Vec<String>>,
    n: u64,
    state_bytes: usize,
    runs: usize,
}

/// The truth for Thunder's kind, on top of the shared World (its eCash, its mirrors, its enforcer)
struct TW {
    w: World,
    t: Rc<RefCell<TS>>,
}

impl TW {
    fn new() -> TW {
        TW::with(2, 2, 3, 1 << 20)
    }
    fn with(depth: i64, min_lead: i64, max_unmatched: i64, state_max: usize) -> TW {
        let mut w = World::shaped(&tfmt(state_max), depth, min_lead, max_unmatched);
        w.cfg.propose = false;
        w.cfg.thunder_ack = true;
        w.ecash(); // the eCash block Thunder's first block names
        let t = Rc::new(RefCell::new(TS { state_bytes: 40, ..TS::default() }));
        t.borrow_mut().blocks.insert(w.g, TB { parent: w.g, height: 0, header: vec![], m: String::new(), bundles: vec![], state: vec![], ok: true });
        let t2 = t.clone();
        w.over(Box::new(move |mmr: &Mmr, state: &[u8], m: &str, blk: &[u8], evd: &[u8]| tjudge(&t2, mmr, state, m, blk, evd)));
        TW { w, t }
    }
    fn g(&self) -> H32 {
        self.w.g
    }
    /// a block on parent, committed in the next eCash block. bundles: (status, made, since, tag) after it
    fn blk(&self, parent: H32, bundles: &[(&str, i64, i64, &str)], ok: bool) -> H32 {
        let before = self.w.chain().last().unwrap().clone();
        let (header, height, state) = {
            let mut t = self.t.borrow_mut();
            t.n += 1;
            let p = t.blocks[&parent].clone();
            let h = thdr(if parent == self.g() { None } else { Some(parent) }, &before, t.n);
            let bh = blake3(&h);
            let mut st = cat(&[b"TS", &bh]);
            st.resize(t.state_bytes.max(34), 0x5a);
            (h, p.height + 1, st)
        };
        let bh = blake3(&header);
        let m = self.w.ecash_with(Some(bh.to_vec()));
        let bundles = bundles.iter().map(|(s, a, b, tag)| (s.to_string(), *a, *b, tbundle(tag))).collect();
        self.t.borrow_mut().blocks.insert(bh, TB { parent, height, header: header.clone(), m: m.clone(), bundles, state, ok });
        self.w.put_file(&format!("{}.blk", m), cat(&[&header, b"body"]));
        bh
    }
    fn block(&self, parent: H32) -> H32 {
        let b = self.t.borrow().blocks[&parent].bundles.iter().map(|(s, a, b, tx)| (s.clone(), *a, *b, tx.clone())).collect::<Vec<_>>();
        let bh = self.blk(parent, &[], true);
        self.t.borrow_mut().blocks.get_mut(&bh).unwrap().bundles = b;
        bh
    }
    fn run(&self, c: &mut Checker, mut tip: H32, n: usize) -> H32 {
        for _ in 0..n {
            tip = self.block(tip);
            look(c, &self.w);
        }
        tip
    }
    fn m(&self, bh: H32) -> String {
        self.t.borrow().blocks[&bh].m.clone()
    }
    fn lie(&self, bh: H32, lines: Vec<String>) {
        self.t.borrow_mut().lines.insert(bh, lines);
    }
}

fn m6t(tag: &str) -> H32 {
    sha2(&tbundle(tag))
}

/// the stand-in rules program for Thunder's kind: right about every block, unless told what to say
fn tjudge(t: &Rc<RefCell<TS>>, mmr: &Mmr, state: &[u8], m: &str, blk: &[u8], evd: &[u8]) -> Verdict {
    t.borrow_mut().runs += 1;
    let t = t.borrow();
    let n = crate::thunder_header::read(blk).unwrap().1;
    let bh = blake3(&blk[..n]);
    let b = &t.blocks[&bh];
    let p = &t.blocks[&b.parent];
    let mut want = vec![];
    let mut x = b.parent;
    while t.blocks[&x].height > 0 {
        want.push(t.blocks[&x].header.clone());
        x = t.blocks[&x].parent;
    }
    want.reverse();
    let mut r = Mmr::default();
    for h in &want {
        r = r.add(h);
    }
    if *mmr != r || m != b.m || !evd.is_empty() || &blk[n..] != b"body" {
        return Verdict::no("CANTTELL", "handed the wrong things");
    }
    if state != p.state.as_slice() {
        return Verdict::no("REFUSED", "wrong fingerprint");
    }
    if let Some(l) = t.lines.get(&bh) {
        return Verdict::valid(l.clone());
    }
    if !b.ok {
        return Verdict::no("INVALID", "breaks a rule");
    }
    let after = mmr.add(&blk[..n]);
    let mut lines = vec![format!("height {}", b.height), format!("state {}", hex(&b.state)), format!("headers {} {}", after.n, hex(&after.root())), format!("bundles {}", b.bundles.len())];
    for (s, made, since, tx) in &b.bundles {
        lines.push(format!("bundle {} {} {} {} {}", s, made - 1, since - 1, disp(&sha2(tx)), hex(tx)));
    }
    lines.push("END".into());
    Verdict::valid(lines)
}

/// the honest answer for a block, for a test to change
fn honest(tw: &TW, c: &Checker, bh: H32) -> Vec<String> {
    let t = tw.t.borrow();
    let b = &t.blocks[&bh];
    let mmr = c.blocks[&b.parent].mmr.add(&b.header);
    let mut lines = vec![format!("height {}", b.height), format!("state {}", hex(&b.state)), format!("headers {} {}", mmr.n, hex(&mmr.root())), format!("bundles {}", b.bundles.len())];
    for (s, made, since, tx) in &b.bundles {
        lines.push(format!("bundle {} {} {} {} {}", s, made - 1, since - 1, disp(&sha2(tx)), hex(tx)));
    }
    lines.push("END".into());
    lines
}

// ---------------------------------------------------------------- the data file
#[test]
fn data_file_thunder_kind() {
    let f = Format::new(&parse(&tfmt(1 << 20))).unwrap();
    assert_eq!((f.kind, f.slot, f.state_len, f.state_max), (Kind::Thunder, 130, 32, 1 << 20));
    assert!(!f.header_names_bundle, "known mode keys on this: Thunder's header names no bundle, so nothing is handed over for it");
    assert_eq!(f.max_reply(), (2 << 20) + MAX_REPLY);
    let fb = Format::new(&parse(FMT)).unwrap();
    assert!(fb.header_names_bundle);
    assert_eq!((fb.kind, fb.max_reply(), fb.state_max), (Kind::FreeBank, MAX_REPLY, 64));
    // "kind": "freebank" is FreeBank's kind, as no kind is
    let named = Format::new(&parse(&FMT.replacen('{', r#"{"kind": "freebank", "#, 1))).unwrap();
    assert_eq!((named.kind, named.size, named.state_len), (Kind::FreeBank, 136, 64));
    let bad = |d: String, why: &str| match Format::new(&parse(&d)) {
        Err(e) => assert!(e.0.contains(why), "{} not in {}", why, e.0),
        Ok(_) => panic!("taken: {}", d),
    };
    bad(FMT.replacen('{', r#"{"kind": "Thunder", "#, 1), "an unknown kind");
    bad(FMT.replacen('{', r#"{"kind": 1, "#, 1), "an unknown kind");
    bad(tfmt(5).replacen('{', r#"{"header": [], "#, 1), "unknown or missing entries");
    bad(tfmt(5).replacen('{', r#"{"state_bytes": 64, "#, 1), "unknown or missing entries");
    bad(tfmt(5).replace(r#""name": "thunder", "#, ""), "unknown or missing entries");
    bad(tfmt(5).replace(r#""name": "thunder""#, r#""name": 5"#), "the name must be text");
    bad(tfmt(5).replace(GEN, "11"), "the genesis must be 32 bytes");
    for x in ["0", "-1", "1.5", r#""5""#, "null", &(MOST_STATE + 1).to_string()] {
        bad(tfmt(5).replace(": 5}", &format!(": {}}}", x)), "state_max_bytes must be");
    }
    assert_eq!(Format::new(&parse(&tfmt(MOST_STATE))).unwrap().state_max, MOST_STATE);
}

#[test]
fn header_and_hashes() {
    let f = Format::new(&parse(&tfmt(99))).unwrap();
    let g = f.genesis;
    let m = "ab".repeat(32);
    let first = thdr(None, &m, 1);
    let later = thdr(Some([3; 32]), &m, 2);
    assert_eq!((f.header_len(&first), f.header_len(&later)), (Some(101), Some(133)));
    assert_eq!(f.header_len(&cat(&[&first, b"body"])), Some(101), "the body isn't the header's");
    assert_eq!(f.header_len(&first[..100]), None);
    assert!(f.whole(&first) && !f.whole(&cat(&[&first, b"x"])) && !f.whole(&first[..100]));
    assert_eq!((f.prev(&first), f.prev(&later)), (Some(g), Some([3; 32])));
    assert_eq!(f.prev(&thdr(Some(g), &m, 3)), None, "the genesis has one spelling: none");
    assert_eq!(f.prev_main(&first), Some(m.clone()));
    assert_eq!((f.block_hash(&first), f.commitment(&first)), (blake3(&first), blake3(&first)));
    assert_eq!(Format::new(&parse(FMT)).unwrap().prev_main(&first), None);
}

#[test]
fn zero_input_bundles() {
    let tx = tbundle("a");
    zero_inputs(&tx).unwrap();
    for cut in 0..tx.len() {
        assert!(zero_inputs(&tx[..cut]).is_err(), "cut at {}", cut);
    }
    assert_eq!(zero_inputs(&cat(&[&tx, b"x"])), Err("bytes after the bundle".into()));
    let mut v1 = tx.clone();
    v1[0] = 1;
    assert!(zero_inputs(&v1).is_err());
    // with one output it could be read as a transaction with witness data: 00 01
    let one = cat(&[b"\x02\x00\x00\x00\x00\x01", &[0; 8], b"\x01\x51", &[0; 4]]);
    assert_eq!(zero_inputs(&one), Err("a Thunder bundle has at least two outputs".into()));
    // the extended form rust-bitcoin writes for a transaction with no inputs (found in a network test): refused, by name
    let ext = cat(&[&tx[..4], b"\x00\x01", &tx[4..]]);
    assert_eq!(zero_inputs(&ext), Err("a bundle in the extended form (a marker and flag after the version): send the plain form, which its ID hashes".into()));
    // FreeBank's kind, with its placeholder input, isn't Thunder's
    assert_eq!(zero_inputs(&bundle_tx("a")), Err("a Thunder bundle has no inputs".into()));
    // a script length past the end, or as large as can be written, is an error, not a crash
    let huge = cat(&[b"\x02\x00\x00\x00\x00\x02", &[0; 8], b"\xff", &[0xff; 8]]);
    assert!(zero_inputs(&huge).is_err());
    // live(): the ID must be the transaction's hash, the heights in order, the status known
    let t = hex(&tx);
    let id = disp(&sha2(&tx));
    assert_eq!(live("voting", 2, 3, &id, &t, 3).unwrap(), Live { status: "voting".into(), made: 2, since: 3, m6id: sha2(&tx), tx: tx.clone().into() });
    assert!(live("voting", 2, 3, &hex(&sha2(&tx)), &t, 3).is_err(), "the ID shown in display order");
    assert!(live("paid", 2, 3, &id, &t, 3).is_err());
    assert!(live("voting", 3, 2, &id, &t, 3).is_err());
    assert!(live("voting", 2, 4, &id, &t, 3).is_err());
    assert!(live("voting", 0, 1, &id, &t, 3).is_err());
    let a = live("voting", 2, 3, &id, &t, 9).unwrap();
    let b = live("voting", 2, 3, &disp(&sha2(&tbundle("b"))), &hex(&tbundle("b")), 9).unwrap();
    let (lo, hi) = if a.m6id < b.m6id { (a.clone(), b.clone()) } else { (b.clone(), a.clone()) };
    assert!(in_order(&[lo.clone(), hi.clone()]) && !in_order(&[hi.clone(), lo.clone()]) && !in_order(&[lo.clone(), lo.clone()]));
    let older = Live { made: 1, ..hi.clone() };
    assert!(in_order(&[older, lo]), "made first, then the ID");
}

/// the checker hands its rules program the data file's reply limit, and the program's answers are read up to it
#[test]
fn reply_limit_per_chain() {
    struct L(Rc<Cell<usize>>);
    impl Judge for L {
        fn check_pin(&self) -> Result<(), crate::enforcer::Stop> {
            Ok(())
        }
        fn run(&mut self, _: &Mmr, _: &[u8], _: &str, _: &[u8], _: &[u8], _: &crate::enforcer::Ecash, _: &dyn Rpc) -> Result<Verdict, crate::enforcer::Stop> {
            unreachable!()
        }
        fn limit_reply(&mut self, b: usize) {
            self.0.set(b)
        }
    }
    let tw = TW::with(2, 2, 3, 3 << 20);
    let got = Rc::new(Cell::new(0));
    Checker::new(tw.w.cfg.clone(), Box::new(Enf(tw.w.e.clone())), Box::new(L(got.clone())), true).ok().unwrap();
    assert_eq!(got.get(), (6 << 20) + MAX_REPLY);
    let w = World::new();
    Checker::new(w.cfg.clone(), Box::new(Enf(w.e.clone())), Box::new(L(got.clone())), true).ok().unwrap();
    assert_eq!(got.get(), MAX_REPLY, "FreeBank's kind: as before");
    // the real one reads that much, and no more
    use super::units_a::talking_to_the_rules_program::{script, T};
    let t = T::new();
    let big = "say('VALID'); say('x' * (12 << 20)); say('END')";
    let mut r = Rules { cfg: t.cfg_for(&script(&t.d, big), 20.0) };
    let run = |r: &mut Rules| r.run(&Mmr::default(), &[4; 64], &t.m, b"\x05", b"", &t.e, &t.c).unwrap();
    assert_eq!(run(&mut r), Verdict::no("CANTTELL", "the program said too much"));
    r.limit_reply(16 << 20);
    assert_eq!(run(&mut r).word, "VALID");
}

#[test]
fn propose_is_stopped_for_thunder() {
    let mut tw = TW::new();
    tw.w.cfg.propose = true;
    match Checker::new(tw.w.cfg.clone(), Box::new(Enf(tw.w.e.clone())), Box::new(R { s: tw.w.s.clone() }), true) {
        Err(Fail::Stop(m)) => assert!(m.contains("\"propose\" must be false") && m.contains("kind is Thunder") && m.contains("own nodes propose its bundles"), "{}", m),
        _ => panic!("started"),
    }
    // known mode runs on, as the stranger guard that hands nothing over (known.rs, refuses_hand_over)
    tw.w.cfg.known = true;
    tw.w.cfg.template_addr = Some("127.0.0.1:1".into());
    let mut c = Checker::new(tw.w.cfg.clone(), Box::new(Enf(tw.w.e.clone())), Box::new(R { s: tw.w.s.clone() }), true).ok().expect("known mode starts");
    assert!(c.refuses_hand_over());
}

/// Thunder support is off unless the chain turns it on ("thunder_ack": true), and when on, every start says it hasn't been checked
/// against a recording from Thunder's own node yet. Other kinds ignore the setting.
#[test]
fn thunder_is_off_unless_turned_on() {
    let mut tw = TW::new();
    tw.w.cfg.thunder_ack = false;
    match Checker::new(tw.w.cfg.clone(), Box::new(Enf(tw.w.e.clone())), Box::new(R { s: tw.w.s.clone() }), true) {
        Err(Fail::Stop(m)) => assert!(m.contains("Thunder support is off") && m.contains("\"thunder_ack\": true") && m.contains("across a reorg"), "{}", m),
        _ => panic!("started without thunder_ack"),
    }
    tw.w.cfg.thunder_ack = true;
    let c = tw.w.checker();
    assert_eq!(c.kind_notes(), vec![crate::checker::NO_SECOND, crate::checker::THUNDER_UNCHECKED]);
    assert!(crate::checker::THUNDER_UNCHECKED.contains("hasn't yet been checked against a recording from Thunder's own node across a reorg"));
    // read from the settings: off when missing or null, JSON's own true or false only
    let d = tmpdir();
    let mut j = world_cfg_for(&tfmt(1 << 20), &d, 2, 2, 3);
    assert!(!Cfg::from_json(&j).unwrap().thunder_ack);
    set(&mut j, "thunder_ack", Value::Null);
    assert!(!Cfg::from_json(&j).unwrap().thunder_ack);
    set(&mut j, "thunder_ack", Value::Bool(true));
    assert!(Cfg::from_json(&j).unwrap().thunder_ack);
    set(&mut j, "thunder_ack", s("true"));
    assert!(Cfg::from_json(&j).unwrap_err().0.contains("\"thunder_ack\" must be true or false"));
    // FreeBank's kind starts with or without it, and says nothing about Thunder
    let mut w = World::new();
    w.cfg.thunder_ack = true;
    assert!(w.checker().kind_notes().is_empty());
}

// ---------------------------------------------------------------- following Thunder's chain
#[test]
fn follows_and_keeps_states_on_disk() {
    let tw = TW::new();
    let mut c = tw.w.checker();
    let tip = tw.run(&mut c, tw.g(), 5);
    assert_eq!(c.tip(), tip);
    assert_eq!(c.blocks[&tip].height, 5);
    let st = tw.t.borrow().blocks[&tip].state.clone();
    assert_eq!(c.blocks[&tip].state, sha(&st).to_vec(), "the record holds the digest");
    assert_eq!(std::fs::read(format!("{}/states/{}", tw.w.dir, hex(&sha(&st)))).unwrap(), st);
    assert_eq!(c.blocks[&tw.g()].state, sha(b"").to_vec(), "the empty state before the first block");
    assert_eq!(c.why.len(), 0);
    // the record carries on, with each block's eCash block
    c.save().unwrap();
    let rec = String::from_utf8(std::fs::read(format!("{}/state", tw.w.dir)).unwrap()).unwrap();
    assert!(rec.contains(&format!("\"{}\"]", tw.m(tip))));
    let runs = tw.t.borrow().runs;
    assert_eq!(runs, 5);
    let mut d = tw.w.checker();
    assert_eq!(d.blocks.len(), 6);
    for (h, b) in &c.blocks {
        assert_eq!(d.blocks.get(h), Some(b));
    }
    look(&mut d, &tw.w);
    assert_eq!((tw.t.borrow().runs, d.tip()), (runs, tip), "nothing judged again");
}

#[test]
fn a_record_with_the_wrong_ecash_block_is_dropped() {
    let tw = TW::new();
    let mut c = tw.w.checker();
    let tip = tw.run(&mut c, tw.g(), 3);
    tw.w.ecash(); // so eCash's top isn't the tip's own block
    look(&mut c, &tw.w);
    c.save().unwrap();
    let p = format!("{}/state", tw.w.dir);
    let rec = String::from_utf8(std::fs::read(&p).unwrap()).unwrap();
    let j = rec.split_once('\n').unwrap().1.replace(&tw.m(tip), &tw.m(tw.t.borrow().blocks[&tip].parent));
    std::fs::write(&p, format!("{}\n{}", hex(&sha(j.as_bytes())), j)).unwrap();
    let d = tw.w.checker();
    assert_eq!(d.blocks.len(), 1);
    assert_eq!(alarms(&d, "its record can't be trusted (a block eCash never committed to)"), 1);
}

/// For Thunder's kind: a header copied into another eCash block counts for nothing there, and the block itself stays
/// good. Thunder's BMM rule: a header counts only in the eCash block right after the one it names.
#[test]
fn a_copied_commitment_counts_for_nothing() {
    let mut tw = TW::with(2, 2, 2, 1 << 20);
    let (mut c, _) = tw.with_second();
    let a = tw.blk(tw.g(), &[("voting", 1, 1, "a")], true);
    look(&mut c, &tw.w);
    let tip = tw.run(&mut c, a, 3);
    assert_eq!(look(&mut c, &tw.w).0, Some(m6t("a")));
    // someone pays for a's header again, in the next eCash block, and serves the same block there
    let (h, m1) = (tw.t.borrow().blocks[&a].header.clone(), tw.m(a));
    let m2 = tw.w.ecash_with(Some(blake3(&h).to_vec()));
    tw.w.put_file(&format!("{}.blk", m2), cat(&[&h, b"body"]));
    let (want, why) = look(&mut c, &tw.w);
    assert_eq!(want, Some(m6t("a")), "{}", why);
    assert!(c.bad.contains_key(&m2) && !c.badh.contains(&a), "only the copy is set aside");
    assert_eq!(c.blocks[&a].l1.as_deref(), Some(m1.as_str()));
    // and the chain goes on from a's line
    let next = tw.run(&mut c, tip, 1);
    assert_eq!(c.tip(), next);
    assert_eq!(alarms(&c, "breaks its rules"), 0);
}

#[test]
fn a_header_naming_another_ecash_parent_counts_for_nothing() {
    let tw = TW::new();
    let mut c = tw.w.checker();
    let tip = tw.run(&mut c, tw.g(), 2);
    let first = tw.w.chain()[0].clone();
    let h = thdr(Some(tip), &first, 99);
    let m = tw.w.ecash_with(Some(blake3(&h).to_vec()));
    tw.w.put_file(&format!("{}.blk", m), cat(&[&h, b"body"]));
    look(&mut c, &tw.w);
    assert!(c.bad.contains_key(&m) && !c.badh.contains(&blake3(&h)));
    assert_eq!(c.tip(), tip);
    // a header that names the genesis as its parent breaks Thunder's rules
    let before = tw.w.chain().last().unwrap().clone();
    let g = thdr(Some(tw.g()), &before, 100);
    let m = tw.w.ecash_with(Some(blake3(&g).to_vec()));
    tw.w.put_file(&format!("{}.blk", m), cat(&[&g, b"body"]));
    look(&mut c, &tw.w);
    assert!(c.bad.contains_key(&m) && c.badh.contains(&blake3(&g)));
}

#[test]
fn a_state_over_the_limit_stops_the_vote() {
    let mut tw = TW::with(2, 2, 3, 100);
    let (mut c, _) = tw.with_second();
    tw.t.borrow_mut().state_bytes = 100;
    let a = tw.blk(tw.g(), &[("voting", 1, 1, "a")], true);
    let tip = tw.run(&mut c, a, 3);
    assert_eq!(look(&mut c, &tw.w).0, Some(m6t("a")));
    tw.t.borrow_mut().state_bytes = 101;
    tw.run(&mut c, tip, 1);
    let (want, why) = look(&mut c, &tw.w);
    assert_eq!(want, None);
    assert!(why.contains("outgrew its data file's limit: 101 bytes, over state_max_bytes 100"), "{}", why);
}

#[test]
fn a_state_no_longer_kept_leaves_its_children_unjudged() {
    let tw = TW::new();
    let mut c = tw.w.checker();
    let tip = tw.run(&mut c, tw.g(), 2);
    let st = tw.t.borrow().blocks[&tip].state.clone();
    std::fs::remove_file(format!("{}/states/{}", tw.w.dir, hex(&sha(&st)))).unwrap();
    let next = tw.block(tip);
    look(&mut c, &tw.w);
    assert!(!c.blocks.contains_key(&next));
    assert_eq!(c.why.get(&tw.m(next)).map(|x| x.as_str()), Some("the state after its parent is no longer kept"));
    // a damaged copy isn't read either
    std::fs::write(format!("{}/states/{}", tw.w.dir, hex(&sha(&st))), b"damaged").unwrap();
    tw.w.tick(1e6);
    look(&mut c, &tw.w);
    assert!(!c.blocks.contains_key(&next));
}

#[test]
fn old_states_are_pruned() {
    let tw = TW::new();
    let mut c = tw.w.checker();
    let n = KEPT_BELOW_TIP as usize + 6;
    let mut tip = tw.g();
    for _ in 0..n {
        tip = tw.block(tip);
    }
    look(&mut c, &tw.w);
    assert_eq!(c.blocks[&c.tip()].height, n as i64);
    c.save().unwrap();
    let files = std::fs::read_dir(format!("{}/states", tw.w.dir)).unwrap().count();
    assert_eq!(files, KEPT_BELOW_TIP as usize + 1, "heights {} to {}", n as i64 - KEPT_BELOW_TIP, n);
    // a block on a pruned state can't be judged; one on a kept state can
    let mut old = tip;
    for _ in 0..KEPT_BELOW_TIP + 1 {
        old = tw.t.borrow().blocks[&old].parent;
    }
    let side = tw.block(old);
    let below = tw.t.borrow().blocks[&tip].parent;
    let kept = tw.block(below);
    look(&mut c, &tw.w);
    assert!(!c.blocks.contains_key(&side) && c.blocks.contains_key(&kept));
}

// ---------------------------------------------------------------- which bundle
#[test]
fn backs_the_oldest_listed_bundle_once_buried() {
    let mut tw = TW::with(2, 2, 3, 1 << 20);
    let (mut c, _) = tw.with_second();
    let a = tw.blk(tw.g(), &[("waiting", 1, 1, "a")], true);
    let t = tw.run(&mut c, a, 3);
    assert_eq!(look(&mut c, &tw.w), (None, "Thunder's bundle waits for eCash to list it: this checker doesn't propose for Thunder's kind".into()));
    // eCash lists it, seen by Thunder at height 5: buried 2 deep at height 7
    let l = tw.blk(t, &[("voting", 1, 5, "a")], true);
    look(&mut c, &tw.w);
    assert_eq!(look(&mut c, &tw.w), (None, "the bundle isn't buried deep enough yet".into()));
    let t = tw.run(&mut c, l, 1);
    assert_eq!(look(&mut c, &tw.w), (None, "the bundle isn't buried deep enough yet".into()));
    let t = tw.run(&mut c, t, 1);
    let (want, why) = look(&mut c, &tw.w);
    assert_eq!(want, Some(m6t("a")), "{}", why);
    assert!(why.starts_with("backing bundle") && why.contains("made at height 1, listed by height 5, 1 live"), "{}", why);
    // a second one, made later: still the first
    let b = tw.blk(t, &[("voting", 1, 5, "a"), ("voting", 8, 8, "b")], true);
    let t = tw.run(&mut c, b, 3);
    assert_eq!(look(&mut c, &tw.w).0, Some(m6t("a")));
    // the vote goes through the miner's enforcer as FreeBank's does: the listed bundle, by its ID, and nothing proposed
    tw.w.e.borrow_mut().props = vec![hex(&m6t("a")), hex(&m6t("b"))];
    c.cycle().ok().unwrap();
    assert_eq!(tw.w.e.borrow().acks, vec![hex(&m6t("a"))]);
    assert!(tw.w.e.borrow().proposed.is_empty());
    // eCash pays the first before Thunder has seen it: the next
    tw.w.event(&hex(&m6t("a")), "succeeded");
    assert_eq!(look(&mut c, &tw.w).0, Some(m6t("b")));
    tw.w.event(&hex(&m6t("b")), "failed");
    assert_eq!(look(&mut c, &tw.w), (None, "no bundle is due".into()));
    let _ = t;
}

#[test]
fn same_height_by_bundle_id() {
    let mut tw = TW::with(1, 1, 3, 1 << 20);
    let (mut c, _) = tw.with_second();
    let (x, y) = if m6t("x") < m6t("y") { ("x", "y") } else { ("y", "x") };
    let a = tw.blk(tw.g(), &[("voting", 1, 1, x), ("voting", 1, 1, y)], true);
    tw.run(&mut c, a, 2);
    assert_eq!(look(&mut c, &tw.w).0, Some(m6t(x)));
}

#[test]
fn broken_answers_halt() {
    let cases: Vec<(&str, Box<dyn Fn(&mut Vec<String>)>)> = vec![
        ("bundles out of order", Box::new(|l: &mut Vec<String>| l.swap(4, 5))),
        ("nonsense about a bundle", Box::new(|l: &mut Vec<String>| l[4] = l[4].replace("voting", "paid"))),
        ("a Thunder bundle has no inputs", Box::new(|l: &mut Vec<String>| {
            let p: Vec<String> = l[4].split(' ').map(|x| x.to_string()).collect();
            let tx = bundle_tx("a");
            l[4] = format!("bundle voting {} {} {} {}", p[2], p[3], disp(&sha2(&tx)), hex(&tx));
        })),
        ("lines after the bundles", Box::new(|l: &mut Vec<String>| l.insert(6, "more".into()))),
        ("'bundle'", Box::new(|l: &mut Vec<String>| l[3] = "bundles 3".into())),
        ("its header commitment isn't the checker's", Box::new(|l: &mut Vec<String>| l[2] = "headers 9 00".into())),
        ("wrong height or state", Box::new(|l: &mut Vec<String>| l[0] = "height 9".into())),
        ("wrong height or state", Box::new(|l: &mut Vec<String>| l[1] = "state ".into())),
        ("expected 5 values to unpack, got 6", Box::new(|l: &mut Vec<String>| l[4].push_str(" x"))),
    ];
    for (why, f) in cases {
        let tw = TW::new();
        let mut c = tw.w.checker();
        let (lo, hi) = if m6t("a") < m6t("b") { ("a", "b") } else { ("b", "a") };
        let a = tw.blk(tw.g(), &[("voting", 1, 1, lo), ("voting", 1, 1, hi)], true);
        let mut l = honest(&tw, &c, a);
        f(&mut l);
        tw.lie(a, l);
        look(&mut c, &tw.w);
        assert_eq!(c.halt.clone().unwrap_or_default(), format!("the rules program gave a broken answer ({})", why));
        assert!(!c.blocks.contains_key(&a));
    }
}

// ---------------------------------------------------------------- the second opinion
/// the second program's stand-in: the rules program's answer less its headers line, with a state of its own, unless told otherwise
struct SecondStandIn {
    t: Rc<RefCell<TS>>,
    say: Rc<RefCell<Option<Box<dyn Fn(Vec<String>) -> Verdict>>>>,
}
impl Judge for SecondStandIn {
    fn check_pin(&self) -> Result<(), crate::enforcer::Stop> {
        Ok(())
    }
    fn run(&mut self, mmr: &Mmr, state: &[u8], m: &str, blk: &[u8], evd: &[u8], _: &crate::enforcer::Ecash, _: &dyn Rpc) -> Result<Verdict, crate::enforcer::Stop> {
        let n = crate::thunder_header::read(blk).unwrap().1;
        let bh = blake3(&blk[..n]);
        let (parent, ps, first) = {
            let t = self.t.borrow();
            let p = t.blocks[&bh].parent;
            (p, t.blocks[&p].state.clone(), t.blocks[&p].parent == p)
        };
        let want = if first { vec![] } else { cat(&[b"S2", &parent]) };
        if state != want.as_slice() {
            return Ok(Verdict::no("CANTTELL", "handed the wrong state"));
        }
        let v = tjudge(&self.t, mmr, &ps, m, blk, evd);
        let mut l = v.lines.clone();
        if v.word == "VALID" {
            l.remove(2);
            l[1] = format!("state {}", hex(&cat(&[b"S2", &bh])));
        }
        Ok(match &*self.say.borrow() {
            Some(f) => f(l),
            None if v.word == "VALID" => Verdict::valid(l),
            None => v,
        })
    }
}

impl TW {
    /// a checker with a second opinion: the settings name one, and the stand-in takes its place
    fn with_second(&mut self) -> (Checker, Rc<RefCell<Option<Box<dyn Fn(Vec<String>) -> Verdict>>>>) {
        let mut s2 = self.w.cfg.rules.clone();
        s2.program_sha256 = "y".into();
        self.w.cfg.second = Some(s2);
        let mut c = self.w.checker();
        let say = Rc::new(RefCell::new(None));
        c.second = Some(Box::new(SecondStandIn { t: self.t.clone(), say: say.clone() }));
        (c, say)
    }
}

#[test]
fn second_opinion_agrees() {
    let mut tw = TW::new();
    let (mut c, _) = tw.with_second();
    let a = tw.blk(tw.g(), &[("voting", 1, 1, "a")], true);
    let tip = tw.run(&mut c, a, 3);
    assert_eq!(look(&mut c, &tw.w).0, Some(m6t("a")));
    assert_eq!(c.blocks[&c.f.genesis].state, sha(b"").repeat(2));
    let st = tw.t.borrow().blocks[&tip].state.clone();
    assert_eq!(c.blocks[&tip].state, cat(&[&sha(&st), &sha(&cat(&[b"S2", &tip]))]), "both programs' states");
    for d in c.blocks[&tip].state.chunks(32) {
        assert!(std::path::Path::new(&format!("{}/states/{}", tw.w.dir, hex(d))).exists());
    }
    // the record names both programs; one made without the second isn't taken
    c.save().unwrap();
    let rec = std::fs::read_to_string(format!("{}/state", tw.w.dir)).unwrap();
    assert!(rec.contains(&format!("\"program\": \"{}+y\"", tw.w.cfg.rules.program_sha256)) || rec.contains(&format!("\"program\":\"{}+y\"", tw.w.cfg.rules.program_sha256)), "{}", &rec[..300.min(rec.len())]);
    let d = tw.w.checker();
    assert_eq!(d.blocks.len(), 5);
    tw.w.cfg.second = None;
    let e = tw.w.checker();
    assert_eq!(e.blocks.len(), 1, "made for another program");
}

#[test]
fn second_opinion_follows_branches() {
    // each block's second state comes from its own parent (the stand-in can't tell otherwise), on both branches
    let mut tw = TW::new();
    let (mut c, _) = tw.with_second();
    let a = tw.blk(tw.g(), &[("voting", 1, 1, "a")], true);
    look(&mut c, &tw.w);
    let b1 = tw.block(a);
    look(&mut c, &tw.w);
    let b2 = tw.block(a);
    let c2 = tw.block(b2);
    look(&mut c, &tw.w);
    look(&mut c, &tw.w);
    assert!(c.halt.is_none(), "{:?}", c.halt);
    for x in [a, b1, b2, c2] {
        assert!(c.blocks.contains_key(&x), "{:?}", c.why);
        assert_eq!(c.blocks[&x].state[32..], sha(&cat(&[b"S2", &x]))[..]);
    }
}

#[test]
fn without_a_second_opinion_it_follows_but_never_votes() {
    let tw = TW::new();
    let mut c = tw.w.checker();
    let a = tw.blk(tw.g(), &[("voting", 1, 1, "a")], true);
    let tip = tw.run(&mut c, a, 4);
    assert!(c.blocks.contains_key(&tip) && c.halt.is_none());
    let (want, why) = look(&mut c, &tw.w);
    assert_eq!(want, None);
    assert!(why.contains("no second opinion"), "{}", why);
    c.cycle().unwrap();
    assert!(tw.w.e.borrow().acks.is_empty());
}

#[test]
fn second_opinion_disagrees() {
    type F = Box<dyn Fn(Vec<String>) -> Verdict>;
    let cases: Vec<(&str, F)> = vec![
        ("disagrees with the rules program at height 1: \"bundle voting 0 1", Box::new(|mut l: Vec<String>| {
            l[3] = l[3].replacen("voting 0 0", "voting 0 1", 1);
            Verdict::valid(l)
        })),
        ("disagrees with the rules program at height 1: \"bundles 0\" against \"bundles 1\"", Box::new(|mut l: Vec<String>| {
            l[2] = "bundles 0".into();
            l.remove(3);
            Verdict::valid(l)
        })),
        ("disagrees with the rules program at height 1: height", Box::new(|mut l: Vec<String>| {
            l[0] = "height 2".into();
            Verdict::valid(l)
        })),
        ("disagrees with the rules program at height 1: its state can't be read", Box::new(|mut l: Vec<String>| {
            l[1] = "state zz".into();
            Verdict::valid(l)
        })),
        ("the second opinion says the block at height 1 breaks the chain's rules (spends a coin twice)", Box::new(|_| Verdict::no("INVALID", "spends a coin twice"))),
    ];
    for (why, f) in cases {
        let mut tw = TW::new();
        let (mut c, say) = tw.with_second();
        *say.borrow_mut() = Some(f);
        let a = tw.blk(tw.g(), &[("voting", 1, 1, "a")], true);
        look(&mut c, &tw.w);
        assert!(c.halt.clone().unwrap_or_default().contains(why), "{:?} not in {:?}", why, c.halt);
        assert_eq!(alarms(&c, why), 1, "an alarm says so");
        assert!(!c.blocks.contains_key(&a));
        assert_eq!(look(&mut c, &tw.w).0, None);
    }
    // a second opinion that can't tell leaves the block for later
    let mut tw = TW::new();
    let (mut c, say) = tw.with_second();
    *say.borrow_mut() = Some(Box::new(|_| Verdict::no("CANTTELL", "no events")));
    let a = tw.blk(tw.g(), &[], true);
    look(&mut c, &tw.w);
    assert!(c.halt.is_none() && !c.blocks.contains_key(&a));
    assert_eq!(c.why.get(&tw.m(a)).map(|x| x.as_str()), Some("the second opinion: CANTTELL: no events"));
    *say.borrow_mut() = None;
    tw.w.tick(1e6);
    look(&mut c, &tw.w);
    assert!(c.blocks.contains_key(&a));
}

#[test]
fn second_opinion_settings() {
    let w = World::new();
    let mut j = world_cfg(&w.dir, 2, 2, 3);
    set(at(&mut j, "rules"), "second", parse(r#"{"program": "/p2", "program_sha256": "ab"}"#));
    let c = Cfg::from_json(&j).ok().unwrap();
    let s2 = c.second.clone().unwrap();
    assert_eq!((s2.program.as_str(), s2.program_sha256.as_str(), s2.crash.ends_with("/crash2.job")), ("/p2", "ab", true));
    assert_eq!((s2.network, s2.memory_mb, s2.cpu_seconds), (c.rules.network.clone(), c.rules.memory_mb.clone(), c.rules.cpu_seconds));
    set(at(&mut j, "rules"), "second", parse(r#"{"program": "/p2", "program_sha256": "ab", "sandbox": null}"#));
    assert!(Cfg::from_json(&j).is_err());
    set(at(&mut j, "rules"), "second", Value::Null);
    assert!(Cfg::from_json(&j).ok().unwrap().second.is_none());
    // FreeBank's kind has its header's check, and no second opinion
    let mut cfg = w.cfg.clone();
    cfg.second = Some(cfg.rules.clone());
    match Checker::new(cfg, Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true) {
        Err(Fail::Stop(m)) => assert!(m.contains("only for a chain whose header names no bundle"), "{}", m),
        _ => panic!("started"),
    }
}

/// Known mode acks by ID a valid bundle someone else listed first, and Thunder's own nodes list every bundle of its: so
/// known mode now votes Thunder's bundles by ID, as ack mode does. Its want comes from decide alone, which has none without a second
/// opinion that agrees (must-never 9): then no ack, whoever listed the bundle.
#[test]
fn known_mode_acks_a_thunder_bundle_only_with_a_second_opinion_that_agrees() {
    for (case, second, agree) in [("no second opinion", false, false), ("the second opinion disagrees", true, false), ("the second opinion agrees", true, true)] {
        let mut tw = TW::new();
        tw.w.cfg.known = true;
        tw.w.cfg.template_addr = Some("127.0.0.1:1".into());
        let mut c = if second {
            let (c, say) = tw.with_second();
            if !agree {
                *say.borrow_mut() = Some(Box::new(|mut l: Vec<String>| {
                    l[2] = "bundles 0".into();
                    l.remove(3);
                    Verdict::valid(l)
                }));
            }
            c
        } else {
            tw.w.checker()
        };
        c.known.as_mut().unwrap().templates = Box::new(Enf(tw.w.e.clone()));
        let a = tw.blk(tw.g(), &[("voting", 1, 1, "a")], true);
        tw.run(&mut c, a, 3);
        {
            let mut e = tw.w.e.borrow_mut();
            e.policy = crate::known::KNOWN.into();
            e.props = vec![hex(&m6t("a"))];
        }
        {
            let k = c.known.as_mut().unwrap();
            k.up = true;
            k.rec.down = None;
        }
        let (want, why) = look(&mut c, &tw.w);
        for _ in 0..3 {
            let _ = c.known_vote(want, None);
        }
        let acks = tw.w.e.borrow().acks.clone();
        if agree {
            assert_eq!(want, Some(m6t("a")), "{}: {}", case, why);
            assert_eq!(acks, vec![hex(&m6t("a"))], "{}: acked by ID", case);
        } else {
            assert_eq!(want, None, "{}: {}", case, why);
            assert!(acks.is_empty(), "{}: no ack without agreement: {:?}", case, acks);
        }
        assert!(tw.w.e.borrow().proposed.is_empty(), "{}: nothing handed over for Thunder", case);
    }
}
