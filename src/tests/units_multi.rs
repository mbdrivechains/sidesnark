//! One program for every chain the miner backs (group.rs): the settings with "chains" and the old one-chain shape, a
//! cycle over two chains, one chain halting while the other votes on, known mode's one decision for both, the takeover guard over two
//! slots, the watchdog's clearing, and the start check. The stand-in enforcer here keeps bundles, acks and templates for every slot.

use super::*;
use crate::checker::{watchdog_guard_all, Taken};
use crate::config::{own_slots, per_chain, read_all};
use crate::enforcer::clear_votes_in;
use crate::group::Group;
use crate::known::{at_start_all, known_vote_all, read_rec, write_rec, Want, KNOWN, NONE};
use std::collections::BTreeMap;

const ALL_B: &str = "WITHDRAWAL_BUNDLE_POLICY_ALL";
const ALL_P: &str = "ACK_ALL_PROPOSALS_POLICY_ALL";
const NEW_P: &str = "ACK_ALL_PROPOSALS_POLICY_NEW_SLOTS";

// ---------------------------------------------------------------- an enforcer with every slot
/// As EnfS, for any number of slots: bundles listed on eCash (props), handed over (proposed) or stored by others (stored), explicit
/// acks, the policy, sidechain proposals and acks by name, and the template's coinbase as the enforcer builds it.
pub struct MS {
    pub policy: String,
    pub acks: Vec<(i64, String)>,
    pub props: BTreeMap<i64, Vec<String>>,
    pub proposed: Vec<(i64, String)>,
    pub stored: Vec<(i64, String)>,
    pub calls: Vec<(String, Value)>,
    pub ack_policy: String,
    pub sc_acks: Vec<(i64, String)>,
    pub sc_props: Vec<(i64, String, i64, i64)>,
    pub held: Vec<(i64, String)>,
    pub tip: String,
}
impl MS {
    pub fn new() -> MS {
        MS {
            policy: ALL_B.into(),
            acks: vec![],
            props: BTreeMap::new(),
            proposed: vec![],
            stored: vec![],
            calls: vec![],
            ack_policy: NEW_P.into(),
            sc_acks: vec![],
            sc_props: vec![],
            held: vec![(2, "aa".into()), (130, "bb".into())],
            tip: "ab".repeat(32),
        }
    }
    fn listed(&self, sl: i64) -> Vec<String> {
        self.props.get(&sl).cloned().unwrap_or_default()
    }
    fn stored_now(&self, sl: i64) -> Vec<String> {
        let mut r: Vec<String> = vec![];
        for (x, id) in self.proposed.iter().chain(self.stored.iter()) {
            if *x == sl && !r.contains(id) {
                r.push(id.clone());
            }
        }
        r
    }
    /// what the next block backs for each active slot (a position in its list), None to abstain
    fn votes(&self) -> Vec<(i64, Option<usize>)> {
        self.held
            .iter()
            .map(|(sl, _)| {
                let (props, stored) = (self.listed(*sl), self.stored_now(*sl));
                let first = |f: &dyn Fn(&String) -> bool| props.iter().position(f);
                let v = match first(&|m| self.acks.contains(&(*sl, m.clone()))) {
                    Some(i) => Some(i),
                    None if self.policy.ends_with("_NONE") => None,
                    None if self.policy.ends_with("_ALARM") => Some(0xfe),
                    None if self.policy.ends_with("_KNOWN") => first(&|m| stored.contains(m)),
                    None => first(&|_| true),
                };
                (*sl, v)
            })
            .collect()
    }
    fn coinbase(&self) -> Vec<u8> {
        let mut outs: Vec<Vec<u8>> = vec![cat(&[b"\x76\xa9\x14", &[7u8; 20], b"\x88\xac"])];
        for (sl, _) in &self.held {
            let props = self.listed(*sl);
            if let Some(m) = self.stored_now(*sl).iter().filter(|x| !props.contains(x)).min() {
                outs.push(cat(&[b"\x6a\x25\xd4\x5a\xa9\x43", &[*sl as u8], &unhex(m)]));
            }
        }
        let votes = self.votes();
        if votes.iter().any(|v| v.1.is_some()) {
            let mut d = vec![0xd7, 0x7d, 0x17, 0x76, 1];
            d.extend(votes.iter().map(|v| v.1.unwrap_or(0xff) as u8));
            outs.push(cat(&[&[0x6a, d.len() as u8], &d]));
        }
        let mut tx = vec![1, 0, 0, 0, 1];
        tx.extend_from_slice(&ZERO);
        tx.extend_from_slice(&[0xff; 4]);
        tx.extend_from_slice(&[4, 3, 1, 2, 3]);
        tx.extend_from_slice(&[0xff; 4]);
        tx.push(outs.len() as u8);
        for (i, o) in outs.iter().enumerate() {
            tx.extend_from_slice(&(if i == 0 { 5_000_000_000u64 } else { 0 }).to_le_bytes());
            tx.push(o.len() as u8);
            tx.extend_from_slice(o);
        }
        tx.extend_from_slice(&[0; 4]);
        tx
    }
    /// what the template backs for a slot: the bundle's ID, or None
    fn backs(&self, sl: i64) -> Option<String> {
        self.votes().into_iter().find(|v| v.0 == sl).and_then(|v| v.1).and_then(|i| self.listed(sl).get(i).cloned())
    }
    fn answer(&mut self, m: &str, req: &Value) -> Result<Value, CallFailed> {
        self.calls.push((m.to_string(), req.clone()));
        let hexo = |x: &str| obj(vec![("hex", s(x))]);
        let slot_of = |k: &str| req.get(k).and_then(|x| x.as_int()).unwrap_or(0);
        Ok(match m {
            "GetWithdrawalBundleProposals" => {
                let sl = slot_of("sidechainId");
                obj(vec![("proposals", Value::Arr(self.listed(sl).iter().map(|x| obj(vec![("m6id", hexo(x))])).collect()))])
            }
            "GetBlockProducerState" => obj(vec![
                ("withdrawalBundlePolicy", s(&self.policy)),
                ("explicitBundleAcks", Value::Arr(self.acks.iter().map(|(sl, x)| obj(vec![("sidechainNumber", json::int(*sl)), ("m6id", hexo(x))])).collect())),
                ("ackPolicy", s(&self.ack_policy)),
                ("explicitAcks", Value::Arr(self.sc_acks.iter().map(|(sl, h)| obj(vec![("sidechainNumber", json::int(*sl)), ("descriptionSha256dHash", hexo(h))])).collect())),
            ]),
            "SetWithdrawalBundlePolicy" => {
                self.policy = req.get("policy").unwrap().as_str().unwrap().to_string();
                obj(vec![])
            }
            "SetWithdrawalBundleAck" => {
                let x = (slot_of("sidechainNumber"), req.get("m6id").unwrap().get("hex").unwrap().as_str().unwrap().to_string());
                self.acks.retain(|a| *a != x);
                if req.get("ack") == Some(&Value::Bool(true)) {
                    self.acks.push(x);
                }
                obj(vec![])
            }
            "ProposeWithdrawalBundle" => {
                let tx = unbase64(req.get("transaction").and_then(|x| x.as_str()).unwrap_or(""));
                self.proposed.push((slot_of("sidechainId"), hex(&sha2(&tx))));
                obj(vec![])
            }
            "GetSidechainProposals" => obj(vec![(
                "sidechainProposals",
                Value::Arr(
                    self.sc_props
                        .iter()
                        .map(|(sl, h, n, a)| obj(vec![("sidechainNumber", json::int(*sl)), ("descriptionSha256dHash", hexo(h)), ("voteCount", json::int(*n)), ("proposalAge", json::int(*a))]))
                        .collect(),
                ),
            )]),
            "GetSidechains" => obj(vec![(
                "sidechains",
                Value::Arr(self.held.iter().map(|(sl, d)| obj(vec![("sidechainNumber", json::int(*sl)), ("description", hexo(d)), ("activationHeight", json::int(5))])).collect()),
            )]),
            "GetChainInfo" => chain_info("NETWORK_MAINNET", 6048, 12096),
            "GetChainTip" => obj(vec![("blockHeaderInfo", obj(vec![("blockHash", hexo(&self.tip))]))]),
            "getblocktemplate" => obj(vec![("previousblockhash", s(&self.tip)), ("coinbasetxn", obj(vec![("data", s(&hex(&self.coinbase())))]))]),
            "SetAckAllProposals" => {
                self.ack_policy = req.get("policy").unwrap().as_str().unwrap().to_string();
                obj(vec![])
            }
            "SetSidechainAck" => {
                let x = (slot_of("sidechainNumber"), req.get("descriptionSha256dHash").unwrap().get("hex").unwrap().as_str().unwrap().to_string());
                self.sc_acks.retain(|a| *a != x);
                if req.get("ack") == Some(&Value::Bool(true)) {
                    self.sc_acks.push(x);
                }
                obj(vec![])
            }
            _ => obj(vec![]),
        })
    }
}
#[derive(Clone)]
pub struct ME(pub Rc<RefCell<MS>>);
impl Rpc for ME {
    fn call(&self, _service: &str, m: &str, req: &Value) -> Result<Value, CallFailed> {
        self.0.borrow_mut().answer(m, req)
    }
}

// ---------------------------------------------------------------- two chains in one program
/// FreeBank's kind, slot 130 and slot 2, each a World of its own (its own blocks and mirrors), one enforcer, one program folder
pub struct Two {
    pub w: [World; 2],
    pub e: Rc<RefCell<MS>>,
    pub gdir: String,
    pub g: Group,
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
fn chk(w: &World, e: &Rc<RefCell<MS>>) -> Checker {
    w.s.borrow_mut().runs = 0;
    let mut c = Checker::new(w.cfg.clone(), Box::new(ME(e.clone())), Box::new(R { s: w.s.clone() }), true).ok().unwrap();
    w.seams(&mut c);
    c.load().ok().expect("load");
    c.sync().unwrap();
    c
}
impl Two {
    pub fn new(known: bool) -> Two {
        let gdir = tmpdir();
        let w = [world(130, &gdir, known), world(2, &gdir, known)];
        let e = Rc::new(RefCell::new(MS::new()));
        let cs = vec![chk(&w[0], &e), chk(&w[1], &e)];
        let mut g = Group::new(cs, true);
        if known {
            g.cs[0].known.as_mut().unwrap().templates = Box::new(ME(e.clone()));
        }
        Two { w, e, gdir, g }
    }
    /// each chain's bundle (tag) made and buried, so each backs it: slot 130 "a", slot 2 "b"
    pub fn bundles(&mut self) {
        for (i, tag) in [(0, "a"), (1, "b")] {
            let (w, c) = (&self.w[i], &mut self.g.cs[i]);
            let t = run(w, c, w.g, 4);
            let t = w.make(t, tag);
            run(w, c, t, 3);
        }
    }
    pub fn tick(&self) {
        for w in &self.w {
            let st = w.s.borrow().step;
            w.tick(st);
        }
    }
    pub fn list(&self, sl: i64, tag: &str) {
        self.e.borrow_mut().props.entry(sl).or_default().push(hex(&m6(tag)));
    }
    pub fn acks(&self) -> Vec<(i64, String)> {
        let mut a = self.e.borrow().acks.clone();
        a.sort();
        a
    }
    fn status(&self) -> Value {
        parse(&String::from_utf8(std::fs::read(format!("{}/status.json", self.gdir)).unwrap()).unwrap())
    }
    fn heard(&self, i: usize, kind: &str, x: &str) -> usize {
        self.g.cs[i].heard.as_ref().unwrap().iter().filter(|(k, t)| k == kind && t.contains(x)).count()
    }
}

// ---------------------------------------------------------------- the settings
fn top(dir: &str, chains: &str) -> Value {
    let base = world_cfg(dir, 2, 2, 3);
    let mut b = match base {
        Value::Obj(kv) => kv,
        _ => unreachable!(),
    };
    b.retain(|(k, _)| k != "slot" && k != "format" && k != "format_sha256");
    let mut v = Value::Obj(b);
    set(&mut v, "chains", parse(chains));
    v
}
/// a data file for slot n in dir, and its pin
fn data_file(dir: &str, n: i64) -> (String, String) {
    let f = format!("{}/f{}", dir, n);
    let d = FMT.replace("\"slot\": 130", &format!("\"slot\": {}", n));
    std::fs::write(&f, &d).unwrap();
    (f, hex(&sha(d.as_bytes())))
}

#[test]
fn old_shape_is_one_chain_with_its_files_where_they_were() {
    let dir = tmpdir();
    let c = world_cfg(&dir, 2, 2, 3);
    let (each, multi) = per_chain(&c).unwrap();
    assert_eq!((each, multi), (vec![c.clone()], false), "the file itself, as a checker of one chain reads it");
    let (cfgs, multi) = read_all(&c).unwrap();
    assert!(!multi && cfgs.len() == 1);
    assert_eq!((cfgs[0].dir.clone(), cfgs[0].gdir.clone(), cfgs[0].slot), (dir.clone(), dir.clone(), 130), "the program's own files stay in its folder");
    assert_eq!(own_slots(&c).unwrap(), vec![130]);
}

#[test]
fn chains_take_the_top_level_keys_as_defaults() {
    let dir = tmpdir();
    let (f130, p130) = data_file(&dir, 130);
    let (f2, p2) = data_file(&dir, 2);
    let other = format!("{}/two", dir);
    let c = top(
        &dir,
        &format!(
            r#"[{{"slot": 130, "format": "{}", "format_sha256": "{}"}},
                {{"slot": 2, "format": "{}", "format_sha256": "{}", "dir": "{}", "depth": 9, "propose": false, "sources": ["m1", "m2"],
                  "rules": {{"program": "/bin/true", "program_sha256": "y", "last_height": 5, "network": "n", "family": "g", "args": ["-x"], "cpu_seconds": 2, "memory_mb": 50}}}}]"#,
            f130, p130, f2, p2, other
        ),
    );
    let (cfgs, multi) = read_all(&c).unwrap();
    assert!(multi);
    let (a, b) = (&cfgs[0], &cfgs[1]);
    assert_eq!((a.slot, b.slot), (130, 2));
    assert_eq!((a.dir.clone(), b.dir.clone()), (format!("{}/130", dir), other), "its own folder: given, or the top one's /<slot>");
    assert_eq!((a.gdir.clone(), b.gdir.clone()), (dir.clone(), dir.clone()), "one folder for the program's own files");
    assert_eq!((a.depth, b.depth, a.propose, b.propose), (2, 9, true, false), "a chain's key over the top-level default");
    assert_eq!((a.sources.clone(), b.sources.clone()), (vec!["sim".to_string()], vec!["m1".to_string(), "m2".to_string()]));
    assert_eq!((a.rules.program.as_str(), b.rules.program.as_str(), b.rules.family.as_str()), ("/dev/null", "/bin/true", "g"), "rules replaced whole");
    assert_eq!((a.enforcer.clone(), a.poll), (b.enforcer.clone(), b.poll), "one enforcer, one poll");
    assert_eq!(own_slots(&c).unwrap(), vec![130, 2]);
}

#[test]
fn chains_refused() {
    let dir = tmpdir();
    let (f130, p130) = data_file(&dir, 130);
    let (f2, p2) = data_file(&dir, 2);
    let one = format!(r#"{{"slot": 130, "format": "{}", "format_sha256": "{}"}}"#, f130, p130);
    let two = format!(r#"{{"slot": 2, "format": "{}", "format_sha256": "{}"}}"#, f2, p2);
    let refused = |c: Value, why: &str| {
        let e = read_all(&c).err().unwrap_or_else(|| panic!("not refused: {}", why)).0;
        assert!(e.contains(why), "{:?} doesn't say {:?}", e, why);
    };
    for k in ["enforcer", "template_addr", "bundle_mode", "poll", "watchdog_seconds", "cycle_seconds", "retry_seconds", "doubt_blocks", "doubt_seconds"] {
        let bad = two.replacen('{', &format!(r#"{{"{}": 1, "#, k), 1);
        refused(top(&dir, &format!("[{}, {}]", one, bad)), "goes at the top");
    }
    refused(top(&dir, &format!("[{}, {}]", one, one)), "named twice");
    refused(top(&dir, "[]"), "at least one chain");
    refused(top(&dir, "{}"), "at least one chain");
    refused(top(&dir, &format!("[{}, 7]", one)), "chain 2 must be an object");
    refused(top(&dir, &format!(r#"[{}, {{"format": "x"}}]"#, one)), "chain 2: \"slot\"");
    refused(top(&dir, &format!("[{}, {}]", one, two.replacen('{', &format!(r#"{{"dir": "{}/", "#, dir), 1))), "each chain keeps its own record");
    refused(top(&dir, &format!("[{}, {}]", one, two.replacen('{', &format!(r#"{{"dir": "{}/130", "#, dir), 1))), "each chain keeps its own record");
    let mut c = top(&dir, &format!("[{}, {}]", one, two));
    set(&mut c, "slot", json::int(130));
    refused(c, "neither goes at the top");
    // a data file for another slot: no votes touched for any
    let c = top(&dir, &format!("[{}, {}]", one, two.replace("\"slot\": 2", "\"slot\": 3")));
    assert!(own_slots(&c).unwrap_err().0.contains("no votes touched"));
    assert!(read_all(&top(&dir, &format!("[{}, {}]", one, two))).is_ok(), "the two as they are");
}

// ---------------------------------------------------------------- ack mode
#[test]
fn two_chains_each_ack_their_own_bundle() {
    let mut t = Two::new(false);
    t.bundles();
    t.list(130, "a");
    t.list(2, "b");
    t.tick();
    t.g.cycle().ok().unwrap();
    assert_eq!(t.acks(), vec![(2, hex(&m6("b"))), (130, hex(&m6("a")))], "each chain acks its own slot's bundle");
    assert_eq!(t.e.borrow().policy, NONE);
    let st = t.status();
    assert_eq!(st.get("slots").unwrap(), &parse("[130, 2]"));
    assert_eq!(st.get("mode").and_then(|x| x.as_str()), Some("ack"));
    let ch = st.get("chains").unwrap();
    for (sl, tag) in [("130", "a"), ("2", "b")] {
        let c = ch.get(sl).unwrap_or_else(|| panic!("no section for slot {}", sl));
        assert_eq!(c.get("backing").and_then(|x| x.as_str()), Some(crate::util::disp(&m6(tag)).as_str()));
        assert_eq!((c.get("voting"), c.get("halted")), (Some(&Value::Bool(true)), Some(&Value::Null)));
    }
    assert!(std::path::Path::new(&format!("{}/heartbeat", t.gdir)).exists(), "one heartbeat, in the program's folder");
    for i in 0..2 {
        assert!(std::path::Path::new(&format!("{}/status.json", t.g.cs[i].dir)).exists(), "each chain's own status too");
        assert!(!std::path::Path::new(&format!("{}/heartbeat", t.g.cs[i].dir)).exists());
    }
    // a third slot's ack is no one's here: left alone
    t.e.borrow_mut().acks.push((7, "77".repeat(32)));
    t.tick();
    t.g.cycle().ok().unwrap();
    assert!(t.acks().contains(&(7, "77".repeat(32))));
}

#[test]
fn one_chain_halts_the_other_votes_on() {
    let mut t = Two::new(false);
    t.bundles();
    t.list(130, "a");
    t.list(2, "b");
    t.tick();
    t.g.cycle().ok().unwrap();
    assert_eq!(t.acks().len(), 2, "set-up: both backed");
    // slot 2's folder becomes unwritable: its record can't be saved
    let d2 = t.g.cs[1].dir.clone();
    std::fs::remove_dir_all(&d2).unwrap();
    std::fs::write(&d2, b"not a folder").unwrap();
    t.tick();
    assert!(t.g.cycle().is_ok(), "the program goes on");
    assert!(t.g.again, "a halt asks for a cycle at the next poll");
    assert_eq!(t.heard(1, "ALARM", "can't go on"), 1);
    assert!(t.g.due());
    t.g.cycle().ok().unwrap();
    assert_eq!(t.acks(), vec![(130, hex(&m6("a")))], "slot 2's vote is gone; slot 130 still backs its bundle");
    let st = t.status();
    let c2 = st.get("chains").unwrap().get("2").unwrap();
    assert!(c2.get("halted").and_then(|x| x.as_str()).unwrap().contains("can't go on"), "{:?}", c2);
    assert_eq!(st.get("chains").unwrap().get("130").unwrap().get("halted"), Some(&Value::Null));
    // and it stays out, cycle after cycle, while slot 130 goes on
    for _ in 0..2 {
        t.tick();
        t.g.cycle().ok().unwrap();
    }
    assert_eq!(t.acks(), vec![(130, hex(&m6("a")))]);
    assert_eq!(t.heard(1, "ALARM", "can't go on"), 1, "said once");
}

#[test]
fn a_chains_rules_program_fails_it_abstains_alone() {
    let mut t = Two::new(false);
    t.bundles();
    t.list(130, "a");
    t.list(2, "b");
    t.tick();
    t.g.cycle().ok().unwrap();
    assert_eq!(t.acks().len(), 2, "set-up: both backed");
    // slot 2's rules program gives a broken answer for its next block: that chain pauses, as one chain always did
    t.w[1].over(Box::new(|_, _, _, _, _| crate::rules::Verdict::valid(vec!["END".to_string()])));
    let tip = t.w[1].last_block();
    t.w[1].block(tip);
    let tip = t.w[0].last_block();
    t.w[0].block(tip);
    t.tick();
    t.g.cycle().ok().unwrap();
    assert!(t.g.cs[1].halt.as_deref().unwrap_or("").contains("broken answer"), "{:?}", t.g.cs[1].halt);
    assert_eq!(t.acks(), vec![(130, hex(&m6("a")))], "slot 2 abstains; slot 130 backs its bundle");
    assert!(t.g.cs[0].halt.is_none());
}

#[test]
fn guard_watches_every_slot_in_one_record() {
    let mut t = Two::new(false);
    let (h2, h130, h7) = ("02".repeat(32), "13".repeat(32), "07".repeat(32));
    {
        let mut e = t.e.borrow_mut();
        e.ack_policy = ALL_P.into();
        e.held.push((7, "cc".into()));
        e.sc_props = vec![(2, h2.clone(), 3, 10), (7, h7.clone(), 1, 4)];
    }
    let tk = t.g.cs[0].guard().ok().unwrap();
    assert_eq!(tk.iter().map(|x| x.hash.clone()).collect::<Vec<_>>(), vec![h2.clone()], "a takeover of slot 2, which the second chain watches");
    {
        let e = t.e.borrow();
        assert_eq!(e.ack_policy, NEW_P, "the enforcer kept from acking it");
        assert_eq!(e.sc_acks, vec![(7, h7.clone())], "slot 7 isn't watched: acked by name, as ALL did");
    }
    assert_eq!(crate::checker::read_guard(&t.gdir).unwrap(), Some(Taken { pool: ALL_P.into(), added: vec![(7, h7.clone())] }), "one record, in the program's folder");
    for i in 0..2 {
        assert!(!std::path::Path::new(&format!("{}/guard", t.g.cs[i].dir)).exists() || t.g.cs[i].dir == t.gdir);
    }
    assert!(t.g.cs[1].watch.is_empty() && t.g.cs[1].taken.is_none(), "only the first chain guards");
    // a takeover of slot 130 too; then both go
    t.e.borrow_mut().sc_props.push((130, h130.clone(), 1, 2));
    assert_eq!(t.g.cs[0].guard().ok().unwrap().len(), 2);
    t.e.borrow_mut().sc_props.retain(|p| p.0 == 7);
    t.g.cs[0].guard().ok().unwrap();
    assert_eq!(t.e.borrow().ack_policy, ALL_P, "no takeover of slot 2 or 130 pending: the pool's own setting back");
    assert_eq!(crate::checker::read_guard(&t.gdir).unwrap(), None);
    assert_eq!(t.heard(0, "info", "no takeover of slot 130 or 2 is pending"), 1);
}

#[test]
fn watchdog_clears_every_watched_slot() {
    let dir = tmpdir();
    let e = Rc::new(RefCell::new(MS::new()));
    {
        let mut m = e.borrow_mut();
        m.acks = vec![(130, "01".repeat(32)), (2, "02".repeat(32)), (7, "07".repeat(32))];
        m.ack_policy = ALL_P.into();
    }
    assert_eq!(clear_votes_in(&ME(e.clone()), &[130, 2]).unwrap(), 2);
    assert_eq!((e.borrow().acks.clone(), e.borrow().policy.clone()), (vec![(7, "07".repeat(32))], NONE.to_string()), "another slot's ack stays");
    let t = watchdog_guard_all(&ME(e.clone()), &dir, &[130, 2]).ok().unwrap().unwrap();
    assert!(t.contains("a takeover of slot 130 or 2 would be acked"), "{}", t);
    assert_eq!(e.borrow().ack_policy, NEW_P);
}

// ---------------------------------------------------------------- known mode: one decision for both
const A: &[u8] = b"bundle a";
const B: &[u8] = b"bundle b";
fn id(t: &[u8]) -> String {
    hex(&sha2(t))
}
fn x() -> String {
    "5a".repeat(32)
}
impl Two {
    /// known mode, down as every start begins, enforcer at KNOWN; A for slot 130 and B for slot 2 handed over and listed
    fn known() -> Two {
        let mut t = Two::new(true);
        {
            let mut e = t.e.borrow_mut();
            e.policy = KNOWN.into();
            e.proposed = vec![(130, id(A)), (2, id(B))];
            e.props.insert(130, vec![id(A)]);
            e.props.insert(2, vec![id(B)]);
        }
        let k = t.g.cs[0].known.as_mut().unwrap();
        k.rec.handed = vec![id(A), id(B)];
        k.rec.down = Some("starting".into());
        write_rec(&t.gdir, &k.rec).unwrap();
        t
    }
    fn wants(&self, a: Option<&[u8]>, b: Option<&[u8]>) -> Vec<Want> {
        [a, b].iter().map(|t| (t.map(sha2), t.map(|t| t.to_vec()))).collect()
    }
    fn vote(&mut self, a: Option<&[u8]>, b: Option<&[u8]>) -> Vec<bool> {
        let w = self.wants(a, b);
        known_vote_all(&mut self.g.cs, &w).ok().unwrap()
    }
    fn up(&self) -> bool {
        self.g.cs[0].known.as_ref().unwrap().up
    }
    fn down_why(&self) -> String {
        read_rec(&self.gdir).unwrap().unwrap().down.unwrap_or_default()
    }
}

#[test]
fn known_comes_back_once_both_are_clean() {
    let mut t = Two::known();
    assert_eq!(t.vote(Some(A), Some(B)), vec![true, true]);
    assert!(t.up(), "both clean: KNOWN back");
    let e = t.e.borrow();
    assert_eq!((e.policy.as_str(), e.acks.len()), (KNOWN, 0), "its own acks gone, KNOWN set");
    assert_eq!((e.backs(130), e.backs(2)), (Some(id(A)), Some(id(B))), "KNOWN backs each slot's valid bundle");
    drop(e);
    assert_eq!(read_rec(&t.gdir).unwrap().unwrap().down, None, "one record, in the program's folder");
    assert!(t.heard(0, "info", "nothing for slot 130 or 2 but the bundle") == 1);
    // and stays up while both are clean
    assert_eq!(t.vote(Some(A), Some(B)), vec![true, true]);
    assert!(t.up());
}

#[test]
fn known_waits_for_every_chain() {
    let mut t = Two::known();
    t.g.cs[1].in_doubt = Some("the sidechain switched to another branch".into());
    t.vote(Some(A), Some(B));
    assert!(!t.up(), "slot 2 in doubt: KNOWN stays off for both");
    assert_eq!(t.e.borrow().policy, NONE, "ack mode meanwhile");
    assert!(t.g.cs[0].known.as_ref().unwrap().until.as_deref().unwrap().starts_with("slot 2: in doubt"));
    assert_eq!(t.acks(), vec![(2, id(B)), (130, id(A))], "meanwhile each slot backed by ack");
    t.g.cs[1].in_doubt = None;
    t.vote(Some(A), Some(B));
    assert!(t.up(), "clean now");
}

#[test]
fn either_chains_trouble_takes_it_down_named() {
    for bad_slot in [2i64, 130] {
        let mut t = Two::known();
        t.vote(Some(A), Some(B));
        assert!(t.up(), "set-up: up");
        // a stranger's bundle, stored and first in that slot's list: KNOWN would back it
        {
            let mut e = t.e.borrow_mut();
            e.stored.push((bad_slot, x()));
            e.props.get_mut(&bad_slot).unwrap().insert(0, x());
        }
        let r = t.vote(Some(A), Some(B));
        assert!(!t.up(), "slot {}: down", bad_slot);
        let why = t.down_why();
        assert!(why.starts_with(&format!("slot {}: the enforcer's next block would back bundle", bad_slot)), "{}", why);
        assert_eq!(t.e.borrow().policy, NONE);
        assert!(read_rec(&t.gdir).unwrap().unwrap().bad.contains(&x()));
        // down mid-cycle: every chain gets its ack-mode vote at once, not one block later
        assert_eq!(t.acks(), vec![(2, id(B)), (130, id(A))], "slot {}", bad_slot);
        assert_eq!(r, vec![true, true]);
        assert_eq!(t.heard(0, "ALARM", "backs the valid bundles of every chain it watches (slot 130 or 2)"), 1);
        // went down while running: back only at a restart
        t.vote(Some(A), Some(B));
        assert!(!t.up());
    }
}

#[test]
fn known_down_when_any_chain_is_in_doubt_while_up() {
    let mut t = Two::known();
    t.vote(Some(A), Some(B));
    assert!(t.up());
    t.g.cs[0].in_doubt = Some("the enforcer's eCash tip went back".into());
    t.vote(Some(A), Some(B));
    assert!(!t.up());
    assert!(t.down_why().starts_with("slot 130: in doubt: the enforcer's eCash tip went back"), "{}", t.down_why());
}

#[test]
fn known_removes_strangers_acks_for_every_watched_slot() {
    let mut t = Two::known();
    t.vote(Some(A), Some(B));
    t.e.borrow_mut().acks = vec![(2, x()), (7, "07".repeat(32))];
    t.vote(Some(A), Some(B));
    assert!(!t.acks().contains(&(2, x())), "slot 2's stranger ack removed");
    assert!(t.acks().contains(&(7, "07".repeat(32))), "an unwatched slot's left");
    assert!(!t.up(), "a stranger's ack takes known mode down");
    assert!(t.g.cs[0].known.as_ref().unwrap().rec.down.as_deref().unwrap_or("").contains("slot 2: someone else added an explicit ack"));
    assert_eq!(t.heard(1, "ALARM", "someone added a vote for"), 1, "said by slot 2's chain");
}

#[test]
fn known_hands_over_per_chain_allow_list() {
    let mut t = Two::known();
    // slot 2's headers name no bundle: it may not hand any over; slot 130 still does
    t.g.cs[1].f.header_names_bundle = false;
    {
        let mut e = t.e.borrow_mut();
        e.proposed.clear();
        e.props.clear();
    }
    t.g.cs[0].known.as_mut().unwrap().rec.handed.clear();
    for c in t.g.cs.iter_mut() {
        c.sent_at = -99;
    }
    t.vote(Some(A), Some(B));
    let p = t.e.borrow().proposed.clone();
    assert_eq!(p, vec![(130, id(A))], "only slot 130's bundle handed over");
    assert!(read_rec(&t.gdir).unwrap().unwrap().handed == vec![id(A)], "its record has it, written first");
    assert!(t.up(), "a refused chain doesn't keep KNOWN off");
}

#[test]
fn start_check_reads_every_slot() {
    let dir = tmpdir();
    let e = Rc::new(RefCell::new(MS::new()));
    {
        let mut m = e.borrow_mut();
        m.policy = KNOWN.into();
        m.stored = vec![(2, x())];
        m.props.insert(2, vec![x()]);
    }
    let said = at_start_all(&ME(e.clone()), &ME(e.clone()), &dir, &[130, 2]).unwrap();
    assert_eq!(said.len(), 1, "{:?}", said);
    assert!(said[0].contains(&format!("for slot 2, which this checker didn't hand over")), "{}", said[0]);
    let r = read_rec(&dir).unwrap().unwrap();
    assert_eq!((r.bad, r.down.is_some()), (vec![x()], true));
}

#[test]
fn known_status_has_every_slot() {
    let mut t = Two::known();
    t.vote(Some(A), Some(B));
    let st = crate::known::known_status_all(&t.g.cs);
    assert_eq!(st.get("state").and_then(|x| x.as_str()), Some("up"));
    let sl = st.get("slots").unwrap();
    assert!(sl.get("130").unwrap().get("backs").unwrap().as_str().is_some() && sl.get("2").unwrap().get("backs").unwrap().as_str().is_some(), "{}", json::dump(&st));
}
