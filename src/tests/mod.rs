//! Made-up chains for testing the real checker's own following, deciding and voting code, in memory. Only eCash, the mirrors, the
//! enforcer and the rules program are stand-ins. Tests side by side are fine: one that counts the process's open files or threads
//! re-runs itself alone in a child process (alone()).

#![allow(dead_code)]
mod units_a;
mod units_b;
mod units_c;
mod units_d;
mod attacks;
mod attacks_rust_a;
mod attacks_rust_b;
mod attacks_rust_c;
mod attacks_rust_d;
mod units_e;
mod units_f;
mod units_known;
mod units_multi;
mod units_thunder;
mod units_proofs;
mod units_start;
mod units_override;

use crate::checker::Checker;
use crate::config::Cfg;
use crate::enforcer::{CallFailed, Ecash, Info, Rpc, Stop};
use crate::format::{strip_inputs, Format};
use crate::json::{self, obj, s, Value};
use crate::mmr::Mmr;
use crate::rules::{Judge, Verdict};
use crate::util::{hex, raw, sha, sha2, H32, ZERO};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

pub const GEN: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub const FMT: &str = r#"{"slot": 130, "name": "sim", "genesis": "1111111111111111111111111111111111111111111111111111111111111111", "header": ["version", "prev", "merkle", "time", "bundle", "l1"], "commitment": {"hash": "sha256d", "tag": "sim", "fields": ["version", "prev", "merkle", "bundle"]}}"#;

// ---------------------------------------------------------------- small things
static N: AtomicUsize = AtomicUsize::new(0);
/// a new empty folder of our own, under the system's temporary folder (TMPDIR). The first call clears the folders of earlier runs whose
/// process has ended: a test run has no last step to clear its own
pub fn tmpdir() -> String {
    static CLEARED: std::sync::Once = std::sync::Once::new();
    CLEARED.call_once(|| {
        for e in std::fs::read_dir(std::env::temp_dir()).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(pid) = name.strip_prefix("bcu-").and_then(|p| p.parse::<u32>().ok()) {
                if pid != std::process::id() && !std::path::Path::new(&format!("/proc/{}", pid)).exists() {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
    });
    let d = format!("{}/bcu-{}/{}", std::env::temp_dir().display(), std::process::id(), N.fetch_add(1, Ordering::SeqCst));
    std::fs::create_dir_all(&d).unwrap();
    d
}
pub fn urandom(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
    b
}
pub fn h32(b: &[u8]) -> H32 {
    b.try_into().unwrap()
}
pub fn unhex(s: &str) -> Vec<u8> {
    crate::util::unhex(s).unwrap()
}
pub fn rep(b: u8, n: usize) -> Vec<u8> {
    vec![b; n]
}
pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}
pub fn parse(t: &str) -> Value {
    json::parse(t).unwrap()
}
pub fn unbase64(t: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'+' => 62,
            _ => 63,
        }
    };
    let mut out = vec![];
    for ch in t.trim_end_matches('=').as_bytes().chunks(4) {
        let n = ch.iter().enumerate().fold(0u32, |n, (i, c)| n | val(*c) << (18 - 6 * i));
        for i in 0..ch.len().saturating_sub(1) {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    out
}

/// For a test that measures the whole process (its open files, its threads, its peak memory): cargo test runs tests side by side, and
/// theirs would count too. The test runs again in a process of its own, alone (the same test binary, filtered to it), and passes only
/// if it passes there. -> true in that process, where the test goes on to measure; false in the first, where its verdict is checked.
/// Call it first: `if !alone(module_path!(), "name") { return; }`.
pub fn alone(module: &str, test: &str) -> bool {
    let name = format!("{}::{}", module.split_once("::").map(|x| x.1).unwrap_or(module), test); // without the crate's name
    if std::env::var("SIDESNARK_TEST_ALONE").ok().as_deref() == Some(name.as_str()) {
        return true;
    }
    let o = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name.as_str(), "--exact", "--test-threads=1"])
        .env("SIDESNARK_TEST_ALONE", &name)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(o.status.success() && out.contains("test result: ok. 1 passed"), "{}, run alone in a process of its own:\n{}", name, out);
    false
}
/// set a key in an object, adding it at the end if it is new
pub fn set(v: &mut Value, k: &str, x: Value) {
    if let Value::Obj(o) = v {
        match o.iter_mut().find(|(a, _)| a == k) {
            Some(p) => p.1 = x,
            None => o.push((k.to_string(), x)),
        }
    } else {
        panic!("not an object");
    }
}
pub fn del(v: &mut Value, k: &str) {
    if let Value::Obj(o) = v {
        o.retain(|(a, _)| a != k);
    }
}
pub fn at<'a>(v: &'a mut Value, k: &str) -> &'a mut Value {
    match v {
        Value::Obj(o) => &mut o.iter_mut().find(|(a, _)| a == k).unwrap().1,
        _ => panic!("not an object"),
    }
}
pub fn arr_mut(v: &mut Value) -> &mut Vec<Value> {
    match v {
        Value::Arr(a) => a,
        _ => panic!("not a list"),
    }
}

pub fn bundle_tx(tag: &str) -> Vec<u8> {
    // a tag that starts "big": about 49 kB, near the largest FreeBank makes, from one more output that carries data
    let big = tag.starts_with("big");
    let data: Vec<u8> = if big { cat(&[&[0; 8], b"\xfd", &49_000u16.to_le_bytes(), &[0x6a; 49_000]]) } else { vec![] };
    cat(&[
        b"\x02\x00\x00\x00\x01",
        &ZERO,
        &[0xff; 4],
        b"\x01\x51",
        &[0xff; 4],
        if big { b"\x03" } else { b"\x02" },
        &[0; 8],
        b"\x0a\x6a\x08",
        &[0; 8],
        &1000u64.to_le_bytes(),
        b"\x19\x76\xa9\x14",
        &sha(tag.as_bytes())[..20],
        b"\x88\xac",
        &data,
        &[0; 4],
    ])
}
pub fn m6(tag: &str) -> H32 {
    sha2(&strip_inputs(&bundle_tx(tag)).unwrap())
}

/// the settings every World starts from, as JSON
pub fn world_cfg(dir: &str, depth: i64, min_lead: i64, max_unmatched: i64) -> Value {
    world_cfg_for(FMT, dir, depth, min_lead, max_unmatched)
}
pub fn world_cfg_for(fmt: &str, dir: &str, depth: i64, min_lead: i64, max_unmatched: i64) -> Value {
    let d = fmt.as_bytes();
    std::fs::write(format!("{}/f", dir), d).unwrap();
    parse(&format!(
        r#"{{"slot": 130, "enforcer": "127.0.0.1:1", "dir": "{dir}", "format": "{dir}/f", "format_sha256": "{}", "sources": ["sim"], "source_timeout": 1,
           "max_block": 1048576, "max_evidence": 1048576, "depth": {depth}, "min_lead": {min_lead}, "max_unmatched": {max_unmatched}, "propose": true, "propose_every": 3, "poll": 1,
           "rules": {{"program": "/dev/null", "program_sha256": "x", "last_height": 1000000, "network": "n", "family": "f", "args": [], "cpu_seconds": 1, "memory_mb": 99}}}}"#,
        hex(&sha(d))
    ))
}

// ---------------------------------------------------------------- the World: eCash, the sidechain's published blocks, the truth
#[derive(Clone, Debug)]
pub struct SimBlock {
    pub height: i64,
    pub ok: bool,
    pub self_ok: bool,
    pub bundle: Option<(i64, Vec<u8>)>,
    pub parent: Option<H32>,
    pub l1: Option<String>,
    pub hidden: bool,
    pub h: Vec<u8>,
    pub status: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Lie {
    pub word: Option<String>,
    pub said: Option<String>,
}
pub fn lie(word: &str, said: &str) -> Lie {
    Lie { word: Some(word.into()), said: Some(said.into()) }
}
pub fn fp_lie() -> Lie {
    lie("REFUSED", "evidence: wrong fingerprint")
}

pub type Over = Box<dyn FnMut(&Mmr, &[u8], &str, &[u8], &[u8]) -> Verdict>;

pub struct W {
    pub chain: Vec<String>,
    pub info: HashMap<String, Info>,
    pub files: HashMap<String, Vec<u8>>,
    pub blocks: HashMap<H32, SimBlock>,
    pub order: Vec<H32>,
    pub n: u64,
    pub f: Format,
    pub lie: HashMap<H32, Lie>,
    pub clock: f64,
    pub step: f64,
    /// the rules program's runs, and a test's own stand-in for it
    pub runs: usize,
    pub over: Option<Over>,
}

pub struct World {
    pub s: Rc<RefCell<W>>,
    pub e: Rc<RefCell<EnfS>>,
    pub cfg: Cfg,
    pub dir: String,
    pub g: H32,
}

impl World {
    pub fn new() -> World {
        World::with(2, 2, 3)
    }
    pub fn with(depth: i64, min_lead: i64, max_unmatched: i64) -> World {
        World::shaped(FMT, depth, min_lead, max_unmatched)
    }
    /// a World whose sidechain has its own data file
    pub fn shaped(fmt: &str, depth: i64, min_lead: i64, max_unmatched: i64) -> World {
        let dir = tmpdir();
        let cfg = Cfg::from_json(&world_cfg_for(fmt, &dir, depth, min_lead, max_unmatched)).unwrap();
        let f = Format::new(&parse(fmt)).unwrap();
        let g = h32(&raw(GEN).unwrap());
        let mut blocks = HashMap::new();
        blocks.insert(g, SimBlock { height: 0, ok: true, self_ok: true, bundle: None, parent: None, l1: None, hidden: false, h: vec![], status: None });
        let s = W { chain: vec![], info: HashMap::new(), files: HashMap::new(), blocks, order: vec![g], n: 0, f, lie: HashMap::new(), clock: 1.0, step: 5000.0, runs: 0, over: None };
        World { s: Rc::new(RefCell::new(s)), e: Rc::new(RefCell::new(EnfS::new())), cfg, dir, g }
    }

    /// the real checker, with stand-ins for eCash, the mirrors, the rules program and the clock
    pub fn checker(&self) -> Checker {
        self.s.borrow_mut().runs = 0; // each checker has its own rules program
        let mut c = Checker::new(self.cfg.clone(), Box::new(Enf(self.e.clone())), Box::new(R { s: self.s.clone() }), true).ok().unwrap();
        self.seams(&mut c);
        c.load().ok().expect("load");
        c.sync().unwrap();
        c
    }
    pub fn seams(&self, c: &mut Checker) {
        let s = self.s.clone();
        c.sync_fn = Some(Box::new(move |e: &mut Ecash| {
            let w = s.borrow();
            if let Some(last) = w.chain.last() {
                if e.went_back(last) {
                    return Ok(0);
                }
            }
            e.chain = w.chain.clone();
            e.pos = e.chain.iter().enumerate().map(|(i, m)| (m.clone(), i)).collect();
            e.info = w.info.clone();
            e.note_top();
            Ok(0)
        }));
        let s = self.s.clone();
        c.fetch_fn = Some(Box::new(move |_src: &str, name: &str, _cap: usize| s.borrow().files.get(name).cloned()));
        let s = self.s.clone();
        c.now_fn = Some(Box::new(move || s.borrow().clock));
        c.heard = Some(vec![]);
        c.quiet = true;
    }

    pub fn ecash(&self) -> String {
        self.ecash_with(None)
    }
    pub fn ecash_with(&self, commit: Option<Vec<u8>>) -> String {
        ecash_in(&self.s, commit)
    }
    /// win the slot with a block on parent. ok: does it follow the rules? make: a bundle made in it
    pub fn blk(&self, parent: H32, ok: bool, make: Option<&str>, hide: bool) -> H32 {
        let (h, p) = {
            let w = self.s.borrow();
            let p = w.blocks[&parent].clone();
            let m = name(w.n + 1);
            let pb = p.bundle.as_ref().map(|b| sha2(&b.1)).unwrap_or(ZERO);
            let h = cat(&[b"\x00\x00\x00\x20", &parent, &urandom(32), &((1000 + w.n + 1) as u32).to_le_bytes(), &pb, &raw(&m).unwrap()]);
            (h, p)
        };
        let c = self.s.borrow().f.commitment(&h).to_vec();
        let m = self.ecash_with(Some(c));
        let bh = self.s.borrow().f.block_hash(&h);
        let b = SimBlock {
            height: p.height + 1,
            ok: ok && p.ok,
            self_ok: ok,
            bundle: match make {
                Some(t) => Some((p.height + 1, bundle_tx(t))),
                None => p.bundle.clone(),
            },
            parent: Some(parent),
            l1: Some(m),
            hidden: hide,
            h,
            status: None,
        };
        {
            let mut w = self.s.borrow_mut();
            w.blocks.insert(bh, b);
            w.order.push(bh);
        }
        if !hide {
            self.publish(bh);
        }
        bh
    }
    pub fn block(&self, p: H32) -> H32 {
        self.blk(p, true, None, false)
    }
    pub fn hidden(&self, p: H32) -> H32 {
        self.blk(p, true, None, true)
    }
    pub fn bad(&self, p: H32) -> H32 {
        self.blk(p, false, None, false)
    }
    pub fn make(&self, p: H32, tag: &str) -> H32 {
        self.blk(p, true, Some(tag), false)
    }
    pub fn publish(&self, bh: H32) {
        let mut w = self.s.borrow_mut();
        let b = w.blocks.get_mut(&bh).unwrap();
        b.hidden = false;
        let (l1, h) = (b.l1.clone().unwrap(), b.h.clone());
        w.files.insert(format!("{}.blk", l1), h);
        w.files.insert(format!("{}.evd", l1), b"e".to_vec());
    }
    pub fn l1(&self, bh: H32) -> String {
        self.s.borrow().blocks[&bh].l1.clone().unwrap()
    }
    pub fn hdr(&self, bh: H32) -> Vec<u8> {
        self.s.borrow().blocks[&bh].h.clone()
    }
    pub fn parent(&self, bh: H32) -> H32 {
        self.s.borrow().blocks[&bh].parent.unwrap()
    }
    pub fn last_block(&self) -> H32 {
        *self.s.borrow().order.last().unwrap()
    }
    pub fn tip_l1(&self) -> String {
        self.s.borrow().chain.last().unwrap().clone()
    }
    pub fn chain(&self) -> Vec<String> {
        self.s.borrow().chain.clone()
    }
    pub fn clock(&self) -> f64 {
        self.s.borrow().clock
    }
    pub fn tick(&self, x: f64) {
        self.s.borrow_mut().clock += x;
    }
    pub fn step(&self, x: f64) {
        self.s.borrow_mut().step = x;
    }
    pub fn runs(&self) -> usize {
        self.s.borrow().runs
    }
    pub fn set_lie(&self, bh: H32, l: Lie) {
        self.s.borrow_mut().lie.insert(bh, l);
    }
    pub fn no_lies(&self) {
        self.s.borrow_mut().lie.clear();
    }
    pub fn over(&self, f: Over) {
        self.s.borrow_mut().over = Some(f);
    }
    pub fn file(&self, n: &str) -> Option<Vec<u8>> {
        self.s.borrow().files.get(n).cloned()
    }
    pub fn put_file(&self, n: &str, d: Vec<u8>) {
        self.s.borrow_mut().files.insert(n.to_string(), d);
    }
    pub fn take_file(&self, n: &str) -> Option<Vec<u8>> {
        self.s.borrow_mut().files.remove(n)
    }
    /// something happened to a bundle in the newest eCash block
    pub fn event(&self, id: &str, what: &str) {
        let mut w = self.s.borrow_mut();
        let m = w.chain.last().unwrap().clone();
        w.info.get_mut(&m).unwrap().events.push((id.to_string(), what.to_string()));
    }
    pub fn set_status(&self, bh: H32, st: &str) {
        self.s.borrow_mut().blocks.get_mut(&bh).unwrap().status = Some(st.to_string());
    }
    /// eCash undoes its newest blocks
    pub fn drop_last(&self, n: usize) {
        let mut w = self.s.borrow_mut();
        let k = w.chain.len() - n;
        w.chain.truncate(k);
    }
    pub fn remove(&self, m: &str) {
        self.s.borrow_mut().chain.retain(|x| x != m);
    }
    pub fn skip(&self, n: u64) {
        self.s.borrow_mut().n += n;
    }
    pub fn state_of(bh: &H32) -> Vec<u8> {
        World::state_n(bh, 64)
    }
    /// the stand-in's fingerprint of a block, n bytes: its hash, then zeros
    pub fn state_n(bh: &H32, n: usize) -> Vec<u8> {
        cat(&[&sha2(bh), &vec![0; n - 32]])
    }
}

/// a new eCash block, from inside a test's own stand-in
pub fn ecash_in(s: &Rc<RefCell<W>>, commit: Option<Vec<u8>>) -> String {
    let mut w = s.borrow_mut();
    w.n += 1;
    let m = name(w.n);
    let t = 1000 + w.n as i64;
    w.info.insert(m.clone(), Info { time: t, commit, events: vec![] });
    w.chain.push(m.clone());
    m
}
/// something happened to a bundle in the newest eCash block, from inside a test's own stand-in
pub fn event_in(s: &Rc<RefCell<W>>, id: &str, what: &str) {
    let mut w = s.borrow_mut();
    let m = w.chain.last().unwrap().clone();
    w.info.get_mut(&m).unwrap().events.push((id.to_string(), what.to_string()));
}

fn name(n: u64) -> String {
    format!("{}7{:050x}", "0".repeat(13), n)
}

/// the rules program: right about every block, unless told to lie
pub struct R {
    pub s: Rc<RefCell<W>>,
}
impl Judge for R {
    fn check_pin(&self) -> Result<(), Stop> {
        Ok(())
    }
    fn run(&mut self, headers: &Mmr, state: &[u8], m: &str, blk: &[u8], evd: &[u8], _eca: &Ecash, _enf: &dyn Rpc) -> Result<Verdict, Stop> {
        let over = self.s.borrow_mut().over.take();
        if let Some(mut f) = over {
            let v = f(headers, state, m, blk, evd);
            self.s.borrow_mut().over = Some(f);
            return Ok(v);
        }
        Ok(judge(&self.s, headers, state, m, blk, evd))
    }
}
/// what the stand-in rules program says, for a test's own stand-in to fall back on
/// the header commitment a VALID answer must give, from what the checker gave its rules program
pub fn after(m: &Mmr, blk: &[u8]) -> String {
    let n = m.add(&blk[..136.min(blk.len())]);
    format!("{} {}", n.n, hex(&n.root()))
}
pub fn judge(s: &Rc<RefCell<W>>, headers: &Mmr, state: &[u8], m: &str, blk: &[u8], evd: &[u8]) -> Verdict {
    {
        let mut w = s.borrow_mut();
        w.runs += 1;
        let bh = w.f.block_hash(&blk[..136.min(blk.len())]);
        let b = w.blocks[&bh].clone();
        let mut p = b.parent.unwrap();
        let n = w.f.state_len;
        let before = if w.blocks[&p].parent.is_some() { World::state_n(&p, n) } else { vec![0; n] };
        let mut want = vec![];
        while w.blocks[&p].parent.is_some() {
            want.push(w.blocks[&p].h.clone());
            p = w.blocks[&p].parent.unwrap();
        }
        want.reverse();
        // the parent's headers from scratch, against the checker's shared store
        let mut r = Mmr::default();
        for x in &want {
            r = r.add(x);
        }
        if *headers != r || Some(m) != b.l1.as_deref() || !(evd == b"e" || evd == b"another copy") {
            return Verdict::no("CANTTELL", "handed the wrong things");
        }
        if state != before.as_slice() {
            return Verdict::no("REFUSED", "evidence: wrong fingerprint");
        }
        if let Some(l) = w.lie.get(&bh) {
            if let Some(word) = &l.word {
                return Verdict::no(word, l.said.as_deref().unwrap_or("made up"));
            }
        }
        if !b.self_ok {
            return Verdict::no("INVALID", "breaks a rule");
        }
        let t = match &b.bundle {
            None => "none".to_string(),
            Some(bu) => format!("{} {} 1 {}", b.status.as_deref().unwrap_or("pending"), bu.0, hex(&bu.1)),
        };
        Verdict::valid(vec![format!("height {}", b.height), format!("headers {}", after(headers, blk)), format!("state {}", hex(&World::state_n(&bh, n))), format!("bundle {}", t), "END".into()])
    }
}

// ---------------------------------------------------------------- the miner's enforcer: votes, and the bundles pending on eCash
pub type Hook = Box<dyn FnMut(&str, &Value, Result<Value, CallFailed>, &mut EnfS) -> Result<Value, CallFailed>>;
/// Sidechain proposals too, as enforcer ecash-mainnet-4 keeps them: sc_props (slot, description hash, acks, age), held (slot, description hex),
/// ack_policy, and sc_acks (slot, hash) acked by name. chain_info is GetChainInfo's answer: eCash mainnet's unless a test changes it.
pub struct EnfS {
    pub policy: String,
    pub acks: Vec<String>,
    pub props: Vec<String>,
    pub proposed: Vec<Value>,
    pub calls: Vec<(String, Value)>,
    pub hook: Option<Hook>,
    pub ack_policy: String,
    pub sc_acks: Vec<(i64, String)>,
    pub sc_props: Vec<(i64, String, i64, i64)>,
    pub held: Vec<(i64, String)>,
    pub chain_info: Value,
    /// known mode (known.rs): bundles stored for slot 130 by others (hex), on top of those handed over by ProposeWithdrawalBundle;
    /// bundles eCash settled (tombstones, never backed); the eCash tip; and how the template's coinbase is written
    pub stored: Vec<String>,
    pub settled: Vec<String>,
    pub tip: String,
    pub segwit: bool,
    pub two_bytes: bool,
}
/// GetChainInfo's answer from an enforcer on that network, with those limits (as enforcer ecash-mainnet-4's lib/server/validator/grpc.rs makes it: a slot in use has the
/// bundle limits, and 0s are left out)
pub fn chain_info(network: &str, acks: i64, window: i64) -> Value {
    parse(&format!(
        r#"{{"network": "{}", "bip300Constants": {{"withdrawalBundleMaxAge": {w}, "withdrawalBundleInclusionThreshold": {a}, "usedSidechainSlotProposalMaxAge": {w}, "usedSidechainSlotActivationThreshold": {a}, "unusedSidechainSlotProposalMaxAge": 2016, "unusedSidechainSlotActivationThreshold": 1815}}}}"#,
        network,
        w = window,
        a = acks
    ))
}
impl EnfS {
    pub fn new() -> EnfS {
        EnfS {
            policy: "WITHDRAWAL_BUNDLE_POLICY_ALL".into(),
            acks: vec![],
            props: vec![],
            proposed: vec![],
            calls: vec![],
            hook: None,
            ack_policy: "ACK_ALL_PROPOSALS_POLICY_NEW_SLOTS".into(),
            sc_acks: vec![],
            sc_props: vec![],
            held: vec![],
            chain_info: chain_info("NETWORK_MAINNET", 6048, 12096),
            stored: vec![],
            settled: vec![],
            tip: "ab".repeat(32),
            segwit: true,
            two_bytes: false,
        }
    }
    /// the bundles enforcer ecash-mainnet-4 stores for slot 130 (lib/block_producer/db.rs): handed over, or stored by others, less the settled ones
    pub fn stored_now(&self) -> Vec<String> {
        let mut r: Vec<String> = vec![];
        for p in &self.proposed {
            let tx = unbase64(p.get("transaction").and_then(|x| x.as_str()).unwrap_or(""));
            let id = hex(&sha2(&tx));
            if !r.contains(&id) {
                r.push(id);
            }
        }
        for x in &self.stored {
            if !r.contains(x) {
                r.push(x.clone());
            }
        }
        r.retain(|x| !self.settled.contains(x));
        r
    }
    /// The coinbase of the enforcer's next block, as enforcer ecash-mainnet-4 builds it (lib/block_producer/coinbase.rs, lib/types.rs): one M4
    /// vote per active sidechain in GetSidechains' order (slot 130's by the policy; the others abstain), only if something votes; an M3
    /// for the lowest stored bundle eCash hasn't listed, under every policy. Known mode refuses any M3 for its slot it didn't hand over, so
    /// which one an enforcer proposes first doesn't change what it checks
    pub fn coinbase(&self) -> Vec<u8> {
        let stored = self.stored_now();
        let first = |f: &dyn Fn(&String) -> bool| self.props.iter().position(f);
        let v130: Option<usize> = match first(&|m| self.acks.contains(m)) {
            Some(i) => Some(i),
            None if self.policy.ends_with("_NONE") => None,
            None if self.policy.ends_with("_ALARM") => Some(if self.two_bytes { 0xfffe } else { 0xfe }),
            None if self.policy.ends_with("_KNOWN") => first(&|m| stored.contains(m)),
            None => first(&|_| true),
        };
        let active: Vec<i64> = self.held.iter().map(|(sl, _)| *sl).collect();
        let mut outs: Vec<Vec<u8>> = vec![cat(&[b"\x76\xa9\x14", &[7u8; 20], b"\x88\xac"])];
        if active.contains(&130) {
            if let Some(m) = stored.iter().filter(|x| !self.props.contains(x)).min() {
                outs.push(cat(&[b"\x6a\x25\xd4\x5a\xa9\x43\x82", &unhex(m)]));
            }
        }
        if v130.is_some() && active.contains(&130) {
            let mut d = vec![0xd7, 0x7d, 0x17, 0x76, if self.two_bytes { 2 } else { 1 }];
            for sl in &active {
                let v = if *sl == 130 { v130.unwrap() } else if self.two_bytes { 0xffff } else { 0xff };
                if self.two_bytes {
                    d.extend_from_slice(&(v as u16).to_le_bytes());
                } else {
                    d.push(v as u8);
                }
            }
            let mut sc = vec![0x6a];
            if d.len() > 75 {
                sc.push(0x4c);
            }
            sc.push(d.len() as u8);
            sc.extend_from_slice(&d);
            outs.push(sc);
        }
        let mut tx = vec![1, 0, 0, 0];
        if self.segwit {
            tx.extend_from_slice(&[0, 1]);
        }
        tx.push(1);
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
        if self.segwit {
            tx.extend_from_slice(&[1, 32]);
            tx.extend_from_slice(&ZERO);
        }
        tx.extend_from_slice(&[0; 4]);
        tx
    }
    /// the M2 acks enforcer ecash-mainnet-4 puts in its next block (coinbase.rs select_sidechain_acks): one pending proposal per slot, the last
    /// listed (its HashMap keeps one); the acks stored for those; then the policy's own for each slot left without one
    pub fn m2s(&self) -> Vec<(i64, String)> {
        let mut one: std::collections::BTreeMap<i64, String> = std::collections::BTreeMap::new();
        for (sl, h, _, _) in &self.sc_props {
            one.insert(*sl, h.clone());
        }
        let mut r: Vec<(i64, String)> = self.sc_acks.iter().filter(|(sl, h)| one.get(sl) == Some(h)).cloned().collect();
        for (sl, h) in &one {
            let used = self.held.iter().any(|(x, _)| x == sl);
            let auto = self.ack_policy.ends_with("_ALL") || (self.ack_policy.ends_with("_NEW_SLOTS") && !used);
            if auto && r.iter().all(|a| a.0 != *sl) {
                r.push((*sl, h.clone()));
            }
        }
        r.sort();
        r
    }
    fn base(&mut self, m: &str, req: &Value) -> Result<Value, CallFailed> {
        let hexo = |x: &str| obj(vec![("hex", s(x))]);
        match m {
            "GetWithdrawalBundleProposals" => Ok(obj(vec![("proposals", Value::Arr(self.props.iter().map(|x| obj(vec![("m6id", hexo(x))])).collect()))])),
            "GetBlockProducerState" => Ok(obj(vec![
                ("withdrawalBundlePolicy", s(&self.policy)),
                ("explicitBundleAcks", Value::Arr(self.acks.iter().map(|x| obj(vec![("sidechainNumber", json::int(130)), ("m6id", hexo(x))])).collect())),
                ("ackPolicy", s(&self.ack_policy)),
                ("explicitAcks", Value::Arr(self.sc_acks.iter().map(|(sl, h)| obj(vec![("sidechainNumber", json::int(*sl)), ("descriptionSha256dHash", hexo(h))])).collect())),
            ])),
            "SetWithdrawalBundlePolicy" => {
                self.policy = req.get("policy").unwrap().as_str().unwrap().to_string();
                Ok(obj(vec![]))
            }
            "SetWithdrawalBundleAck" => {
                let x = req.get("m6id").unwrap().get("hex").unwrap().as_str().unwrap().to_string();
                self.acks.retain(|a| *a != x);
                if req.get("ack") == Some(&Value::Bool(true)) {
                    self.acks.push(x);
                }
                Ok(obj(vec![]))
            }
            "ProposeWithdrawalBundle" => {
                self.proposed.push(req.clone());
                Ok(obj(vec![]))
            }
            "GetSidechainProposals" => Ok(obj(vec![(
                "sidechainProposals",
                Value::Arr(
                    self.sc_props
                        .iter()
                        .map(|(sl, h, n, a)| obj(vec![("sidechainNumber", json::int(*sl)), ("descriptionSha256dHash", hexo(h)), ("voteCount", json::int(*n)), ("proposalAge", json::int(*a))]))
                        .collect(),
                ),
            )])),
            "GetSidechains" => Ok(obj(vec![(
                "sidechains",
                Value::Arr(self.held.iter().map(|(sl, d)| obj(vec![("sidechainNumber", json::int(*sl)), ("description", hexo(d)), ("activationHeight", json::int(5))])).collect()),
            )])),
            "GetChainInfo" => Ok(self.chain_info.clone()),
            "GetChainTip" => Ok(obj(vec![("blockHeaderInfo", obj(vec![("blockHash", hexo(&self.tip))]))])),
            "getblocktemplate" => Ok(obj(vec![("previousblockhash", s(&self.tip)), ("coinbasetxn", obj(vec![("data", s(&hex(&self.coinbase())))]))])),
            "SetAckAllProposals" => {
                self.ack_policy = req.get("policy").unwrap().as_str().unwrap().to_string();
                Ok(obj(vec![]))
            }
            "SetSidechainAck" => {
                let x = (req.get("sidechainNumber").unwrap().as_int().unwrap(), req.get("descriptionSha256dHash").unwrap().get("hex").unwrap().as_str().unwrap().to_string());
                let yes = req.get("ack") == Some(&Value::Bool(true));
                if yes && self.sc_acks.contains(&x) {
                    return Err(CallFailed("UNIQUE constraint failed: sidechain_acks.number, sidechain_acks.data_hash".into())); // as enforcer ecash-mainnet-4's plain INSERT
                }
                self.sc_acks.retain(|a| *a != x);
                if yes {
                    self.sc_acks.push(x);
                }
                Ok(obj(vec![]))
            }
            _ => Ok(obj(vec![])),
        }
    }
    pub fn answer(&mut self, m: &str, req: &Value) -> Result<Value, CallFailed> {
        self.calls.push((m.to_string(), req.clone()));
        let b = self.base(m, req);
        match self.hook.take() {
            Some(mut h) => {
                let r = h(m, req, b, self);
                self.hook = Some(h);
                r
            }
            None => b,
        }
    }
}
pub struct Enf(pub Rc<RefCell<EnfS>>);
impl Rpc for Enf {
    fn call(&self, _service: &str, m: &str, req: &Value) -> Result<Value, CallFailed> {
        self.0.borrow_mut().answer(m, req)
    }
}

// ---------------------------------------------------------------- an eCash chain as the enforcer reports it
pub type CHook = Box<dyn FnMut(&str, &Value, Result<Value, CallFailed>) -> Result<Value, CallFailed>>;
pub const NULL: &str = crate::enforcer::NULL_HASH;
pub struct ChainS {
    pub b: HashMap<String, (String, i64, Vec<(String, String)>)>,
    pub tip: String,
    pub calls: usize,
    pub fail_at: Option<usize>,
    pub hook: Option<CHook>,
}
#[derive(Clone)]
pub struct Chain(pub Rc<RefCell<ChainS>>);
impl Chain {
    pub fn new() -> Chain {
        let mut b = HashMap::new();
        b.insert(NULL.to_string(), (String::new(), 0, vec![]));
        Chain(Rc::new(RefCell::new(ChainS { b, tip: NULL.into(), calls: 0, fail_at: None, hook: None })))
    }
    pub fn add(&self, n: usize, ev: &[(&str, &str)], tag: &str) -> String {
        let mut c = self.0.borrow_mut();
        for _ in 0..n {
            let h = hex(&sha(format!("{}{}", c.tip, tag).as_bytes()));
            let k = c.b[&c.tip].1 + 1;
            let t = c.tip.clone();
            c.b.insert(h.clone(), (t, k, ev.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()));
            c.tip = h;
        }
        c.tip.clone()
    }
    pub fn back(&self, n: usize) {
        let mut c = self.0.borrow_mut();
        for _ in 0..n {
            c.tip = c.b[&c.tip].0.clone();
        }
    }
    pub fn path(&self) -> Vec<String> {
        let c = self.0.borrow();
        let (mut h, mut r) = (c.tip.clone(), vec![]);
        while h != NULL {
            r.push(h.clone());
            h = c.b[&h].0.clone();
        }
        r.reverse();
        r
    }
    pub fn tip(&self) -> String {
        self.0.borrow().tip.clone()
    }
    pub fn hook(&self, f: CHook) {
        self.0.borrow_mut().hook = Some(f);
    }
    fn base(&self, m: &str, req: &Value) -> Result<Value, CallFailed> {
        let mut c = self.0.borrow_mut();
        let hexo = |x: &str| obj(vec![("hex", s(x))]);
        if m == "GetChainTip" {
            return Ok(obj(vec![("blockHeaderInfo", obj(vec![("blockHash", hexo(&c.tip))]))]));
        }
        if m != "GetBlockInfo" {
            return Err(CallFailed(format!("no such call {}", m)));
        }
        c.calls += 1;
        if Some(c.calls) == c.fail_at {
            return Err(CallFailed("gone".into()));
        }
        let mut h = req.get("blockHash").unwrap().get("hex").unwrap().as_str().unwrap().to_string();
        let max = req.get("maxAncestors").unwrap().as_int().unwrap() as usize;
        let mut r = vec![];
        while h != NULL && r.len() < max {
            let (p, n, ev) = c.b[&h].clone();
            let evs = ev.iter().map(|(i, k)| obj(vec![("withdrawalBundle", obj(vec![("m6id", hexo(i)), ("event", obj(vec![(k.as_str(), obj(vec![]))]))]))])).collect();
            let mut hi = obj(vec![("blockHash", hexo(&h)), ("timestamp", s(&(5000 + n).to_string()))]);
            let mut bi = obj(vec![("events", Value::Arr(evs))]);
            if p != NULL {
                set(&mut hi, "prevBlockHash", hexo(&p));
            }
            if n % 2 == 1 {
                set(&mut bi, "bmmCommitment", hexo(&h));
            }
            r.push(obj(vec![("headerInfo", hi), ("blockInfo", bi)]));
            h = p;
        }
        Ok(obj(vec![("infos", Value::Arr(r))]))
    }
}
impl Rpc for Chain {
    fn call(&self, _service: &str, m: &str, req: &Value) -> Result<Value, CallFailed> {
        let b = self.base(m, req);
        let hook = self.0.borrow_mut().hook.take();
        match hook {
            Some(mut f) => {
                let r = f(m, req, b);
                self.0.borrow_mut().hook = Some(f);
                r
            }
            None => b,
        }
    }
}

// ---------------------------------------------------------------- the way tests use the checker
pub fn look(c: &mut Checker, w: &World) -> (Option<H32>, String) {
    let st = w.s.borrow().step;
    w.tick(st);
    c.sync().unwrap();
    c.follow(None).unwrap();
    let (a, _, why) = c.decide();
    (a, why)
}
pub fn run(w: &World, c: &mut Checker, mut tip: H32, n: usize) -> H32 {
    for _ in 0..n {
        tip = w.block(tip);
        look(c, w);
    }
    tip
}
pub fn alarms(c: &Checker, x: &str) -> usize {
    c.heard.as_ref().unwrap().iter().filter(|(k, t)| k == "ALARM" && t.contains(x)).count()
}
pub fn kinds(c: &Checker) -> Vec<String> {
    c.heard.as_ref().unwrap().iter().map(|(k, _)| k.clone()).collect()
}

// ---------------------------------------------------------------- a small web server on 127.0.0.1; f answers each request
pub struct Req {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl Req {
    pub fn header(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(a, _)| a.eq_ignore_ascii_case(k)).map(|(_, b)| b.as_str())
    }
}
pub type Handler = Arc<dyn Fn(&Req, &mut TcpStream) + Send + Sync>;
pub struct Server {
    pub addr: String,
    stop: Arc<AtomicBool>,
}
impl Server {
    pub fn new(f: impl Fn(&Req, &mut TcpStream) + Send + Sync + 'static) -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let (st, f): (Arc<AtomicBool>, Handler) = (stop.clone(), Arc::new(f));
        std::thread::spawn(move || {
            for c in l.incoming() {
                if st.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(mut c) = c else { continue };
                let f = f.clone();
                std::thread::spawn(move || {
                    if let Some(r) = read_req(&mut c) {
                        f(&r, &mut c);
                    }
                    let _ = c.flush();
                });
            }
        });
        Server { addr, stop }
    }
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
    }
}
fn read_req(c: &mut TcpStream) -> Option<Req> {
    let mut b = vec![];
    let mut one = [0u8; 1];
    while !b.ends_with(b"\r\n\r\n") {
        if c.read(&mut one).ok()? == 0 {
            return None;
        }
        b.push(one[0]);
    }
    let t = String::from_utf8_lossy(&b).into_owned();
    let mut ls = t.split("\r\n");
    let first: Vec<&str> = ls.next()?.split(' ').collect();
    let headers: Vec<(String, String)> = ls.filter(|l| !l.is_empty()).filter_map(|l| l.split_once(':').map(|(a, b)| (a.trim().to_string(), b.trim().to_string()))).collect();
    let n: usize = headers.iter().find(|(a, _)| a.eq_ignore_ascii_case("content-length")).and_then(|(_, b)| b.parse().ok()).unwrap_or(0);
    let mut body = vec![0u8; n];
    c.read_exact(&mut body).ok()?;
    Some(Req { method: first[0].into(), path: first.get(1)?.to_string(), headers, body })
}
/// an answer, with a length that may lie, and extra headers
pub fn reply_full(c: &mut TcpStream, body: &[u8], code: u16, length: Option<usize>, extra: &[(&str, String)]) {
    let mut h = format!("HTTP/1.0 {} X\r\nContent-Length: {}\r\n", code, length.unwrap_or(body.len()));
    for (a, b) in extra {
        h.push_str(&format!("{}: {}\r\n", a, b));
    }
    h.push_str("\r\n");
    let _ = c.write_all(h.as_bytes());
    let _ = c.write_all(body);
}
pub fn reply(c: &mut TcpStream, body: &[u8]) {
    reply_full(c, body, 200, None, &[]);
}
pub fn sleep(s: f64) {
    std::thread::sleep(std::time::Duration::from_secs_f64(s));
}
