//! Made-up chains, built and judged by Thunder's own code. After every block the bookkeeper must hold the same coins, the same
//! bundles in the same state and the same waiting bundle, byte for byte; and wherever Thunder refuses eCash's events, it must refuse them too.
//! WORLDS, BLOCKS and SEED in the environment make it longer.
use bitcoin::{Amount, ScriptBuf, hashes::Hash as _};
use books::{Books, Event, Status};
use rand::{SeedableRng as _, rngs::StdRng};
use std::{collections::{BTreeMap, BTreeSet}, panic::{AssertUnwindSafe, catch_unwind}};
use thunder::{state::State, types::{*, authorization::{self, BatchVerificationContext, SigningKey}, proto::mainchain::{self, BlockEvent, TwoWayPegData, two_way_peg_data::BlockInfo}, state::WithdrawalBundleInfo}};

struct R(u64);
impl R {
    fn n(&mut self, below: u64) -> u64 { self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15); let mut z = self.0; z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9); z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb); (z ^ (z >> 31)) % below }
    fn one_in(&mut self, k: u64) -> bool { self.n(k) == 0 }
    fn h(&mut self) -> [u8; 32] { let mut b = [0; 32]; for c in b.chunks_mut(8) { c.copy_from_slice(&self.n(u64::MAX).to_le_bytes()); } b }
}
fn env(k: &str, d: u64) -> u64 { std::env::var(k).ok().map_or(d, |v| v.parse().unwrap()) }

struct Step { header: Header, body: Body, twpd: TwoWayPegData, events: Vec<Event>, main: u32, before: Books, forest: Accumulator, voting: Vec<M6id>, l1: u32 }

pub struct World { r: R, rng: StdRng, _dir: temp_dir::TempDir, env: sneed::Env, state: State, ctxt: BatchVerificationContext, key: SigningKey, me: Address, l1: u32, steps: Vec<Step>, books: Books, payees: u64, slow: u64, seen: BTreeMap<&'static str, u64>, given_up: Vec<M6id> }

type Un = bitcoin::Address<bitcoin::address::NetworkUnchecked>;
fn payee(k: u64) -> Un {
    let h = bitcoin::hashes::sha256::Hash::hash(&k.to_le_bytes()).to_byte_array(); let h20 = &h[..20];
    let s = match k % 5 {
        0 => ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_slice(h20).unwrap()), 1 => ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_slice(h20).unwrap()),
        2 => ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_slice(h20).unwrap()), 3 => ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_slice(&h).unwrap()),
        _ => { let mut v = vec![0x51, 0x20]; v.extend(h); ScriptBuf::from(v) } };
    bitcoin::Address::from_script(&s, if k % 7 == 6 { bitcoin::Network::Testnet } else { bitcoin::Network::Bitcoin }).unwrap().into_unchecked()
}
fn status(s: WithdrawalBundleStatus) -> Status { use WithdrawalBundleStatus::*; match s { Confirmed => Status::Paid, Dropped => Status::Dropped, Failed => Status::Failed, Pending => Status::Waiting, Submitted => Status::Voting, SubmittedUnexpected => Status::Stray } }

impl World {
    pub fn new(seed: u64) -> Self {
        let dir = temp_dir::TempDir::with_prefix("books").unwrap(); let mut o = thunder::heed::EnvOpenOptions::new(); o.map_size(1 << 30).max_dbs(State::NUM_DBS);
        unsafe { o.flags(thunder::heed::EnvFlags::NO_SYNC); }
        let env = unsafe { sneed::Env::open(&o, dir.path()) }.unwrap(); let state = State::new(&env).unwrap(); let mut rng = StdRng::seed_from_u64(seed);
        let ctxt = BatchVerificationContext::new(&mut rng); let key = SigningKey::new(&mut rng); let me = authorization::get_address((&key).into()); let mut r = R(seed);
        let payees = [2, 8, 60][r.n(3) as usize]; let slow = [3, 12, 40][r.n(3) as usize];
        World { r, rng, _dir: dir, env, state, ctxt, key, me, l1: 1000, steps: vec![], books: Books::default(), payees, slow, seen: BTreeMap::new(), given_up: vec![] }
    }
    fn saw(&mut self, w: &'static str) { *self.seen.entry(w).or_default() += 1; }

    /// what eCash reports since the last block
    fn news(&mut self) -> Vec<Vec<BlockEvent>> {
        use WithdrawalBundleEventStatus::*;
        let ev = |m6id, status| BlockEvent::WithdrawalBundle(WithdrawalBundleEvent { m6id, status });
        let n = if self.r.one_in(6) { 1 + self.r.n(40) } else { 1 + self.r.n(3) }; let mut out = vec![]; let mut listed = BTreeSet::new(); let mut settled = BTreeSet::new();
        for _ in 0..n {
            let mut b = vec![];
            for _ in 0..(if self.r.one_in(3) { self.r.n(4) } else { 0 }) {
                let output = Output { address: self.me, content: OutputContent::Value(Amount::from_sat(1000 + self.r.n(1_000_000))) };
                b.push(BlockEvent::Deposit(mainchain::Deposit { tx_index: 0, outpoint: bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array(self.r.h()), vout: self.r.n(3) as u32 }, output }));
            }
            if let Some(id) = self.books.waiting && !listed.contains(&id) && self.r.one_in(self.slow) { b.push(ev(id, Submitted)); listed.insert(id); self.saw("listed in time"); }
            for id in self.books.bundles.iter().filter(|(_, (_, s))| matches!(s, Status::Voting)).map(|(i, _)| *i).collect::<BTreeSet<_>>() {
                if settled.contains(&id) || !self.r.one_in(12) { continue; } settled.insert(id);
                if self.r.one_in(2) { b.push(ev(id, Failed)); self.saw("failed"); } else if self.books.bundles[&id].0.is_some() { b.push(ev(id, Confirmed)); self.saw("paid"); }
            }
            if let Some(id) = self.given_up.pop_if(|_| true) { let s = self.books.bundles.get(&id).map(|b| b.1); if matches!(s, Some(Status::Dropped | Status::Failed)) && !listed.contains(&id) && !settled.contains(&id) { if self.r.one_in(8) { b.push(ev(id, Submitted)); listed.insert(id); self.saw("listed late"); } else { self.given_up.push(id); } } }
            if let Some(id) = self.books.bundles.iter().filter(|(i, (_, s))| *s == Status::Stray && !settled.contains(i)).map(|(i, _)| *i).min() && self.r.one_in(20) { b.push(ev(id, Failed)); settled.insert(id); self.saw("a late one failed"); }
            if self.r.one_in(150) { b.push(ev(M6id(bitcoin::Txid::from_byte_array(self.r.h())), Submitted)); self.saw("a stranger's"); }
            out.push(b);
        }
        out
    }
    fn pack(&mut self, news: Vec<Vec<BlockEvent>>) -> (TwoWayPegData, Vec<Event>, bitcoin::BlockHash) {
        let mut twpd = TwoWayPegData::default(); let mut events = vec![]; let mut last = bitcoin::BlockHash::all_zeros();
        for b in news {
            self.l1 += 1; last = bitcoin::BlockHash::from_byte_array(self.r.h());
            for e in &b { events.push(match e {
                BlockEvent::Deposit(d) => Event::Deposit(d.outpoint, d.output.clone()),
                BlockEvent::WithdrawalBundle(w) => match w.status { WithdrawalBundleEventStatus::Submitted => Event::Listed(w.m6id), WithdrawalBundleEventStatus::Confirmed => Event::Paid(w.m6id), WithdrawalBundleEventStatus::Failed => Event::Failed(w.m6id) } }); }
            if !b.is_empty() { twpd.block_info.insert(last, BlockInfo { height: self.l1, inner: mainchain::BlockInfo { bmm_commitment: None, events: b } }); }
        }
        (twpd, events, last)
    }
    fn output(&mut self, sats: u64) -> Output {
        let content = if self.r.one_in(3) { let fee = if self.r.one_in(3) { sats / 10 } else { self.r.n(sats / 2 + 1).min(self.r.n(4) * 100) }; OutputContent::Withdrawal { value: Amount::from_sat(sats - fee), main_fee: Amount::from_sat(fee), main_address: payee(self.r.n(self.payees)) } } else { OutputContent::Value(Amount::from_sat(sats)) };
        Output { address: self.me, content }
    }
    fn payment(&mut self, w: &sneed::RwTxn, from: Vec<(OutPoint, Output)>, outs: Vec<Output>) -> AuthorizedTransaction {
        let inputs: Vec<_> = from.iter().map(|(at, o)| (*at, hash(&PointedOutputRef { outpoint: *at, output: o }))).collect(); let n = inputs.len();
        let mut tx = Transaction { inputs: inputs.into(), outputs: outs.into(), ..Default::default() };
        if n > 0 { self.state.regenerate_proof(w, &mut tx).unwrap(); }
        authorization::authorize(&mut self.rng, &vec![(self.me, &self.key); n], tx).unwrap()
    }

    /// Thunder takes the news; None: it can't go on with them
    pub fn step(&mut self, news: Vec<Vec<BlockEvent>>, extra: Vec<Output>) -> bool {
        let l1 = self.l1; let voting = self.given_up.clone(); let (twpd, events, last) = self.pack(news); let env = self.env.clone(); let mut w = env.write_txn().unwrap(); let state = self.state.clone();
        let height = state.try_get_height(&w).unwrap().map_or(0, |h| h + 1); let forest = state.get_accumulator(&w).unwrap();
        let went = catch_unwind(AssertUnwindSafe(|| state.connect_two_way_peg_data(&mut w, &twpd)));
        if !matches!(went, Ok(Ok(()))) {
            drop(w); let mut b = self.books.clone(); let header = Header { merkle_root: [0; 32].into(), prev_side_hash: b.tip, prev_main_hash: last, roots: vec![] };
            let e = b.block(&header, &Body::new(vec![], Coinbase::default()), &events).expect_err("Thunder refuses the events, the bookkeeper takes them");
            assert!(e.starts_with("eCash's events don't fit"), "{e}, but Thunder: {:?}", went.map(|r| r.map_err(|e| e.to_string()))); self.l1 = l1; return false;
        }
        let mut free: Vec<(OutPoint, Output)> = state.utxos_all(&w).into_iter().filter(|(at, _)| match at { OutPoint::Coinbase { txid, .. } => height >= state.coinbase_height.get(&w, txid).unwrap() + 50, OutPoint::Deposit(d) => self.l1 >= state.deposit_mainchain_height.get(&w, &d.txid).unwrap() + 50, _ => true }).collect();
        let mut txs = vec![]; let mut fees = 0;
        for i in 0..self.r.n(5) {
            let mut from = vec![]; for _ in 0..1 + self.r.n(3) { if free.is_empty() { break; } let k = self.r.n(free.len() as u64) as usize; from.push(free.swap_remove(k)); }
            if from.is_empty() { continue; }
            if from.iter().any(|(_, o)| o.content.is_withdrawal()) { self.saw("a withdrawal cancelled"); }
            let mut left: u64 = from.iter().map(|(_, o)| o.get_value().to_sat()).sum(); let fee = self.r.n(left / 20 + 1); left -= fee; fees += fee; let mut outs = vec![];
            for _ in 0..self.r.n(4) { let v = self.r.n(left + 1); left -= v; let o = self.output(v); outs.push(o); } let o = self.output(left); outs.push(o);
            if i == 0 { outs.extend(extra.iter().cloned()); }
            let t = self.payment(&w, from, outs); txs.push(t);
        }
        let mut outs = vec![]; while fees > 0 && self.r.one_in(2) { let v = 1 + self.r.n(fees); fees -= v; let o = self.output(v); outs.push(o); }
        let coinbase = Coinbase { memo: self.r.h()[..self.r.n(9) as usize].to_vec(), outputs: outs.into() }; let body = Body::new(txs, coinbase);
        let all: BTreeMap<OutPoint, Output> = state.utxos_all(&w).into_iter().collect();
        let filled: Vec<_> = body.transactions.iter().map(|t| FilledTransaction { spent_utxos: t.inputs.iter().map(|(at, _)| all[at].clone()).collect(), transaction: t.clone() }).collect();
        let mut header = Header { merkle_root: Body::compute_merkle_root(&body.coinbase, &filled, &body.authorizations).unwrap(), prev_side_hash: state.try_get_tip(&w).unwrap(), prev_main_hash: last, roots: vec![] };
        let cb = header.compute_coinbase_txid(); let mut d = AccumulatorDiff::default(); let leaf = |outpoint, output: &Output| UtreexoNodeHash::from(PointedOutputRef { outpoint, output });
        for (i, o) in body.coinbase.outputs.iter().enumerate() { d.insert(leaf(OutPoint::Coinbase { txid: cb, vout: i as u32 }, o)); }
        for t in &body.transactions { for (_, h) in t.inputs.iter() { d.remove(h.into()); } let txid = t.txid(); for (i, o) in t.outputs.iter().enumerate() { d.insert(leaf(OutPoint::Regular { txid, vout: i as u32 }, o)); } }
        let mut acc = state.get_accumulator(&w).unwrap(); acc.apply_diff(d).unwrap(); acc.apply_diff(state.simulate_withdrawal_bundle_construction(&w, height, &filled, &body.coinbase, cb).unwrap()).unwrap(); header.roots = acc.get_roots();
        state.apply_block(&mut w, &self.ctxt, &header, self.l1, &body).unwrap_or_else(|e| panic!("Thunder refuses its own block {height}: {e}")); w.commit().unwrap();
        let before = self.books.clone(); if self.r.one_in(10) { self.damage(&header, &body, &events); }
        self.books.block(&header, &body, &events).unwrap_or_else(|e| panic!("block {height}: {e}"));
        for (id, (_, s)) in &self.books.bundles { if matches!(s, Status::Dropped | Status::Failed) && !matches!(before.bundles.get(id), Some((_, Status::Dropped | Status::Failed))) { self.given_up.push(*id); } }
        if self.books.waiting.is_some() && self.books.waiting != before.waiting { self.saw("a bundle made"); } if before.waiting.is_some_and(|i| self.books.bundles[&i].1 == Status::Dropped) { self.saw("dropped"); }
        self.steps.push(Step { header, body, twpd, events, main: self.l1, before, forest, voting, l1 }); self.same(); true
    }

    /// a wrong copy of the block or of eCash's news must not pass, unless it changes nothing the books hold
    fn damage(&mut self, header: &Header, body: &Body, events: &[Event]) {
        let (mut h, mut b, mut e) = (header.clone(), body.clone(), events.to_vec());
        match self.r.n(6) {
            0 if !h.roots.is_empty() => { let i = self.r.n(h.roots.len() as u64) as usize; h.roots[i] = self.r.h().into(); }
            1 if !e.is_empty() => { let i = self.r.n(e.len() as u64) as usize; if !matches!(e[i], Event::Deposit(..)) { return; } e.remove(i); }
            2 if !e.is_empty() => { let i = self.r.n(e.len() as u64) as usize; if let Event::Deposit(_, o) = &mut e[i] { o.content = OutputContent::Value(Amount::from_sat(7)); } else { return; } }
            3 if !b.transactions.is_empty() => { let i = self.r.n(b.transactions.len() as u64) as usize; if b.transactions[i].inputs.is_empty() { return; } b.transactions.remove(i); }
            4 if !b.transactions.is_empty() => { let i = self.r.n(b.transactions.len() as u64) as usize; if b.transactions[i].inputs.is_empty() { return; } let t = b.transactions[i].clone(); b.transactions.push(t); }
            5 if !b.coinbase.outputs.is_empty() => { b.coinbase.outputs.pop_last(); }
            _ => return,
        }
        let e = self.books.clone().block(&h, &b, &e); assert!(e.is_err(), "a damaged block passed"); self.saw("damaged, refused");
    }

    /// the bookkeeper against Thunder's own database
    fn same(&self) {
        let t = self.env.read_txn().unwrap(); let coins: BTreeMap<_, _> = self.state.utxos_all(&t).into_iter().collect();
        if coins != self.books.coins { let only = |a: &BTreeMap<OutPoint, Output>, b: &BTreeMap<OutPoint, Output>| a.iter().filter(|(k, v)| b.get(k) != Some(v)).map(|(k, v)| format!("{k} {:?}", v.content)).collect::<Vec<_>>(); panic!("coins: only Thunder has {:?}, only the bookkeeper has {:?}", only(&coins, &self.books.coins), only(&self.books.coins, &coins)); }
        let w = self.state.try_get_pending_withdrawal_bundle(&t).unwrap(); assert_eq!(w.as_ref().map(|(b, _)| b.compute_m6id()), self.books.waiting, "the waiting bundle");
        if let Some((b, made)) = w { let m = self.books.bundles[&b.compute_m6id()].0.as_ref().unwrap(); assert_eq!((b.tx(), b.spend_utxos(), made), (&m.tx, &m.coins, m.made)); assert_eq!(bitcoin::consensus::serialize(b.tx()), bitcoin::consensus::serialize(&m.tx)); }
        for (id, (b, s)) in &self.books.bundles {
            let (i, st) = self.state.try_get_withdrawal_bundle(&t, id).unwrap().expect("Thunder doesn't know this bundle"); assert_eq!(status(st), *s, "{id}");
            assert_eq!(b.as_ref().map(|b| &b.tx), if let WithdrawalBundleInfo::Known(k) = &i { Some(k.tx()) } else { None });
        }
        assert_eq!(self.state.try_get_tip(&t).unwrap(), self.books.tip); let acc = self.state.get_accumulator(&t).unwrap(); assert_eq!(acc.get_roots(), self.steps.last().unwrap().header.roots, "Thunder's own ledger differs from its header");
    }

    /// Thunder goes back one block, in its own order; the bookkeeper takes its copy
    fn back(&mut self) {
        let s = self.steps.pop().unwrap(); let env = self.env.clone(); let mut w = env.write_txn().unwrap(); let st = &self.state;
        st.disconnect_withdrawal_bundle_creation(&mut w).unwrap(); st.disconnect_tip_body(&mut w, &s.header, &s.body).unwrap(); st.disconnect_two_way_peg_data(&mut w, &s.twpd).unwrap(); st.disconnect_tip_header(&mut w, &s.header).unwrap();
        st.utreexo_accumulator.put(&mut w, &(), &s.forest).unwrap(); w.commit().unwrap(); self.books = s.before; self.l1 = s.l1; self.given_up = s.voting; let _ = (s.main, s.events);
    }
}

trait All { fn utxos_all(&self, t: &sneed::RoTxn) -> Vec<(OutPoint, Output)>; }
impl All for State { fn utxos_all(&self, t: &sneed::RoTxn) -> Vec<(OutPoint, Output)> { use fallible_iterator::FallibleIterator as _; self.utxos.iter(t).unwrap().map(|(k, o)| Ok((k.into(), o))).collect().unwrap() } }
trait Pop { fn pop_last(&mut self); }
impl Pop for thunder::types::transaction::Outputs { fn pop_last(&mut self) { let n = self.len(); self.remove(n - 1); } }

fn run(worlds: u64, blocks: u64) {
    let mut seen: BTreeMap<&str, u64> = BTreeMap::new(); let mut n = 0;
    for k in 0..worlds {
        let seed = env("SEED", 1) * 1_000_003 + k; let mut w = World::new(seed); let go = catch_unwind(AssertUnwindSafe(|| {
            while (w.steps.len() as u64) < blocks {
                if w.steps.len() > 5 && w.r.one_in(25) { let n = 1 + w.r.n(5); for i in 0..n { w.back(); if let Err(e) = catch_unwind(AssertUnwindSafe(|| w.same())) { eprintln!("after going back {} of {n} blocks", i + 1); std::panic::resume_unwind(e); } } w.saw("a reorganisation"); }
                if w.r.one_in(30) { // events Thunder refuses: a bundle it doesn't list as waiting is paid
                    use WithdrawalBundleEventStatus::*; let id = w.books.bundles.iter().filter(|(_, (b, s))| *s == Status::Stray || (b.is_none() && *s == Status::Voting)).map(|(i, _)| *i).min(); let mut bad = vec![];
                    if let Some(id) = id { bad.push((id, Confirmed)); bad.push((id, Submitted)); } if let Some(id) = w.books.waiting { bad.push((id, Confirmed)); bad.push((id, Failed)); } bad.push((M6id(bitcoin::Txid::from_byte_array(w.r.h())), Confirmed));
                    if let Some(id) = w.books.bundles.iter().filter(|(_, (_, s))| *s == Status::Paid).map(|(i, _)| *i).min() { bad.push((id, Submitted)); bad.push((id, Failed)); }
                    if !w.steps.is_empty() { let i = w.r.n(bad.len() as u64) as usize; let (m6id, status) = bad[i]; assert!(!w.step(vec![vec![BlockEvent::WithdrawalBundle(WithdrawalBundleEvent { m6id, status })]], vec![]), "Thunder took {status:?} for {:?}", w.books.bundles.get(&m6id).map(|b| b.1)); w.saw("events refused, by both"); }
                }
                let news = w.news(); assert!(w.step(news, vec![]), "Thunder refused an ordinary block");
            } }));
        n += w.steps.len(); for (a, b) in &w.seen { *seen.entry(a).or_default() += b; }
        if go.is_err() { panic!("world {k} (SEED {}) at block {}", env("SEED", 1), w.steps.len()); }
    }
    println!("{worlds} worlds, {n} blocks. {seen:?}");
}

#[test]
fn ordinary_chains() { run(env("WORLDS", 6), env("BLOCKS", 150)); }

/// more payees than fit: both must stop at the same one
#[test]
fn a_full_bundle() {
    let mut w = World::new(7); w.payees = 2;
    for n in [3500u64, 2000, 253, 252, 251, 250] {
        let extra: Vec<Output> = (0..n).map(|i| Output { address: w.me, content: OutputContent::Withdrawal { value: Amount::ZERO, main_fee: Amount::ZERO, main_address: payee(1000 + i) } }).collect();
        let had = w.steps.len(); let mut put = false; let mut most = 0;
        while w.steps.len() < had + 24 { let quiet = vec![vec![]; if had == 0 && w.steps.len() < 3 { 30 } else { 1 }]; let mut news = quiet; if w.steps.is_empty() { news = vec![vec![BlockEvent::Deposit(mainchain::Deposit { tx_index: 0, outpoint: bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array([9; 32]), vout: 0 }, output: Output { address: w.me, content: OutputContent::Value(Amount::from_sat(1 << 40)) } })]]; }
            let e = if put { vec![] } else { extra.clone() }; let before = w.books.coins.len(); assert!(w.step(news, e)); if w.books.coins.len() > before + 200 { put = true; } if let Some(id) = w.books.waiting { most = most.max(w.books.bundles[&id].0.as_ref().unwrap().tx.output.len()); if w.books.bundles[&id].0.as_ref().unwrap().tx.output.len() > 200 && w.books.bundles[&id].0.as_ref().unwrap().tx.weight().to_wu() > 390_000 { w.saw("a full one"); } } }
        println!("{n} withdrawals: the largest bundle has {most} outputs {:?}", w.seen.get("a full one"));
    }
    assert!(w.seen.contains_key("a full one"));
}
