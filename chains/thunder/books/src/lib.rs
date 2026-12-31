//! The bookkeeper. It follows Thunder's blocks, skips the hard rules (signatures, fees, limits, waiting times) and only keeps the
//! books: which coins exist, and what became of each withdrawal bundle. Its coin fingerprint must equal the one in the header that
//! eCash committed to. Rules: thunder-rust 2570283, lib/state. It shares no bundle or fingerprint code with it.
pub mod forest;
pub mod second;
use bitcoin::{Amount, ScriptBuf, Transaction as Tx, TxOut, address::NetworkUnchecked, hashes::Hash as _};
use forest::{Forest, H};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use thunder_types::{BlockHash, Body, FilledTransaction, Header, M6id, OutPoint, Output, OutputContent, PointedOutputRef, UtreexoNodeHash, hash};

/// A bundle not on eCash after this many blocks is dropped; and the next one is made no sooner than this after a drop or a failure.
pub const GAP: u32 = 4;
const MAX_WEIGHT: usize = 400_000;

/// What eCash reports, in its order, for the blocks after the parent's eCash block up to this one's.
#[derive(Clone, Debug)]
pub enum Event { Deposit(bitcoin::OutPoint, Output), Listed(M6id), Paid(M6id), Failed(M6id) }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Status {
    /// made, not on eCash yet
    Waiting,
    /// on eCash in time. The only kind to vote for
    Voting,
    Paid,
    Failed,
    Dropped,
    /// on eCash although Thunder had given it up, or never made it. If it is paid, eCash's events no longer fit the books
    Stray,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bundle { pub tx: Tx, pub coins: BTreeMap<OutPoint, Output>, pub made: u32 }

/// Ordered maps throughout, so the same books are always written as the same bytes (the second opinion's state).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Books {
    pub tip: Option<BlockHash>,
    pub height: Option<u32>,
    pub coins: BTreeMap<OutPoint, Output>,
    forest: Forest,
    /// None: a bundle Thunder didn't make
    pub bundles: BTreeMap<M6id, (Option<Bundle>, Status)>,
    pub waiting: Option<M6id>,
    /// the last bundle that failed while Thunder still expected it, and when it last did
    failed: Option<(M6id, u32)>,
    dropped: u32,
    /// when each of Thunder's bundles went on eCash in time (its height then): what a checker counts its burial from
    pub listed: BTreeMap<M6id, u32>,
}

fn leaf(at: &OutPoint, coin: &Output) -> H { hash(&PointedOutputRef { outpoint: *at, output: coin }) }

/// Changes to the fingerprint. Making and spending the same coin cancel out; making it twice counts once.
#[derive(Default)]
struct Diff { list: Vec<Option<(H, bool)>>, at: HashMap<H, usize> }

impl Diff {
    fn put(&mut self, h: H, add: bool) {
        match self.at.get(&h) {
            Some(i) if self.list[*i] == Some((h, add)) => (),
            Some(i) => { self.list[*i] = None; self.at.remove(&h); }
            None => { self.at.insert(h, self.list.len()); self.list.push(Some((h, add))); }
        }
    }
    fn apply(self, f: &mut Forest) -> Result<(), String> {
        for (h, add) in self.list.iter().flatten() { if !add && !f.remove(h) { return Err("a coin is missing from the fingerprint".into()); } }
        for (h, add) in self.list.iter().flatten() { if *add { f.add(*h); } }
        Ok(())
    }
}

impl Books {
    /// Take in one block. After an error, throw these books away and go back to a copy from before: the block, the events or the books
    /// are wrong, or Thunder itself can't go on.
    pub fn block(&mut self, header: &Header, body: &Body, events: &[Event]) -> Result<(), String> { self.take(header, body, events, true) }

    /// For test code that makes blocks (a thief's block, say): the coin roots a header with this body must name, built on the books'
    /// tip after these events. The header's own roots are ignored; the books don't change.
    pub fn roots_for(&self, header: &Header, body: &Body, events: &[Event]) -> Result<Vec<UtreexoNodeHash>, String> {
        let mut b = self.clone();
        b.take(header, body, events, false)?;
        Ok(b.forest.roots().into_iter().map(|r| r.map_or(UtreexoNodeHash::Empty, UtreexoNodeHash::Some)).collect())
    }

    fn take(&mut self, header: &Header, body: &Body, events: &[Event], check_roots: bool) -> Result<(), String> {
        if header.prev_side_hash != self.tip { return Err("it is built on another block".into()); }
        let h = self.height.map_or(0, |h| h + 1);
        let mut d = Diff::default();
        for e in events { self.event(h, e, &mut d)?; }
        if let Some(id) = self.waiting && h - self.made(&id) >= GAP {
            self.waiting = None;
            self.hand_back(id, h, Status::Dropped, &mut d);
        }
        d.apply(&mut self.forest)?;
        self.payments(header, body)?;
        (self.tip, self.height) = (Some(header.hash()), Some(h));
        if h - self.dropped.max(self.failed.map_or(0, |f| f.1)) >= GAP && self.waiting.is_none() && let Some(b) = self.new_bundle(h)? {
            let mut d = Diff::default();
            for (at, coin) in &b.coins { self.coins.remove(at); d.put(leaf(at, coin), false); }
            d.apply(&mut self.forest)?;
            let id = M6id(b.tx.compute_txid());
            self.waiting = Some(id);
            self.bundles.insert(id, (Some(b), Status::Waiting));
        }
        let want: Vec<Option<H>> = header.roots.iter().map(|r| match r { UtreexoNodeHash::Some(h) => Some(*h), _ => None }).collect();
        if check_roots && self.forest.roots() != want { return Err("the fingerprint isn't the one in the header".into()); }
        Ok(())
    }

    fn made(&self, id: &M6id) -> u32 { self.bundles[id].0.as_ref().expect("Thunder made it").made }

    fn event(&mut self, h: u32, e: &Event, d: &mut Diff) -> Result<(), String> {
        use Status::*;
        match e {
            Event::Deposit(at, coin) => {
                let at = OutPoint::Deposit(*at);
                d.put(leaf(&at, coin), true);
                self.coins.insert(at, coin.clone());
            }
            Event::Listed(id) => match self.bundles.get_mut(id) {
                None => { self.bundles.insert(*id, (None, Voting)); }
                Some((_, s)) if self.waiting == Some(*id) => { *s = Voting; self.waiting = None; self.listed.insert(*id, h); }
                Some((_, s @ (Dropped | Failed))) => *s = Stray,
                Some((_, s)) => return Err(format!("eCash's events don't fit: {id} was listed again while {s:?}")),
            },
            Event::Paid(id) => {
                let Some((b, s)) = self.bundles.get_mut(id) else { return Err(format!("eCash's events don't fit: {id} was paid but never listed")) };
                match (b.is_some(), *s) {
                    (_, Paid) => (),
                    (true, Voting) => *s = Paid,
                    // nothing could have been spent before the first block, so a stranger's bundle is taken as having spent everything
                    (false, Voting | Stray) if h == 0 => { *s = Paid; for (at, coin) in std::mem::take(&mut self.coins) { d.put(leaf(&at, &coin), false); } }
                    _ => return Err(format!("eCash's events don't fit: {id} was paid while {s:?}, {}", if b.is_some() { "given up" } else { "not Thunder's" })),
                }
            }
            Event::Failed(id) => match self.bundles.get_mut(id) {
                None => return Err(format!("eCash's events don't fit: {id} failed but was never listed")),
                Some((_, Failed)) => (),
                Some((Some(_), Voting)) => self.hand_back(*id, h, Failed, d),
                Some((_, s @ (Voting | Stray))) => {
                    *s = Failed;
                    // Thunder looks up when that bundle failed last, so failing a second time starts the wait again
                    if let Some((f, at)) = &mut self.failed && f == id { *at = h; }
                }
                Some((_, s)) => return Err(format!("eCash's events don't fit: {id} failed while {s:?}")),
            },
        }
        Ok(())
    }

    /// The withdrawals of a lost bundle become open again, as new coins.
    fn hand_back(&mut self, id: M6id, h: u32, s: Status, d: &mut Diff) {
        let (b, status) = self.bundles.get_mut(&id).expect("known");
        *status = s;
        if s == Status::Failed { self.failed = Some((id, h)) } else { self.dropped = h }
        for (i, coin) in b.as_ref().expect("Thunder made it").coins.values().enumerate() {
            let at = OutPoint::UnsuccessfulWithdrawal { m6id: id, height: h, vout: i as u32 };
            d.put(leaf(&at, coin), true);
            self.coins.insert(at, coin.clone());
        }
    }

    fn payments(&mut self, header: &Header, body: &Body) -> Result<(), String> {
        let mut d = Diff::default();
        let txid = header.compute_coinbase_txid();
        let made: Vec<_> = body.coinbase.outputs.iter().enumerate().map(|(i, o)| (OutPoint::Coinbase { txid, vout: i as u32 }, o)).collect();
        for (at, coin) in &made { d.put(leaf(at, coin), true); }
        // a payment can spend only what was there before the block, and nothing twice
        let mut spent = HashSet::new();
        for (at, _) in body.transactions.iter().flat_map(|t| t.inputs.iter()) {
            if !self.coins.contains_key(at) { return Err(format!("no such coin: {at}")); }
            if !spent.insert(at) { return Err(format!("spent twice: {at}")); }
        }
        // The contents must be the ones the header names. The fingerprint alone isn't enough: a payment that turns withdrawals into other
        // withdrawals leaves the same fingerprint whether it is there or not, once the bundle has swept them all up, but a different bundle.
        let filled: Vec<_> = body.transactions.iter().map(|t| FilledTransaction { transaction: t.clone(), spent_utxos: t.inputs.iter().map(|(at, _)| self.coins[at].clone()).collect() }).collect();
        if Body::compute_merkle_root(&body.coinbase, &filled, &body.authorizations).map_err(|e| format!("its contents don't add up: {e}"))? != header.merkle_root {
            return Err("its contents aren't the ones its header names".into());
        }
        for (at, coin) in made { self.coins.insert(at, coin.clone()); }
        for t in &body.transactions {
            for (at, _) in t.inputs.iter() {
                let coin = self.coins.remove(at).ok_or_else(|| format!("no such coin: {at}"))?;
                d.put(leaf(at, &coin), false);
            }
            let txid = t.txid();
            for (i, coin) in t.outputs.iter().enumerate() {
                let at = OutPoint::Regular { txid, vout: i as u32 };
                d.put(leaf(&at, coin), true);
                self.coins.insert(at, coin.clone());
            }
        }
        d.apply(&mut self.forest)
    }

    /// All open withdrawals, one payment per eCash address, best fee per byte first, until the transaction is full.
    fn new_bundle(&self, h: u32) -> Result<Option<Bundle>, String> {
        #[derive(Default)]
        struct Payee { value: u64, fee: u64, coins: Vec<(OutPoint, Output)> }
        let mut all: BTreeMap<&bitcoin::Address<NetworkUnchecked>, Payee> = BTreeMap::new();
        for (at, coin) in &self.coins {
            if let OutputContent::Withdrawal { value, main_fee, main_address } = &coin.content {
                let p = all.entry(main_address).or_default();
                let sum = |a: u64, b: &Amount| a.checked_add(b.to_sat()).ok_or("the sum is too large");
                (p.value, p.fee) = (sum(p.value, value)?, sum(p.fee, main_fee)?);
                p.coins.push((*at, coin.clone()));
            }
        }
        if all.is_empty() { return Ok(None); }
        let mut list: Vec<_> = all.into_iter().map(|(a, p)| (a.assume_checked_ref().script_pubkey(), a, p)).collect();
        list.sort_by(|(s, a, p), (t, b, q)| {
            (q.fee as u128 * s.len() as u128).cmp(&(p.fee as u128 * t.len() as u128)).then_with(|| (q.fee, q.value, *b).cmp(&(p.fee, p.value, *a)))
        });
        let count = |n: usize| if n < 0xfd { 1 } else if n <= 0xffff { 3 } else { 5 };
        let (mut size, mut fee, mut coins, mut outs) = (0usize, 0u64, BTreeMap::new(), Vec::new());
        for (script, _, p) in list {
            size += 8 + count(script.len()) + script.len();
            // version, one input without a signature, both marks (10 and 34 bytes of script), the payments, lock time
            let bytes = 4 + 1 + 41 + count(outs.len() + 3) + (8 + 1 + 10) + (8 + 1 + 34) + size + 4;
            if bytes * 4 > MAX_WEIGHT { break; }
            fee = fee.checked_add(p.fee).ok_or("the sum of the fees is too large")?;
            outs.push(TxOut { value: Amount::from_sat(p.value), script_pubkey: script });
            coins.extend(p.coins);
        }
        let mut inputs: Vec<OutPoint> = coins.keys().copied().collect();
        inputs.push(OutPoint::Regular { txid: [0; 32].into(), vout: h });
        let mark = |data: &[u8]| {
            let mut s = vec![0x6a, data.len() as u8];
            s.extend(data);
            TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from(s) }
        };
        let output = [mark(&fee.to_be_bytes()), mark(&hash(&inputs))].into_iter().chain(outs).collect();
        let tx = Tx { version: bitcoin::transaction::Version::TWO, lock_time: bitcoin::absolute::LockTime::ZERO, input: vec![], output };
        Ok(Some(Bundle { tx, coins, made: h }))
    }

    /// What a miner's checker sees after each block (the rules program's `bundle` lines): the waiting bundle, then every bundle on eCash
    /// in time, oldest first (made, then ID, raw order), each with when it took that status. Heights are Thunder's own.
    pub fn live(&self) -> Vec<(&'static str, u32, u32, M6id, &Tx)> {
        let mut v = vec![];
        if let Some(id) = self.waiting && let Some((Some(b), Status::Waiting)) = self.bundles.get(&id) { v.push(("waiting", b.made, b.made, id, &b.tx)); }
        for (id, b) in self.votable() { v.push(("voting", b.made, self.listed.get(&id).copied().unwrap_or(b.made), id, &b.tx)); }
        v.sort_by_key(|x| (x.1, x.3.0.to_byte_array()));
        v
    }

    /// The bundles a miner may vote for, oldest first.
    pub fn votable(&self) -> Vec<(M6id, &Bundle)> {
        let mut v: Vec<_> = self.bundles.iter().filter(|(_, (_, s))| *s == Status::Voting).filter_map(|(id, (b, _))| Some((*id, b.as_ref()?))).collect();
        v.sort_by_key(|(id, b)| (b.made, id.0.to_byte_array()));
        v
    }
}
