//! One job: judge one Thunder block, given the state after its parent, the way SideSnark runs a rules program (SideSnark's
//! src/rules.rs holds the protocol). Thunder's own state code (src/state, copied by prepare.sh) does the judging, in Thunder's own
//! order (lib/node/net_task.rs, connect_tip_): eCash's events since the parent, then the block's transactions, then its header, then
//! the bundle step.
//!
//! The block file is Thunder's header as Thunder hashes it (borsh) followed by its body as Thunder sends it (bincode), and then, only
//! when needed, a list of fees (`FEES`, below). eCash committed to the header's hash, which SideSnark checks before the program runs.
//! The body is not committed as such: its merkle root is. Each leaf of Thunder's tree is the hash of one payment's fee, its size and
//! the payment's own root, which covers its inputs and outputs (types/block/body.rs, compute_merkle_root). The fee needs the coins the
//! payment spends. So:
//! - a body whose root doesn't match is REFUSED (this copy doesn't fit: try another), never INVALID.
//! - a payment whose fee the coins can't show (it spends a coin the program doesn't hold, or more than its coins hold) needs its fee
//!   from the copy's list. With it, if the root matches, the payment is provably in the block eCash committed to (a bad copy can't put
//!   a payment into the tree), and the block breaks Thunder's rules: INVALID, as Thunder's node rejects it (lib/state/block.rs,
//!   NoUtxo, before the root). Without it, or if the root doesn't match, REFUSED: it can't be told from a bad copy of a good block, and
//!   the checker waits. A fee listed for a payment whose coins show its fee is REFUSED too: one copy, one reading.
//! - a bad coin proof is REFUSED too: proofs aren't covered by the root (types/transaction/mod.rs: borsh(skip)).
//! - once the body fits, anything Thunder rejects is INVALID.
//! - when eCash's events since the parent don't fit Thunder's state,
//!   every block from here on is INVALID, whatever it holds, with "eCash's events don't fit" first.
use crate::state::{self, State, rollback::RollBack};
use crate::types::{
    Accumulator, Body, FilledTransaction, Header, M6id, MerkleRoot, OutPointKey, Output, OutputContent, UtreexoNodeHash,
    WithdrawalBundle, WithdrawalBundleEvent, WithdrawalBundleEventStatus, WithdrawalBundleStatus,
    authorization::BatchVerificationContext,
    proto::mainchain::{BlockEvent, BlockInfo, Deposit, TwoWayPegData, two_way_peg_data},
    state::WithdrawalBundleInfo,
};
use bitcoin::hashes::{Hash as _, sha256};
use sneed::{Env, Tables};
use std::str::FromStr as _;

pub const NULL_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAGIC: &[u8; 4] = b"THR1";
/// Tables the rules program doesn't keep between blocks. Thunder writes spent coins there and reads them only to undo a block, which
/// the program never does: the checker keeps every block's state instead.
pub const DROPPED_TABLES: [&str; 1] = ["stxos"];

#[derive(Debug, Default, Clone)]
pub struct Job {
    pub network: String,
    pub state: Vec<u8>,
    pub headers: u64,
    pub root: String,
    pub peaks: Vec<[u8; 32]>,
    pub l1_height: u64,
    pub l1: String,
    pub block: Vec<u8>,
    pub evidence: Vec<u8>,
}

/// VALID's lines, or another word and why
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    Valid(Vec<String>),
    No(&'static str, String),
}
fn no(word: &'static str, why: impl Into<String>) -> Answer { Answer::No(word, why.into()) }

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex".into());
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "bad hex".to_string())).collect()
}
pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// the job's lines, up to "go"
/// A bundle as its ID hashes it: the plain form, with no marker and flag. rust-bitcoin writes a transaction with no inputs in the extended
/// (segwit) form, whose hash isn't the ID and which SideSnark refuses (found in a network test).
pub fn plain_tx(tx: &bitcoin::Transaction) -> Vec<u8> {
    use bitcoin::consensus::Encodable as _;
    let mut v = vec![];
    tx.version.consensus_encode(&mut v).expect("to memory");
    tx.input.consensus_encode(&mut v).expect("to memory");
    tx.output.consensus_encode(&mut v).expect("to memory");
    tx.lock_time.consensus_encode(&mut v).expect("to memory");
    v
}

pub fn parse_job(lines: &[String]) -> Result<Job, String> {
    let mut j = Job::default();
    let mut seen = std::collections::BTreeSet::new();
    for l in lines {
        let (k, v) = l.split_once(' ').unwrap_or((l.as_str(), ""));
        if k != "arg" && !seen.insert(k.to_string()) {
            return Err(format!("{k} twice"));
        }
        match k {
            "network" => j.network = v.to_string(),
            "family" | "arg" => {}
            "state" => j.state = unhex(v)?,
            "headers" => {
                let (n, r) = v.split_once(' ').ok_or("headers: two values")?;
                j.headers = n.parse().map_err(|_| "headers: a count")?;
                j.root = r.to_string();
            }
            "peaks" => {
                let b = unhex(v)?;
                if b.len() % 32 != 0 {
                    return Err("peaks: 32 bytes each".into());
                }
                j.peaks = b.chunks(32).map(|c| c.try_into().unwrap()).collect();
            }
            "l1" => {
                let (n, h) = v.split_once(' ').ok_or("l1: two values")?;
                j.l1_height = n.parse().map_err(|_| "l1: a height")?;
                j.l1 = h.to_string();
            }
            "block" => j.block = unhex(v)?,
            "evidence" => j.evidence = unhex(v)?,
            _ => return Err(format!("unknown line {k}")),
        }
    }
    for k in ["state", "headers", "peaks", "l1", "block", "evidence"] {
        if !seen.contains(k) {
            return Err(format!("no {k}"));
        }
    }
    Ok(j)
}

// ---- the block file ----

/// Thunder's header from its borsh bytes (types/block/header.rs; borsh is how Thunder hashes it), and how many bytes it took. Borsh
/// writes an empty Utreexo root as 32 zero bytes (types/util.rs, utreexo_node_hash), so 32 zero bytes read back as an empty root.
pub fn read_header(b: &[u8]) -> Result<(Header, usize), String> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<&[u8], String> {
        let s = b.get(at..at + n).ok_or("the header is cut short")?;
        at += n;
        Ok(s)
    };
    let h32 = |s: &[u8]| -> [u8; 32] { s.try_into().unwrap() };
    let merkle_root = MerkleRoot(h32(take(32)?));
    let prev_side_hash = match take(1)?[0] {
        0 => None,
        1 => Some(crate::types::BlockHash(h32(take(32)?))),
        _ => return Err("the header's parent flag isn't 0 or 1".into()),
    };
    let prev_main_hash = bitcoin::BlockHash::from_byte_array(h32(take(32)?));
    let n = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
    if n > (b.len() / 32) {
        return Err("too many roots".into());
    }
    let mut roots = Vec::with_capacity(n);
    for _ in 0..n {
        let r = h32(take(32)?);
        roots.push(if r == [0; 32] { UtreexoNodeHash::Empty } else { UtreexoNodeHash::Some(r) });
    }
    let header = Header { merkle_root, prev_side_hash, prev_main_hash, roots };
    // the same bytes again, or it isn't Thunder's header
    if borsh::to_vec(&header).map_err(|e| e.to_string())? != b[..at] {
        return Err("the header doesn't read back the same".into());
    }
    Ok((header, at))
}

fn bincode_opts() -> impl bincode::Options {
    use bincode::Options as _;
    // bincode 1's own format (as bincode::serialize writes it), no bytes after it, and no length past what was sent
    bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes()
}
pub fn read_body(b: &[u8]) -> Result<Body, String> {
    use bincode::Options as _;
    bincode_opts().with_limit(b.len() as u64).deserialize(b).map_err(|e| e.to_string())
}
pub fn block_file(header: &Header, body: &Body) -> Vec<u8> {
    block_file_with_fees(header, body, &[])
}

/// After the body, only when the copy needs it: `FEES`, a count (u32), then for each payment whose fee the coins can't show, its place
/// in the block (u32, in rising order) and its fee in sats (u64), little-endian. A junk block's maker knows those fees; a node that
/// never had the coins doesn't. The header's root then shows whether the payment is in the block.
pub const FEES: &[u8; 4] = b"FEES";
pub fn block_file_with_fees(header: &Header, body: &Body, fees: &[(u32, u64)]) -> Vec<u8> {
    let mut f = borsh::to_vec(header).expect("borsh");
    f.extend(bincode::serialize(body).expect("bincode"));
    if !fees.is_empty() {
        f.extend(FEES);
        f.extend((fees.len() as u32).to_le_bytes());
        for (i, fee) in fees {
            f.extend(i.to_le_bytes());
            f.extend(fee.to_le_bytes());
        }
    }
    f
}
/// The body, and the fees listed after it (none if nothing follows it)
pub fn read_body_and_fees(b: &[u8]) -> Result<(Body, Vec<(u32, u64)>), String> {
    use bincode::Options as _;
    let mut cur = std::io::Cursor::new(b);
    let body: Body = bincode_opts().with_limit(b.len() as u64).deserialize_from(&mut cur).map_err(|e| e.to_string())?;
    let rest = &b[cur.position() as usize..];
    if rest.is_empty() {
        return Ok((body, vec![]));
    }
    let bad = || "bytes after the body that aren't a list of fees".to_string();
    let n = match (rest.get(..4), rest.get(4..8)) {
        (Some(m), Some(c)) if m == FEES => u32::from_le_bytes(c.try_into().unwrap()) as usize,
        _ => return Err(bad()),
    };
    if n == 0 || rest.len() != 8 + 12 * n {
        return Err(bad());
    }
    let mut fees: Vec<(u32, u64)> = Vec::with_capacity(n);
    for k in 0..n {
        let e = &rest[8 + 12 * k..20 + 12 * k];
        let i = u32::from_le_bytes(e[..4].try_into().unwrap());
        if (i as usize) >= body.transactions.len() || fees.last().is_some_and(|l| l.0 >= i) {
            return Err("the list of fees names payments out of order, twice, or past the block's end".into());
        }
        fees.push((i, u64::from_le_bytes(e[4..].try_into().unwrap())));
    }
    Ok((body, fees))
}

// ---- the state between blocks ----

/// THR1, the eCash block the parent named (prev_main_hash) if there is a parent, then Thunder's tables. An empty state is the one before
/// Thunder's first block.
pub struct Saved {
    pub tables: Tables,
    pub parent_main: Option<bitcoin::BlockHash>,
}
pub fn load(b: &[u8]) -> Result<Saved, String> {
    if b.is_empty() {
        return Ok(Saved { tables: Tables::new(), parent_main: None });
    }
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<&[u8], String> {
        let s = b.get(at..at + n).ok_or("the state is cut short")?;
        at += n;
        Ok(s)
    };
    if take(4)? != MAGIC {
        return Err("not a Thunder state".into());
    }
    let parent_main = match take(1)?[0] {
        0 => None,
        1 => Some(bitcoin::BlockHash::from_byte_array(take(32)?.try_into().unwrap())),
        _ => return Err("bad flag".into()),
    };
    let u32le = |s: &[u8]| u32::from_le_bytes(s.try_into().unwrap()) as usize;
    let mut tables = Tables::new();
    let nt = u32le(take(4)?);
    for _ in 0..nt {
        let nl = u32le(take(4)?);
        let name = String::from_utf8(take(nl)?.to_vec()).map_err(|_| "a table name")?;
        let ne = u32le(take(4)?);
        let mut t = std::collections::BTreeMap::new();
        for _ in 0..ne {
            let kl = u32le(take(4)?);
            let k = take(kl)?.to_vec();
            let vl = u32le(take(4)?);
            let v = take(vl)?.to_vec();
            if let Some((last, _)) = t.last_key_value()
                && *last >= k
            {
                return Err("keys out of order".into());
            }
            t.insert(k, v);
        }
        if let Some((last, _)) = tables.last_key_value()
            && *last >= name
        {
            return Err("tables out of order".into());
        }
        tables.insert(name, t);
    }
    if at != b.len() {
        return Err("bytes after the state".into());
    }
    Ok(Saved { tables, parent_main })
}
pub fn save(s: &Saved) -> Vec<u8> {
    let mut b = MAGIC.to_vec();
    match s.parent_main {
        None => b.push(0),
        Some(h) => {
            b.push(1);
            b.extend(h.to_byte_array());
        }
    }
    let tables: Vec<_> = s.tables.iter().filter(|(n, _)| !DROPPED_TABLES.contains(&n.as_str())).collect();
    b.extend((tables.len() as u32).to_le_bytes());
    for (name, t) in tables {
        b.extend((name.len() as u32).to_le_bytes());
        b.extend(name.as_bytes());
        b.extend((t.len() as u32).to_le_bytes());
        for (k, v) in t {
            b.extend((k.len() as u32).to_le_bytes());
            b.extend(k);
            b.extend((v.len() as u32).to_le_bytes());
            b.extend(v);
        }
    }
    b
}

// ---- eCash's events, as the enforcer sends them (GetTwoWayPegData, JSON) ----

fn field<'a>(v: &'a serde_json::Value, k: &str) -> Result<&'a serde_json::Value, String> {
    v.get(k).filter(|x| !x.is_null()).ok_or(format!("missing {k}"))
}
fn hexfield(v: &serde_json::Value, k: &str) -> Result<Vec<u8>, String> {
    unhex(field(field(v, k)?, "hex")?.as_str().ok_or(format!("{k}: not text"))?)
}
fn h32(b: Vec<u8>) -> Result<[u8; 32], String> { b.try_into().map_err(|_| "not 32 bytes".to_string()) }
/// proto3's JSON writes 64-bit numbers as text, 32-bit ones as numbers
fn num(v: &serde_json::Value, k: &str) -> Result<u64, String> {
    let x = field(v, k)?;
    x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())).ok_or(format!("{k}: not a number"))
}

/// The same conversions Thunder's node makes (lib/types/proto.rs): ReverseHex (display order) for block hashes and txids, ConsensusHex
/// (raw order) for M6IDs and BMM commitments, a deposit address that isn't text or isn't a Thunder address becomes all zeros.
pub fn events(json: &serde_json::Value) -> Result<TwoWayPegData, String> {
    let mut out = TwoWayPegData::default();
    let blocks = match json.get("blocks") {
        None | Some(serde_json::Value::Null) => return Ok(out),
        Some(b) => b.as_array().ok_or("blocks: not a list")?,
    };
    for item in blocks {
        let hi = field(item, "blockHeaderInfo")?;
        let mut d = hexfield(hi, "blockHash")?;
        d.reverse();
        let block_hash = bitcoin::BlockHash::from_byte_array(h32(d)?);
        let height = u32::try_from(num(hi, "height").unwrap_or(0)).map_err(|_| "height")?;
        let bi = field(item, "blockInfo")?;
        let bmm_commitment = match bi.get("bmmCommitment") {
            None | Some(serde_json::Value::Null) => None,
            Some(_) => Some(crate::types::BlockHash(h32(hexfield(bi, "bmmCommitment")?)?)),
        };
        let mut evs = vec![];
        for e in bi.get("events").and_then(|x| x.as_array()).cloned().unwrap_or_default() {
            if let Some(dep) = e.get("deposit") {
                let op = field(dep, "outpoint")?;
                let mut t = hexfield(op, "txid")?;
                t.reverse();
                let txid = bitcoin::Txid::from_byte_array(h32(t)?);
                let vout = u32::try_from(num(op, "vout")?).map_err(|_| "vout")?;
                let o = field(dep, "output")?;
                let a = hexfield(o, "address")?;
                let address = std::str::from_utf8(&a)
                    .ok()
                    .and_then(|s| crate::types::Address::from_str(s).ok())
                    .unwrap_or(crate::types::Address::ALL_ZEROS);
                let value = bitcoin::Amount::from_sat(num(o, "valueSats")?);
                evs.push(BlockEvent::Deposit(Deposit {
                    tx_index: num(dep, "sequenceNumber")?,
                    outpoint: bitcoin::OutPoint { txid, vout },
                    output: Output { address, content: OutputContent::Value(value) },
                }));
            } else if let Some(w) = e.get("withdrawalBundle") {
                let m6id = M6id(bitcoin::Txid::from_byte_array(h32(hexfield(w, "m6id")?)?));
                let ev = field(w, "event")?;
                let status = if ev.get("submitted").is_some() {
                    WithdrawalBundleEventStatus::Submitted
                } else if ev.get("succeeded").is_some() {
                    WithdrawalBundleEventStatus::Confirmed
                } else if ev.get("failed").is_some() {
                    WithdrawalBundleEventStatus::Failed
                } else {
                    return Err("a bundle event of an unknown kind".into());
                };
                evs.push(BlockEvent::WithdrawalBundle(WithdrawalBundleEvent { m6id, status }));
            } else {
                return Err("an event of an unknown kind".into());
            }
        }
        out.block_info.replace(block_hash, two_way_peg_data::BlockInfo { height, inner: BlockInfo { bmm_commitment, events: evs } });
    }
    Ok(out)
}

// ---- the headers' commitment (sidesnark/src/mmr.rs) ----

fn tagged(tag: u8, parts: &[&[u8]]) -> [u8; 32] {
    let mut b = vec![tag];
    for p in parts {
        b.extend_from_slice(p);
    }
    sha256::Hash::hash(&b).to_byte_array()
}
pub fn mmr_root(n: u64, peaks: &[[u8; 32]]) -> [u8; 32] {
    let nb = n.to_le_bytes();
    let mut parts: Vec<&[u8]> = vec![&nb];
    for p in peaks {
        parts.push(p);
    }
    tagged(2, &parts)
}
/// peaks (largest first) after adding one header at the end
pub fn mmr_add(n: u64, peaks: &[[u8; 32]], header: &[u8]) -> Vec<[u8; 32]> {
    let mut p = peaks.to_vec();
    let mut node = tagged(0, &[header]);
    let mut m = n;
    while m & 1 == 1 {
        let left = p.pop().expect("a peak for each set bit");
        node = tagged(1, &[&left, &node]);
        m >>= 1;
    }
    p.push(node);
    p
}

// ---- the run ----

/// A bundle the checker may propose (waiting) or back (voting): Thunder's pending bundle, and each one eCash listed while Thunder still
/// expected it (Submitted). One listed late (SubmittedUnexpected) is never one: Thunder doesn't count on it being paid.
#[derive(Debug, Clone, PartialEq)]
pub struct Live {
    pub status: &'static str,
    pub made: u32,
    pub since: u32,
    pub m6id: M6id,
    pub tx: Vec<u8>,
}
pub fn live_bundles(st: &State, env: &Env) -> Result<Vec<Live>, String> {
    use fallible_iterator::FallibleIterator as _;
    let r = env.read_txn().map_err(|e| e.to_string())?;
    let mut out = vec![];
    let all: Vec<(M6id, (WithdrawalBundleInfo, RollBack<WithdrawalBundleStatus>))> =
        st.withdrawal_bundles.iter(&r).map_err(|e| e.to_string())?.collect().map_err(|e| e.to_string())?;
    for (m6id, (info, status)) in all {
        let latest = status.latest();
        let word = match latest.value {
            WithdrawalBundleStatus::Pending => "waiting",
            WithdrawalBundleStatus::Submitted => "voting",
            _ => continue,
        };
        let WithdrawalBundleInfo::Known(bundle) = info else { continue };
        let made = status.iter().rev().find(|s| s.value == WithdrawalBundleStatus::Pending).map_or(0, |s| s.height);
        out.push(Live { status: word, made, since: latest.height, m6id, tx: plain_tx(bundle.tx()) });
    }
    out.sort_by(|a, b| (a.made, a.m6id.0.to_byte_array()).cmp(&(b.made, b.m6id.0.to_byte_array())));
    Ok(out)
}

/// What a run leaves behind, for the tests
pub struct Run {
    pub answer: Answer,
    pub env: Option<Env>,
    pub state: Option<State>,
}

/// `ask` puts one question to the shared part and returns its answer line
pub fn run(job: &Job, ask: &mut dyn FnMut(&str) -> String) -> Run {
    let mut env_out = None;
    let mut st_out = None;
    let answer = (|| -> Answer {
        let saved = match load(&job.state) {
            Ok(s) => s,
            Err(e) => return no("CANTTELL", format!("the state the checker gave can't be read: {e}")),
        };
        let (header, hlen) = match read_header(&job.block) {
            Ok(x) => x,
            Err(e) => return no("REFUSED", format!("the header can't be read: {e}")),
        };
        let (body, fees) = match read_body_and_fees(&job.block[hlen..]) {
            Ok(b) => b,
            Err(e) => return no("REFUSED", format!("the body can't be read: {e}")),
        };
        if !job.evidence.is_empty() {
            return no("REFUSED", "Thunder's blocks carry no evidence");
        }
        // BMM: the header names the eCash block just before the one that committed to it (lib/archive: prev_main_hash)
        let prev_main = header.prev_main_hash.to_string();
        let a = ask(&format!("l1 {prev_main}"));
        let prev_main_height: u64 = match a.parse() {
            Ok(h) => h,
            Err(_) => return no("INVALID", format!("the header names eCash block {prev_main}, which isn't on eCash's chain here ({a})")),
        };
        if prev_main_height + 1 != job.l1_height {
            return no("INVALID", format!("the header names eCash block {prev_main_height}, not the one before {}", job.l1_height));
        }
        // eCash's events since the parent: (the parent's prev_main_hash, this block's], as the node takes them (net_task.rs)
        let from = saved.parent_main.map_or(NULL_HASH.to_string(), |h| h.to_string());
        let twpd = if from == prev_main {
            TwoWayPegData::default()
        } else {
            let a = ask(&format!("events {from} {prev_main}"));
            let Some(j) = a.strip_prefix("OK ") else { return no("CANTTELL", format!("the enforcer gave no events: {a}")) };
            match serde_json::from_str::<serde_json::Value>(j).map_err(|e| e.to_string()).and_then(|v| events(&v)) {
                Ok(t) => t,
                Err(e) => return no("CANTTELL", format!("can't read the enforcer's events: {e}")),
            }
        };
        let env: Env = Env::new(saved.tables);
        env_out = Some(env.clone());
        let st = match State::new(&env) {
            Ok(s) => s,
            Err(e) => return no("CANTTELL", format!("Thunder's state didn't open: {e}")),
        };
        st_out = Some(st.clone());
        let mut w = env.write_txn().expect("memory");
        if let Err(e) = st.connect_two_way_peg_data(&mut w, &twpd) {
            return no("INVALID", format!("eCash's events don't fit: {e}"));
        }
        // does this body fit the committed header? Only then is a rule it breaks the block's own fault
        match fits(&st, &w, &header, &body, &fees) {
            Ok(None) => {}
            Ok(Some(breach)) => return no("INVALID", breach),
            Err(why) => return no("REFUSED", why),
        }
        // The coin proofs aren't committed (borsh(skip)), so a copy's proofs say nothing about the block: the program makes its own
        // from the coins it holds, with Thunder's own `regenerate_proof`, as Thunder's block template does after eCash events. A bad
        // proof in a copy then can't make a good block look bad, or stall the checker. A coin no proof can reach (its hash, which is
        // committed, isn't in the forest) fails Thunder's check whatever proof comes with it. One copy of the forest for all of them:
        // `regenerate_proof` reads the whole forest from the store each time, which is quadratic on a full block.
        let mut body = body;
        let forest = match st.get_accumulator(&w) {
            Ok(a) => a,
            Err(e) => return no("CANTTELL", format!("the coin forest didn't open: {e}")),
        };
        for tx in body.transactions.iter_mut() {
            let targets: Vec<UtreexoNodeHash> = tx.inputs.iter().map(|(_, h)| h.into()).collect();
            match forest.prove(&targets) {
                Ok(p) => tx.proof = p,
                Err(e) => return no("INVALID", format!("no coin proof can exist for {}: {e}", tx.txid())),
            }
        }
        let ctxt = BatchVerificationContext::new(&mut rand::make_rng::<rand::rngs::StdRng>());
        let pre = match st.prevalidate_block(&w, &ctxt, &header, prev_main_height as u32, &body) {
            Ok(p) => p,
            Err(state::Error::UtreexoProofFailed { txid }) => return no("CANTTELL", format!("the program's own coin proof failed in {txid}")),
            Err(e) => return no("INVALID", e.to_string()),
        };
        if let Err(e) = st.connect_prevalidated_block(&mut w, &header, &body, pre) {
            return no("INVALID", e.to_string());
        }
        if let Err(e) = st.connect_header(&mut w, &header) {
            return no("INVALID", e.to_string());
        }
        if let Err(e) = st.maybe_create_withdrawal_bundle(&mut w) {
            return no("INVALID", e.to_string());
        }
        let height = match st.try_get_height(&w) {
            Ok(Some(h)) => h,
            _ => return no("CANTTELL", "no height after the block"),
        };
        drop(w);
        let bundles = match live_bundles(&st, &env) {
            Ok(b) => b,
            Err(e) => return no("CANTTELL", e),
        };
        // the headers' commitment with this header added
        if hex(&mmr_root(job.headers, &job.peaks)) != job.root {
            return no("CANTTELL", "the peaks don't match the headers' commitment");
        }
        let peaks = mmr_add(job.headers, &job.peaks, &job.block[..hlen]);
        let state = save(&Saved { tables: env.tables(), parent_main: Some(header.prev_main_hash) });
        let mut lines = vec![
            format!("height {}", height as u64 + 1),
            format!("state {}", hex(&state)),
            format!("headers {} {}", job.headers + 1, hex(&mmr_root(job.headers + 1, &peaks))),
            format!("bundles {}", bundles.len()),
        ];
        for b in &bundles {
            lines.push(format!("bundle {} {} {} {} {}", b.status, b.made, b.since, b.m6id, hex(&b.tx)));
        }
        lines.push("END".into());
        Answer::Valid(lines)
    })();
    Run { answer, env: env_out, state: st_out }
}

/// Does the body fit the committed header? It does if its merkle root is the header's. Thunder's root covers each payment's fee, so
/// this needs the coins each one spends, from the state after eCash's events (which can add coins a payment spends). A payment whose
/// fee those coins can't show takes the fee the copy lists for it.
/// -> Ok(None): it fits. Ok(Some(why)): it fits only with fees the copy lists, and so a payment that spends a coin Thunder doesn't hold,
/// or more than its coins hold, is in the block eCash committed to: the block breaks Thunder's rules. Err(why): this copy doesn't fit,
/// or can't be shown to.
fn fits(st: &State, r: &sneed::RoTxn, header: &Header, body: &Body, fees: &[(u32, u64)]) -> Result<Option<String>, String> {
    let mut filled = Vec::with_capacity(body.transactions.len());
    let mut breach = None;
    for (i, tx) in body.transactions.iter().enumerate() {
        let mut spent = Vec::with_capacity(tx.inputs.len());
        let mut missing = None;
        for (op, _) in &tx.inputs {
            match st.utxos.try_get(r, &OutPointKey::from(op)) {
                Ok(Some(o)) => spent.push(o),
                Ok(None) => {
                    missing.get_or_insert(*op);
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        let f = FilledTransaction { spent_utxos: spent, transaction: tx.clone() };
        let shown = if missing.is_none() { f.get_fee().ok() } else { None };
        let listed = fees.iter().find(|x| x.0 as usize == i).map(|x| x.1);
        let fault = match missing {
            Some(op) => format!("spends {op}, a coin Thunder doesn't hold"),
            None => format!("payment {} spends more than its coins hold", tx.txid()),
        };
        match (shown, listed) {
            (Some(_), None) => filled.push(f),
            (Some(_), Some(_)) => return Err(format!("the copy lists a fee for payment {i}, whose coins show its fee: a bad copy")),
            (None, None) => return Err(format!("{fault}, and the copy lists no fee for it: a bad copy, or a block Thunder rejects")),
            (None, Some(fee)) => {
                filled.push(with_fee(tx, fee)?);
                breach.get_or_insert(format!("{fault}; the header's merkle root covers it, with the fee the copy lists ({fee} sats)"));
            }
        }
    }
    match Body::compute_merkle_root(&body.coinbase, &filled, &body.authorizations) {
        Ok(m) if m == header.merkle_root => Ok(breach),
        Ok(_) => Err("the body's merkle root isn't the header's: this copy doesn't fit".into()),
        Err(e) => Err(format!("no merkle root for this body ({e}): a bad copy, or a block Thunder rejects")),
    }
}

/// A payment with one stand-in coin worth its outputs plus `fee`, so that Thunder's own root code (which reads only the fee from the
/// coins) gives the leaf the block's maker would have made with that fee
fn with_fee(tx: &crate::types::Transaction, fee: u64) -> Result<FilledTransaction, String> {
    use crate::types::GetValue as _;
    let too_much = || "the fee the copy lists is more than any amount can hold".to_string();
    let out = tx.outputs.iter().try_fold(0u64, |a, o| a.checked_add(o.get_value().to_sat())).ok_or_else(too_much)?;
    let v = out.checked_add(fee).ok_or_else(too_much)?;
    let coin = Output { address: crate::types::Address::ALL_ZEROS, content: OutputContent::Value(bitcoin::Amount::from_sat(v)) };
    Ok(FilledTransaction { spent_utxos: vec![coin], transaction: tx.clone() })
}

/// Thunder's accumulator from the state, for the tests
pub fn accumulator(st: &State, env: &Env) -> Accumulator {
    let r = env.read_txn().expect("memory");
    st.utreexo_accumulator.try_get(&r, &()).ok().flatten().unwrap_or_default()
}
pub fn bundle_of(st: &State, env: &Env, m6id: &M6id) -> Option<(Option<WithdrawalBundle>, WithdrawalBundleStatus)> {
    let r = env.read_txn().expect("memory");
    let (info, status) = st.withdrawal_bundles.try_get(&r, m6id).ok().flatten()?;
    let b = match info {
        WithdrawalBundleInfo::Known(b) => Some(b),
        _ => None,
    };
    Some((b, status.latest().value))
}
