//! The checker: the part every sidechain shares. It runs beside the miner's own enforcer and holds no sidechain node, ledger,
//! wallet or peers. For each eCash block:
//!   1. ask the miner's own enforcer what the sidechain committed to there;
//!   2. fetch that block and its evidence from any source; keep it only if it matches the commitment;
//!   3. judge it with the sidechain's pinned rules program, starting from this checker's own last fingerprint;
//!   4. work out which bundle is due, checking the program's answer against the name in the sidechain's own blocks;
//!   5. vote for that bundle and no other, or for nothing at all when anything is in doubt.
//! It never takes a fingerprint, a height, a bundle ID or a verdict from a source.
//!
//! Each defence below carries its reason in a comment.

use crate::config::Cfg;
use crate::enforcer::{dget, is_hash, odd, CallFailed, Ecash, Rpc, Stop};
use crate::fetch::Downloader;
use crate::format::{strip_inputs, Format, Kind};
use crate::json::{self, float, int, obj, s, Value};
use crate::mmr::Mmr;
use crate::proofs::{Mode, Outcome, Record, Role, System};
use crate::rules::{Judge, Verdict};
use crate::state::{Inline, OnDisk, States, KEPT_BELOW_TIP};
use crate::util::{clock_text, disp, hex, monotonic, raw, round3, sha, sha2, unhex, wall, H32, ZERO};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Held around each call that changes a vote. A stop sets STOPPING, then takes it and never gives it back, so no vote can follow the
/// clearing. It is never held over anything else, so a stop waits for one enforcer call at most.
pub static VOTE_LOCK: Mutex<()> = Mutex::new(());
pub static STOPPING: AtomicBool = AtomicBool::new(false);
/// An ack or proposal whose call ended without an answer: the enforcer may still apply it after a stop has cleared, so the end clears
/// once more after a call's time.
pub static UNSURE: AtomicBool = AtomicBool::new(false);

#[derive(Debug)]
pub enum Fail {
    Stop(String),
    Call(CallFailed),
    Crash(String),
}
impl From<Stop> for Fail {
    fn from(s: Stop) -> Fail {
        Fail::Stop(s.0)
    }
}
impl From<CallFailed> for Fail {
    fn from(c: CallFailed) -> Fail {
        Fail::Call(c)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Bundle {
    pub status: String,
    pub height: i64,
    pub n: i64,
    /// shared by every block that carries the same bundle: one copy in memory, one in the record
    pub tx: Arc<Vec<u8>>,
}

/// One of a Thunder-kind chain's live bundles after a block, as its rules program reported it. Heights are the checker's (Thunder's
/// own, which count its first block as 0, plus 1). status: "waiting" (made, not yet listed on eCash) or "voting" (listed on eCash).
/// made: the block that made it; since: the block where it took its status; m6id: its bundle ID, the hash of tx, raw order.
#[derive(Clone, Debug, PartialEq)]
pub struct Live {
    pub status: String,
    pub made: i64,
    pub since: i64,
    pub m6id: H32,
    /// shared with the parent's copy while the bundle lives
    pub tx: Arc<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct Block {
    pub parent: Option<H32>,
    pub height: i64,
    pub l1: Option<String>,
    pub header: Option<Vec<u8>>,
    pub state: Vec<u8>,
    pub bundle: Option<Bundle>,
    /// Thunder's kind: every live bundle, oldest first (made, then bundle ID). Empty for FreeBank's, which has `bundle`.
    pub bundles: Vec<Live>,
    /// its branch's headers, genesis to this block, as one commitment
    pub mmr: Mmr,
    seq: u64,
}

impl PartialEq for Block {
    fn eq(&self, o: &Block) -> bool {
        (self.parent, self.height, &self.l1, &self.header, &self.state, &self.bundle, &self.bundles, &self.mmr) == (o.parent, o.height, &o.l1, &o.header, &o.state, &o.bundle, &o.bundles, &o.mmr)
    }
}

pub const PARENT: &str = "its parent isn't a checked block";
/// a source that sent no block: never the reason kept for a block while a source that did send it said something else (keep_why)
pub const UNPUBLISHED: &str = "nobody published the block";
/// failed cycles in a row after which a stage that works no longer beats: only a cycle that runs to its end does
pub const FAILED_BEATS: u32 = 3;
// the takeover guard
// A proposal for a slot in use activates with more than so many acks within so many blocks after its M1. The enforcer reports its own
// (GetChainInfo); without them, its numbers in enforcer ecash-mainnet-4's lib/types.rs: eCash mainnet (ECX_MAINNET, :77-81) and every other
// network (SHORT, :85-91; for_network, :93-99).
pub const TAKE_MAINNET: (i64, i64) = (6048, 12096);
pub const TAKE_OTHER: (i64, i64) = (5, 10);
pub const ALL: &str = "ACK_ALL_PROPOSALS_POLICY_ALL";
pub const NEW_SLOTS: &str = "ACK_ALL_PROPOSALS_POLICY_NEW_SLOTS";
pub const POLICIES: [&str; 3] = [ALL, NEW_SLOTS, "ACK_ALL_PROPOSALS_POLICY_NONE"];
const INHERITS: &str = "The new sidechain inherits the slot's whole escrow and its pending bundles, with their votes";
const INHERITS_IF: &str = "the new sidechain would inherit the slot's whole escrow and its pending bundles, with their votes";
const UNREADABLE: &str = "if a takeover made it set NEW_SLOTS, that stays: set the pool's own setting by hand once the takeover is gone";

/// What the takeover guard changed: the pool's own proposal setting, and the proposals it acked by name.
#[derive(Clone, Debug, PartialEq)]
pub struct Taken {
    pub pool: String,
    pub added: Vec<(i64, String)>,
}

/// a takeover of this checker's slot, as status.json shows it
#[derive(Clone, Debug, PartialEq)]
pub struct Takeover {
    pub hash: String,
    pub acks: i64,
    pub needs: i64,
    pub blocks_left: i64,
    pub by_hand: bool,
}

/// A takeover's numbers as the enforcer treats it: (acks it still needs, blocks until the enforcer drops it if no block acks it). It is
/// gone at eCash height tip + blocks_left unless blocks ack it. Limits are (threshold, max_age), a slot in use getting the bundle limits.
/// Enforcer ecash-mainnet-4's lib/validator/task/mod.rs:436-442 drops a proposal when `age > max_age || (age > max_fails && fails >= max_fails)`, with
/// `max_fails = max_age - threshold` and `fails = age - acks` (both saturating), checked after the block's acks. With no more acks that
/// is the first age past max_fails with age - acks >= max_fails: max_fails + max(acks, 1) (any age past 0 when max_fails is 0), which
/// comes before max_age + 1 whenever the takeover is still pending (acks <= threshold). With no acks: age 6,049 on mainnet, 6 on regtest.
pub fn takeover_numbers((most, window): (i64, i64), acks: i64, age: i64) -> (i64, i64) {
    let max_fails = (window - most).max(0);
    let missed_too_many = if max_fails == 0 { 1 } else { max_fails + acks.max(1) };
    let dropped_at = (window + 1).min(missed_too_many);
    ((most + 1 - acks).max(0), (dropped_at - age).max(0))
}

/// the number at k, or 0 if it is left out (the enforcer leaves 0 out)
fn num_in(d: &Value, k: &str) -> Result<i64, CallFailed> {
    match dget(d, k)? {
        None => Ok(0),
        Some(x) => x.as_int().ok_or_else(|| odd(&format!("ValueError {} isn't a number", k))),
    }
}
/// d[k]["hex"], a hash of 64 lowercase hex digits
fn hash_in(d: &Value, k: &str) -> Result<String, CallFailed> {
    let x = dget(d, k)?.ok_or_else(|| odd(&format!("KeyError '{}'", k)))?;
    let h = dget(x, "hex")?.ok_or_else(|| odd("KeyError 'hex'"))?.as_str().ok_or_else(|| odd("ValueError a hash that isn't text"))?;
    if is_hash(h) {
        Ok(h.to_string())
    } else {
        Err(odd("ValueError a hash that isn't 64 hex digits"))
    }
}
/// the list at k, or an empty one if it is left out
fn list_in(d: &Value, k: &str) -> Result<Vec<Value>, CallFailed> {
    match dget(d, k)? {
        None => Ok(vec![]),
        Some(v) => Ok(v.as_arr().ok_or_else(|| odd(&format!("TypeError {} isn't a list", k)))?.clone()),
    }
}
/// The takeover guard's record in the checker's folder: None if there is none, an error if it can't be read.
pub fn read_guard(dir: &str) -> Result<Option<Taken>, String> {
    let d = match std::fs::read(format!("{}/guard", dir)) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let g = json::parse_bytes(&d)?;
    let bad = || "not a guard record".to_string();
    let mut keys = g.keys();
    keys.sort_unstable();
    if keys != ["added", "pool"] {
        return Err(bad());
    }
    let pool = g.get("pool").and_then(|p| p.as_str()).filter(|p| POLICIES.contains(p)).ok_or_else(bad)?.to_string();
    let mut added = vec![];
    for a in g.get("added").and_then(|a| a.as_arr()).ok_or_else(bad)? {
        match a.as_arr().map(|x| x.as_slice()) {
            Some([Value::Num(n), Value::Str(h)]) if n.parse::<i64>().is_ok() && is_hash(h) => added.push((n.parse::<i64>().unwrap(), h.clone())),
            _ => return Err(bad()),
        }
    }
    Ok(Some(Taken { pool, added }))
}

/// The takeover guard's record, written whole: a temporary file of this process's own, synced, then renamed over the old one. The
/// checker and its watchdog both write it.
pub fn write_guard(dir: &str, g: &Taken) -> std::io::Result<()> {
    let f = format!("{}/guard", dir);
    let added = Value::Arr(g.added.iter().map(|(n, h)| Value::Arr(vec![int(*n), s(h)])).collect());
    crate::util::durable_write(&f, json::dump(&obj(vec![("pool", s(&g.pool)), ("added", added)])).as_bytes())
}

/// The watchdog's part of the guard. The checker is dead, and an enforcer at ALL
/// would ack a takeover of its slot that nobody guards. So it sets NEW_SLOTS, writing the guard's record first (one already there is
/// kept), and a restarted checker puts ALL back once no takeover of the slot is pending. Under NONE or NEW_SLOTS it does nothing.
/// -> what it did, to be said loudly; None if nothing.
#[cfg(test)] // the one-chain form; the program uses the one for every watched slot
pub fn watchdog_guard(enf: &dyn Rpc, dir: &str, slot: i64) -> Result<Option<String>, CallFailed> {
    watchdog_guard_all(enf, dir, &[slot])
}

/// watchdog_guard for a program of several chains: one record, every watched slot
pub fn watchdog_guard_all(enf: &dyn Rpc, dir: &str, slots: &[i64]) -> Result<Option<String>, CallFailed> {
    let slot = slots_or(slots);
    let st = enf.p("GetBlockProducerState", &obj(vec![]))?;
    if dget(&st, "ackPolicy")?.and_then(|p| p.as_str()) != Some(ALL) {
        return Ok(None);
    }
    let record = match read_guard(dir) {
        Ok(None) => match write_guard(dir, &Taken { pool: ALL.into(), added: vec![] }) {
            Ok(()) => format!("A restarted checker puts ALL back once no takeover of {} is pending", slot),
            Err(e) => format!("The takeover guard's record can't be written ({}): set ALL again by hand once the checker runs and no takeover of {} is pending", e, slot),
        },
        Ok(Some(_)) => format!("The takeover guard's record was there already, and is kept: a restarted checker goes on from it ({})", slot),
        Err(e) => format!("The takeover guard's record can't be read ({}), and is left: set ALL again by hand once no takeover of {} is pending", e, slot),
    };
    enf.p("SetAckAllProposals", &obj(vec![("policy", s(NEW_SLOTS))]))?;
    Ok(Some(format!(
        "no sign of the checker, and the enforcer acks every proposal (ALL): a takeover of {} would be acked with nobody guarding it. Set to NEW_SLOTS. {}",
        slot, record
    )))
}

/// What a checker that stops says about the guard: its changes outlast it, so the enforcer keeps NEW_SLOTS (safe) until a checker sees
/// the takeover gone, or the pool sets its own setting by hand.
pub fn guard_note(dir: &str) -> Option<String> {
    match read_guard(dir) {
        Ok(None) => None,
        Ok(Some(g)) => Some(format!(
            "takeover guard: the enforcer's proposal setting stays at NEW_SLOTS, not the pool's own {}, until a checker sees no takeover of its slot pending, or someone sets {} again by hand",
            short(&g.pool),
            short(&g.pool)
        )),
        Err(e) => Some(format!("takeover guard: its record can't be read ({}): {}", e, UNREADABLE)),
    }
}

/// A takeover's limits as the enforcer reports them: (acks it must exceed, blocks after its M1). ValidatorService/GetChainInfo, its
/// bip300Constants (enforcer ecash-mainnet-4, lib/server/validator/grpc.rs:172-201: a slot in use is held to the bundle bar, :191-194). None if they
/// aren't there: the enforcer leaves out 0s, and older ones have no such field.
pub fn chain_limits(r: &Value) -> Result<Option<(i64, i64)>, CallFailed> {
    let c = match dget(r, "bip300Constants")? {
        None => return Ok(None),
        Some(c) => c,
    };
    let (a, w) = (num_in(c, "usedSidechainSlotActivationThreshold")?, num_in(c, "usedSidechainSlotProposalMaxAge")?);
    Ok(if a > 0 && w > 0 { Some((a, w)) } else { None })
}

/// The same from the settings' network (rules.network, as the sidechain names it): eCash mainnet's, or the short ones every other
/// network has.
pub fn network_limits(network: &str) -> (i64, i64) {
    if network == "main" || network == "mainnet" {
        TAKE_MAINNET
    } else {
        TAKE_OTHER
    }
}

/// "slot 130"; "slot 2 or 130"; "slot 2, 5 or 130"
pub fn slots_or(v: &[i64]) -> String {
    let t: Vec<String> = v.iter().map(|x| x.to_string()).collect();
    match t.len() {
        0 => "no slot".into(),
        1 => format!("slot {}", t[0]),
        n => format!("slot {} or {}", t[..n - 1].join(", "), t[n - 1]),
    }
}

/// the policy's own name, as messages show it
fn short(p: &str) -> &str {
    match p.strip_prefix("ACK_ALL_PROPOSALS_POLICY_").unwrap_or(p) {
        "" => "unknown",
        t => t,
    }
}
pub const WINDOW: usize = 12096; // eCash blocks: a bundle not paid by then has failed
/// Blocks kept whole below the tip. A sidechain block takes an eCash block of its own, so these span at least a bundle's
/// whole window and a day more: a bundle still pending is named by kept blocks, and a branch from below them is none it follows.
pub const KEEP: i64 = WINDOW as i64 + 144;

pub type Fetch = Box<dyn FnMut(&str, &str, usize) -> Option<Vec<u8>>>;
pub type Sync = Box<dyn FnMut(&mut Ecash) -> Result<usize, CallFailed>>;

pub struct Checker {
    pub cfg: Cfg,
    pub f: Format,
    pub slot: i64,
    pub enf: Box<dyn Rpc>,
    pub eca: Ecash,
    pub rules: Box<dyn Judge>,
    /// the second opinion (Thunder's kind): a second program that must agree with the rules program on the bundles
    pub second: Option<Box<dyn Judge>>,
    /// where blocks' states are kept: in the record (FreeBank's kind) or on disk by digest (Thunder's)
    pub states: Box<dyn States>,
    pub dir: String,
    // One cycle must end well before the watchdog takes the checker for dead. Half its time at most goes to waiting for sources.
    pub budget: f64,
    pub share: f64,
    pub slow: HashMap<String, f64>, // source -> seconds it took in this cycle
    pub end: f64,
    pub stale: i64,
    pub retry: f64,
    pub dl: Downloader,
    pub got: HashMap<(String, String), Vec<u8>>, // (source, eCash block) -> a whole block whose evidence didn't come: one a source
    pub halt: Option<String>,
    pub set: Option<HashSet<String>>,
    pub last_tip: Option<H32>,
    pub last_vote: Option<H32>,
    pub last_why: Option<String>,
    pub sent_at: i64,
    pub ran: u64,
    pub said: HashSet<(String, String)>,
    pub blocks: HashMap<H32, Block>,
    seq: u64,
    pub bad: HashMap<String, String>, // eCash block -> why its commitment is worthless for good
    pub badh: HashSet<H32>,
    pub why: HashMap<String, String>,
    pub loaded: bool,
    pub doubt: HashMap<String, (f64, H32)>, // eCash block -> (since when its evidence hasn't fitted the saved record, its block)
    pub proved: bool,                       // some evidence did fit the record
    pub kids: HashMap<H32, (H32, String)>,  // a block waiting for its parent -> (the parent, its eCash block)
    pub again: HashMap<(String, String), (f64, f64, Option<String>)>, // (eCash block, source) that settled nothing -> (when to ask again, the wait, why)
    pub unchecked: HashSet<H32>,            // record blocks whose eCash block the enforcer didn't know yet
    pub holders: BTreeMap<i64, String>,     // who holds each slot the guard watches: an active sidechain's description and height
    /// who held this chain's slot when it was first seen (`<dir>/holder`, kept apart from the record as the eCash top is): a later
    /// holder is a takeover that went through, and this chain halts (holder_check)
    pub holder: Option<String>,
    pub watch: Vec<i64>,                    // the slots the takeover guard watches: its own, or every chain's in a program of several
    pub tag: String,                        // in a program of several chains, "slot N: " before each line it says; empty otherwise
    pub taken: Option<Taken>,               // what the takeover guard changed in the enforcer, kept on disk while it lasts
    pub limits: Option<(i64, i64)>,         // takeover limits as the enforcer reported them
    pub guard_trouble: Option<String>,      // why the takeover guard's last call failed, until one works again
    pub known: Option<crate::known::Known>, // known mode's state (known.rs), None in ack mode
    pub in_doubt: Option<String>,           // why deciding was in doubt this cycle: known mode goes down on it
    pub ovr: Option<String>,                // what the operator's override does to this chain now (overrides.rs), for the log and status
    /// the bundles the checked tip names (hex, raw order, as the enforcer's calls show them), and whether that tip is the latest
    /// committed block: both set by decide(). note_unnamed says a listed bundle the chain doesn't name only then, so a catch-up never
    /// calls the chain's own bundle a stranger's
    pub named: Vec<String>,
    pub current: bool,
    /// the listed bundles for its slot that the checked chain doesn't name, as the last look found them (display order): status.json
    pub unnamed: Vec<String>,
    /// the last cycle ran to its end. Until one does again, no heartbeat: a cycle that keeps failing after the judging must let the
    /// watchdog clear, not keep it quiet with beats from the judging (main.rs, group.rs)
    pub ok: bool,
    /// cycles in a row that failed. After a failure, a chain's judging that works still beats (several chains' catch-up would otherwise
    /// reach the watchdog while healthy), but only for FAILED_BEATS cycles: one that keeps failing later must let the watchdog clear
    pub fails: u32,
    /// this cycle, some chain's judging worked: only a cycle that fails after that counts in `fails` (one that fails before, while the
    /// enforcer is down say, doesn't use up the beats its catch-up needs)
    pub judged: bool,
    /// the sidechain switched branch: a doubt until a cycle that saw it ends
    pub switched: Option<String>,
    /// the proof slot (proofs.rs): the proof systems, run in "both" and "proof first"; none in "re-run"
    pub systems: Vec<System>,
    /// proof first: blocks taken on a proof and not yet re-run, oldest re-run first. Neither they nor what is built on them go in the
    /// record, so a restart judges them again
    pub proven: HashMap<H32, Proven>,
    /// the proof systems' counts per pin, `<dir>/proofs.json`
    pub precord: Record,
    /// the settings file and its hash at start: a change while it runs is an ALARM, never read
    pub settings: Option<(String, String)>,
    // seams for tests
    pub now_fn: Option<Box<dyn Fn() -> f64>>,
    pub fetch_fn: Option<Fetch>,
    pub sync_fn: Option<Sync>,
    pub window: usize,
    /// how many blocks below the tip it keeps whole: a little more than eCash's bundle window, so every bundle still pending
    /// is named by kept blocks. Below them one base block, and every header in a file of its own (`<dir>/headers`)
    pub keep: i64,
    /// the block just below the kept ones, stripped of its header and its parent: None until the chain outgrows `keep`
    pub base: Option<H32>,
    /// bytes of `<dir>/headers` that belong to the base: any after them are left from a save that didn't finish, and go
    trunk_len: u64,
    /// the checksum of the record it last wrote, so an unchanged record isn't written again
    saved: Option<H32>,
    pub heard: Option<Vec<(String, String)>>,
    pub quiet: bool,
}

fn int_of(v: &Value) -> Option<i64> {
    v.as_int()
}

/// a block taken on a proof (proof first): which systems' proofs, and what they said, for the background re-run to match
#[derive(Clone, Debug)]
pub struct Proven {
    pub by: Vec<usize>,
    pub v: Verdict,
}

/// Ack mode with "propose" set, for a chain it may hand no bundle over for: a stop at start, not a quiet partial run. Hand-overs are
/// for FreeBank's kind with a header that names its bundle only (format.rs Kind, an allow-list). A Thunder bundle must be proposed
/// (M3) as Thunder's own nodes do. Known mode
/// runs on for such a chain, as the guard against strangers' bundles that hands nothing over (known.rs, refuses_hand_over).
/// A block from a folder source: a plain file only, opened without waiting (a FIFO or a device named like a block would otherwise hold
/// the one thread that also beats, and the watchdog would clear every chain), then checked as a plain file on the open handle, so a
/// name switched after a look can't slip past. At most cap + 1 bytes are read. A hung network mount can still stall a read: keep block
/// folders on local disks (OPERATIONS).
pub fn read_plain_file(path: &str, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    const O_NONBLOCK: i32 = 0o4000;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(path).ok()?;
    if !f.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut b = vec![];
    f.take(cap as u64 + 1).read_to_end(&mut b).ok()?;
    Some(b)
}

pub fn propose_stop(cfg: &Cfg, f: &Format) -> Option<String> {
    if cfg.known || !cfg.propose || (f.kind == Kind::FreeBank && f.header_names_bundle) {
        return None;
    }
    let why = if f.kind != Kind::FreeBank {
        format!("its data file's kind is {:?}, and only FreeBank's kind is allowed", f.kind)
    } else {
        "its headers don't name its bundle (its data file has no \"bundle\" field)".to_string()
    };
    Some(format!(
        "settings: \"propose\" must be false for slot {}: {}, so this checker hands the enforcer no bundle for it: the chain's own nodes propose its bundles",
        f.slot, why
    ))
}

/// Thunder support is off unless the chain turns it on with "thunder_ack": true. It hasn't yet been checked against a recording from
/// Thunder's own node across a reorg. -> why it won't start, or None
pub fn thunder_stop(cfg: &Cfg, f: &Format) -> Option<String> {
    (f.kind == Kind::Thunder && !cfg.thunder_ack).then(|| {
        format!(
            "settings: slot {}: Thunder support is off unless you turn it on, because it hasn't yet been checked against a recording from Thunder's own node across a reorg. To run it anyway, set \"thunder_ack\": true on this chain",
            f.slot
        )
    })
}

/// said at every start of a Thunder chain
pub const THUNDER_UNCHECKED: &str = "notice: Thunder support hasn't yet been checked against a recording from Thunder's own node across a reorg. It runs here only because this chain sets \"thunder_ack\"";

impl Checker {
    pub fn new(cfg: Cfg, enf: Box<dyn Rpc>, rules: Box<dyn Judge>, rebuild: bool) -> Result<Checker, Fail> {
        let d = std::fs::read(&cfg.format).map_err(|e| Fail::Stop(format!("can't read the data file: {}", e)))?;
        if hex(&sha(&d)) != cfg.format_sha256 {
            return Err(Fail::Stop("the data file is not the one you pinned".into()));
        }
        let fj = json::parse_bytes(&d).map_err(|e| Fail::Stop(format!("data file: {}", e)))?;
        let f = Format::new(&fj)?;
        if let Some(w) = propose_stop(&cfg, &f) {
            return Err(Fail::Stop(w));
        }
        if let Some(w) = crate::proofs::proof_stop(&cfg.proofs, &f) {
            return Err(Fail::Stop(w));
        }
        if let Some(w) = thunder_stop(&cfg, &f) {
            return Err(Fail::Stop(w));
        }
        let dir = cfg.dir.clone();
        std::fs::create_dir_all(&dir).map_err(|e| Fail::Crash(format!("can't make {}: {}", dir, e)))?;
        let states: Box<dyn States> = match f.kind {
            Kind::Thunder => Box::new(OnDisk { dir: format!("{}/states", dir), most: f.state_max }),
            _ => Box::new(Inline { len: f.state_len }),
        };
        let mut rules = rules;
        rules.limit_reply(f.max_reply());
        let second: Option<Box<dyn Judge>> = match &cfg.second {
            None => None,
            Some(_) if f.kind != Kind::Thunder => return Err(Fail::Stop("settings: a second opinion is only for a chain whose header names no bundle (Thunder's kind)".into())),
            Some(rc) => {
                let mut r: Box<dyn Judge> = Box::new(crate::rules::Rules { cfg: rc.clone() });
                r.limit_reply(f.max_reply());
                Some(r)
            }
        };
        let (systems, precord) = if cfg.proofs.mode == Mode::Rerun {
            (vec![], Record::default())
        } else {
            let r = Record::load(&dir).map_err(|e| Fail::Stop(format!("can't read the proof record {}/proofs.json ({}): mend it or move it away. It holds which proof systems may no longer decide", dir, e)))?;
            let s = cfg
                .proofs
                .systems
                .iter()
                .map(|p| {
                    let mut r = crate::rules::Rules { cfg: p.verifier.clone() };
                    r.cfg.max_reply = f.max_reply();
                    System { cfg: p.clone(), v: Box::new(crate::proofs::Verifier { name: p.name.clone(), r }), last_alarm: f64::NEG_INFINITY }
                })
                .collect();
            (s, r)
        };
        let budget = cfg.cycle_seconds.unwrap_or(cfg.watchdog_seconds / 2.0);
        let share = budget / 2.0 / (cfg.sources.len().max(1) as f64);
        let mut c = Checker {
            slot: f.slot,
            eca: Ecash::new(f.slot),
            f,
            enf,
            rules,
            second,
            states,
            dir,
            budget,
            share,
            slow: HashMap::new(),
            end: f64::INFINITY,
            stale: 0,
            retry: cfg.retry_seconds,
            // what one source may have sent toward blocks not settled yet: room for two of the biggest, so a second never pushes out a first
            dl: Downloader { room: cfg.max_block.saturating_add(cfg.max_evidence).saturating_mul(2), ..Downloader::default() },   // saturating: huge limits mustn't wrap
            got: HashMap::new(),
            halt: None,
            set: None,
            last_tip: None,
            last_vote: None,
            last_why: None,
            sent_at: -99,
            ran: 0,
            said: HashSet::new(),
            blocks: HashMap::new(),
            seq: 0,
            bad: HashMap::new(),
            badh: HashSet::new(),
            why: HashMap::new(),
            loaded: false,
            doubt: HashMap::new(),
            proved: false,
            kids: HashMap::new(),
            again: HashMap::new(),
            unchecked: HashSet::new(),
            holders: BTreeMap::new(),
            holder: None,
            watch: vec![],
            tag: String::new(),
            taken: None,
            limits: None,
            guard_trouble: None,
            known: None,
            in_doubt: None,
            ovr: None,
            named: vec![],
            current: false,
            unnamed: vec![],
            ok: true,
            fails: 0,
            judged: false,
            switched: None,
            systems,
            proven: HashMap::new(),
            precord,
            settings: None,
            now_fn: None,
            fetch_fn: None,
            sync_fn: None,
            window: WINDOW,
            keep: KEEP,
            base: None,
            trunk_len: 0,
            saved: None,
            heard: None,
            quiet: false,
            cfg,
        };
        c.watch = vec![c.slot];
        c.clean();
        // what a crash mid-write left of its own files (the states folder's are pruned with the states)
        crate::util::remove_leftovers(&c.dir, &["state", "ecash_top", "holder", "proofs.json"]);
        crate::util::remove_leftovers(&c.cfg.gdir, &["known", "guard"]);
        c.load_top()?;
        c.load_holder()?;
        if !rebuild {
            c.load()?;
        }
        c.taken = c.load_guard();
        if c.cfg.known {
            let tpls = Box::new(crate::known::TemplateServer { addr: c.cfg.template_addr.clone().unwrap_or_default() });
            let (k, said) = crate::known::Known::new(&c.cfg.gdir, tpls);
            c.known = Some(k);
            if let Some(t) = said {
                c.say("ALARM", &t, None);
            }
        }
        if c.cfg.propose {
            c.refuses_hand_over(); // said at once, for a chain it hands no bundle over for
        }
        Ok(c)
    }

    pub fn clean(&mut self) {
        self.blocks.clear();
        self.seq = 0;
        let g = self.f.genesis;
        let state = self.states.genesis().repeat(1 + self.second.is_some() as usize);
        self.blocks.insert(g, Block { parent: None, height: 0, l1: None, header: None, state, bundle: None, bundles: vec![], mmr: Mmr::default(), seq: 0 });
        self.bad.clear();
        self.badh.clear();
        self.why.clear();
        self.loaded = false;
        self.doubt.clear();
        self.proved = false;
        self.kids.clear();
        self.again.clear();
        self.unchecked.clear();
        self.proven.clear();
        self.base = None;
        self.trunk_len = 0; // the next cut writes the headers file afresh
    }

    /// follow eCash through the enforcer (or a stand-in, in tests)
    pub fn sync(&mut self) -> Result<usize, CallFailed> {
        match self.sync_fn.as_mut() {
            Some(f) => f(&mut self.eca),
            None => self.eca.sync(self.enf.as_ref()),
        }
    }

    pub fn now(&self) -> f64 {
        match &self.now_fn {
            Some(f) => f(),
            None => monotonic(),
        }
    }

    pub fn say(&mut self, kind: &str, text: &str, once: Option<String>) {
        if let Some(o) = once {
            if !self.said.insert((kind.to_string(), o)) {
                return;
            }
        }
        let l = format!("{} eCash {} {}: {}{}", clock_text(), self.eca.height(), kind, self.tag, text);
        if !self.quiet {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{}", l); // printing can fail too, on a full disk
            let _ = out.flush();
        }
        if kind == "ALARM" {
            if let Ok(mut o) = std::fs::OpenOptions::new().create(true).append(true).open(format!("{}/alarms.log", self.cfg.gdir)) {
                let _ = writeln!(o, "{}", l);
            }
        }
        if let Some(h) = self.heard.as_mut() {
            h.push((kind.to_string(), text.to_string()));
        }
    }

    fn add_block(&mut self, h: H32, mut b: Block) {
        // a bundle carried on from the parent shares the parent's copy: one copy a bundle, not one a block
        if let Some(p) = b.parent.and_then(|p| self.blocks.get(&p)) {
            if let (Some(x), Some(y)) = (b.bundle.as_mut(), p.bundle.as_ref()) {
                if x.tx == y.tx {
                    x.tx = y.tx.clone();
                }
            }
            for x in b.bundles.iter_mut() {
                if let Some(y) = p.bundles.iter().find(|y| y.m6id == x.m6id && y.tx == x.tx) {
                    x.tx = y.tx.clone();
                }
            }
        }
        self.seq += 1;
        b.seq = self.seq;
        self.blocks.insert(h, b);
    }

    // ---- what it remembers. Anything wrong with the file means starting again from the empty ledger, never trusting it.
    pub fn save(&mut self) -> Result<(), Fail> {
        self.cut()?;
        let mut bs: Vec<(&H32, &Block)> = self.blocks.iter().filter(|(_, b)| b.header.is_some()).collect();
        bs.sort_by_key(|(_, b)| (b.height, b.seq));
        if !self.proven.is_empty() {
            // a block taken on a proof and not yet re-run, and anything built on it, is judged again after a restart (proofs.rs)
            let mut skip: HashSet<H32> = HashSet::new();
            for (h, b) in &bs {
                if self.proven.contains_key(*h) || b.parent.map(|p| skip.contains(&p)).unwrap_or(false) {
                    skip.insert(**h);
                }
            }
            bs.retain(|(h, _)| !skip.contains(*h));
        }
        // each bundle once, by its hash: blocks name it. A copy shared in memory is hashed once
        let (mut txs, mut keyed): (Vec<(String, Value)>, HashMap<usize, String>) = (vec![], HashMap::new());
        let mut key = |t: &Arc<Vec<u8>>| -> String {
            if let Some(k) = keyed.get(&(Arc::as_ptr(t) as usize)) {
                return k.clone();
            }
            let k = hex(&sha(t));
            if !txs.iter().any(|(x, _)| *x == k) {
                txs.push((k.clone(), s(&hex(t))));
            }
            keyed.insert(Arc::as_ptr(t) as usize, k.clone());
            k
        };
        let mut blocks: Vec<Value> = vec![];
        for (h, b) in &bs {
            let (hd, st) = (s(&hex(b.header.as_ref().unwrap())), s(&hex(&b.state)));
            blocks.push(if self.f.kind == Kind::Thunder {
                // Thunder's kind: its live bundles, then its eCash block, which its header doesn't name
                Value::Arr(vec![s(&disp(*h)), hd, st, self.lives(b, &mut key), b.l1.as_ref().map(|m| s(m)).unwrap_or(Value::Null)])
            } else {
                Value::Arr(vec![s(&disp(*h)), hd, st, self.one(b, &mut key)])
            });
        }
        let mut top_keys = vec![("slot", int(self.slot)), ("blocks", Value::Arr(blocks))];
        // the base: [height, hash, eCash block, state, its bundle (FreeBank's kind) or live bundles (Thunder's)]; its header and
        // every one below it are in <dir>/headers
        if let Some(bb) = self.base.and_then(|x| self.blocks.get(&x).map(|b| (x, b))) {
            let (x, b) = bb;
            let bu = if self.f.kind == Kind::Thunder { self.lives(b, &mut key) } else { self.one(b, &mut key) };
            top_keys.push(("base", Value::Arr(vec![int(b.height), s(&disp(&x)), b.l1.as_ref().map(|m| s(m)).unwrap_or(Value::Null), s(&hex(&b.state)), bu])));
        }
        let top = Value::Arr(vec![int(self.eca.top.0), self.eca.top.1.as_ref().map(|x| s(x)).unwrap_or(Value::Null)]);
        top_keys.push(("txs", Value::Obj(txs)));
        top_keys.push(("program", s(&self.pins())));
        top_keys.push(("ecash_top", top));
        let j = json::dump(&obj(top_keys));
        let sum = sha(j.as_bytes());
        if self.saved == Some(sum) {
            self.prune();
            return Ok(()); // nothing changed since the last write
        }
        let mut d = hex(&sum).into_bytes();
        d.push(b'\n');
        d.extend_from_slice(j.as_bytes());
        crate::util::durable_write(&format!("{}/state", self.dir), &d).map_err(|e| Fail::Crash(format!("can't save its record: {}", e)))?;
        // the eCash top on its own too: a new pin, a damaged record or --rebuild drops the record, never the top it guards
        let tt = format!("{} {}", self.eca.top.0, self.eca.top.1.as_deref().unwrap_or("-"));
        crate::util::durable_write(&format!("{}/ecash_top", self.dir), tt.as_bytes()).map_err(|e| Fail::Crash(format!("can't save its eCash top: {}", e)))?;
        self.saved = Some(sum);
        self.prune();
        Ok(())
    }

    /// a FreeBank-kind block's bundle, as the record holds it: its transaction by key
    fn one(&self, b: &Block, key: &mut dyn FnMut(&Arc<Vec<u8>>) -> String) -> Value {
        match &b.bundle {
            None => Value::Null,
            Some(u) => obj(vec![("status", s(&u.status)), ("height", int(u.height)), ("n", int(u.n)), ("txref", s(&key(&u.tx)))]),
        }
    }

    /// a Thunder-kind block's live bundles, as the record holds them: each transaction by key
    fn lives(&self, b: &Block, key: &mut dyn FnMut(&Arc<Vec<u8>>) -> String) -> Value {
        Value::Arr(
            b.bundles
                .iter()
                .map(|u| obj(vec![("status", s(&u.status)), ("made", int(u.made)), ("since", int(u.since)), ("m6id", s(&disp(&u.m6id))), ("txref", s(&key(&u.tx)))]))
                .collect(),
        )
    }

    /// Keep `keep` blocks below the tip whole. The tip's ancestor just below them becomes the base: its header joins the
    /// headers file, with every one between the old base and it, then it drops its header and parent. Blocks not built on it go:
    /// they left the tip's chain more than `keep` blocks down. Nothing goes while a block taken on a proof waits for its re-run.
    fn cut(&mut self) -> Result<(), Fail> {
        if !self.proven.is_empty() || self.keep < 1 {
            return Ok(());
        }
        let tip = self.tip();
        let nb_height = self.blocks[&tip].height - self.keep - 1;
        let old = self.base.unwrap_or(self.f.genesis);
        let old_height = self.blocks.get(&old).map(|b| b.height).unwrap_or(0);
        if nb_height <= old_height {
            return Ok(());
        }
        let mut down: Vec<H32> = vec![];
        let mut h = tip;
        while h != old {
            down.push(h);
            match self.blocks.get(&h).and_then(|b| b.parent) {
                Some(p) if self.blocks.contains_key(&p) => h = p,
                _ => return Ok(()), // not built on the base: nothing is cut
            }
        }
        down.reverse(); // down[i] is at height old_height + 1 + i
        let i = (nb_height - old_height - 1) as usize;
        let nb = down[i];
        let hs: Vec<Vec<u8>> = down[..=i].iter().filter_map(|x| self.blocks[x].header.clone()).collect();
        if hs.len() != i + 1 {
            return Ok(());
        }
        self.add_headers(&hs)?; // first: a record that names the new base must find its headers
        let mut kids: HashMap<H32, Vec<H32>> = HashMap::new();
        for (x, b) in &self.blocks {
            if let Some(p) = b.parent {
                kids.entry(p).or_default().push(*x);
            }
        }
        let mut keep: HashSet<H32> = HashSet::from([nb]);
        let mut todo = vec![nb];
        while let Some(x) = todo.pop() {
            for k in kids.get(&x).into_iter().flatten() {
                if keep.insert(*k) {
                    todo.push(*k);
                }
            }
        }
        self.blocks.retain(|x, _| keep.contains(x));
        let b = self.blocks.get_mut(&nb).unwrap();
        b.parent = None;
        b.header = None;
        self.base = Some(nb);
        self.unchecked.retain(|x| keep.contains(x));
        Ok(())
    }

    /// the headers file: each header as its length (4 bytes, little-endian), then the header. Whatever followed the base's last
    /// header (a cut whose record was never written) is cut off first
    fn add_headers(&mut self, hs: &[Vec<u8>]) -> Result<(), Fail> {
        use std::io::{Seek, SeekFrom};
        let p = format!("{}/headers", self.dir);
        let mut buf = vec![];
        for h in hs {
            buf.extend_from_slice(&(h.len() as u32).to_le_bytes());
            buf.extend_from_slice(h);
        }
        let new = self.trunk_len == 0;
        (|| -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(&p)?;
            f.set_len(self.trunk_len)?;
            f.seek(SeekFrom::Start(self.trunk_len))?;
            f.write_all(&buf)?;
            f.sync_all()?;
            if new {
                crate::util::sync_dir_of(&p)?;
            }
            Ok(())
        })()
        .map_err(|e| Fail::Crash(format!("can't save its headers: {}", e)))?;
        self.trunk_len += buf.len() as u64;
        Ok(())
    }

    /// The first `n` headers of the headers file, checked: each names the one before it as its parent, the first names the genesis,
    /// the last is `last`'s. -> the headers and the bytes they take
    fn read_headers(&self, n: i64, last: &H32) -> Result<(Vec<Vec<u8>>, u64), String> {
        let d = std::fs::read(format!("{}/headers", self.dir)).map_err(|e| format!("can't read its headers: {}", e))?;
        let (mut out, mut i): (Vec<Vec<u8>>, usize) = (vec![], 0);
        let mut want = self.f.genesis;
        while (out.len() as i64) < n {
            let l = d.get(i..i + 4).ok_or("its headers are cut short")?;
            let l = u32::from_le_bytes([l[0], l[1], l[2], l[3]]) as usize;
            let h = d.get(i + 4..i + 4 + l).ok_or("its headers are cut short")?.to_vec();
            let whole = if self.f.kind == Kind::Thunder { self.f.whole(&h) } else { h.len() == self.f.size };
            if !whole || self.f.prev(&h) != Some(want) {
                return Err("its headers don't link".into());
            }
            want = self.f.block_hash(&h);
            i += 4 + l;
            out.push(h);
        }
        if want != *last {
            return Err("its headers don't end at its base".into());
        }
        Ok((out, i as u64))
    }

    /// the record's base: [height, hash, eCash block, state, bundle or live bundles], with its headers from the headers file
    fn load_base(&mut self, v: &Value, txs: &HashMap<String, Arc<Vec<u8>>>) -> Result<(), String> {
        let a = v.as_arr().filter(|a| a.len() == 5).ok_or("TypeError the base")?;
        let height = a[0].as_int().filter(|&h| h >= 1).ok_or("ValueError the base's height")?;
        let key: H32 = raw(a[1].as_str().ok_or("TypeError the base's hash")?)?.as_slice().try_into().map_err(|_| "ValueError the base's hash")?;
        let m = a[2].as_str().filter(|m| is_hash(m)).ok_or("TypeError the base's eCash block")?.to_string();
        let state = unhex(a[3].as_str().ok_or("TypeError the base's fingerprint")?)?;
        if state.len() != self.state_len() {
            return Err("the base's fingerprint is the wrong length".into());
        }
        let (bundle, bundles) = if self.f.kind == Kind::Thunder { (None, self.read_lives(&a[4], txs, height)?) } else { (self.read_one(&a[4], txs, height)?, vec![]) };
        let (hs, len) = self.read_headers(height, &key)?;
        let mut mmr = Mmr::default();
        for h in &hs {
            mmr = mmr.add(h);
        }
        self.blocks.remove(&self.f.genesis);
        self.add_block(key, Block { parent: None, height, l1: Some(m), header: None, state, bundle, bundles, mmr, seq: 0 });
        self.base = Some(key);
        self.trunk_len = len;
        Ok(())
    }

    /// a FreeBank-kind bundle from the record: its transaction by key (or, in an older record, whole)
    fn read_one(&self, v: &Value, txs: &HashMap<String, Arc<Vec<u8>>>, height: i64) -> Result<Option<Bundle>, String> {
        match v {
            Value::Null => Ok(None),
            b if b.is_obj() => {
                let g = |k: &str| b.get(k).ok_or(format!("KeyError '{}'", k));
                let st = g("status")?.as_str().ok_or("nonsense about the bundle")?.to_string();
                let made = g("height")?.as_int().ok_or("ValueError a bundle height")?;
                let n = g("n")?.as_int().ok_or("ValueError a bundle count")?;
                Ok(Some(bundle_of(&st, made, n, tx_in(b, txs)?, height)?))
            }
            _ => Err("TypeError a bundle".into()),
        }
    }

    /// a Thunder-kind block's live bundles from the record
    fn read_lives(&self, v: &Value, txs: &HashMap<String, Arc<Vec<u8>>>, height: i64) -> Result<Vec<Live>, String> {
        let mut bundles = vec![];
        for b in v.as_arr().ok_or("TypeError the bundles")? {
            let g = |k: &str| b.get(k).ok_or(format!("KeyError '{}'", k));
            let st = g("status")?.as_str().ok_or("nonsense about a bundle")?;
            let made = g("made")?.as_int().ok_or("ValueError a bundle height")?;
            let since = g("since")?.as_int().ok_or("ValueError a bundle height")?;
            let id = g("m6id")?.as_str().ok_or("TypeError a bundle ID")?;
            bundles.push(live_of(st, made, since, id, tx_in(b, txs)?, height)?);
        }
        if !in_order(&bundles) {
            return Err("bundles out of order".into());
        }
        Ok(bundles)
    }

    /// the pinned programs a record was made with: the rules program's hash, and the second opinion's after a + if there is one
    fn pins(&self) -> String {
        match &self.cfg.second {
            None => self.cfg.rules.program_sha256.clone(),
            Some(s2) => format!("{}+{}", self.cfg.rules.program_sha256, s2.program_sha256),
        }
    }

    /// what a block's record holds for its state: one digest per program (Thunder's kind with a second opinion: two)
    pub fn state_len(&self) -> usize {
        self.f.state_len * (1 + self.second.is_some() as usize)
    }

    /// Forget the states of blocks far below the tip (Thunder's kind; FreeBank's are in the record). Any block within KEPT_BELOW_TIP
    /// of the tip keeps its state, on every branch.
    pub fn prune(&self) {
        if self.f.kind == Kind::FreeBank {
            return;
        }
        let floor = self.blocks[&self.tip()].height - KEPT_BELOW_TIP;
        let keep: HashSet<Vec<u8>> = self.blocks.values().filter(|b| b.height >= floor).flat_map(|b| b.state.chunks(self.f.state_len).map(|c| c.to_vec())).collect();
        self.states.prune(&keep);
    }

    /// The highest eCash block it has seen, from its own small file (`<dir>/ecash_top`): kept apart from the record, so a new pin,
    /// a damaged record or --rebuild, which drop the record, never drop the guard against an enforcer restored to an older chain. A
    /// missing file is an older checker's folder, or a first start; one that can't be read ends the run, as the record does.
    pub fn load_top(&mut self) -> Result<(), Fail> {
        let t = match std::fs::read_to_string(format!("{}/ecash_top", self.dir)) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Fail::Crash(format!("can't read its eCash top: {}", e))),
        };
        let mut w = t.split_whitespace();
        let top = match (w.next().and_then(|n| n.parse::<i64>().ok()), w.next(), w.next()) {
            (Some(n), Some("-"), None) => (n, None),
            (Some(n), Some(h), None) if unhex(h).map(|b| b.len() == 32).unwrap_or(false) => (n, Some(h.to_string())),
            _ => return Err(Fail::Crash(format!("its eCash top ({}/ecash_top) doesn't read: remove it only if the enforcer's chain is known to be right", self.dir))),
        };
        if top.0 > self.eca.top.0 {
            self.eca.top = top;
        }
        Ok(())
    }

    /// Who held the slot when this chain's folder first saw it. A missing file is a first start or an older checker's folder: the next
    /// guard read writes it. One that can't be read ends the run, as the record does.
    pub fn load_holder(&mut self) -> Result<(), Fail> {
        match std::fs::read_to_string(format!("{}/holder", self.dir)) {
            Ok(t) if !t.trim().is_empty() && t.trim().len() <= 1024 && !t.trim().contains(char::is_whitespace) => {
                self.holder = Some(t.trim().to_string());
                Ok(())
            }
            Ok(_) => Err(Fail::Crash(format!("its slot's holder ({}/holder) doesn't read", self.dir))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Fail::Crash(format!("can't read its slot's holder: {}", e))),
        }
    }

    /// After the takeover guard's read: the sidechain now active in this chain's slot (its description hash and activation height),
    /// None if the slot isn't active or the guard couldn't read. The first one seen is kept; another later (in this run or a later one) is
    /// a takeover that went through. The data file, the rules program and the escrow's bundles then belong to another sidechain: this
    /// chain halts, and abstains until a restart with a data file for the new one and its holder file removed.
    pub fn holder_check(&mut self, now: Option<&String>) -> Result<(), Fail> {
        let now = match now {
            Some(n) => n,
            None => return Ok(()),
        };
        match &self.holder {
            Some(was) if was == now => Ok(()),
            Some(was) => {
                if self.halt.is_none() {
                    let t = format!(
                        "the sidechain in slot {} is not the one this chain's folder was made for (was {}, now {}): a takeover went through. {}. This chain abstains until a restart with a data file for the new sidechain and {}/holder removed",
                        self.slot,
                        was.chars().take(80).collect::<String>(),
                        now.chars().take(80).collect::<String>(),
                        INHERITS,
                        self.dir
                    );
                    self.say("ALARM", &t, None);
                    self.halt = Some(format!("the sidechain in slot {} changed (a takeover went through): this chain abstains until a restart", self.slot));
                }
                Ok(())
            }
            None => {
                crate::util::durable_write(&format!("{}/holder", self.dir), now.as_bytes()).map_err(|e| Fail::Crash(format!("can't save its slot's holder: {}", e)))?;
                self.holder = Some(now.clone());
                Ok(())
            }
        }
    }

    /// Only a missing record means "start afresh". One that can't be read ends the run, so the eCash top it guards is
    /// never lost quietly.
    pub fn load(&mut self) -> Result<(), Fail> {
        let d = match std::fs::read(format!("{}/state", self.dir)) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Fail::Crash(format!("can't read its record: {}", e))),
        };
        let mut seen_top: Option<(i64, Option<String>)> = None;
        let parsed = (|| -> Result<(Value, (i64, Option<String>)), String> {
            let nl = d.iter().position(|&x| x == b'\n').ok_or("damaged")?;
            let (sum, j) = (&d[..nl], &d[nl + 1..]);
            if hex(&sha(j)).as_bytes() != sum {
                return Err("damaged".into());
            }
            let j = json::parse_bytes(j)?;
            // the top first: a record made for another program (a new pin) still holds the highest eCash block this slot's
            // checker saw, and it must outlive the record
            let top = Self::record_top(&j)?;
            if j.get("slot").and_then(int_of) == Some(self.slot) {
                seen_top = Some(top.clone());
            }
            if j.get("slot").and_then(int_of) != Some(self.slot) || j.get("program").and_then(|x| x.as_str()) != Some(&self.pins()) {
                return Err("made for another program".into());
            }
            if j.get("slot").map(|x| !x.is_int()).unwrap_or(true) {
                return Err("made for another program".into());
            }
            Ok((j, top))
        })();
        if let Some(t) = seen_top {
            if t.0 > self.eca.top.0 {
                self.eca.top = t;
            }
        }
        self.load_record(parsed)
    }

    /// a record's eCash top, checked; an older record has none
    fn record_top(j: &Value) -> Result<(i64, Option<String>), String> {
        {
            let top = match j.get("ecash_top") {
                None => (-1, None),
                Some(t) => {
                    let a = t.as_arr().ok_or("a wrong eCash height")?;
                    let n = a.first().filter(|x| x.is_int()).and_then(|x| x.as_int()).ok_or("a wrong eCash height")?;
                    let h = match a.get(1) {
                        Some(Value::Null) => None,
                        Some(Value::Str(x)) if unhex(x).map(|b| b.len() == 32).unwrap_or(false) => Some(x.clone()),
                        _ => return Err("a wrong eCash height".into()),
                    };
                    (n, h)
                }
            };
            Ok(top)
        }
    }

    fn load_record(&mut self, parsed: Result<(Value, (i64, Option<String>)), String>) -> Result<(), Fail> {
        let (j, top) = match parsed {
            Ok(x) => x,
            Err(e) => {
                self.clean();
                self.say("ALARM", &format!("its record can't be trusted ({}): starting again from the empty ledger", e), None);
                return Ok(());
            }
        };
        if top.0 > self.eca.top.0 {
            self.eca.top = top;
        }
        // the enforcer's trouble is never the record's
        if let Err(e) = self.sync() {
            let t: String = e.0.chars().take(100).collect();
            self.say("info", &format!("the enforcer didn't answer ({}): the record is checked against eCash once it does", t), None);
        }
        let r = (|| -> Result<(), String> {
            let list = j.get("blocks").and_then(|x| x.as_arr()).ok_or("TypeError blocks")?;
            // each bundle once, by the hash of its transaction; an older record has none, and its blocks hold theirs whole
            let mut txs: HashMap<String, Arc<Vec<u8>>> = HashMap::new();
            match j.get("txs") {
                None => {}
                Some(Value::Obj(kv)) => {
                    for (k, v) in kv {
                        let tx = unhex(v.as_str().ok_or("TypeError a bundle")?)?;
                        if hex(&sha(&tx)) != *k {
                            return Err("a bundle that doesn't match its key".into());
                        }
                        txs.insert(k.clone(), Arc::new(tx));
                    }
                }
                Some(_) => return Err("TypeError txs".into()),
            }
            if let Some(b) = j.get("base") {
                self.load_base(b, &txs)?;
            }
            for x in list {
                let x = x.as_arr().ok_or("TypeError a block")?;
                if self.f.kind == Kind::Thunder {
                    self.load_thunder(x, &txs)?;
                    continue;
                }
                if x.len() != 4 {
                    return Err("ValueError a block of the wrong size".into());
                }
                let h = x[0].as_str().ok_or("TypeError a hash")?;
                let header = unhex(x[1].as_str().ok_or("TypeError a header")?)?;
                let prev = self.f.get32(&header, "prev").ok_or("KeyError a parent")?;
                let par = self.blocks.get(&prev).ok_or("KeyError a parent it doesn't have")?.clone();
                let m = disp(self.f.get(&header, "l1"));
                if header.len() != self.f.size || disp(&self.f.block_hash(&header)) != h {
                    return Err("a header doesn't match its hash".into());
                }
                if let (true, Some(i)) = (self.eca.pos.contains_key(&m), self.eca.info.get(&m)) {
                    if i.commit.as_deref() != Some(&self.f.commitment(&header)[..]) || !self.timed(&header, i.time) {
                        return Err("a block eCash never committed to".into());
                    }
                }
                if !self.named(&header, &par) {
                    return Err("a bundle that the blocks don't name".into());
                }
                let height = par.height + 1;
                let state = unhex(x[2].as_str().ok_or("TypeError a fingerprint")?)?;
                if state.len() != self.f.state_len {
                    return Err("a fingerprint of the wrong length".into());
                }
                let bu = self.read_one(&x[3], &txs, height)?;
                let key = raw(h)?;
                let key: H32 = key.as_slice().try_into().map_err(|_| "a header doesn't match its hash")?;
                let mmr = self.blocks[&prev].mmr.add(&header);
                self.add_block(key, Block { parent: Some(prev), height, l1: Some(m.clone()), header: Some(header), state, bundle: bu, bundles: vec![], mmr, seq: 0 });
                if !(self.eca.pos.contains_key(&m) && self.eca.info.contains_key(&m)) {
                    self.unchecked.insert(key);
                }
            }
            Ok(())
        })();
        match r {
            Ok(()) => {
                self.loaded = true; // blocks once judged bad aren't remembered: they are judged again
                let n = self.blocks.len() - 1;
                self.say("info", &format!("carried on from its own record of {} blocks", n), None);
            }
            Err(e) => {
                self.clean();
                self.say("ALARM", &format!("its record can't be trusted ({}): starting again from the empty ledger", e), None);
            }
        }
        Ok(())
    }

    /// One block of a Thunder-kind record: [hash, header, state digest, live bundles, eCash block]
    fn load_thunder(&mut self, x: &[Value], txs: &HashMap<String, Arc<Vec<u8>>>) -> Result<(), String> {
        if x.len() != 5 {
            return Err("ValueError a block of the wrong size".into());
        }
        let h = x[0].as_str().ok_or("TypeError a hash")?;
        let header = unhex(x[1].as_str().ok_or("TypeError a header")?)?;
        let m = x[4].as_str().filter(|m| is_hash(m)).ok_or("TypeError an eCash block")?.to_string();
        if !self.f.whole(&header) || disp(&self.f.block_hash(&header)) != h {
            return Err("a header doesn't match its hash".into());
        }
        let prev = self.f.prev(&header).ok_or("KeyError a parent")?;
        let par = self.blocks.get(&prev).ok_or("KeyError a parent it doesn't have")?.clone();
        if let (true, Some(i)) = (self.eca.pos.contains_key(&m), self.eca.info.get(&m)) {
            if i.commit.as_deref() != Some(&self.f.commitment(&header)[..]) || !self.placed(&header, &m) {
                return Err("a block eCash never committed to".into());
            }
        }
        let height = par.height + 1;
        let state = unhex(x[2].as_str().ok_or("TypeError a fingerprint")?)?;
        if state.len() != self.state_len() {
            return Err("a fingerprint of the wrong length".into());
        }
        let bundles = self.read_lives(&x[3], txs, height)?;
        let key = raw(h)?;
        let key: H32 = key.as_slice().try_into().map_err(|_| "a header doesn't match its hash")?;
        let mmr = par.mmr.add(&header);
        self.add_block(key, Block { parent: Some(prev), height, l1: Some(m.clone()), header: Some(header), state, bundle: None, bundles, mmr, seq: 0 });
        if !(self.eca.pos.contains_key(&m) && self.eca.info.contains_key(&m)) {
            self.unchecked.insert(key);
        }
        Ok(())
    }

    /// Thunder's BMM rule: a header counts only in the eCash block right after the one it names (prev_main). False when it can't be
    /// checked here (the eCash block isn't on the chain it follows, or is eCash's first): callers check only blocks whose eCash block is
    /// (load, recheck), so a block that can't be placed waits or fails, never passes. Always true for FreeBank's kind, whose header names
    /// its own eCash block.
    pub fn placed(&self, header: &[u8], m: &str) -> bool {
        if self.f.kind != Kind::Thunder {
            return true;
        }
        match self.eca.pos.get(m) {
            Some(&p) if p >= 1 => self.f.prev_main(header).as_deref() == Some(self.eca.chain[p - 1].as_str()),
            _ => false,
        }
    }

    /// FreeBank's kind: the header's time is its eCash block's, as ask() checks; Thunder's header has no time
    fn timed(&self, header: &[u8], time: i64) -> bool {
        if self.f.kind == Kind::Thunder {
            return true;
        }
        u32::from_le_bytes(self.f.get(header, "time").try_into().unwrap_or([0; 4])) as i64 == time
    }

    // ---- following the sidechain
    /// A block's header names the last bundle made before it. The program's word must match it, or the program is wrong. A header that
    /// names no bundle (Thunder's kind) has nothing to match.
    pub fn named(&self, header: &[u8], parent: &Block) -> bool {
        if !self.f.header_names_bundle {
            return true;
        }
        let want = match &parent.bundle {
            Some(b) => sha2(&b.tx),
            None => ZERO,
        };
        self.f.get(header, "bundle") == want
    }

    /// -> the file, or None. Mirrors are run by anyone, so: a size limit, a time limit for the whole answer (not only for each piece
    /// of it), no redirects, and each has a share of the cycle's time. All its time is charged, also when what it sent was right: a slow
    /// mirror must not set the pace while a faster one is listed. Work left over starts the next cycle at once.
    /// the bytes of whole blocks kept from one source while their evidence comes
    fn got_at(&self, src: &str) -> usize {
        self.got.iter().filter(|(k, _)| k.0 == src).map(|(_, v)| v.len()).sum()
    }

    pub fn fetch(&mut self, src: &str, name: &str, cap: usize) -> Option<Vec<u8>> {
        if self.fetch_fn.is_some() {
            // a stand-in, in tests: its time on the clock is charged as the real one's is
            let t = self.now();
            let d = (self.fetch_fn.as_mut().unwrap())(src, name, cap);
            let spent = self.now() - t;
            *self.slow.entry(src.to_string()).or_insert(0.0) += spent;
            return d;
        }
        let t = self.now();
        let limit = (self.share - self.slow.get(src).copied().unwrap_or(0.0)).min(self.end - t);
        if limit <= 0.0 {
            return None;
        }
        let d = if src.starts_with("http://") {
            let elsewhere = self.got_at(src);
            self.dl.download_within(src, name, cap, limit, self.cfg.source_timeout, elsewhere)
        } else {
            read_plain_file(&format!("{}/{}", src, name), cap)
        };
        let spent = self.now() - t;
        *self.slow.entry(src.to_string()).or_insert(0.0) += spent;
        d.filter(|d| d.len() <= cap) // too big: not read further, not kept
    }

    /// -> true if this eCash block's commitment is settled (a checked block, or worthless for good). A source that settled nothing is
    /// asked again after 1 s, 2 s, 4 s... whatever it sends then: up to 10 minutes, or an hour if it made the rules program run.
    /// Another source is asked at once.
    pub fn try_block(&mut self, m: &str) -> Result<bool, Fail> {
        let mut why = "not reached yet".to_string();
        for src in self.cfg.sources.clone() {
            let key = (m.to_string(), src.clone());
            let (due, wait, said) = self.again.get(&key).cloned().unwrap_or((0.0, 0.0, None));
            let (t, ran) = (self.now(), self.ran);
            if t < due || t >= self.end || self.slow.get(&src).copied().unwrap_or(0.0) >= self.share {
                if let Some(s) = said {
                    keep_why(&mut why, s);
                }
                continue;
            }
            let (done, w) = self.ask(&src, m)?;
            if self.halt.is_some() {
                return Ok(false);
            }
            if done {
                self.why.remove(m);
                self.doubt.remove(m);
                // its children needn't wait
                self.again.retain(|k, x| k.0 != m && x.2.as_deref() != Some(PARENT));
                return Ok(true);
            }
            let w = w.unwrap_or_default();
            let cap = if self.ran > ran { 3600.0 } else { 600.0 };
            let wait = (2.0 * wait).max(self.retry).min(cap);
            let at = self.now() + wait;
            self.again.insert(key, (at, wait, Some(w.clone())));
            keep_why(&mut why, w);
        }
        self.why.insert(m.to_string(), why);
        Ok(false)
    }

    /// -> (settled?, why not)
    pub fn ask(&mut self, src: &str, m: &str) -> Result<(bool, Option<String>), Fail> {
        let info = self.eca.info[m].clone();
        let blk = match self.got.remove(&(src.to_string(), m.to_string())) {
            Some(b) => Some(b),
            None => {
                let cap = self.cfg.max_block;
                self.fetch(src, &format!("{}.blk", m), cap)
            }
        };
        let (blk, hl) = match blk.and_then(|b| self.f.header_len(&b).map(|n| (b, n))) {
            Some(x) => x,
            _ => return Ok((false, Some(UNPUBLISHED.into()))),
        };
        let h = blk[..hl].to_vec();
        let bh = self.f.block_hash(&h);
        let prev = if self.f.kind == Kind::Thunder {
            if info.commit.as_deref() != Some(&self.f.commitment(&h)[..]) {
                return Ok((false, Some("a source sent something eCash never committed to".into())));
            }
            match self.thunder_place(m, &h, &bh) {
                Ok(p) => p,
                Err(done) => return Ok(done),
            }
        } else {
            let t = u32::from_le_bytes(self.f.get(&h, "time").try_into().unwrap_or([0; 4])) as i64;
            if info.commit.as_deref() != Some(&self.f.commitment(&h)[..]) || disp(self.f.get(&h, "l1")) != m || t != info.time {
                return Ok((false, Some("a source sent something eCash never committed to".into())));
            }
            self.f.get32(&h, "prev").expect("a whole header")
        };
        if self.badh.contains(&prev) {
            return Ok((false, Some("it extends a block that breaks the rules".into()))); // counts like a hidden win, so a checker that wrongly condemned an honest block pauses instead of following another branch
        }
        let par = match self.blocks.get(&prev) {
            Some(p) => p.clone(),
            None => {
                self.kids.insert(bh, (prev, m.to_string()));
                return Ok((false, Some(PARENT.into())));
            }
        };
        // every live block's ancestors stay live: a parent whose eCash block was reorganised away is dead for good (its hash covers
        // that block), and the sidechain's nodes drop what is built on it. Only a block eCash showed and then dropped counts: one it
        // never showed (older than the enforcer's first block, or not synced yet) is no sign of a reorganisation
        if let Some(pl) = &par.l1 {
            if self.eca.info.contains_key(pl) && !self.eca.pos.contains_key(pl) {
                return Ok((false, Some("its parent's eCash block was reorganised away".into())));
            }
        }
        // a record block eCash hasn't shown since the restart (its block may have been reorganised away while this checker was
        // stopped, when `info` couldn't see it): nothing is built on it until a recheck finds it live. Its children count as unmatched,
        // so a dead one pauses the vote
        if self.unchecked.contains(&prev) {
            return Ok((false, Some("its parent is a record block eCash hasn't shown since the restart".into())));
        }
        if par.height + 1 > self.cfg.rules.last_height {
            self.halt = Some(format!("the pinned program is only good to height {}: pin a newer one", self.cfg.rules.last_height));
            return Ok((false, None));
        }
        // proof first: the systems in "decide" settle the block when each has a proof and they agree that it is VALID (proofs.rs)
        let mut have: Vec<(usize, Outcome)> = vec![];
        if self.cfg.proofs.mode == Mode::ProofFirst && self.deciders().next().is_some() {
            let state = match self.states.get(&par.state) {
                Some(s) => s,
                None => return Ok((false, Some("the state after its parent is no longer kept".into()))),
            };
            for i in self.deciders().collect::<Vec<_>>() {
                let o = self.verify(i, src, m, &par.mmr, &state, &blk, par.height + 1)?;
                have.push((i, o));
            }
            if let Some(done) = self.by_proof(&mut have, src, m, &par, prev, &h, bh)? {
                return Ok(done);
            }
        }
        // Thunder's blocks carry no evidence: everything the program needs is in the block, its state and eCash
        let evd = if self.f.kind == Kind::Thunder {
            vec![]
        } else {
            let cap = self.cfg.max_evidence;
            match self.fetch(src, &format!("{}.evd", m), cap) {
                Some(e) => e,
                None => {
                    // keep the block, which eCash committed to, so the next try spends its time on the evidence; within room,
                    // never in place of another block's
                    if blk.len() <= self.dl.room.saturating_sub(self.dl.held(src) + self.got_at(src)) {
                        self.got.insert((src.to_string(), m.to_string()), blk);
                    }
                    return Ok((false, Some("no usable evidence".into())));
                }
            }
        };
        // with a second opinion, the parent's record holds the rules program's state, then the second program's
        let (mine, theirs) = if self.second.is_some() { par.state.split_at(self.f.state_len.min(par.state.len())) } else { (&par.state[..], &[][..]) };
        let state = match self.states.get(mine) {
            Some(s) => s,
            None => return Ok((false, Some("the state after its parent is no longer kept".into()))),
        };
        let theirs = theirs.to_vec();
        let t0 = monotonic();
        let v = self.rules.run(&par.mmr, &state, m, &blk, &evd, &self.eca, self.enf.as_ref())?;
        self.ran += 1;
        if v.word == "VALID" && self.f.kind == Kind::Thunder {
            let (st, bundles, height) = match self.thunder_answer(&v.lines, &par, &h) {
                Ok(x) => x,
                Err(e) => {
                    self.halt = Some(format!("the rules program gave a broken answer ({})", e));
                    return Ok((false, None));
                }
            };
            if st.len() > self.f.state_max {
                self.halt = Some(format!(
                    "the chain's state outgrew its data file's limit: {} bytes, over state_max_bytes {}. Voting stops until a data file with a larger limit is pinned",
                    st.len(),
                    self.f.state_max
                ));
                return Ok((false, None));
            }
            let st2 = if self.second.is_some() {
                let s2 = match self.states.get(&theirs) {
                    Some(s) => s,
                    None => return Ok((false, Some("the second opinion's state after its parent is no longer kept".into()))),
                };
                let v2 = self.second.as_mut().unwrap().run(&par.mmr, &s2, m, &blk, &evd, &self.eca, self.enf.as_ref())?;
                self.ran += 1;
                match second_says(&v.lines, &v2, height) {
                    Ok(st2) if st2.len() > self.f.state_max => {
                        self.halt = Some(format!("the second opinion's state outgrew the data file's limit: {} bytes, over state_max_bytes {}. Voting stops until a data file with a larger limit is pinned", st2.len(), self.f.state_max));
                        return Ok((false, None));
                    }
                    Ok(st2) => Some(st2),
                    Err(Some(why)) => {
                        // a lying or broken program on one side: someone must look
                        self.say("ALARM", &format!("{}. Voting stops until someone looks", why), None);
                        self.halt = Some(why);
                        return Ok((false, None));
                    }
                    Err(None) => return Ok((false, Some(format!("the second opinion: {}: {}", v2.word, v2.rest)))),
                }
            } else {
                None
            };
            let mut kept = self.states.keep(&st).map_err(Fail::Crash)?;
            if let Some(st2) = &st2 {
                kept.extend(self.states.keep(st2).map_err(Fail::Crash)?);
            }
            let mmr = par.mmr.add(&h);
            self.add_block(bh, Block { parent: Some(prev), height, l1: Some(m.to_string()), header: Some(h), state: kept, bundle: None, bundles, mmr, seq: 0 });
            self.proved = true;
            let dt = monotonic() - t0;
            self.say("ok", &format!("block {} checked in {:.2} s, a state of {} bytes", height, dt, st.len()), None);
            self.after_rerun(src, m, &par.mmr, &state, &blk, &v, have, height)?;
            return Ok((true, None));
        }
        if v.word == "VALID" {
            let parsed = self.fb_answer(&v.lines, &par, &h);
            let (st, bu, height) = match parsed {
                Ok(x) => x,
                Err(e) => {
                    self.halt = Some(format!("the rules program gave a broken answer ({})", e));
                    return Ok((false, None));
                }
            };
            if !self.named(&h, &par) {
                self.halt = Some("the rules program's bundle is not the one the sidechain's blocks name".into());
                return Ok((false, None));
            }
            let nev = evd.len();
            let mmr = par.mmr.add(&h);
            let st = self.states.keep(&st).map_err(Fail::Crash)?;
            self.add_block(bh, Block { parent: Some(prev), height, l1: Some(m.to_string()), header: Some(h), state: st, bundle: bu, bundles: vec![], mmr, seq: 0 });
            self.proved = true; // evidence fitted the record, so the record is right: later lies can't cost it
            let dt = monotonic() - t0;
            self.say("ok", &format!("block {} checked in {:.2} s, {} bytes of evidence", height, dt, nev), None);
            self.after_rerun(src, m, &par.mmr, &state, &blk, &v, have, height)?;
            return Ok((true, None));
        }
        if v.word == "INVALID" {
            self.proved = true; // the program checks the fingerprint first
            self.mark_bad(m, &h, &v.rest);
            self.after_rerun(src, m, &par.mmr, &state, &blk, &v, have, par.height + 1)?;
            return Ok((true, None));
        }
        // Only a block on the tip can cast doubt: an honest next block always is, while a lie about an old side branch that no honest
        // mirror serves costs nothing
        if v.word == "REFUSED" && v.rest.contains("wrong fingerprint") && self.loaded && !self.proved && prev == self.tip() {
            let now = self.now();
            self.doubt.entry(m.to_string()).or_insert((now, bh));
        }
        Ok((false, Some(format!("{}: {}", v.word, v.rest))))
    }

    /// Where a Thunder header eCash committed to in block m stands. Ok(its parent), or Err(what ask() returns now). Thunder's BMM rule:
    /// a header counts only in the eCash block right after the one it names. A commitment anywhere else is worth nothing, and it says
    /// nothing against the header: it may be a copy of an honest block's commitment, bought to make that block look bad, so only the
    /// commitment is set aside, never the block.
    fn thunder_place(&mut self, m: &str, h: &[u8], bh: &H32) -> Result<H32, (bool, Option<String>)> {
        let p = self.pos(m);
        if p < 1 {
            return Err((false, Some("its eCash block's parent isn't known here".into())));
        }
        let before = self.eca.chain[(p - 1) as usize].clone();
        let elsewhere = self.blocks.get(bh).and_then(|b| b.l1.clone()).filter(|x| x != m && self.eca.pos.contains_key(x));
        if self.f.prev_main(h).as_deref() != Some(before.as_str()) || elsewhere.is_some() {
            self.bad.insert(m.to_string(), "it names another eCash block as the one before".into());
            self.why.remove(m);
            self.say("info", &format!("eCash block {} commits to a Thunder header that belongs after another eCash block: that commitment counts for nothing", m), Some(m.to_string()));
            return Err((true, None));
        }
        match self.f.prev(h) {
            Some(prev) => Ok(prev),
            None => {
                self.mark_bad(m, h, "it names the genesis as its parent");
                Err((true, None))
            }
        }
    }

    /// A FreeBank-kind program's VALID answer: height, state, bundle, headers, in any order. The same parser
    /// reads a proof's answer (proofs.rs), so the checker works out the bundle ID itself from the transaction either way.
    fn fb_answer(&self, lines: &[String], par: &Block, h: &[u8]) -> Result<(Vec<u8>, Option<Bundle>, i64), String> {
        let mut k: HashMap<&str, &str> = HashMap::new();
        for x in lines {
            if let Some((a, b)) = x.split_once(' ') {
                k.insert(a, b);
            }
        }
        let g = |n: &str| k.get(n).copied().ok_or(format!("'{}'", n));
        let st = unhex(g("state")?)?;
        let height: i64 = g("height")?.trim().parse().map_err(|_| "invalid literal for int()".to_string())?;
        if st.len() != self.f.state_len || height != par.height + 1 {
            return Err("wrong height or state".into());
        }
        let mmr = par.mmr.add(h);
        if g("headers")? != format!("{} {}", mmr.n, hex(&mmr.root())) {
            return Err("its header commitment isn't the checker's".into());
        }
        let b = g("bundle")?;
        let bu = if b != "none" {
            let p: Vec<&str> = b.split_whitespace().collect();
            if p.len() != 4 {
                return Err(format!("expected 4 values to unpack, got {}", p.len()));
            }
            let made: i64 = p[1].trim().parse().map_err(|_| "invalid literal for int()".to_string())?;
            let n: i64 = p[2].trim().parse().map_err(|_| "invalid literal for int()".to_string())?;
            Some(bundle(p[0], made, n, p[3], height)?)
        } else {
            None
        };
        Ok((st, bu, height))
    }

    /// A Thunder-kind program's VALID answer, line by line: height, state, headers, `bundles <k>`, then k lines of `bundle <status>
    /// <made> <since> <m6id> <tx>` (thunder/rules/src/job.rs), then END. Its heights are Thunder's own, which count the first block as 0.
    fn thunder_answer(&self, lines: &[String], par: &Block, h: &[u8]) -> Result<(Vec<u8>, Vec<Live>, i64), String> {
        let mut it = lines.iter();
        let mut next = |key: &str| -> Result<String, String> {
            let l = it.next().ok_or(format!("'{}'", key))?;
            l.strip_prefix(key).and_then(|r| r.strip_prefix(' ')).map(|r| r.to_string()).ok_or(format!("'{}'", key))
        };
        let int = |x: &str| x.parse::<u32>().map(|v| v as i64).map_err(|_| "invalid literal for int()".to_string());
        let height = int(&next("height")?)?;
        let st = unhex(&next("state")?)?;
        if st.is_empty() || height != par.height + 1 {
            return Err("wrong height or state".into());
        }
        let mmr = par.mmr.add(h);
        if next("headers")? != format!("{} {}", mmr.n, hex(&mmr.root())) {
            return Err("its header commitment isn't the checker's".into());
        }
        let k = int(&next("bundles")?)?;
        let mut out = vec![];
        for _ in 0..k {
            let b = next("bundle")?;
            let p: Vec<&str> = b.split(' ').collect();
            if p.len() != 5 {
                return Err(format!("expected 5 values to unpack, got {}", p.len()));
            }
            out.push(live(p[0], int(p[1])? + 1, int(p[2])? + 1, p[3], p[4], height)?);
        }
        if it.next().map(|x| x.as_str()) != Some("END") || it.next().is_some() {
            return Err("lines after the bundles".into());
        }
        if !in_order(&out) {
            return Err("bundles out of order".into());
        }
        Ok((st, out, height))
    }

    /// how many blocks waiting for their parent, each from its own eCash commitment, are built on block d
    pub fn built_on(&self, d: &H32) -> usize {
        let mut n = 0;
        for x in self.kids.values() {
            let (mut p, mut k) = (x.0, 0);
            while p != *d && self.kids.contains_key(&p) && k < self.kids.len() {
                p = self.kids[&p].0;
                k += 1;
            }
            n += (p == *d) as usize;
        }
        n
    }

    /// This block breaks the rules by the program's word, so its own commitment counts 0. What is built on it still counts as
    /// unmatched: honest producers never extend a bad block, so a run of those means this checker disagrees with the sidechain's
    /// nodes. Then it must pause, not follow whoever publishes another branch.
    pub fn mark_bad(&mut self, m: &str, h: &[u8], why: &str) {
        self.bad.insert(m.to_string(), why.to_string());
        self.badh.insert(self.f.block_hash(h));
        self.why.remove(m);
        self.say("ALARM", &format!("someone is paying to extend the sidechain with a block that breaks its rules: {}", why), None);
    }

    /// Record blocks whose eCash block the enforcer didn't know when the record was read: checked as soon as it does
    pub fn recheck(&mut self) {
        // the base has no header left to check: it was checked before the cut and the record's checksum covers it, so it leaves the
        // list once eCash shows its block again
        if let Some(b) = self.base.filter(|b| self.unchecked.contains(b)) {
            if self.blocks.get(&b).and_then(|x| x.l1.as_ref()).map(|m| self.eca.pos.contains_key(m) && self.eca.info.contains_key(m)).unwrap_or(false) {
                self.unchecked.remove(&b);
            }
        }
        let ready: Vec<H32> = self
            .unchecked
            .iter()
            .filter(|x| self.blocks.get(*x).filter(|b| b.header.is_some()).and_then(|b| b.l1.as_ref()).map(|m| self.eca.pos.contains_key(m) && self.eca.info.contains_key(m)).unwrap_or(false))
            .copied()
            .collect();
        for bh in ready {
            self.unchecked.remove(&bh);
            let b = &self.blocks[&bh];
            let m = b.l1.clone().unwrap();
            let c = self.f.commitment(b.header.as_ref().unwrap());
            if self.eca.info[&m].commit.as_deref() != Some(&c[..]) || !self.placed(b.header.as_ref().unwrap(), &m) || !self.timed(b.header.as_ref().unwrap(), self.eca.info[&m].time) {
                self.say("ALARM", "its record can't be trusted (a block eCash never committed to): starting again from the empty ledger", None);
                self.clean();
                return;
            }
        }
        let have: HashSet<H32> = self.blocks.keys().copied().collect();
        self.unchecked.retain(|x| have.contains(x));
    }

    fn pos(&self, m: &str) -> i64 {
        self.eca.pos.get(m).map(|&p| p as i64).unwrap_or(-1)
    }

    /// Judge what isn't settled yet: what was never asked for first, oldest first (so a parent comes before its child), then whatever
    /// has waited long enough. It stops in time for the watchdog. What it didn't reach counts as unmatched, so it can only pause the
    /// vote, and comes next time.
    pub fn follow(&mut self, end: Option<f64>) -> Result<(), Fail> {
        self.recheck();
        self.slow.clear();
        self.end = end.unwrap_or_else(|| self.now() + self.budget);
        self.why.clear();
        if self.below_base().is_some() {
            return Ok(());
        }
        let tip = self.tip();
        let l1 = self.blocks[&tip].l1.clone();
        // an old loser that the chain has long passed
        self.stale = match &l1 {
            Some(x) => self.pos(x).min(self.eca.chain.len() as i64 - self.window as i64),
            None => 0,
        };
        let have: HashSet<Option<String>> = self.blocks.values().map(|b| b.l1.clone()).collect();
        let fl = self.floor();
        let todo: Vec<String> = self
            .eca
            .chain
            .iter()
            .skip(fl)
            .filter(|m| self.eca.info[*m].commit.is_some() && !have.contains(&Some((*m).clone())) && !self.bad.contains_key(*m))
            .cloned()
            .collect();
        let ours: HashSet<&String> = todo.iter().collect();
        self.again.retain(|k, _| ours.contains(&k.0));
        self.dl.part.retain(|k, _| ours.contains(&k.1.chars().take(64).collect::<String>()));
        self.got.retain(|k, _| ours.contains(&k.1));
        self.doubt.retain(|m, _| ours.contains(m));
        self.kids.retain(|_, v| ours.contains(&v.1));
        // commitments after the tip's first, so a restart's pass over old trouble can't hold up new blocks; a parent
        // before its child. Then a block some source has sent part of, oldest first, so what was started gets finished
        let after = l1.as_ref().map(|x| self.pos(x)).unwrap_or(-1);
        let held: HashSet<String> = self.dl.part.keys().map(|k| k.1.chars().take(64).collect::<String>()).chain(self.got.keys().map(|k| k.1.clone())).collect();
        let mut order: Vec<(bool, bool, f64, i64, String)> = todo
            .iter()
            .map(|m| {
                let h = held.contains(m);
                (self.pos(m) <= after, !h, if h { self.pos(m) as f64 } else { self.due(m) }, self.pos(m), m.clone())
            })
            .collect();
        order.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal)).then(a.3.cmp(&b.3)));
        for (_, _, _, _, m) in order {
            if self.halt.is_some() {
                return Ok(());
            }
            let now = self.now();
            if self.due(&m) <= now && now < self.end {
                self.try_block(&m)?;
            } else {
                // each mirror's own reason, kept by try_block's rule: an empty mirror's never hides the reason from one that sent the block
                let mut w = "not reached yet".to_string();
                for s in &self.cfg.sources {
                    if let Some(said) = self.again.get(&(m.clone(), s.clone())).and_then(|x| x.2.clone()) {
                        keep_why(&mut w, said);
                    }
                }
                self.why.insert(m.clone(), w);
            }
        }
        // Evidence for a block on the tip hasn't fitted the saved fingerprint for a while, nobody sent any that does, and the sidechain
        // has gone on building on that block. Either every source is wrong or the record is. One lie must not be enough: it takes that
        // block and the ones built on it, each a paid eCash win, none of them settled. An honest block on the tip
        // would have proved the record.
        let need = (self.cfg.doubt_blocks - 1).max(0) as usize;
        let old = self.cfg.doubt_seconds;
        let now = self.now();
        if self.loaded && !self.proved && self.doubt.iter().any(|(m, (t, d))| self.why.contains_key(m) && now - t >= old && self.built_on(d) >= need) {
            self.say("ALARM", "the evidence doesn't fit its own record: starting again from the empty ledger", None);
            self.clean();
            let e = self.end;
            return self.follow(Some(e));
        }
        Ok(())
    }

    /// when to ask for this block (again): 0 if some source was never asked, never if it is too old to matter, or gone from eCash: a
    /// block eCash dropped after it was asked for is never due, and never an error
    pub fn due(&self, m: &str) -> f64 {
        let p = match self.eca.pos.get(m) {
            None => return f64::INFINITY,
            Some(&p) => p as i64,
        };
        let d = self
            .cfg
            .sources
            .iter()
            .map(|s| self.again.get(&(m.to_string(), s.clone())).map(|x| x.0).unwrap_or(0.0))
            .fold(f64::INFINITY, f64::min);
        let d = if self.cfg.sources.is_empty() { 0.0 } else { d };
        if d != 0.0 && p < self.stale {
            f64::INFINITY
        } else {
            d
        }
    }

    /// Where the eCash commitments that still count begin: at the base's own, once blocks below it are cut; else at the data file's
    /// start, eCash's first block when it names none. An earlier one is a cut block's, a branch's that left the chain below the base, or
    /// another chain's that held the slot before this one started: it is never fetched, and never counted for a hidden branch
    pub fn floor(&self) -> usize {
        let base = self.base.and_then(|b| self.blocks.get(&b)).and_then(|b| b.l1.as_ref()).and_then(|m| self.eca.pos.get(m).copied()).unwrap_or(0);
        base.max(self.f.start)
    }

    /// Some(why) when a checked block of this chain is committed below the data file's start: the start is too late, and the
    /// commitments it leaves out could hide a branch. Blocks below it are never fetched, so this finds a record made before the start
    /// was set or moved; a fresh run with a start that is too late never reaches the chain's first blocks, and never votes
    fn start_too_late(&self) -> Option<String> {
        if self.f.start == 0 {
            return None;
        }
        let low = self
            .blocks
            .values()
            .filter_map(|b| b.l1.as_ref().and_then(|m| self.eca.pos.get(m)).map(|p| (*p, b.height)))
            .filter(|(p, _)| *p < self.f.start)
            .min()?;
        Some(format!(
            "the data file's start ({}) is too late: this chain's block {} is committed in eCash block {}. Fix the start, or ask the chain's publisher",
            self.f.start, low.1, low.0
        ))
    }

    /// The highest checked block. On a tie, the one eCash committed to first: every checker then agrees, and nodes mostly saw that one
    /// first.
    pub fn tip(&self) -> H32 {
        let mut best: Option<(i64, i64, u64, H32)> = None;
        for (h, b) in &self.blocks {
            let live = match &b.l1 {
                None => true,
                Some(m) => self.eca.pos.contains_key(m),
            };
            if !live {
                continue;
            }
            let p = b.l1.as_ref().map(|m| self.pos(m)).unwrap_or(-1);
            let k = (-b.height, p, b.seq, *h);
            if best.map(|x| (k.0, k.1, k.2) < (x.0, x.1, x.2)).unwrap_or(true) {
                best = Some(k);
            }
        }
        // nothing live: the enforcer is behind the record (a reindex, a resync). Once the record is cut the empty ledger is gone, so the
        // base stands in; decide() pauses until eCash shows it again (below_base())
        best.map(|x| x.3).unwrap_or_else(|| self.base.filter(|b| self.blocks.contains_key(b)).unwrap_or(self.f.genesis))
    }

    /// -> why it can't judge or vote yet, if the enforcer's eCash chain doesn't reach the record's base: nothing above it can be placed
    pub fn below_base(&self) -> Option<String> {
        let m = self.base.and_then(|b| self.blocks.get(&b)).and_then(|b| b.l1.clone())?;
        if self.eca.pos.contains_key(&m) {
            return None;
        }
        Some(format!("the enforcer's eCash chain doesn't show the record's oldest kept block ({}) yet: waiting for it to catch up", &m.chars().take(16).collect::<String>()))
    }

    // ---- deciding
    /// -> (bundle ID to back or None, its transaction, the reason)
    pub fn decide(&mut self) -> (Option<H32>, Option<Vec<u8>>, String) {
        self.in_doubt = None;
        self.named.clear();
        self.current = false;
        if let Some(w) = self.below_base() {
            self.in_doubt = Some(w.clone());
            return (None, None, w);
        }
        let tip = self.tip();
        let b = self.blocks[&tip].clone();
        // every bundle the tip names, whatever its status: FreeBank's one, or Thunder's live ones
        if let Some(u) = &b.bundle {
            if let Ok(t) = strip_inputs(&u.tx) {
                self.named.push(hex(&sha2(&t)));
            }
        }
        self.named.extend(b.bundles.iter().map(|u| hex(&u.m6id)));
        let mut path: HashMap<Option<String>, H32> = HashMap::new();
        let mut h = Some(tip);
        while let Some(bx) = h.and_then(|x| self.blocks.get(&x).map(|b| (x, b))) {
            path.insert(bx.1.l1.clone(), bx.0);
            h = bx.1.parent;
        }
        if let Some(lt) = self.last_tip {
            let on_path = path.values().any(|x| *x == lt);
            let live = self.blocks.get(&lt).and_then(|x| x.l1.as_ref()).map(|m| self.eca.pos.contains_key(m)).unwrap_or(false);
            if !on_path && live {
                self.say("ALARM", &format!("the sidechain switched to another branch, at height {}", b.height), None);
                self.switched = Some("the sidechain switched to another branch".into());
            }
        }
        self.last_tip = Some(tip);
        // kept until a cycle ends (cycle(), group.rs): a cycle that fails before known mode reads it must not lose it
        if let Some(w) = &self.switched {
            self.in_doubt = Some(w.clone());
        }
        if let Some(hlt) = &self.halt {
            self.in_doubt = Some(hlt.clone());
            return (None, None, hlt.clone());
        }
        if let Some(back) = self.eca.back.clone() {
            let why = format!(
                "the enforcer's eCash tip went back to an older block ({}; it had reached height {}): waiting for it to move on",
                &back.chars().take(16).collect::<String>(),
                self.eca.top.0
            );
            self.say("ALARM", &why, Some(back));
            self.in_doubt = Some(why.clone());
            return (None, None, why);
        }
        if let Some(w) = self.start_too_late() {
            self.say("ALARM", &w, Some("start too late".into()));
            self.in_doubt = Some(w.clone());
            return (None, None, format!("paused: {}", w));
        }
        // commitments that could still be part of a valid branch: a block that itself breaks the rules can't
        // from the floor on: earlier ones are cut blocks', branches' that left the chain below the base, or another chain's
        let marks: Vec<String> = self.eca.chain.iter().skip(self.floor()).filter(|m| self.eca.info[*m].commit.is_some() && !self.bad.contains_key(*m)).cloned().collect();
        let mut miss = 0usize;
        while miss < marks.len() && !path.contains_key(&Some(marks[marks.len() - 1 - miss].clone())) {
            miss += 1;
        }
        self.current = miss == 0 && !marks.is_empty();
        if miss as i64 >= self.cfg.max_unmatched {
            let last = marks.last().cloned().unwrap_or_default();
            let w = self.why.get(&last).cloned().unwrap_or_else(|| "another branch".into());
            let once = if miss < marks.len() { marks[marks.len() - 1 - miss].clone() } else { "0".into() };
            self.say("ALARM", &format!("the last {} commitments match no checked block ({})", miss, w), Some(once));
            self.in_doubt = Some(format!("the last {} commitments match no checked block", miss));
            return (None, None, format!("paused: the last {} commitments match no checked block", miss));
        }
        if let Some(n) = self.behind().filter(|n| *n > crate::proofs::RERUN_LAG) {
            let w = format!("paused: the background re-run is {} eCash blocks behind the proofs (no vote past {}, about a week)", n, crate::proofs::RERUN_LAG);
            self.in_doubt = Some(w.clone());
            return (None, None, w);
        }
        if self.f.kind == Kind::Thunder {
            return self.decide_many(tip, &b, &path, &marks);
        }
        let bu = match &b.bundle {
            Some(u) if u.status == "pending" => u.clone(),
            _ => return (None, None, "no bundle is due".into()),
        };
        // The tip's record is only the program's word until a later block names it. Count from the headers instead: a bundle made at
        // height H is first named by the block at H + 1
        let name = sha2(&bu.tx);
        let mut first = None;
        let mut h = tip;
        // it stops at the base, which has no header: a bundle named since before it counts as made there, which can only wait
        while let Some(hd) = self.blocks.get(&h).and_then(|b| b.header.clone()) {
            if self.f.get(&hd, "bundle") != name {
                break;
            }
            first = Some(self.blocks[&h].height);
            match self.blocks[&h].parent {
                Some(p) => h = p,
                None => break,
            }
        }
        let first = match first {
            None => return (None, None, "no block names the bundle yet".into()),
            Some(f) => f,
        };
        let made = (first - 1).max(bu.height); // the later of the two: a wrong height can only make it wait
        let tx = match strip_inputs(&bu.tx) {
            Ok(t) => t,
            Err(e) => return (None, None, format!("the bundle doesn't read ({})", e)),
        };
        let m6 = sha2(&tx);
        if b.height - made < self.cfg.depth {
            return (None, None, "the bundle isn't buried deep enough yet".into());
        }
        if let Some(w) = self.hidden_lead(tip, made, &path, &marks) {
            return (None, None, w);
        }
        let ev = self.eca.history(&m6);
        if ev.iter().any(|e| e == "succeeded" || e == "failed") {
            return (None, None, "eCash already settled this bundle".into());
        }
        let txt = format!("backing bundle {}, made at height {}, {} withdrawals", &disp(&m6)[..16], made, bu.n);
        (Some(m6), Some(tx), txt)
    }

    /// Some(why) when a hidden branch could be too close to this chain, counted over eCash since the block at height `made`
    fn hidden_lead(&mut self, tip: H32, made: i64, path: &HashMap<Option<String>, H32>, marks: &[String]) -> Option<String> {
        let (mut h, mut l1) = (Some(tip), None);
        while let Some(bx) = h.and_then(|x| self.blocks.get(&x)) {
            if bx.height < made {
                break;
            }
            l1 = bx.l1.clone();
            h = bx.parent;
        }
        // the longest a hidden branch could be, over the chain we see
        let (mut lead, mut before) = (0i64, true);
        for m in marks {
            let x = if path.contains_key(&Some(m.clone())) { -1 } else { 1 };
            lead = (if before { lead.max(0) } else { lead }) + x;
            if Some(m) == l1.as_ref() {
                before = false;
            }
        }
        if lead > -self.cfg.min_lead {
            let w = if lead <= 0 {
                format!("paused: a hidden branch could be within {} of this chain", -lead)
            } else {
                format!("paused: a hidden branch could be {} longer than this chain", lead)
            };
            self.in_doubt = Some(w.clone());
            return Some(w);
        }
        None
    }

    /// Thunder's kind, where several bundles can be live at once: back the oldest one eCash has listed and not yet settled. Oldest by
    /// the block that made it, then by bundle ID, raw order: a rule every checker shares, so independent checkers back the same bundle
    /// and never split the slot's votes (an upvote for one bundle downvotes the others).
    /// Buried from the block where it became votable, the later of its two heights: a wrong height can only make it wait. Its heights
    /// are the rules program's word alone (Thunder's header names no bundle), until a second opinion checks them.
    fn decide_many(&mut self, tip: H32, b: &Block, path: &HashMap<Option<String>, H32>, marks: &[String]) -> (Option<H32>, Option<Vec<u8>>, String) {
        if self.second.is_none() {
            return (None, None, NO_SECOND.into());
        }
        let mut waiting = false;
        let mut pick = None;
        for u in &b.bundles {
            if u.status != "voting" {
                waiting = true;
                continue;
            }
            if self.eca.history(&u.m6id).iter().any(|e| e == "succeeded" || e == "failed") {
                continue; // eCash settled it, and Thunder hasn't seen that yet
            }
            pick = Some(u.clone());
            break;
        }
        let bu = match pick {
            Some(u) => u,
            None if waiting => return (None, None, "Thunder's bundle waits for eCash to list it: this checker doesn't propose for Thunder's kind".into()),
            None => return (None, None, "no bundle is due".into()),
        };
        if b.height - bu.since < self.cfg.depth {
            return (None, None, "the bundle isn't buried deep enough yet".into());
        }
        if let Some(w) = self.hidden_lead(tip, bu.since, path, marks) {
            return (None, None, w);
        }
        let txt = format!("backing bundle {}, made at height {}, listed by height {}, {} live", &disp(&bu.m6id)[..16], bu.made, bu.since, b.bundles.len());
        (Some(bu.m6id), Some(bu.tx.to_vec()), txt)
    }

    // ---- voting, through the miner's own enforcer
    /// one call that changes a vote, under VOTE_LOCK, never after a stop. adds: it may add a vote
    pub(crate) fn act(&self, method: &str, req: &Value, adds: bool) -> Result<Value, CallFailed> {
        let _g = VOTE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if STOPPING.load(Ordering::SeqCst) {
            return Err(CallFailed("stopping: no more votes".into()));
        }
        let r = self.enf.p(method, req);
        if adds && r.is_err() {
            UNSURE.store(true, Ordering::SeqCst);
        }
        r
    }

    /// Its vote call failed: it abstains. The bundle policy goes to NONE if someone changed it (automatic votes), and its own slot's
    /// explicit acks come off, so nothing stays backed for its slot while it can't vote. -> Err if that too fails
    pub fn abstain(&mut self) -> Result<(), CallFailed> {
        let st = self.enf.p("GetBlockProducerState", &obj(vec![]))?;
        if dget(&st, "withdrawalBundlePolicy")?.and_then(|p| p.as_str()) != Some("WITHDRAWAL_BUNDLE_POLICY_NONE") {
            self.act("SetWithdrawalBundlePolicy", &obj(vec![("policy", s("WITHDRAWAL_BUNDLE_POLICY_NONE"))]), false)?;
        }
        if let Some(a) = dget(&st, "explicitBundleAcks")? {
            for x in a.as_arr().ok_or_else(|| odd("TypeError acks isn't a list"))? {
                let sc = dget(x, "sidechainNumber")?.map(|v| v.as_int().ok_or_else(|| odd("ValueError a slot that isn't a number"))).transpose()?.unwrap_or(0);
                if sc == self.slot {
                    let id = dget(x, "m6id")?.ok_or_else(|| odd("KeyError 'm6id'"))?.clone();
                    let shown = dget(&id, "hex")?.and_then(|h| h.as_str()).and_then(|h| unhex(h).ok()).map(|b| disp(&b)).unwrap_or_default();
                    self.act("SetWithdrawalBundleAck", &obj(vec![("sidechainNumber", int(self.slot)), ("m6id", id), ("ack", Value::Bool(false))]), false)?;
                    self.say("info", &format!("took the vote off bundle {}: its vote call failed, so it abstains", shown.chars().take(16).collect::<String>()), None);
                }
            }
        }
        self.set = Some(HashSet::new());
        Ok(())
    }

    /// Each bundle eCash lists for its slot that no block of the checked chain names is said once, as an ALARM: it gets no vote from
    /// this checker (someone's bundle that pays what the chain never asked for, or one a sidechain reorganisation left behind). Only
    /// when the checked tip is the latest committed block (decide sets `current`), so a catch-up never names the chain's own bundle
    pub fn note_unnamed(&mut self, listed: &[String]) {
        if !self.current {
            return;
        }
        let mut now = vec![];
        for p in listed {
            if self.named.contains(p) {
                continue;
            }
            let shown = unhex(p).map(|b| disp(&b)).unwrap_or_else(|_| p.clone());
            let t = format!("eCash lists bundle {} for slot {}, which no block of the checked chain names: it gets no vote from this checker", shown.chars().take(16).collect::<String>(), self.slot);
            self.say("ALARM", &t, Some(format!("unnamed {}", p)));
            now.push(shown);
        }
        self.unnamed = now;
    }

    pub fn vote(&mut self, want: Option<H32>, tx: Option<&[u8]>) -> Result<bool, CallFailed> {
        let st = self.enf.p("GetBlockProducerState", &obj(vec![]))?;
        let pol = match dget(&st, "withdrawalBundlePolicy")? {
            None => String::new(),
            Some(p) => p.as_str().map(|x| x.to_string()).unwrap_or_else(|| json::dump(p)),
        };
        let mut acks = vec![];
        if let Some(a) = dget(&st, "explicitBundleAcks")? {
            for x in a.as_arr().ok_or_else(|| odd("TypeError acks isn't a list"))? {
                let sc = match dget(x, "sidechainNumber")? {
                    None => 0,
                    Some(v) => v.as_int().ok_or_else(|| odd("ValueError a slot that isn't a number"))?,
                };
                if sc == self.slot {
                    let id = dget(x, "m6id")?.ok_or_else(|| odd("KeyError 'm6id'"))?;
                    acks.push(dget(id, "hex")?.and_then(|h| h.as_str()).ok_or_else(|| odd("KeyError 'hex'"))?.to_string());
                }
            }
        }
        if pol != "WITHDRAWAL_BUNDLE_POLICY_NONE" {
            if self.set.is_some() {
                self.say("ALARM", &format!("someone changed the enforcer's voting policy to {}: put back", pol), None);
            }
            self.act("SetWithdrawalBundlePolicy", &obj(vec![("policy", s("WITHDRAWAL_BUNDLE_POLICY_NONE"))]), false)?;
        }
        let pr = self.enf.v("GetWithdrawalBundleProposals", &obj(vec![("sidechainId", int(self.slot))]))?;
        let mut props = vec![];
        if let Some(a) = dget(&pr, "proposals")? {
            for x in a.as_arr().ok_or_else(|| odd("TypeError proposals isn't a list"))? {
                let id = dget(x, "m6id")?.ok_or_else(|| odd("KeyError 'm6id'"))?;
                props.push(dget(id, "hex")?.and_then(|h| h.as_str()).ok_or_else(|| odd("KeyError 'hex'"))?.to_string());
            }
        }
        self.note_unnamed(&props);
        let w = want.map(|x| hex(&x));
        let listed = w.as_ref().map(|w| props.contains(w)).unwrap_or(false);
        for a in &acks {
            if Some(a) != w.as_ref() || !listed {
                if let Some(set) = &self.set {
                    if !set.contains(a) {
                        let shown = unhex(a).map(|b| disp(&b)).map_err(|e| odd(&format!("ValueError {}", e)))?;
                        self.say("ALARM", &format!("someone added a vote for {}: removed", shown.chars().take(16).collect::<String>()), None);
                    }
                }
                self.act("SetWithdrawalBundleAck", &obj(vec![("sidechainNumber", int(self.slot)), ("m6id", json::hexv(a)), ("ack", Value::Bool(false))]), false)?;
                // its own vote taken off: said once it is off, as the vote itself is (a stranger's was said above)
                if self.set.as_ref().map(|s| s.contains(a)).unwrap_or(false) {
                    let shown = unhex(a).map(|b| disp(&b)).map_err(|e| odd(&format!("ValueError {}", e)))?;
                    let why = if Some(a) != w.as_ref() { "it no longer backs it" } else { "eCash no longer lists it" };
                    self.say("info", &format!("took its vote off bundle {}: {}", shown.chars().take(16).collect::<String>(), why), None);
                }
            }
        }
        if let (Some(w), true) = (&w, listed) {
            if !acks.contains(w) {
                if self.set.as_ref().map(|s| s.contains(w)).unwrap_or(false) {
                    self.say("ALARM", &format!("someone removed the vote for {}: put back", &disp(&want.unwrap())[..16]), None);
                }
                self.act("SetWithdrawalBundleAck", &obj(vec![("sidechainNumber", int(self.slot)), ("m6id", json::hexv(w)), ("ack", Value::Bool(true))]), true)?;
                self.say("info", &format!("voted for bundle {} in slot {}", &disp(&want.unwrap())[..16], self.slot), None);
            }
            self.set = Some([w.clone()].into_iter().collect());
        } else {
            self.set = Some(HashSet::new());
            // once eCash has listed it, it is either in the proposals or settled: proposing it again would be wrong
            if let (Some(wb), Some(tx)) = (want, tx) {
                // known mode: into its record first (may_hand), so the hand-over is never taken for a stranger's
                if self.cfg.propose && self.eca.history(&wb).is_empty() && self.eca.chain.len() as i64 - self.sent_at >= self.cfg.propose_every && self.may_hand(&wb) {
                    let req = obj(vec![("sidechainId", int(self.slot)), ("transaction", s(&base64(tx)))]);
                    // a hand-over that fails ends nothing (nothing stored means nothing backed): said, and tried again after
                    // propose_every blocks, as known mode's. It must not fail the cycle, its status and heartbeat, at every poll
                    self.sent_at = self.eca.chain.len() as i64;
                    match self.act("ProposeWithdrawalBundle", &req, true) {
                        Ok(_) => self.say("info", &format!("proposed bundle {}", &disp(&wb)[..16]), None),
                        Err(e) => {
                            let t: String = e.0.chars().take(200).collect();
                            self.say("ALARM", &format!("handing bundle {} to the enforcer failed: {}. It tries again in {} blocks", &disp(&wb)[..16], t, self.cfg.propose_every), None);
                        }
                    }
                }
            }
        }
        Ok(listed)
    }

    // ---- the takeover guard
    /// What the guard had changed when the checker last stopped, or None. A restart must put the pool's own setting back, not take
    /// NEW_SLOTS for it. A record that is missing or can't be read fails safe: nothing is put back, so NEW_SLOTS stays.
    pub fn load_guard(&mut self) -> Option<Taken> {
        match read_guard(&self.cfg.gdir) {
            Ok(None) => None,
            Ok(Some(g)) => {
                self.say("info", &format!("the takeover guard was on when it last stopped, or its watchdog put it on: the pool's own proposal setting is {}", short(&g.pool)), None);
                Some(g)
            }
            Err(e) => {
                self.say("ALARM", &format!("its takeover guard record can't be read ({}): {}", e, UNREADABLE), None);
                None
            }
        }
    }

    /// the guard set NEW_SLOTS but couldn't write its record: the run ends (a restart wouldn't know to put ALL back), saying so
    fn kept_or_say(&self, kept: Result<(), Fail>) -> Result<(), Fail> {
        kept.map_err(|f| match f {
            Fail::Crash(e) => Fail::Crash(format!(
                "{}. The enforcer's proposal setting is now NEW_SLOTS: set ALL again by hand once no takeover of {} is pending",
                e,
                slots_or(&self.watch)
            )),
            f => f,
        })
    }

    /// the guard's changes on disk while they last, so a restart can undo them
    pub fn keep_guard(&self) -> Result<(), Fail> {
        let f = format!("{}/guard", self.cfg.gdir);
        let w = || -> std::io::Result<()> {
            match &self.taken {
                None => crate::util::durable_remove(&f),
                Some(g) => write_guard(&self.cfg.gdir, g),
            }
        };
        w().map_err(|e| Fail::Crash(format!("can't keep the takeover guard's record: {}", e)))
    }

    fn ack_proposal(&self, slot: i64, h: &str, yes: bool) -> Result<Value, CallFailed> {
        self.act("SetSidechainAck", &obj(vec![("sidechainNumber", int(slot)), ("descriptionSha256dHash", json::hexv(h)), ("ack", Value::Bool(yes))]), false)
    }
    fn set_proposal_policy(&self, p: &str) -> Result<Value, CallFailed> {
        self.act("SetAckAllProposals", &obj(vec![("policy", s(p))]), false)
    }

    /// A proposal for this checker's slot while a sidechain is active there is a takeover. With enough acks it would hand that
    /// sidechain's escrow and pending bundles to a new one. Flag it, and never let the enforcer ack it: if the pool acks every proposal
    /// (ALL), set NEW_SLOTS, which acks the same ones but takeovers, and ack takeovers of other slots by name, as ALL did. Put the pool's
    /// setting back once the takeover is gone. An ack the pool gives it by hand is the pool's own act: left alone, and flagged. -> the
    /// takeovers, for status.json. A call that fails is an error; if it was one of the reads, the enforcer is first kept off ALL
    /// (guard_in_doubt).
    pub fn guard(&mut self) -> Result<Vec<Takeover>, Fail> {
        if self.taken.is_none() {
            // the watchdog writes a record when this checker has been silent too long (a slow block, say): taken on, so ALL comes back
            if let Ok(Some(g)) = read_guard(&self.cfg.gdir) {
                self.say("info", &format!("the watchdog held NEW_SLOTS while this checker was silent: the takeover guard takes over, and the pool's own setting is {}", short(&g.pool)), None);
                self.taken = Some(g);
            }
        }
        let (props, held) = match self.guard_reads() {
            Ok(x) => x,
            Err(e) => {
                self.guard_in_doubt()?;
                return Err(e.into());
            }
        };
        // a call or answer that fails later (one unreadable entry in explicitAcks, say) leaves it just as unable to tell
        match self.guard_with(props, held) {
            Err(Fail::Call(e)) => {
                self.guard_in_doubt()?;
                Err(Fail::Call(e))
            }
            r => r,
        }
    }

    /// the proposals pending, and who holds each slot (its description and activation height)
    #[allow(clippy::type_complexity)]
    fn guard_reads(&mut self) -> Result<(Vec<(i64, String, i64, i64)>, BTreeMap<i64, String>), CallFailed> {
        let r = self.enf.v("GetSidechainProposals", &obj(vec![]))?;
        let mut props = vec![];
        for p in list_in(&r, "sidechainProposals")? {
            props.push((num_in(&p, "sidechainNumber")?, hash_in(&p, "descriptionSha256dHash")?, num_in(&p, "voteCount")?, num_in(&p, "proposalAge")?));
        }
        let r = self.enf.v("GetSidechains", &obj(vec![]))?;
        let mut held: BTreeMap<i64, String> = BTreeMap::new();
        for x in list_in(&r, "sidechains")? {
            let d = match dget(&x, "description")? {
                None | Some(Value::Null) => String::new(),
                Some(d) if !crate::enforcer::is_truthy(d) => String::new(),
                Some(d) => match dget(d, "hex")? {
                    None => String::new(),
                    Some(h) => h.as_str().ok_or_else(|| odd("TypeError a description that isn't text"))?.to_string(),
                },
            };
            held.insert(num_in(&x, "sidechainNumber")?, format!("{}:{}", d, num_in(&x, "activationHeight")?));
        }
        Ok((props, held))
    }

    /// It can't tell whether a takeover of its slot is pending. Under ALL one would be acked, so it sets NEW_SLOTS until it can tell, as
    /// for a takeover it sees; if it already held NEW_SLOTS and someone set ALL again, it puts NEW_SLOTS back and keeps its record.
    /// Takeovers of other slots lose ALL's ack meanwhile: in doubt, no ack. Its acks by name stay.
    fn guard_in_doubt(&mut self) -> Result<(), Fail> {
        let st = self.enf.p("GetBlockProducerState", &obj(vec![]))?;
        if dget(&st, "ackPolicy")?.and_then(|p| p.as_str()) != Some(ALL) {
            return Ok(());
        }
        let kept = if self.taken.is_none() {
            self.taken = Some(Taken { pool: ALL.into(), added: vec![] });
            self.keep_guard() // first: a restart must know the pool's own setting
        } else {
            Ok(())
        };
        // off ALL even if the record can't be written: a takeover acked is worse than a setting to put back by hand
        self.set_proposal_policy(NEW_SLOTS)?;
        self.kept_or_say(kept)?;
        let t = format!("it can't tell whether a takeover of {} is pending, and the enforcer acks every proposal (ALL): set to NEW_SLOTS until it can tell", slots_or(&self.watch));
        self.say("ALARM", &t, None);
        Ok(())
    }

    /// the limits a takeover of its slot must meet: the enforcer's own, else those of the settings' network
    fn takeover_limits(&mut self) -> (i64, i64) {
        if let Some(l) = self.limits {
            return l;
        }
        let why = match self.enf.v("GetChainInfo", &obj(vec![])).and_then(|r| chain_limits(&r)) {
            Ok(Some(l)) => {
                self.limits = Some(l);
                self.say("info", &format!("takeover limits: more than {} acks within {} blocks, as the enforcer reports them (GetChainInfo)", l.0, l.1), None);
                return l;
            }
            Ok(None) => "it reports none".to_string(),
            Err(e) => e.0.chars().take(100).collect(),
        };
        let l = network_limits(&self.cfg.rules.network);
        let t = format!("takeover limits: more than {} acks within {} blocks, the numbers for network {} in its settings (the enforcer's own: {})", l.0, l.1, self.cfg.rules.network, why);
        self.say("info", &t, Some("takeover limits".into()));
        l
    }

    fn guard_with(&mut self, props: Vec<(i64, String, i64, i64)>, held: BTreeMap<i64, String>) -> Result<Vec<Takeover>, Fail> {
        for sl in self.watch.clone() {
            let h = held.get(&sl).cloned();
            if matches!((self.holders.get(&sl), &h), (Some(was), Some(now)) if was != now) {
                let t = format!("the sidechain in slot {} changed: a takeover went through. {}", sl, INHERITS);
                self.say("ALARM", &t, None);
            }
            match h {
                Some(h) => self.holders.insert(sl, h),
                None => self.holders.remove(&sl),
            };
        }
        let mine: Vec<(i64, String, i64, i64)> = props.iter().filter(|p| self.watch.contains(&p.0) && held.contains_key(&p.0)).cloned().collect();
        if mine.is_empty() && self.taken.is_none() {
            return Ok(vec![]);
        }
        let st = self.enf.p("GetBlockProducerState", &obj(vec![]))?;
        let pol = match dget(&st, "ackPolicy")? {
            None => String::new(),
            Some(p) => p.as_str().ok_or_else(|| odd("TypeError a policy that isn't text"))?.to_string(),
        };
        let mut acked: HashSet<(i64, String)> = HashSet::new();
        for a in list_in(&st, "explicitAcks")? {
            acked.insert((num_in(&a, "sidechainNumber")?, hash_in(&a, "descriptionSha256dHash")?));
        }
        let mut out = vec![];
        let (most, window) = if mine.is_empty() { (0, 0) } else { self.takeover_limits() };
        for (sl, x, votes, age) in &mine {
            let (need, left) = takeover_numbers((most, window), *votes, *age);
            let by_hand = acked.contains(&(*sl, x.clone()));
            out.push(Takeover { hash: x.clone(), acks: *votes, needs: need, blocks_left: left, by_hand });
            let t = format!(
                "a takeover of slot {} is proposed, where a sidechain is active: description hash {}. It has {} acks and needs {} more; if no block acks it, the enforcer drops it in {} blocks. If it goes through, {}. This checker won't let the enforcer ack it",
                sl, x, votes, need, left, INHERITS_IF
            );
            self.say("ALARM", &t, Some(format!("takeover {}", x)));
            if by_hand {
                self.say("ALARM", &format!("the pool backed the takeover {} by hand: left alone", &x[..16]), Some(format!("by hand {}", x)));
            }
        }
        let on = self.taken.is_some();
        if !mine.is_empty() && !on && pol == ALL {
            self.taken = Some(Taken { pool: pol.clone(), added: vec![] });
            let kept = self.keep_guard(); // first: a restart must know the pool's own setting
            // off ALL even if the record can't be written: a takeover acked is worse than a setting to put back by hand
            self.set_proposal_policy(NEW_SLOTS)?;
            self.kept_or_say(kept)?;
            self.say("ALARM", "the enforcer acked every proposal, takeovers too (ALL): set to NEW_SLOTS while the takeover is pending. Every other proposal is acked as before", None);
        } else if on && !mine.is_empty() && pol == ALL {
            self.set_proposal_policy(NEW_SLOTS)?;
            self.say("ALARM", "the enforcer acks every proposal again (ALL) while the takeover is pending: put back to NEW_SLOTS", None);
        } else if on && (mine.is_empty() || pol != NEW_SLOTS) {
            // the takeover is gone (failed, or went through); or someone chose another setting, which is theirs to keep
            let g = self.taken.clone().unwrap();
            for (sl, x) in &g.added {
                if acked.contains(&(*sl, x.clone())) {
                    self.ack_proposal(*sl, x, false)?;
                }
            }
            if mine.is_empty() && pol == NEW_SLOTS {
                self.set_proposal_policy(&g.pool)?;
                self.say("info", &format!("no takeover of {} is pending: the enforcer's proposal setting is back to {}", slots_or(&self.watch), short(&g.pool)), None);
            } else {
                self.say("info", &format!("the enforcer's proposal setting is now {}, set by someone else: the takeover guard leaves it", short(&pol)), None);
            }
            self.taken = None;
            self.keep_guard()?;
            return Ok(out);
        }
        if self.taken.is_none() {
            return Ok(out);
        }
        // takeovers of slots this checker doesn't watch: acked by name, as ALL acked them; and those acks taken back once they are gone
        let want: HashSet<(i64, String)> = props.iter().filter(|p| !self.watch.contains(&p.0) && held.contains_key(&p.0)).map(|p| (p.0, p.1.clone())).collect();
        let mut todo: Vec<&(i64, String)> = want.iter().filter(|x| !acked.contains(*x)).collect();
        todo.sort();
        for (sl, x) in todo {
            let g = self.taken.as_mut().unwrap();
            if !g.added.contains(&(*sl, x.clone())) {
                g.added.push((*sl, x.clone()));
                self.keep_guard()?; // first: an ack whose answer is lost is still taken back
            }
            self.ack_proposal(*sl, x, true)?;
        }
        let gone: Vec<(i64, String)> = self.taken.as_ref().unwrap().added.iter().filter(|a| !want.contains(*a)).cloned().collect();
        for (sl, x) in gone {
            if acked.contains(&(sl, x.clone())) {
                self.ack_proposal(sl, &x, false)?;
            }
            self.taken.as_mut().unwrap().added.retain(|a| *a != (sl, x.clone()));
            self.keep_guard()?;
        }
        Ok(out)
    }

    pub fn cycle(&mut self) -> Result<(), Fail> {
        let t = monotonic();
        // the takeover guard first: it uses nothing the judging gives, and no slow or failing stage after it may delay or skip it
        let (takeovers, guard) = self.guard_stage()?;
        let now = self.holders.get(&self.slot).cloned();
        self.holder_check(now.as_ref())?;
        self.follow_stage()?;
        self.judged = true;
        // the judging has its own time (its budget): a beat after it, as in a program of several chains, but after failed cycles only
        // for a few (may_beat)
        if self.may_beat() {
            self.beat()?;
        }
        let (want, tx, why) = self.decide_stage()?;
        // the operator's override last: the miner has the last word (overrides.rs)
        let o = crate::overrides::read(&self.cfg.gdir);
        crate::overrides::strays(self, &o, &[self.slot]);
        let (want, tx, why) = crate::overrides::apply(self, &o, want, tx, why);
        let voting = if self.known.is_some() { self.known_vote(want, tx.as_deref())? } else { self.vote(want, tx.as_deref())? };
        let known = self.known_status();
        let st = self.status(want, &why, voting, takeovers.as_deref(), &guard, known, t);
        self.finish(&st)?;
        self.switched = None; // this cycle acted on it
        self.beat()
    }

    /// A cycle's first part: eCash as the enforcer sees it now, then the sidechain's blocks fetched and judged (the slow part)
    pub fn follow_stage(&mut self) -> Result<(), Fail> {
        if self.sync()? > 0 {
            self.say("info", "eCash reorganised", None);
        }
        self.follow(None)?;
        self.rerun_proven()
    }

    /// A cycle's second part: which bundle to back, decided on eCash as it is now. -> (the bundle, its transaction, why)
    #[allow(clippy::type_complexity)]
    pub fn decide_stage(&mut self) -> Result<(Option<H32>, Option<Vec<u8>>, String), Fail> {
        // judging blocks takes time: decide on eCash as it is now. A block it undid may stay in why and again until the next
        // follow(): due() never counts it as due
        if self.sync()? > 0 {
            self.say("info", "eCash reorganised", None);
        }
        // a record block whose eCash block only that second sync brought in is checked before any vote rests on it
        self.recheck();
        let (want, tx, why) = self.decide();
        if let (Some(lv), Some(w)) = (self.last_vote, want) {
            let last = self.eca.history(&lv).last().cloned();
            if w != lv && !matches!(last.as_deref(), Some("succeeded") | Some("failed")) {
                self.say("ALARM", &format!("the bundle changed from {} to {}: vote moved", &disp(&lv)[..16], &disp(&w)[..16]), None);
            }
        }
        if want.is_some() {
            self.last_vote = want;
        }
        Ok((want, tx, why))
    }

    /// The takeover guard, first in each cycle. -> (the takeovers, None if its call failed; what status.json says of it)
    pub fn guard_stage(&mut self) -> Result<(Option<Vec<Takeover>>, String), Fail> {
        // The guard is a second duty: when a call of its fails, the bundle vote, the status and the heartbeat go on, and the guard is
        // asked again at every poll until its calls work (main.rs). If it couldn't read, guard() has already kept the enforcer off ALL.
        let takeovers = match self.guard() {
            Ok(t) => {
                if self.guard_trouble.take().is_some() {
                    self.say("info", "the takeover guard's calls work again", None);
                }
                Some(t)
            }
            Err(Fail::Call(e)) => {
                if self.guard_trouble.is_none() {
                    let t: String = e.0.chars().take(200).collect();
                    self.say("ALARM", &format!("the takeover guard's call to the enforcer failed: {}. Bundle checking goes on, and the guard tries again at every poll", t), None);
                }
                self.guard_trouble = Some(e.0);
                None
            }
            Err(f) => return Err(f),
        };
        let guard = match (&self.guard_trouble, &self.taken) {
            (Some(e), _) => format!("failed: {}", e.chars().take(200).collect::<String>()),
            (None, Some(_)) => "holding NEW_SLOTS".to_string(),
            (None, None) => "watching".to_string(),
        };
        Ok((takeovers, guard))
    }

    /// the takeovers as status.json shows them
    pub fn takeovers_value(t: Option<&[Takeover]>) -> Value {
        match t {
            None => Value::Null,
            Some(t) => Value::Arr(
                t.iter()
                    .map(|t| obj(vec![("hash", s(&t.hash)), ("acks", int(t.acks)), ("needs", int(t.needs)), ("blocks_left", int(t.blocks_left)), ("backed_by_hand", Value::Bool(t.by_hand))]))
                    .collect(),
            ),
        }
    }

    /// This chain's status.json, from a cycle that began at t
    #[allow(clippy::too_many_arguments)]
    pub fn status(&mut self, want: Option<H32>, why: &str, voting: bool, takeovers: Option<&[Takeover]>, guard: &str, known: Value, t: f64) -> Value {
        if Some(why) != self.last_why.as_deref() {
            self.say("vote", why, None);
            self.last_why = Some(why.to_string());
        }
        let tip = self.tip();
        let b = self.blocks[&tip].clone();
        let waiting: BTreeMap<String, String> = self.why.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        obj(vec![
            ("l1", self.eca.chain.last().map(|x| s(x)).unwrap_or(Value::Null)),
            ("l1_height", int(self.eca.height())),
            ("height", int(b.height)),
            ("root", s(&disp(&b.state[..32.min(b.state.len())]))),
            ("backing", want.map(|x| s(&disp(&x))).unwrap_or(Value::Null)),
            ("voting", Value::Bool(voting)),
            ("why", s(why)),
            ("override", self.ovr.as_ref().map(|x| s(x)).unwrap_or(Value::Null)),
            ("unnamed", Value::Arr(self.unnamed.iter().map(|x| s(x)).collect())),
            ("ran", int(self.ran as i64)),
            ("blocks", int(self.blocks.len() as i64 - 1)),
            ("bad", int(self.bad.len() as i64)),
            ("waiting", Value::Obj(waiting.into_iter().map(|(k, v)| (k, s(&v))).collect())),
            ("takeovers", Checker::takeovers_value(takeovers)),
            ("guard", s(guard)),
            ("known", known),
            ("proofs", self.proofs_status()),
            ("seconds", float(round3(monotonic() - t))),
        ])
    }

    /// A cycle's end: the record saved, then the status written to this chain's folder
    pub fn finish(&mut self, st: &Value) -> Result<(), Fail> {
        self.save()?;
        self.save_proofs()?;
        let tmp = format!("{}/status.tmp", self.dir);
        std::fs::write(&tmp, json::dump(st))
            .and_then(|_| std::fs::rename(&tmp, format!("{}/status.json", self.dir)))
            .map_err(|e| Fail::Crash(format!("can't write its status: {}", e)))
    }

    /// a beat whose failure costs nothing here: at start, before any vote of this run
    /// a beat after a stage that worked this cycle: always while the last cycle ran to its end, and for FAILED_BEATS cycles after
    pub fn may_beat(&self) -> bool {
        self.ok || self.fails < FAILED_BEATS
    }

    pub fn beat_quietly(&self) {
        let _ = self.beat();
    }

    pub fn beat(&self) -> Result<(), Fail> {
        // once a stop has begun, no more beats: the watchdog's time runs from the last one, so it clears soon after a stop that hangs
        // while the enforcer refuses the clearing calls
        if STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        let tmp = format!("{}/beat.tmp", self.cfg.gdir);
        std::fs::write(&tmp, format!("{}", wall()))
            .and_then(|_| std::fs::rename(&tmp, format!("{}/heartbeat", self.cfg.gdir)))
            .map_err(|e| Fail::Crash(format!("can't write its heartbeat: {}", e)))
    }
}

/// the reason kept for a block that isn't settled: the next source's, except that a source that sent no block (UNPUBLISHED) never
/// replaces what a source that did send it said. Else an empty mirror asked last would hide the rules program's own answer.
fn keep_why(why: &mut String, next: String) {
    if next != UNPUBLISHED || why == UNPUBLISHED || why == "not reached yet" {
        *why = next;
    }
}

/// what was said about a bundle at this height, checked: an error if it can't be
pub fn bundle(status: &str, made: i64, n: i64, tx: &str, height: i64) -> Result<Bundle, String> {
    bundle_of(status, made, n, Arc::new(unhex(tx)?), height)
}

/// a record bundle's transaction: by key in the record's "txs", or whole, as an older record holds it
fn tx_in(b: &Value, txs: &HashMap<String, Arc<Vec<u8>>>) -> Result<Arc<Vec<u8>>, String> {
    match (b.get("txref"), b.get("tx")) {
        (Some(k), _) => txs.get(k.as_str().ok_or("TypeError a bundle's key")?).cloned().ok_or_else(|| "a bundle the record doesn't hold".to_string()),
        (None, Some(t)) => Ok(Arc::new(unhex(t.as_str().ok_or("TypeError a bundle")?)?)),
        (None, None) => Err("KeyError 'txref'".into()),
    }
}

/// bundle(), for a transaction already read (a record's shared copy)
pub fn bundle_of(status: &str, made: i64, n: i64, tx: Arc<Vec<u8>>, height: i64) -> Result<Bundle, String> {
    strip_inputs(&tx)?;
    if !["pending", "paid", "failed"].contains(&status) || !(0 < made && made <= height) {
        return Err("nonsense about the bundle".into());
    }
    Ok(Bundle { status: status.to_string(), height: made, n, tx })
}

/// one of a Thunder-kind chain's live bundles after the block at this height, checked: an error if it can't be. Heights are the
/// checker's. The bundle ID must be the hash of the transaction, and the transaction a bundle as eCash votes on it (zero_inputs).
pub fn live(status: &str, made: i64, since: i64, m6id: &str, tx: &str, height: i64) -> Result<Live, String> {
    live_of(status, made, since, m6id, Arc::new(unhex(tx)?), height)
}

/// live(), for a transaction already read (a record's shared copy)
pub fn live_of(status: &str, made: i64, since: i64, m6id: &str, tx: Arc<Vec<u8>>, height: i64) -> Result<Live, String> {
    crate::format::zero_inputs(&tx)?;
    let id = sha2(&tx);
    if !["waiting", "voting"].contains(&status) || !(1 <= made && made <= since && since <= height) || disp(&id) != m6id {
        return Err("nonsense about a bundle".into());
    }
    Ok(Live { status: status.to_string(), made, since, m6id: id, tx })
}

/// Why a chain whose header names no bundle isn't voted for without a second opinion: it votes only when both programs hand back the
/// same bundle
pub const NO_SECOND: &str = "no second opinion is set for this chain (\"second\" under \"rules\"): its header names no bundle, so its bundles would be the rules program's word alone. The checker follows the chain but doesn't vote";
/// What the miner is told at start about this chain's kind: what the second opinion leaves out, or that there is none; and for Thunder,
/// that its support hasn't been checked against Thunder's own recording yet
impl Checker {
    pub fn kind_notes(&self) -> Vec<&'static str> {
        let mut n = vec![];
        if !self.f.header_names_bundle {
            n.push(if self.second.is_some() { SECOND_SKIPS } else { NO_SECOND });
        }
        if self.f.kind == Kind::Thunder {
            n.push(THUNDER_UNCHECKED);
        }
        n
    }
}

/// the miner is told what the second opinion leaves out
pub const SECOND_SKIPS: &str = "note: the second opinion keeps the books (coins, the coin fingerprint, the bundles) and must agree with the rules program on the bundles; it doesn't check signatures, fees or limits, which only the rules program checks";

/// The second opinion on a block the rules program called VALID (Thunder's kind). It answers as the rules program does, less the headers
/// line: height, state, then the bundles, which must be the rules program's lines exactly. -> its state; Err(Some(why)) when the two
/// disagree, which stops the vote until someone looks; Err(None) when it can't tell, which leaves the block for later.
pub fn second_says(main: &[String], v2: &crate::rules::Verdict, height: i64) -> Result<Vec<u8>, Option<String>> {
    let short = |x: &str| x.chars().take(120).collect::<String>();
    match v2.word.as_str() {
        "VALID" => {}
        "INVALID" => return Err(Some(format!("the second opinion says the block at height {} breaks the chain's rules ({}), and the rules program says it doesn't", height, short(&v2.rest)))),
        _ => return Err(None),
    }
    let l = &v2.lines;
    let disagree = |what: String| Err(Some(format!("the second opinion disagrees with the rules program at height {}: {}", height, what)));
    if l.len() < 2 || main.len() < 3 || l[0] != main[0] {
        return disagree(format!("height: {:?}", short(l.first().map(|x| x.as_str()).unwrap_or(""))));
    }
    let st = match l[1].strip_prefix("state ").map(unhex) {
        Some(Ok(s)) if !s.is_empty() => s,
        _ => return disagree("its state can't be read".into()),
    };
    if l[2..] != main[3..] {
        let i = l[2..].iter().zip(&main[3..]).position(|(a, b)| a != b).unwrap_or(l.len().min(main.len() - 1) - 2);
        let at = |v: &[String], j: usize| short(v.get(j).map(|x| x.as_str()).unwrap_or("(nothing)"));
        return disagree(format!("{:?} against {:?}", at(&l[2..], i), at(&main[3..], i)));
    }
    Ok(st)
}

/// oldest first: by the block that made it, then by bundle ID (raw order); no bundle twice
pub fn in_order(v: &[Live]) -> bool {
    v.windows(2).all(|w| (w[0].made, w[0].m6id) < (w[1].made, w[1].m6id))
}

pub fn base64(d: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((d.len() + 2) / 3 * 4);
    for c in d.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ---- the proof slot (proofs.rs)
impl Checker {
    /// the systems that decide in proof first now: role "decide", and not dropped after a mismatch
    pub fn deciders(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.systems.len()).filter(move |&i| self.deciding(i))
    }
    pub fn deciding(&self, i: usize) -> bool {
        self.cfg.proofs.mode == Mode::ProofFirst && self.systems[i].cfg.role == Role::Decide && !self.counts_of(i).map(|c| c.dropped.is_some()).unwrap_or(false)
    }
    pub fn counts_of(&self, i: usize) -> Option<&crate::proofs::Counts> {
        let c = &self.systems[i].cfg;
        self.precord.all.iter().find(|x| x.name == c.name && x.sha == c.verifier.program_sha256 && x.pins == c.pins)
    }
    fn counts(&mut self, i: usize) -> &mut crate::proofs::Counts {
        let c = &self.systems[i].cfg;
        let (n, s2, p) = (c.name.clone(), c.verifier.program_sha256.clone(), c.pins.clone());
        self.precord.at(&n, &s2, &p).0
    }
    fn save_proofs(&self) -> Result<(), Fail> {
        if self.systems.is_empty() {
            return Ok(());
        }
        self.precord.save().map_err(|e| Fail::Crash(format!("can't write the proof record: {}", e)))
    }

    /// At start, before any block: each verifier's pin, then its PINS line, which must be the settings' "pins" exactly. -> what to tell
    /// the operator
    pub fn start_proofs(&mut self) -> Result<Vec<String>, Fail> {
        let mut out = vec![];
        if self.systems.is_empty() {
            return Ok(out);
        }
        if self.cfg.proofs.mode == Mode::ProofFirst {
            out.push(crate::proofs::WARNING.to_string());
        }
        for i in 0..self.systems.len() {
            self.systems[i].v.check_pin()?;
            let said = self.systems[i].v.pins(&self.eca, self.enf.as_ref());
            let (name, want, role) = { let c = &self.systems[i].cfg; (c.name.clone(), c.pins.clone(), c.role) };
            match said {
                Ok(p) if p == want => {}
                Ok(p) => return Err(Fail::Stop(format!("the verifier for proof system {:?} says other pins are compiled into it than the settings name: it says {:?}, the settings {:?}", name, p, want))),
                Err(e) => return Err(Fail::Stop(format!("the verifier for proof system {:?} didn't say its pins: {}", name, e.chars().take(200).collect::<String>()))),
            }
            let (c, new) = {
                let c = &self.systems[i].cfg;
                let (n, s2, p) = (c.name.clone(), c.verifier.program_sha256.clone(), c.pins.clone());
                let (c, new) = self.precord.at(&n, &s2, &p);
                (c.clone(), new)
            };
            let what = if new {
                "its record starts now (a new pin)".to_string()
            } else {
                format!("its record since {}: {} match, {} mismatch, {} missing, {} refused, {} failed", c.since, c.matched, c.mismatched, c.missing, c.refused, c.failed)
            };
            out.push(format!("proof system {:?}, role {}, pins {:?}: {}", name, role.name(), want, what));
            if let Some(d) = &c.dropped {
                out.push(format!("proof system {:?} was dropped after {}: it is compared and never decides, until a new verifier is pinned or the mark is taken out of proofs.json by hand", name, d));
            }
        }
        if self.cfg.proofs.mode == Mode::ProofFirst && self.deciders().next().is_none() {
            out.push("proof first: no proof system may decide now, so every block is re-run, as in \"both\"".into());
        }
        self.save_proofs()?;
        Ok(out)
    }

    /// one system's proof of one block, from this source. A refusal is counted and said at once (one ALARM a day at most)
    #[allow(clippy::too_many_arguments)]
    fn verify(&mut self, i: usize, src: &str, m: &str, mmr: &Mmr, state: &[u8], blk: &[u8], height: i64) -> Result<Outcome, Fail> {
        let name = format!("{}.{}.proof", m, self.systems[i].cfg.name);
        let cap = self.cfg.proofs.max_bytes;
        let p = match self.fetch(src, &name, cap) {
            Some(p) => p,
            None => return Ok(Outcome::Missing),
        };
        let v = self.systems[i].v.run(mmr, state, m, blk, &p, &self.eca, self.enf.as_ref())?;
        let o = crate::proofs::outcome(v);
        if let Outcome::Refused(why) = &o {
            self.refused(i, src, why, height);
        }
        Ok(o)
    }

    /// A proof that fails a direct check is an ALARM, in every setting, with no halt. Proofs come only from the miner's own
    /// sources, so that source is broken or attacked. One ALARM line a day per system; every refusal is counted.
    fn refused(&mut self, i: usize, src: &str, why: &str, height: i64) {
        self.counts(i).refused += 1;
        let now = self.now();
        if now - self.systems[i].last_alarm >= crate::proofs::ALARM_EVERY {
            self.systems[i].last_alarm = now;
            let n = self.counts_of(i).map(|c| c.refused).unwrap_or(0);
            let name = self.systems[i].cfg.name.clone();
            let why: String = why.chars().take(200).collect();
            self.say("ALARM", &format!("proof system {:?} refused the proof from source {} for the block at height {}: {}. That source is broken or attacked, and the block is judged as if it had no proof. One such alarm a day; status.json counts them all ({} so far)", name, src, height, why, n), None);
        }
    }

    /// After the re-run settled a block: every system's proof against the re-run's answer, byte for byte. `have`: what systems already
    /// said about this block (proof first's deciders); the others are asked now, from the same source.
    #[allow(clippy::too_many_arguments)]
    fn after_rerun(&mut self, src: &str, m: &str, mmr: &Mmr, state: &[u8], blk: &[u8], rerun: &Verdict, mut have: Vec<(usize, Outcome)>, height: i64) -> Result<(), Fail> {
        if self.systems.is_empty() {
            return Ok(());
        }
        for i in 0..self.systems.len() {
            if !have.iter().any(|(j, _)| *j == i) {
                let o = self.verify(i, src, m, mmr, state, blk, height)?;
                have.push((i, o));
            }
        }
        have.sort_by_key(|x| x.0);
        for (i, o) in have {
            match o {
                Outcome::Missing => self.counts(i).missing += 1,
                Outcome::Refused(_) => {} // counted and said when it was refused
                Outcome::Failed(why) => {
                    self.counts(i).failed += 1;
                    let name = self.systems[i].cfg.name.clone();
                    self.say("info", &format!("proof system {:?}'s verifier failed on the block at height {}: {}", name, height, why.chars().take(200).collect::<String>()), Some(format!("verifier failed {}", name)));
                }
                Outcome::Said(p) if p == *rerun => self.counts(i).matched += 1,
                Outcome::Said(p) => self.mismatch(i, &p, rerun, height)?,
            }
        }
        Ok(())
    }

    /// A proof that verifies, and says other than the re-run. In proof first, for a system that decides: ALARM, the voting stops, and that
    /// pin never decides again. Otherwise only the re-run ever decided: ALARM, and voting goes on.
    fn mismatch(&mut self, i: usize, p: &Verdict, rerun: &Verdict, height: i64) -> Result<(), Fail> {
        let decided = self.deciding(i);
        self.counts(i).mismatched += 1;
        let why = {
            let c = &self.systems[i].cfg;
            let sha16: String = c.verifier.program_sha256.chars().take(16).collect();
            format!("proof system {:?} (verifier {}) disagrees with the re-run about the block at height {}: {}", c.name, sha16, height, crate::proofs::difference(p, rerun))
        };
        if decided {
            self.counts(i).dropped = Some(format!("a mismatch at height {} (unix time {})", height, wall() as i64));
            self.save_proofs()?;
            self.say("ALARM", &format!("{}. It never decides again: pin a new verifier, or take the mark out of proofs.json by hand. Voting stops until someone looks", why), None);
            self.halt = Some(why);
        } else {
            self.say("ALARM", &format!("{}. The re-run decides, so voting goes on", why), None);
        }
        Ok(())
    }

    /// Proof first, once the deciders have answered: Some(what ask() returns) if their proofs settle the block, None to re-run it now.
    /// They settle it only when each has a proof, they agree byte for byte, and it is VALID: a proof never condemns a block alone.
    #[allow(clippy::too_many_arguments)]
    fn by_proof(&mut self, have: &mut [(usize, Outcome)], src: &str, m: &str, par: &Block, prev: H32, h: &[u8], bh: H32) -> Result<Option<(bool, Option<String>)>, Fail> {
        let said: Vec<Verdict> = have.iter().filter_map(|(_, o)| if let Outcome::Said(v) = o { Some(v.clone()) } else { None }).collect();
        if have.is_empty() || said.len() < have.len() {
            return Ok(None); // a proof missing, refused or failed: no proof decides
        }
        let height = par.height + 1;
        if said.windows(2).any(|w| w[0] != w[1]) {
            let why = format!("the proof systems in \"decide\" disagree about the block at height {}. Voting stops until someone looks, and the block is re-run to find which is wrong", height);
            self.say("ALARM", &why, None);
            self.halt = Some(why);
            return Ok(None);
        }
        let v = said[0].clone();
        if v.word != "VALID" {
            return Ok(None);
        }
        let parsed = self.fb_answer(&v.lines, par, h).and_then(|x| if self.named(h, par) { Ok(x) } else { Err("its bundle is not the one the sidechain's blocks name".to_string()) });
        let (st, bu, _) = match parsed {
            Ok(x) => x,
            Err(e) => {
                // a verified proof of an answer that isn't this block's: refused, and the block is re-run
                let why = format!("the answer it proves doesn't fit this block ({})", e);
                for (i, o) in have.iter_mut() {
                    self.refused(*i, src, &why, height);
                    *o = Outcome::Refused(why.clone());
                }
                return Ok(None);
            }
        };
        let mmr = par.mmr.add(h);
        let kept = self.states.keep(&st).map_err(Fail::Crash)?;
        self.add_block(bh, Block { parent: Some(prev), height, l1: Some(m.to_string()), header: Some(h.to_vec()), state: kept, bundle: bu, bundles: vec![], mmr, seq: 0 });
        let by: Vec<usize> = have.iter().map(|x| x.0).collect();
        let names = by.iter().map(|&i| format!("{:?}", self.systems[i].cfg.name)).collect::<Vec<_>>().join(" and ");
        self.proven.insert(bh, Proven { by, v });
        self.say("ok", &format!("block {} taken on the proof of {}; it is re-run in the background", height, names), None);
        Ok(Some((true, None)))
    }

    /// the blocks from genesis to the tip
    fn path_set(&self) -> HashSet<H32> {
        let mut out = HashSet::new();
        let mut h = Some(self.tip());
        while let Some(x) = h.filter(|x| self.blocks.contains_key(x)) {
            out.insert(x);
            h = self.blocks[&x].parent;
        }
        out
    }

    /// proof first: how many eCash blocks old the oldest block on the path taken on a proof, and not yet re-run, is. None if there is none
    pub fn behind(&self) -> Option<i64> {
        if self.proven.is_empty() {
            return None;
        }
        let path = self.path_set();
        let oldest = self.proven.keys().filter(|h| path.contains(*h)).filter_map(|h| self.blocks[h].l1.as_ref()).map(|m| self.pos(m)).min()?;
        Some(self.eca.height() - oldest)
    }

    /// Proof first: re-run the blocks taken on a proof, a block before its children and the path first, in the time this cycle has left.
    /// Each must match its proof.
    pub fn rerun_proven(&mut self) -> Result<(), Fail> {
        loop {
            if self.proven.is_empty() || self.halt.is_some() || self.now() >= self.end {
                return Ok(());
            }
            let path = self.path_set();
            let mut next: Vec<(bool, i64, u64, H32)> = self
                .proven
                .keys()
                .filter(|h| {
                    let b = &self.blocks[*h];
                    let live = b.l1.as_ref().map(|m| self.eca.pos.contains_key(m)).unwrap_or(false);
                    live && !b.parent.map(|p| self.proven.contains_key(&p)).unwrap_or(false)
                })
                .map(|h| {
                    let b = &self.blocks[h];
                    (!path.contains(h), b.height, b.seq, *h)
                })
                .collect();
            next.sort();
            let bh = match next.first() {
                Some(x) => x.3,
                None => return Ok(()),
            };
            if !self.rerun_one(bh)? {
                return Ok(());
            }
        }
    }

    /// -> true if the block was re-run (and the voting goes on)
    fn rerun_one(&mut self, bh: H32) -> Result<bool, Fail> {
        let b = self.blocks[&bh].clone();
        let (m, hd) = (b.l1.clone().unwrap_or_default(), b.header.clone().unwrap_or_default());
        let par = self.blocks[&b.parent.expect("a block taken on a proof has a parent")].clone();
        let state = match self.states.get(&par.state) {
            Some(s) => s,
            None => return Ok(false),
        };
        for src in self.cfg.sources.clone() {
            if self.now() >= self.end {
                return Ok(false);
            }
            let cap = self.cfg.max_block;
            let blk = match self.fetch(&src, &format!("{}.blk", m), cap) {
                Some(x) if !hd.is_empty() && x.starts_with(&hd) => x,
                _ => continue,
            };
            let cap = self.cfg.max_evidence;
            let evd = match self.fetch(&src, &format!("{}.evd", m), cap) {
                Some(e) => e,
                None => continue,
            };
            let v = self.rules.run(&par.mmr, &state, &m, &blk, &evd, &self.eca, self.enf.as_ref())?;
            self.ran += 1;
            if v.word != "VALID" && v.word != "INVALID" {
                continue; // this copy of the block or its evidence is bad, or the program couldn't tell: another source
            }
            let p = self.proven[&bh].clone();
            if v.word == "VALID" {
                self.proved = true;
            }
            let have = p.by.iter().map(|&i| (i, Outcome::Said(p.v.clone()))).collect();
            self.after_rerun(&src, &m, &par.mmr, &state, &blk, &v, have, b.height)?;
            if v == p.v {
                self.proven.remove(&bh);
                self.say("ok", &format!("block {} re-run in the background: it matches its proof", b.height), None);
            } else if self.halt.is_none() {
                // a block taken on a proof the re-run disagrees with: the voting stops whatever the proof system's role is now
                //, and the block stays out of the record, so a restart judges it again
                self.halt = Some(format!("the block at height {} was taken on a proof the re-run disagrees with", b.height));
            }
            return Ok(self.halt.is_none());
        }
        Ok(false)
    }

    /// what status.json shows of the proof slot: the mode, each system's counts for its pin, and the background re-run
    pub fn proofs_status(&self) -> Value {
        let systems = (0..self.systems.len())
            .map(|i| {
                let c = &self.systems[i].cfg;
                let counts = self.counts_of(i).cloned().unwrap_or_else(|| crate::proofs::Counts { name: c.name.clone(), sha: c.verifier.program_sha256.clone(), pins: c.pins.clone(), ..Default::default() });
                let mut kv = vec![("role".to_string(), s(c.role.name())), ("deciding".to_string(), Value::Bool(self.deciding(i)))];
                if let Value::Obj(x) = counts.json() {
                    kv.extend(x);
                }
                Value::Obj(kv)
            })
            .collect();
        obj(vec![
            ("mode", s(self.cfg.proofs.mode.name())),
            ("five_conditions_met", Value::Bool(crate::proofs::FIVE_CONDITIONS_MET)),
            ("systems", Value::Arr(systems)),
            ("taken_on_proofs", int(self.proven.len() as i64)),
            ("rerun_behind", self.behind().map(int).unwrap_or(Value::Null)),
        ])
    }

    /// The settings are read once, at start. A change since is an ALARM, once for each new content: it takes effect only after a restart,
    /// and an operator who edited the file must not believe it already has
    pub fn watch_settings(&mut self) {
        let (path, want) = match &self.settings {
            Some(x) => x.clone(),
            None => return,
        };
        let now = match std::fs::read(&path) {
            Ok(d) => hex(&sha(&d)),
            Err(e) => format!("unreadable: {:?}", e.kind()),
        };
        if now != want {
            self.say("ALARM", "the settings file changed while the checker runs. It reads its settings only at start, so the change takes effect only after a restart", Some(now));
        }
    }
}
