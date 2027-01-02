//! Known mode, for pools whose enforcer stays on bundle policy KNOWN, its default.
//!
//! KNOWN backs the first pending bundle the enforcer stores, and proposes (M3) any it stores that eCash hasn't listed. So SideSnark
//! hands the enforcer only the bundles it judges valid, and checks each cycle, in the enforcer's own block template, that the pool's
//! next block would back or propose no other bundle for its slot. No call lists what the enforcer stores (enforcer ecash-mainnet-4), and a
//! stored bundle can't be removed: on any doubt it can only go down, setting the policy to NONE, which is global. It writes its record
//! first, then runs as ack mode for its slot. Every start begins down, so a stop or a start that finds trouble never leaves KNOWN
//! behind, and puts KNOWN back once clean. A down while running comes back the same way by itself, after RECOVER_BLOCKS clean eCash
//! blocks and at most RESTORE_MAX times in RESTORE_WINDOW, unless someone else changed the enforcer's votes (its policy or an explicit
//! ack for a watched slot): that down lasts until a restart, as does one past the cap.
//!
//! The template it reads must come from the server the pool mines from (the enforcer's own, `--serve-rpc-addr`): KNOWN steers only
//! blocks built from that enforcer's templates. A start puts KNOWN back only once the template shows what this checker set while down
//! (NONE, and its own ack if any), so a template server that isn't this enforcer's shows whenever the two differ for its slot. Which
//! server the pool's miners use is out of its sight.
//!
//! Hand-overs are for FreeBank's kind of chain only, whose headers name the bundle (an allow-list, format.rs Kind), in known mode and in
//! ack mode's propose alike: Thunder's own nodes propose its bundles, on Thunder's schedule. Known mode still runs on another kind, as the guard against strangers' bundles.

use crate::checker::{slots_or, Checker};
use crate::enforcer::{dget, odd, timeout_for, CallFailed, Rpc};
use crate::json::{self, int, obj, s, Value};
use crate::format::Kind;
use crate::util::{disp, hex, unhex, H32};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

pub const KNOWN: &str = "WITHDRAWAL_BUNDLE_POLICY_KNOWN";
pub const NONE: &str = "WITHDRAWAL_BUNDLE_POLICY_NONE";
const M3_TAG: [u8; 4] = [0xD4, 0x5A, 0xA9, 0x43];
const M4_TAG: [u8; 4] = [0xD7, 0x7D, 0x17, 0x76];
/// handed-over bundles it remembers: a stored bundle shows in the template only once it is first in line, so the list outlives
/// restarts. Settled ones are dropped; past this, the oldest
pub(crate) const HANDED_MAX: usize = 256;
const GLOBAL: &str = "NONE turns off automatic votes (KNOWN) for every sidechain, not only this one";

/// The mode's record in the checker's folder, `known`. down: why it went down, None while up. bad: bundle IDs the enforcer backed or
/// proposed for its slot that SideSnark didn't judge valid. handed: bundle IDs it handed over, each written before its hand-over.
/// acked: (slot, bundle ID) of its own explicit acks while up, at most one a slot, each written before its ack: a bundle it judges
/// valid that someone else listed first, which KNOWN doesn't back (only what this enforcer stores). IDs are hex in raw order, as the
/// enforcer's calls show them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rec {
    pub down: Option<String>,
    pub bad: Vec<String>,
    pub handed: Vec<String>,
    pub acked: Vec<(i64, String)>,
}

pub fn read_rec(dir: &str) -> Result<Option<Rec>, String> {
    let d = match std::fs::read(format!("{}/known", dir)) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let v = json::parse_bytes(&d)?;
    let bad = || "not a known-mode record".to_string();
    let mut keys = v.keys();
    keys.sort_unstable();
    // a record from before own acks has no "acked"
    if keys != ["bad", "down", "handed"] && keys != ["acked", "bad", "down", "handed"] {
        return Err(bad());
    }
    let ids = |k: &str| -> Result<Vec<String>, String> {
        let mut out = vec![];
        for x in v.get(k).and_then(|a| a.as_arr()).ok_or_else(bad)? {
            match x.as_str() {
                Some(h) if crate::enforcer::is_hash(h) => out.push(h.to_string()),
                _ => return Err(bad()),
            }
        }
        Ok(out)
    };
    let down = match v.get("down") {
        Some(Value::Null) => None,
        Some(Value::Str(w)) => Some(w.clone()),
        _ => return Err(bad()),
    };
    let mut acked = vec![];
    if let Some(a) = v.get("acked") {
        for x in a.as_arr().ok_or_else(bad)? {
            match x.as_arr().map(|p| p.as_slice()) {
                Some([sl, id]) => match (sl.as_int(), id.as_str()) {
                    (Some(sl), Some(h)) if (0..=255).contains(&sl) && crate::enforcer::is_hash(h) && !acked.iter().any(|(x, _)| *x == sl) => acked.push((sl, h.to_string())),
                    _ => return Err(bad()),
                },
                _ => return Err(bad()),
            }
        }
    }
    Ok(Some(Rec { down, bad: ids("bad")?, handed: ids("handed")?, acked }))
}

/// written whole, as the takeover guard's record: a temporary file of this process's own, synced, then renamed over the old one. The
/// checker and its watchdog both write it.
pub fn write_rec(dir: &str, r: &Rec) -> std::io::Result<()> {
    let f = format!("{}/known", dir);
    let ids = |v: &[String]| Value::Arr(v.iter().map(|x| s(x)).collect());
    let acked = Value::Arr(r.acked.iter().map(|(sl, h)| Value::Arr(vec![int(*sl), s(h)])).collect());
    let j = obj(vec![("down", r.down.as_ref().map(|w| s(w)).unwrap_or(Value::Null)), ("bad", ids(&r.bad)), ("handed", ids(&r.handed)), ("acked", acked)]);
    crate::util::durable_write(&f, json::dump(&j).as_bytes())
}

// ---------------------------------------------------------------- the enforcer's template server
/// The enforcer's `getblocktemplate` server (`--serve-rpc-addr`; JSON-RPC 2.0, no auth, one request at a time: enforcer ecash-mainnet-4 app/main.rs:835)
pub struct TemplateServer {
    pub addr: String,
}
/// A template is the whole next block: room for a big one
const MAX_TEMPLATE: usize = 64 << 20;
impl Rpc for TemplateServer {
    fn call(&self, _service: &str, method: &str, req: &Value) -> Result<Value, CallFailed> {
        let t = Duration::from_secs(timeout_for(method));
        let fail = |e: std::io::Error| CallFailed(format!("the template server: {:?} {}", e.kind(), e));
        let addrs = crate::http::resolve(&self.addr).map_err(fail)?;
        let st = crate::http::connect(&addrs, t).map_err(fail)?;
        st.set_read_timeout(Some(t)).map_err(fail)?;
        st.set_write_timeout(Some(t)).map_err(fail)?;
        let body = obj(vec![("jsonrpc", s("2.0")), ("id", int(1)), ("method", s(method)), ("params", Value::Arr(vec![req.clone()]))]);
        let hs = [("Content-Type", "application/json".to_string())];
        let mut r = crate::http::request(st, "POST", &self.addr, "/", &hs, json::dump(&body).as_bytes()).map_err(fail)?;
        let b = r.read_all(MAX_TEMPLATE).map_err(fail)?;
        if r.status != 200 {
            return Err(CallFailed(format!("the template server: {}", String::from_utf8_lossy(&b[..b.len().min(500)]))));
        }
        let v = json::parse_bytes(&b).map_err(|e| CallFailed(format!("the template server: ValueError {}", e)))?;
        match dget(&v, "error")? {
            None | Some(Value::Null) => {}
            Some(e) => return Err(CallFailed(format!("the template server: {}", json::dump(e).chars().take(500).collect::<String>()))),
        }
        v.get("result").cloned().ok_or_else(|| odd("the template server: KeyError 'result'"))
    }
}
/// The enforcer builds templates only with coinbasetxn (enforcer ecash-mainnet-4 lib/block_producer/mod.rs:296); its coinbase is what this checks
pub fn template_request() -> Value {
    obj(vec![("capabilities", Value::Arr(vec![s("coinbasetxn")])), ("rules", Value::Arr(vec![s("segwit")]))])
}

// ---------------------------------------------------------------- reading the template's coinbase
/// a transaction's output scripts, with or without witness data
pub fn output_scripts(tx: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut i = 0usize;
    let take = |i: &mut usize, n: u64| -> Result<&[u8], String> {
        let n = usize::try_from(n).map_err(|_| "too long".to_string())?;
        let end = i.checked_add(n).filter(|e| *e <= tx.len()).ok_or_else(|| "it ends early".to_string())?;
        let r = &tx[*i..end];
        *i = end;
        Ok(r)
    };
    let cs = |i: &mut usize| -> Result<u64, String> {
        let n = take(i, 1)?[0];
        let k = match n {
            0..=252 => return Ok(n as u64),
            253 => 2,
            254 => 4,
            255 => 8,
        };
        Ok(take(i, k)?.iter().rev().fold(0u64, |v, b| v << 8 | *b as u64))
    };
    take(&mut i, 4)?;
    let mut n = cs(&mut i)?;
    let witness = n == 0;
    if witness {
        if take(&mut i, 1)? != [1] {
            return Err("a zero input count that isn't a witness marker".into());
        }
        n = cs(&mut i)?;
    }
    for _ in 0..n {
        take(&mut i, 36)?;
        let l = cs(&mut i)?;
        take(&mut i, l)?;
        take(&mut i, 4)?;
    }
    let m = cs(&mut i)?;
    let mut out = vec![];
    for _ in 0..m {
        take(&mut i, 8)?;
        let l = cs(&mut i)?;
        out.push(take(&mut i, l)?.to_vec());
    }
    if witness {
        for _ in 0..n {
            for _ in 0..cs(&mut i)? {
                let l = cs(&mut i)?;
                take(&mut i, l)?;
            }
        }
    }
    take(&mut i, 4)?;
    if i != tx.len() {
        return Err("bytes after the end".into());
    }
    Ok(out)
}

/// the data of a script that is OP_RETURN and one push, as BIP300 messages are (enforcer ecash-mainnet-4 lib/messages.rs:372)
fn pushed(sc: &[u8]) -> Option<&[u8]> {
    if sc.first() != Some(&0x6a) {
        return None;
    }
    let b = |k: usize| sc.get(k).copied().map(|x| x as usize);
    let (len, at): (usize, usize) = match b(1)? {
        n @ 1..=75 => (n, 2),
        0x4c => (b(2)?, 3),
        0x4d => (b(2)? | b(3)? << 8, 4),
        0x4e => (b(2)? | b(3)? << 8 | b(4)? << 16 | b(5)? << 24, 6),
        _ => return None,
    };
    if sc.len() != at.checked_add(len)? {
        return None;
    }
    Some(&sc[at..])
}

/// What the pool's next block would say for this checker's slot
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    /// the bundle its M4 upvotes
    pub backs: Option<String>,
    /// its M4 downvotes every bundle (ALARM)
    pub alarm: bool,
    /// bundles its M3s propose
    pub proposes: Vec<String>,
}

/// scripts: the coinbase's outputs. active: GetSidechains' slots, in its order, which is the order the enforcer builds an M4 in
/// (enforcer ecash-mainnet-4, lib/block_producer/coinbase.rs). pending: this slot's bundles in eCash's order, at the template's own tip. An error is
/// a template that doesn't read.
pub fn seen(scripts: &[Vec<u8>], slot: i64, active: &[i64], pending: &[String]) -> Result<Seen, String> {
    let mut out = Seen::default();
    let mut m4s = 0;
    let at = active.iter().position(|x| *x == slot);
    for sc in scripts {
        let d = match pushed(sc) {
            Some(d) => d,
            None => continue,
        };
        if d.len() == 37 && d[..4] == M3_TAG {
            if d[4] as i64 == slot {
                out.proposes.push(hex(&d[5..]));
            }
        } else if d.len() >= 5 && d[..4] == M4_TAG {
            m4s += 1;
            let votes = &d[5..];
            let (w, abstain, alarm) = match d[4] {
                1 => (1, 0xff, 0xfe),
                2 => (2, 0xffff, 0xfffe),
                k => return Err(format!("an M4 of a kind the enforcer doesn't make ({})", k)), // repeat-previous, leading-by-50
            };
            if votes.len() != w * active.len() {
                return Err(format!("an M4 with {} bytes of votes for {} active sidechains", votes.len(), active.len()));
            }
            let i = match at {
                Some(i) => i,
                None => continue,
            };
            let v = if w == 1 { votes[i] as usize } else { votes[2 * i] as usize | (votes[2 * i + 1] as usize) << 8 };
            if v == alarm {
                out.alarm = true;
            } else if v != abstain {
                out.backs = Some(pending.get(v).cloned().ok_or_else(|| format!("an M4 upvote for bundle {} of {} pending", v, pending.len()))?);
            }
        }
    }
    if m4s > 1 {
        return Err("more than one M4".into());
    }
    Ok(out)
}

/// The one rule: for its slot, the enforcer may back or propose only the bundle SideSnark judges valid now. -> why not, and the
/// bundle at fault; None if it holds. A missing vote breaks nothing.
pub fn fault(sn: &Seen, want: Option<&str>) -> Option<(String, Option<String>)> {
    if sn.alarm {
        return Some(("the enforcer's next block would downvote every bundle of its slot (alarm)".into(), None));
    }
    if let Some(b) = &sn.backs {
        if Some(b.as_str()) != want {
            return Some((format!("the enforcer's next block would back bundle {}, which this checker doesn't judge valid now", shown(b)), Some(b.clone())));
        }
    }
    for p in &sn.proposes {
        if Some(p.as_str()) != want {
            return Some((format!("the enforcer's next block would propose bundle {}, which this checker doesn't judge valid now", shown(p)), Some(p.clone())));
        }
    }
    None
}

/// a bundle ID as people see them (display order), shortened
fn shown(h: &str) -> String {
    unhex(h).map(|b| disp(&b).chars().take(16).collect()).unwrap_or_else(|_| h.chars().take(16).collect())
}

/// The template, read at a tip nothing moved from, for every slot the program watches: for each slot in turn, (its pending bundles,
/// what the next block says for it), from one template. None if eCash moved while it read (it asks again at the next poll). Err(text)
/// if the template doesn't read.
#[allow(clippy::type_complexity)]
pub fn look_all(enf: &dyn Rpc, templates: &dyn Rpc, slots: &[i64]) -> Result<Option<Result<Vec<(Vec<String>, Seen)>, String>>, CallFailed> {
    let tip = |e: &dyn Rpc| -> Result<String, CallFailed> {
        let r = e.v("GetChainTip", &obj(vec![]))?;
        let h = dget(&r, "blockHeaderInfo")?.ok_or_else(|| odd("KeyError 'blockHeaderInfo'"))?;
        let h = dget(h, "blockHash")?.ok_or_else(|| odd("KeyError 'blockHash'"))?;
        Ok(dget(h, "hex")?.and_then(|x| x.as_str()).ok_or_else(|| odd("KeyError 'hex'"))?.to_string())
    };
    let t1 = tip(enf)?;
    let mut pendings = vec![];
    for slot in slots {
        let r = enf.v("GetWithdrawalBundleProposals", &obj(vec![("sidechainId", int(*slot))]))?;
        let mut pending = vec![];
        if let Some(a) = dget(&r, "proposals")? {
            for x in a.as_arr().ok_or_else(|| odd("TypeError proposals isn't a list"))? {
                let id = dget(x, "m6id")?.ok_or_else(|| odd("KeyError 'm6id'"))?;
                pending.push(dget(id, "hex")?.and_then(|h| h.as_str()).ok_or_else(|| odd("KeyError 'hex'"))?.to_string());
            }
        }
        pendings.push(pending);
    }
    let r = enf.v("GetSidechains", &obj(vec![]))?;
    let mut active = vec![];
    if let Some(a) = dget(&r, "sidechains")? {
        for x in a.as_arr().ok_or_else(|| odd("TypeError sidechains isn't a list"))? {
            active.push(match dget(x, "sidechainNumber")? {
                None => 0, // the enforcer leaves 0 out
                Some(n) => n.as_int().ok_or_else(|| odd("ValueError a slot that isn't a number"))?,
            });
        }
    }
    let tpl = templates.call("Templates", "getblocktemplate", &template_request())?;
    let t2 = tip(enf)?;
    let prev = match dget(&tpl, "previousblockhash")?.and_then(|x| x.as_str()) {
        Some(p) => p.to_string(),
        // no tip to match: it doesn't read, not "eCash moved" asked again forever
        None => return Ok(Some(Err("no previousblockhash".to_string()))),
    };
    if t1 != t2 || prev != t1 {
        return Ok(None);
    }
    let data = dget(&tpl, "coinbasetxn")?.and_then(|c| c.get("data")).and_then(|d| d.as_str());
    let read = match data {
        None => Err("no coinbasetxn".to_string()),
        Some(d) => unhex(d).and_then(|tx| output_scripts(&tx)).and_then(|sc| {
            let mut out = vec![];
            for (slot, pending) in slots.iter().zip(pendings) {
                let sn = seen(&sc, *slot, &active, &pending)?;
                out.push((pending, sn));
            }
            Ok(out)
        }),
    };
    Ok(Some(read))
}

// ---------------------------------------------------------------- the mode's state in a running checker
pub struct Known {
    pub rec: Rec,
    /// the enforcer is at KNOWN, set by this checker, and its last check held
    pub up: bool,
    /// false once it went down for good: someone else changed the enforcer's votes, or it went down past RESTORE_MAX restores. Then
    /// KNOWN comes back only at a restart
    pub may_restore: bool,
    /// went down while up for a reason it recovers from (doubt, a template fault, a template it can't read or check, the watchdog's
    /// NONE): the eCash height then. None while up, when down since the start, or when down for good
    pub down_at: Option<i64>,
    /// while down_at: the eCash height from which no chain has been in doubt. KNOWN may come back RECOVER_BLOCKS blocks after it
    pub clean_since: Option<i64>,
    /// the eCash heights of its completed restores after a down while running, within the last RESTORE_WINDOW blocks
    pub restores: Vec<i64>,
    /// a restore sent KNOWN, and NONE hasn't been confirmed since nor has it gone up: a KNOWN seen now may be its own, applied though
    /// the answer was lost. It is set back to NONE quietly, not taken for someone else's
    pub known_sent: bool,
    /// the last check couldn't be made (eCash moved, or acks it removed may not show yet): again at the next poll
    pub recheck: bool,
    /// what the template showed for each slot at the last check, for status.json
    pub last: std::collections::BTreeMap<i64, Seen>,
    /// down: what keeps KNOWN off this cycle, said each cycle and shown in status.json
    pub until: Option<String>,
    /// the enforcer's template server (settings: template_addr)
    pub templates: Box<dyn Rpc>,
    /// while up: looks in a row that found eCash moved (or a template on another tip); at UNCHECKED_MAX it goes down
    pub unchecked: u32,
    /// by slot: an own ack it removed (the bundle, eCash's tip then, looks since). A cached template may still show its vote: passed
    /// for at most UNCHECKED_MAX looks, and none once eCash has moved on (the template is rebuilt)
    pub stale: std::collections::BTreeMap<i64, (String, Option<String>, u32)>,
    /// by slot: the bundle it judges valid, pending and not backed, and for how many looks in a row
    pub unbacked: std::collections::BTreeMap<i64, (String, u32)>,
}

/// while up, this many looks in a row that can't check the template take known mode down (at_start_all gives up after 20 tries too)
pub const UNCHECKED_MAX: u32 = 20;
/// looks in a row with the bundle it judges valid pending and not backed: then a bundle it handed over gets its ack by ID too (KNOWN
/// should have backed it), and at twice this, an ALARM
pub const UNBACKED_POLLS: u32 = 6;
/// after a down while running that it recovers from, this many eCash blocks with no chain in doubt before it tries to put KNOWN back,
/// the way a start does (no doubt, no bundle of the bad list pending or proposed, the template showing what it set while down)
pub const RECOVER_BLOCKS: i64 = 6;
/// at most this many such restores within RESTORE_WINDOW eCash blocks (about a day): the next down is for good, until a restart
pub const RESTORE_MAX: usize = 3;
pub const RESTORE_WINDOW: i64 = 144;

impl Known {
    /// from the record a stop, a crash or the watchdog left; a start always begins down
    pub fn new(dir: &str, templates: Box<dyn Rpc>) -> (Known, Option<String>) {
        let (rec, said) = match read_rec(dir) {
            Ok(Some(r)) => (r, None),
            Ok(None) => (Rec::default(), None),
            Err(e) => (Rec::default(), Some(format!("known mode: its record can't be read ({}): starting from an empty one. A bundle it handed over before may now count as a stranger's, which only keeps KNOWN off", e))),
        };
        (Known { rec, up: false, may_restore: true, down_at: None, clean_since: None, restores: vec![], known_sent: false, recheck: false, last: Default::default(), until: None, templates, unchecked: 0, stale: Default::default(), unbacked: Default::default() }, said)
    }
}

/// At start, before it sets NONE: if the enforcer is at KNOWN, any bundle its next block would back or propose for this slot that this
/// checker didn't hand over goes into the record's bad list, and KNOWN isn't put back while it is pending: the start goes on, down, at
/// NONE. A template it can't read doesn't hold the start up either (it would leave KNOWN in place meanwhile): it starts down, and puts
/// KNOWN back only once a template reads clean. Then the record says down, written before the caller sets NONE. Err only if the enforcer
/// itself doesn't answer, when NONE can't be set anyway. -> what to say
#[cfg(test)] // the one-chain form; the program uses the one for every watched slot
pub fn at_start(enf: &dyn Rpc, templates: &dyn Rpc, dir: &str, slot: i64) -> Result<Vec<String>, CallFailed> {
    at_start_all(enf, templates, dir, &[slot])
}

/// at_start for every slot of a program of several chains: one record, one template
pub fn at_start_all(enf: &dyn Rpc, templates: &dyn Rpc, dir: &str, slots: &[i64]) -> Result<Vec<String>, CallFailed> {
    let mut said = vec![];
    let mut rec = match read_rec(dir) {
        Ok(r) => r.unwrap_or_default(),
        Err(e) => {
            said.push(format!("ALARM: known mode: its record can't be read ({}): starting from an empty one", e));
            Rec::default()
        }
    };
    let st = enf.p("GetBlockProducerState", &obj(vec![]))?;
    if dget(&st, "withdrawalBundlePolicy")?.and_then(|p| p.as_str()) == Some(KNOWN) {
        let mut tries = 0;
        let looked = loop {
            match look_all(enf, templates, slots) {
                // eCash moved while it read
                Ok(None) if tries < 20 => std::thread::sleep(Duration::from_millis(200)),
                Ok(None) => break Err("eCash kept moving while it read".to_string()),
                Ok(Some(Ok(x))) => break Ok(x),
                Ok(Some(Err(e))) => break Err(format!("it doesn't read: {}", e)),
                Err(e) => break Err(e.0.chars().take(200).collect()),
            }
            tries += 1;
        };
        let sns: Vec<(i64, Seen)> = match looked {
            Ok(v) => slots.iter().cloned().zip(v.into_iter().map(|x| x.1)).collect(),
            Err(e) => {
                said.push(format!("ALARM: known mode: can't check the enforcer's template at start ({}): starting at NONE. KNOWN comes back only once a template reads clean; template_addr must be the enforcer's template server, the one the pool mines from", e));
                vec![]
            }
        };
        for (slot, sn) in &sns {
            for x in sn.backs.iter().chain(sn.proposes.iter()) {
                // its own ack, written before it was made (the answer may have been lost in a crash), is no stranger's
                let own = rec.acked.iter().any(|(sl, h)| sl == slot && h == x) && sn.backs.as_ref() == Some(x);
                if !rec.handed.contains(x) && !rec.bad.contains(x) && !own {
                    rec.bad.push(x.clone());
                    said.push(format!(
                        "ALARM: known mode: the enforcer stores bundle {} for slot {}, which this checker didn't hand over, and its next block would {} it. KNOWN stays off (NONE) while that bundle is pending or proposed: a stored bundle can't be removed",
                        shown(x),
                        slot,
                        if sn.backs.as_ref() == Some(x) { "back" } else { "propose" }
                    ));
                }
            }
        }
    }
    if rec.down.is_none() {
        rec.down = Some("starting: a start begins at NONE, and KNOWN comes back once clean".into());
    }
    // down, ack mode owns the acks (the restore removes every one before KNOWN): none is known mode's any more
    rec.acked.clear();
    if let Err(e) = write_rec(dir, &rec) {
        said.push(format!("ALARM: known mode: its record can't be written ({}): setting NONE anyway", e));
    }
    Ok(said)
}

/// At an end (a stop, a crash) or from the watchdog: the record says down, written before the caller sets NONE. One already down is
/// kept. -> what to say if it can't be written
pub fn down_at(dir: &str, why: &str) -> Option<String> {
    let mut rec = match read_rec(dir) {
        Ok(Some(r)) if r.down.is_some() => return None,
        Ok(r) => r.unwrap_or_default(),
        Err(e) => return Some(format!("known mode: its record can't be read ({}), and is left: setting NONE anyway", e)),
    };
    rec.down = Some(why.to_string());
    write_rec(dir, &rec).err().map(|e| format!("known mode: its record can't be written ({}): setting NONE anyway", e))
}

/// what an end says: the NONE outlasts the checker, on purpose
pub fn note(dir: &str) -> String {
    format!("known mode: the enforcer's bundle policy stays at NONE ({}) until a restarted checker finds it clean and puts KNOWN back{}", GLOBAL, match read_rec(dir) {
        Ok(Some(r)) if !r.bad.is_empty() => format!(". Bundles it didn't hand over, which keep KNOWN off while pending: {}", r.bad.iter().map(|b| shown(b)).collect::<Vec<_>>().join(", ")),
        _ => String::new(),
    })
}

// ---------------------------------------------------------------- one decision for every chain the program watches
// One program watches every chain the miner backs, and the bundle policy is the enforcer's, for every sidechain: so the
// mode makes one decision for all of them. KNOWN only while every chain's check is clean; any chain's trouble takes it down, named in the
// why. A program of one chain is a group of one, and says what it always said. The mode's state is kept by the first chain and lent to
// each in turn, for what that chain does itself (its ack-mode vote, its hand-overs, its record pruning).

/// a chain's bundle to back, and its transaction, from its cycle
pub type Want = (Option<H32>, Option<Vec<u8>>);

fn kn(cs: &[Checker]) -> &Known {
    cs[0].known.as_ref().unwrap()
}
fn kn_mut(cs: &mut [Checker]) -> &mut Known {
    cs[0].known.as_mut().unwrap()
}
/// run f on chain i with the mode's state lent to it
fn lend<R>(cs: &mut [Checker], i: usize, f: impl FnOnce(&mut Checker) -> R) -> R {
    if i == 0 {
        return f(&mut cs[0]);
    }
    cs[i].known = cs[0].known.take();
    let r = f(&mut cs[i]);
    cs[0].known = cs[i].known.take();
    r
}
/// said for the whole program, not one chain
fn gsay(cs: &mut [Checker], kind: &str, text: &str, once: Option<String>) {
    let t = std::mem::take(&mut cs[0].tag);
    cs[0].say(kind, text, once);
    cs[0].tag = t;
}
/// a chain's trouble, named when there are several
fn named(cs: &[Checker], i: usize, text: &str) -> String {
    if cs.len() == 1 {
        text.to_string()
    } else {
        format!("slot {}: {}", cs[i].slot, text)
    }
}
fn slots_of(cs: &[Checker]) -> Vec<i64> {
    cs.iter().map(|c| c.slot).collect()
}
fn until_all(cs: &mut [Checker], why: &str) {
    kn_mut(cs).until = Some(why.to_string());
}
fn set_last(cs: &mut [Checker], got: &[(Vec<String>, Seen)]) {
    let slots = slots_of(cs);
    kn_mut(cs).last = slots.into_iter().zip(got.iter().map(|x| x.1.clone())).collect();
}
/// each chain's ack-mode vote, in turn. One chain's failed call doesn't stop the others' votes (a slot's call can fail alone): every
/// chain votes, then the first failure is returned, and the cycle runs again
pub fn vote_all(cs: &mut [Checker], wants: &[Want], with_tx: bool) -> Result<Vec<bool>, CallFailed> {
    let mut out = vec![];
    let mut first: Option<CallFailed> = None;
    for (i, (w, tx)) in wants.iter().enumerate() {
        let tx = if with_tx { tx.clone() } else { None };
        match lend(cs, i, |c| c.vote(*w, tx.as_deref())) {
            Ok(v) => out.push(v),
            Err(e) => {
                out.push(false);
                // this chain abstains: its own acks come off, and the others vote on. Only if even that fails is its slot unsafe
                // without a clearing: then the cycle fails, with no heartbeat, and the watchdog clears
                let t: String = e.0.chars().take(200).collect();
                match cs[i].abstain() {
                    Ok(()) => cs[i].say("ALARM", &format!("its vote call failed ({}): it abstains this cycle, and tries again at the next", t), Some(format!("abstains {}", t))),
                    Err(_) => {
                        first.get_or_insert(e);
                    }
                }
            }
        }
    }
    match first {
        Some(e) => Err(e),
        None => Ok(out),
    }
}
/// the explicit acks for watched slots: (which chain, its m6id as the enforcer gave it, hex)
fn acks_of(cs: &[Checker], st: &Value) -> Result<Vec<(usize, Value, String)>, CallFailed> {
    let mut out = vec![];
    if let Some(a) = dget(st, "explicitBundleAcks")? {
        for x in a.as_arr().ok_or_else(|| odd("TypeError acks isn't a list"))? {
            let sc = dget(x, "sidechainNumber")?.map(|v| v.as_int().ok_or_else(|| odd("ValueError a slot that isn't a number"))).transpose()?.unwrap_or(0);
            if let Some(i) = cs.iter().position(|c| c.slot == sc) {
                let id = dget(x, "m6id")?.ok_or_else(|| odd("KeyError 'm6id'"))?.clone();
                let h = dget(&id, "hex")?.and_then(|h| h.as_str()).unwrap_or("").to_string();
                out.push((i, id, h));
            }
        }
    }
    Ok(out)
}

/// every bundle the template backs or proposes for any watched slot that this checker doesn't judge valid there: all go on the bad
/// list when it goes down, not only the first found, so KNOWN can't come back while another is pending
fn all_bad(got: &[(Vec<String>, Seen)], ws: &[Option<String>]) -> Vec<String> {
    let mut out = vec![];
    for (i, (_, sn)) in got.iter().enumerate() {
        let w = ws.get(i).cloned().flatten();
        for b in sn.backs.iter().chain(sn.proposes.iter()) {
            if Some(b) != w.as_ref() && !out.contains(b) {
                out.push(b.clone());
            }
        }
    }
    out
}

/// Down: the record first, then NONE (unless someone else already set it), then ack mode for every watched slot. Said loudly.
/// sticky: someone else changed the enforcer's votes, so it stays down until a restart; otherwise, from up, it comes back by itself
/// after RECOVER_BLOCKS clean eCash blocks, at most RESTORE_MAX times in RESTORE_WINDOW
fn known_down_all(cs: &mut [Checker], why: &str, bad: Option<String>, set_none: bool, sticky: bool) -> Result<(), CallFailed> {
    known_down_bad(cs, why, bad.into_iter().collect(), set_none, sticky)
}

fn known_down_bad(cs: &mut [Checker], why: &str, bad: Vec<String>, set_none: bool, sticky: bool) -> Result<(), CallFailed> {
    let h = cs[0].eca.height();
    let k = kn_mut(cs);
    let mut capped = false;
    for b in bad {
        if !k.rec.bad.contains(&b) {
            k.rec.bad.push(b);
        }
    }
    k.rec.down = Some(why.to_string());
    if k.up {
        k.restores.retain(|x| h - *x < RESTORE_WINDOW);
        capped = !sticky && k.restores.len() >= RESTORE_MAX;
        if sticky || capped {
            k.may_restore = false;
            k.down_at = None;
        } else {
            k.down_at = Some(h);
        }
        k.clean_since = None;
    } else if sticky {
        k.may_restore = false;
        k.down_at = None;
    } else if k.down_at.is_some() {
        // a restore's own check found trouble: wait the whole count again before the next try
        k.clean_since = None;
    }
    let back = if !k.may_restore {
        if capped {
            format!("puts KNOWN back only after a restart, once clean: it went down again after {} restores within {} eCash blocks", RESTORE_MAX, RESTORE_WINDOW)
        } else {
            "puts KNOWN back only after a restart, once clean: someone else changed the enforcer's votes".to_string()
        }
    } else if k.down_at.is_some() {
        format!("puts KNOWN back by itself after {} clean eCash blocks, once clean (at most {} times in {} blocks)", RECOVER_BLOCKS, RESTORE_MAX, RESTORE_WINDOW)
    } else {
        "puts KNOWN back once clean".to_string()
    };
    k.up = false;
    // its own acks go to ack mode, which keeps the one it wants and removes the rest, with no ALARM for its own
    let acked = std::mem::take(&mut k.rec.acked);
    k.stale.clear();
    k.unbacked.clear();
    cs[0].known_keep();
    if set_none {
        cs[0].act("SetWithdrawalBundlePolicy", &obj(vec![("policy", s(NONE))]), false)?;
    }
    for c in cs.iter_mut() {
        c.set = Some(acked.iter().filter(|(sl, _)| *sl == c.slot).map(|(_, h)| h.clone()).collect()); // ack mode starts from its own acks
    }
    let whose = if cs.len() == 1 { format!("slot {}'s valid bundles", cs[0].slot) } else { format!("the valid bundles of every chain it watches ({})", slots_or(&slots_of(cs))) };
    let t = format!("known mode: {}. The enforcer's bundle policy is NONE: {}. This checker backs {} by explicit ack meanwhile, and {}", why, GLOBAL, whose, back);
    gsay(cs, "ALARM", &t, None);
    Ok(())
}

/// Known mode's vote for every chain the program watches, in place of each one's vote(). cs[0] keeps the mode's state. -> for each
/// chain, whether the bundle it wants is pending and backed
pub fn known_vote_all(cs: &mut [Checker], wants: &[Want]) -> Result<Vec<bool>, CallFailed> {
    let n = cs.len();
    kn_mut(cs).recheck = false;
    for i in 0..n {
        lend(cs, i, |c| c.known_prune());
    }
    if !kn(cs).up {
        // a KNOWN its restore sent, whose answer was lost, may have been applied: set back to NONE as its own, not someone else's
        if kn(cs).known_sent {
            let st = cs[0].enf.p("GetBlockProducerState", &obj(vec![]))?;
            if dget(&st, "withdrawalBundlePolicy")?.and_then(|p| p.as_str()) == Some(KNOWN) {
                cs[0].act("SetWithdrawalBundlePolicy", &obj(vec![("policy", s(NONE))]), false)?;
                gsay(cs, "info", "known mode: the KNOWN it set, whose answer was lost, is set back to NONE", None);
            }
            kn_mut(cs).known_sent = false;
        }
        // waiting to come back by itself: someone else changing the enforcer's votes meanwhile makes the down last until a restart
        if kn(cs).may_restore && kn(cs).down_at.is_some() {
            let st = cs[0].enf.p("GetBlockProducerState", &obj(vec![]))?;
            if let Some(w) = foreign_while_down(cs, &st, wants)? {
                let k = kn_mut(cs);
                k.may_restore = false;
                k.down_at = None;
                k.clean_since = None;
                gsay(cs, "ALARM", &format!("known mode: {} while it was down: KNOWN comes back only at a restart, once clean", w), None);
            }
        }
        let listed = vote_all(cs, wants, true)?;
        let r = if !kn(cs).may_restore {
            until_all(cs, "it went down for good while running: KNOWN comes back only at a restart, once clean");
            listed
        } else if let Some(t) = wait_left(cs) {
            until_all(cs, &t);
            listed
        } else {
            known_restore_all(cs, wants, &listed)?
        };
        let k = kn(cs);
        if !k.up {
            let t = format!("known mode: down ({}); KNOWN stays off: {}", k.rec.down.as_deref().unwrap_or("?"), k.until.as_deref().unwrap_or("?"));
            gsay(cs, "info", &t, None);
        }
        return Ok(r);
    }
    let st = cs[0].enf.p("GetBlockProducerState", &obj(vec![]))?;
    let pol = dget(&st, "withdrawalBundlePolicy")?.and_then(|p| p.as_str()).unwrap_or("").to_string();
    if pol != KNOWN {
        let none = pol == NONE;
        let why = match (none, read_rec(&cs[0].cfg.gdir)) {
            // the watchdog's, when this checker was silent too long (a slow block, say): its record says so
            (true, Ok(Some(Rec { down: Some(w), .. }))) => format!("NONE was set while this checker was up ({})", w),
            (true, _) => "someone else set the bundle policy to NONE: left as it is".to_string(),
            (false, _) => format!("someone set the bundle policy to {}", pol),
        };
        // the watchdog's NONE is recovered from; a policy someone else set is theirs
        let sticky = !why.starts_with("NONE was set while this checker was up");
        known_down_all(cs, &why, None, !none, sticky)?;
        return vote_all(cs, wants, true);
    }
    // doubt first: nothing below may fail the cycle with KNOWN on while a chain is in doubt
    if let Some(i) = cs.iter().position(|c| c.in_doubt.is_some()) {
        let why = named(cs, i, &format!("in doubt: {}", cs[i].in_doubt.clone().unwrap_or_default()));
        known_down_all(cs, &why, None, true, false)?;
        return vote_all(cs, wants, true);
    }
    let ws: Vec<Option<String>> = wants.iter().map(|w| w.0.map(|x| hex(&x))).collect();
    // an explicit ack wins over KNOWN. Its own (in the record, written before it was made) are kept while still wanted; any other for
    // a watched slot is someone else's: removed, and known mode goes down (it can't tell what else they changed)
    let acks = acks_of(cs, &st)?;
    let mut foreign = None;
    for (i, id, h) in &acks {
        let sl = cs[*i].slot;
        if kn(cs).rec.acked.iter().any(|(x, a)| *x == sl && a == h) {
            continue;
        }
        cs[*i].say("ALARM", &format!("someone added a vote for {}: removed", shown(h)), None);
        cs[*i].act("SetWithdrawalBundleAck", &obj(vec![("sidechainNumber", int(sl)), ("m6id", id.clone()), ("ack", Value::Bool(false))]), false)?;
        foreign.get_or_insert(*i);
    }
    if let Some(i) = foreign {
        let why = named(cs, i, "someone else added an explicit ack for a watched slot");
        known_down_all(cs, &why, None, true, true)?;
        return vote_all(cs, wants, true);
    }
    // its own acks no longer wanted come off before the look; one already gone counts as removed. A removal that fails fails the cycle
    // (the record keeps the ack, so the next cycle tries again), and no new ack is made meanwhile
    let tip = cs[0].eca.chain.last().cloned();
    for (sl, h) in kn(cs).rec.acked.clone() {
        let i = match cs.iter().position(|c| c.slot == sl) {
            Some(i) => i,
            None => continue,
        };
        let there = acks.iter().find(|(j, _, x)| *j == i && *x == h);
        if ws[i].as_deref() == Some(h.as_str()) && there.is_some() {
            continue;
        }
        if let Some((_, id, _)) = there {
            cs[i].act("SetWithdrawalBundleAck", &obj(vec![("sidechainNumber", int(sl)), ("m6id", id.clone()), ("ack", Value::Bool(false))]), false)?;
            kn_mut(cs).stale.insert(sl, (h.clone(), tip.clone(), 0));
            cs[i].say("info", &format!("took its ack off bundle {}: it no longer backs it", shown(&h)), None);
        }
        kn_mut(cs).rec.acked.retain(|(x, a)| !(*x == sl && *a == h));
        cs[0].known_keep();
    }
    let slots = slots_of(cs);
    let got = match look_all(cs[0].enf.as_ref(), kn(cs).templates.as_ref(), &slots) {
        // eCash moved while it read: again at the next poll, but not forever. A template that never matches the tip (a stalled
        // validator, say) is no check at all
        Ok(None) => {
            let k = kn_mut(cs);
            k.recheck = true;
            k.unchecked += 1;
            if k.unchecked < UNCHECKED_MAX {
                return Ok(vec![false; n]);
            }
            let why = format!("the enforcer's template didn't match its tip at {} looks in a row", UNCHECKED_MAX);
            known_down_all(cs, &why, None, true, false)?;
            return vote_all(cs, wants, true);
        }
        Ok(Some(Err(e))) => {
            known_down_all(cs, &format!("the enforcer's template doesn't read ({})", e), None, true, false)?;
            return vote_all(cs, wants, true);
        }
        // a template server that doesn't answer is no check either: down, as OPERATIONS section 4 says, not a failed cycle that leaves
        // KNOWN on
        Err(e) => {
            let t: String = e.0.chars().take(200).collect();
            known_down_all(cs, &format!("can't look at the enforcer's template ({})", t), None, true, false)?;
            return vote_all(cs, wants, true);
        }
        Ok(Some(Ok(x))) => {
            kn_mut(cs).unchecked = 0;
            x
        }
    };
    for i in 0..n {
        cs[i].note_unnamed(&got[i].0);
    }
    // the one rule, for every slot. A template that still backs an own ack just removed is passed, for a cached template's sake:
    // each such look counts toward UNCHECKED_MAX, and once eCash's tip has moved (a rebuilt template) it is a fault
    for i in 0..n {
        let sl = cs[i].slot;
        let mut sn = got[i].1.clone();
        let was = kn(cs).stale.get(&sl).cloned();
        match was {
            Some((h, t, k)) if sn.backs.as_ref() == Some(&h) && t == tip && k < UNCHECKED_MAX => {
                kn_mut(cs).stale.insert(sl, (h, t, k + 1));
                kn_mut(cs).recheck = true;
                sn.backs = None;
            }
            Some(_) => {
                kn_mut(cs).stale.remove(&sl);
            }
            None => {}
        }
        if let Some((why, _)) = fault(&sn, ws[i].as_deref()) {
            set_last(cs, &got);
            let why = named(cs, i, &why);
            known_down_bad(cs, &why, all_bad(&got, &ws), true, false)?;
            return vote_all(cs, wants, true);
        }
    }
    let (mut out, mut listed) = (vec![], vec![]);
    for i in 0..n {
        let (pending, sn) = &got[i];
        let l = ws[i].as_ref().map(|w| pending.contains(w)).unwrap_or(false);
        let sl = cs[i].slot;
        let backed = l && sn.backs == ws[i];
        out.push(backed);
        listed.push(l);
        // its own ack for a bundle no longer pending (paid, failed, gone) steers nothing: removed, and tried again next cycle if that fails
        if let Some((_, h)) = kn(cs).rec.acked.iter().find(|(x, _)| *x == sl).cloned() {
            if !pending.contains(&h) {
                let r = cs[i].act("SetWithdrawalBundleAck", &obj(vec![("sidechainNumber", int(sl)), ("m6id", json::hexv(&h)), ("ack", Value::Bool(false))]), false);
                if r.is_ok() {
                    kn_mut(cs).rec.acked.retain(|(x, _)| *x != sl);
                    cs[0].known_keep();
                    cs[i].say("info", &format!("took its ack off bundle {}: eCash no longer lists it", shown(&h)), None);
                }
            }
        }
        let w = match (&ws[i], l) {
            (Some(w), true) if !backed => w.clone(),
            _ => {
                kn_mut(cs).unbacked.remove(&sl);
                continue;
            }
        };
        cs[i].say("info", &format!("the enforcer doesn't back bundle {} yet", shown(&w)), Some(format!("not backed {}", w)));
        let polls = match kn(cs).unbacked.get(&sl) {
            Some((x, k)) if *x == w => k + 1,
            _ => 1,
        };
        kn_mut(cs).unbacked.insert(sl, (w.clone(), polls));
        if polls >= 2 * UNBACKED_POLLS {
            cs[i].say(
                "ALARM",
                &format!("the enforcer's next block still doesn't back bundle {}, which this checker judges valid, after {} looks: its acks or hand-overs aren't kept", shown(&w), polls),
                Some(format!("never backed {}", w)),
            );
        }
        // the ack by ID: for a bundle someone else listed first, which this enforcer doesn't store (KNOWN backs nothing for it), and for
        // one it handed over that KNOWN hasn't backed in UNBACKED_POLLS looks. Only with no own ack recorded for the slot (a removal
        // must have worked first), and the record written before the ack
        let handed = kn(cs).rec.handed.contains(&w);
        if kn(cs).rec.acked.iter().any(|(x, _)| *x == sl) || (handed && polls < UNBACKED_POLLS) {
            continue;
        }
        kn_mut(cs).rec.acked.push((sl, w.clone()));
        if !cs[0].known_keep() {
            kn_mut(cs).rec.acked.retain(|(x, _)| *x != sl);
            cs[i].say("ALARM", &format!("didn't ack bundle {}: its record can't be written", shown(&w)), None);
            continue;
        }
        // adds: an ack whose answer is lost may still be applied, so it counts as unsure at a stop (main.rs clear_late). One that fails
        // stays in the record until the next cycle finds it isn't there
        match cs[i].act("SetWithdrawalBundleAck", &obj(vec![("sidechainNumber", int(sl)), ("m6id", json::hexv(&w)), ("ack", Value::Bool(true))]), true) {
            Ok(_) => cs[i].say("info", &format!("acked bundle {} by ID: the enforcer doesn't store it, so KNOWN doesn't back it", shown(&w)), None),
            Err(e) => {
                let t: String = e.0.chars().take(200).collect();
                cs[i].say("ALARM", &format!("acking bundle {} failed: {}. It tries again at the next look", shown(&w), t), None);
            }
        }
    }
    set_last(cs, &got);
    for (i, (w, tx)) in wants.iter().enumerate() {
        let l = listed[i];
        lend(cs, i, |c| c.known_hand(*w, tx.as_deref(), l));
    }
    Ok(out)
}

/// While down after a down it recovers from: what it still waits for, or None once RECOVER_BLOCKS eCash blocks have passed with no
/// chain in doubt (and at once when down since the start, as before). A chain in doubt starts the count again
fn wait_left(cs: &mut [Checker]) -> Option<String> {
    let h = cs[0].eca.height();
    let doubt = cs.iter().any(|c| c.in_doubt.is_some());
    let k = kn_mut(cs);
    let at = k.down_at?;
    if doubt {
        k.clean_since = None;
        return Some(format!("it went down at eCash {}, and puts KNOWN back after {} eCash blocks with no chain in doubt: a chain is in doubt, so the count starts again", at, RECOVER_BLOCKS));
    }
    let from = *k.clean_since.get_or_insert(h);
    if h - from < RECOVER_BLOCKS {
        return Some(format!("it went down at eCash {}, and tries to put KNOWN back after {} clean eCash blocks, at eCash {}", at, RECOVER_BLOCKS, from + RECOVER_BLOCKS));
    }
    None
}

/// While waiting to come back by itself: a bundle policy other than NONE, or an explicit ack for a watched slot that isn't its own, is
/// someone else changing the enforcer's votes. An ack for the bundle it wants for that slot isn't: the same vote from anyone changes
/// nothing, and its own may be there though the answer was lost. -> what they did
fn foreign_while_down(cs: &[Checker], st: &Value, wants: &[Want]) -> Result<Option<String>, CallFailed> {
    let pol = dget(st, "withdrawalBundlePolicy")?.and_then(|p| p.as_str()).unwrap_or("").to_string();
    if pol != NONE {
        return Ok(Some(format!("someone set the bundle policy to {}", pol)));
    }
    for (i, _, h) in acks_of(cs, st)? {
        if wants.get(i).and_then(|w| w.0).map(|x| hex(&x)).as_ref() == Some(&h) {
            continue;
        }
        if !cs[i].set.as_ref().map(|s| s.contains(&h)).unwrap_or(false) {
            return Ok(Some(named(cs, i, "someone else added an explicit ack for a watched slot")));
        }
    }
    Ok(None)
}

/// Down, at the start of a run: put KNOWN back at the first cycle that finds every chain clean. Clean: no doubt in judging; no bundle of
/// the bad list pending or proposed; the template shows what this checker set while down. Then it removes its own acks, sets KNOWN and
/// checks a template at once; a check that fails goes down again. -> as vote_all()
fn known_restore_all(cs: &mut [Checker], wants: &[Want], listed: &[bool]) -> Result<Vec<bool>, CallFailed> {
    let n = cs.len();
    if let Some(i) = cs.iter().position(|c| c.in_doubt.is_some()) {
        let t = named(cs, i, &format!("in doubt: {}", cs[i].in_doubt.clone().unwrap_or_default()));
        until_all(cs, &t);
        return Ok(listed.to_vec());
    }
    let slots = slots_of(cs);
    // ack mode doesn't need the template: a call that fails costs only the restore, not the cycle (and its heartbeat)
    let looked = match look_all(cs[0].enf.as_ref(), kn(cs).templates.as_ref(), &slots) {
        Ok(x) => x,
        Err(e) => {
            let t: String = e.0.chars().take(200).collect();
            gsay(cs, "ALARM", &format!("known mode: can't look at the enforcer's template ({}): KNOWN stays off", t), Some(format!("can't look {}", t)));
            until_all(cs, &format!("can't look at the enforcer's template ({})", t));
            return Ok(listed.to_vec());
        }
    };
    let got = match looked {
        None => {
            kn_mut(cs).recheck = true;
            until_all(cs, "eCash moved while it read the template: it looks again at once");
            return Ok(listed.to_vec());
        }
        Some(Err(e)) => {
            gsay(cs, "ALARM", &format!("known mode: the enforcer's template doesn't read ({}): KNOWN stays off", e), Some(format!("unreadable {}", e)));
            until_all(cs, &format!("the enforcer's template doesn't read ({})", e));
            return Ok(listed.to_vec());
        }
        Some(Ok(x)) => x,
    };
    // the bad list, and any bundle it handed over that it no longer judges valid (the sidechain switched branch, say): the enforcer
    // holds that one too, and KNOWN would back it once it is pending. KNOWN stays off while any of them is pending or proposed
    let ws0: Vec<Option<String>> = wants.iter().map(|w| w.0.map(|x| hex(&x))).collect();
    let mut held: Vec<String> = kn(cs).rec.bad.iter().filter(|b| got.iter().any(|(pending, sn)| pending.contains(b) || sn.proposes.contains(b))).cloned().collect();
    for h in &kn(cs).rec.handed {
        let there = got.iter().enumerate().any(|(i, (pending, sn))| (pending.contains(h) || sn.proposes.contains(h)) && ws0[i].as_ref() != Some(h));
        if there && !held.contains(h) {
            held.push(h.clone());
        }
    }
    if !held.is_empty() {
        let list = held.iter().map(|b| shown(b)).collect::<Vec<_>>().join(", ");
        let t = format!("known mode: KNOWN stays off while bundles it didn't judge valid are pending or proposed: {}", list);
        gsay(cs, "info", &t, Some(t.clone()));
        until_all(cs, &format!("bundles it didn't judge valid are pending or proposed: {}", list));
        return Ok(listed.to_vec());
    }
    // the template must show what this checker set while down: NONE, and its own ack if the bundle it judges valid is pending. If
    // not, the template server isn't this enforcer's (or a template cache still shows an older choice), and KNOWN would steer
    // nothing the pool mines
    for i in 0..n {
        let sn = &got[i].1;
        let own = if listed[i] { wants[i].0.map(|x| hex(&x)) } else { None };
        if sn.backs != own || sn.alarm {
            let shows = if sn.alarm { "a vote against every bundle".to_string() } else { sn.backs.as_ref().map(|b| format!("a vote for {}", shown(b))).unwrap_or_else(|| "no vote".into()) };
            let set = own.as_ref().map(|b| format!("its ack for {}", shown(b))).unwrap_or_else(|| "no vote".into());
            let t = format!("the enforcer's template shows {} for slot {} where this checker set {}: template_addr must be this enforcer's template server (its --serve-rpc-addr), the one the pool mines from; a template cache delays it too", shows, cs[i].slot, set);
            gsay(cs, "ALARM", &format!("known mode: {}. KNOWN stays off", t), Some(format!("not its template {}", t)));
            until_all(cs, &t);
            return Ok(listed.to_vec());
        }
    }
    // its own acks first: an explicit ack wins over KNOWN, and would hide what KNOWN backs
    let st = cs[0].enf.p("GetBlockProducerState", &obj(vec![]))?;
    for (i, id, _) in acks_of(cs, &st)? {
        let sl = cs[i].slot;
        cs[i].act("SetWithdrawalBundleAck", &obj(vec![("sidechainNumber", int(sl)), ("m6id", id), ("ack", Value::Bool(false))]), false)?;
    }
    for c in cs.iter_mut() {
        c.set = Some(Default::default());
    }
    {
        let k = kn_mut(cs);
        k.rec.acked.clear();
        k.stale.clear();
        k.unbacked.clear();
    }
    // adds: a KNOWN whose answer is lost may still be applied after a stop's clearing, so it counts as unsure (main.rs clear_late)
    kn_mut(cs).known_sent = true;
    cs[0].act("SetWithdrawalBundlePolicy", &obj(vec![("policy", s(KNOWN))]), true)?;
    let ws: Vec<Option<String>> = wants.iter().map(|w| w.0.map(|x| hex(&x))).collect();
    let checked = match look_all(cs[0].enf.as_ref(), kn(cs).templates.as_ref(), &slots) {
        Ok(Some(Ok(x))) => Ok(x),
        Ok(Some(Err(e))) => Err(format!("the enforcer's template doesn't read ({})", e)),
        Ok(None) => Err(String::new()),
        Err(e) => Err(format!("the enforcer didn't answer ({})", e.0.chars().take(100).collect::<String>())),
    };
    match checked {
        Ok(got) => {
            for i in 0..n {
                if let Some((why, _)) = fault(&got[i].1, ws[i].as_deref()) {
                    set_last(cs, &got);
                    let why = named(cs, i, &why);
                    known_down_bad(cs, &why, all_bad(&got, &ws), true, false)?;
                    kn_mut(cs).known_sent = false;
                    until_all(cs, &format!("the check after setting KNOWN found trouble: {}", why));
                    return vote_all(cs, wants, false);
                }
            }
            let out: Vec<bool> = (0..n).map(|i| ws[i].as_ref().map(|w| got[i].0.contains(w)).unwrap_or(false) && got[i].1.backs == ws[i]).collect();
            set_last(cs, &got);
            // the record says up before it counts as up: a disk that still says down would make a later NONE from someone else
            // read as the watchdog's. If it can't be written (its ALARM says why), back to NONE, and again after the whole count
            let prev = kn_mut(cs).rec.down.take();
            if !cs[0].known_keep() {
                kn_mut(cs).rec.down = prev;
                cs[0].act("SetWithdrawalBundlePolicy", &obj(vec![("policy", s(NONE))]), false)?;
                let k = kn_mut(cs);
                k.known_sent = false;
                k.clean_since = None;
                until_all(cs, "its record can't be written: KNOWN stays off");
                return vote_all(cs, wants, false);
            }
            let h = cs[0].eca.height();
            let k = kn_mut(cs);
            // a completed restore after a down while running counts toward the cap; the start's own doesn't
            if k.down_at.take().is_some() {
                k.restores.push(h);
            }
            k.clean_since = None;
            k.known_sent = false;
            k.up = true;
            k.until = None;
            // the check right after setting KNOWN may have read a cached template from before it: look again at the next poll
            k.recheck = true;
            k.unchecked = 0;
            let t = if n == 1 {
                format!("known mode: the enforcer's bundle policy is KNOWN again, and its next block backs or proposes nothing for slot {} but the bundle this checker judges valid", cs[0].slot)
            } else {
                format!("known mode: the enforcer's bundle policy is KNOWN again, and its next block backs or proposes nothing for {} but the bundle this checker judges valid for that slot", slots_or(&slots))
            };
            gsay(cs, "info", &t, None);
            Ok(out)
        }
        Err(e) => {
            // unchecked: back to NONE at once, and try again later (eCash moved while it read, or a call failed)
            cs[0].act("SetWithdrawalBundlePolicy", &obj(vec![("policy", s(NONE))]), false)?;
            {
                let k = kn_mut(cs);
                k.known_sent = false;
                k.recheck = true;
                // a call that failed, in a restore after a down while running: the whole count again, not a KNOWN at every poll
                if !e.is_empty() && k.down_at.is_some() {
                    k.clean_since = None;
                }
            }
            until_all(cs, &if e.is_empty() { "eCash moved while it checked the template after setting KNOWN: again at once".to_string() } else { format!("it couldn't check the template after setting KNOWN ({})", e) });
            if !e.is_empty() {
                gsay(cs, "ALARM", &format!("known mode: KNOWN set back to NONE: it couldn't check the template ({})", e), None);
            }
            vote_all(cs, wants, false)
        }
    }
}

/// what status.json shows of the mode for the whole program: as one chain's, with what the template showed for each slot
pub fn known_status_all(cs: &[Checker]) -> Value {
    let k = match &cs[0].known {
        None => return Value::Null,
        Some(k) => k,
    };
    let seen = |x: Option<&Seen>| {
        obj(vec![
            ("backs", x.and_then(|x| x.backs.as_ref()).map(|b| s(&shown(b))).unwrap_or(Value::Null)),
            ("proposes", Value::Arr(x.map(|x| x.proposes.iter().map(|p| s(&shown(p))).collect()).unwrap_or_default())),
        ])
    };
    obj(vec![
        ("state", s(if k.up { "up" } else { "down" })),
        ("why", k.rec.down.as_ref().map(|w| s(w)).unwrap_or(Value::Null)),
        ("until", if k.up { Value::Null } else { k.until.as_ref().map(|w| s(w)).unwrap_or(Value::Null) }),
        ("slots", Value::Obj(cs.iter().map(|c| (c.slot.to_string(), seen(k.last.get(&c.slot)))).collect())),
        ("bad", Value::Arr(k.rec.bad.iter().map(|b| s(&shown(b))).collect())),
    ])
}

impl Checker {
    /// keep the record on disk; a write that fails is said, and costs nothing else: down still sets NONE (the guard's order)
    pub(crate) fn known_keep(&mut self) -> bool {
        let r = self.known.as_ref().unwrap().rec.clone();
        // under the vote lock, as the stop thread writes its "down": once a stop has begun, its record is the last word
        let w = {
            let _g = crate::checker::VOTE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if crate::checker::STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            write_rec(&self.cfg.gdir, &r)
        };
        match w {
            Ok(()) => true,
            Err(e) => {
                self.say("ALARM", &format!("known mode: its record can't be written ({})", e), None);
                false
            }
        }
    }

    /// Before a hand-over: the bundle goes into the record first, so a hand-over whose answer is lost is never taken for a stranger's.
    /// -> false for a chain it may not hand bundles over for (refuses_hand_over), in either mode, or if the record can't be written: then
    /// it doesn't hand over. Otherwise always true outside known mode.
    pub fn may_hand(&mut self, id: &H32) -> bool {
        if self.refuses_hand_over() {
            return false;
        }
        let h = hex(id);
        match self.known.as_mut() {
            None => true,
            Some(k) if k.rec.handed.contains(&h) => true,
            Some(k) => {
                let before = k.rec.handed.clone();
                k.rec.handed.push(h);
                let n = k.rec.handed.len();
                if n > HANDED_MAX {
                    k.rec.handed.drain(..n - HANDED_MAX);
                }
                if self.known_keep() {
                    return true;
                }
                // not written: not handed either, and the next try writes it again (it must not pass on the list in memory alone)
                self.known.as_mut().unwrap().rec.handed = before;
                false
            }
        }
    }

    /// Known mode's vote for a program of one chain, in place of vote(). -> whether the bundle it wants is pending and backed
    pub fn known_vote(&mut self, want: Option<H32>, tx: Option<&[u8]>) -> Result<bool, CallFailed> {
        Ok(known_vote_all(std::slice::from_mut(self), &[(want, tx.map(|t| t.to_vec()))])?[0])
    }

    /// Hand the bundle it judges valid to the enforcer, as ack mode's propose does: once eCash has listed it, never again. A
    /// hand-over that fails ends nothing: nothing stored means nothing backed. It tries again after propose_every blocks.
    fn known_hand(&mut self, want: Option<H32>, tx: Option<&[u8]>, listed: bool) {
        let (wb, tx) = match (want, tx) {
            (Some(w), Some(t)) if !listed => (w, t),
            _ => return,
        };
        if !self.eca.history(&wb).is_empty() || (self.eca.chain.len() as i64 - self.sent_at) < self.cfg.propose_every || self.refuses_hand_over() {
            return;
        }
        self.sent_at = self.eca.chain.len() as i64;
        if !self.may_hand(&wb) {
            self.say("ALARM", &format!("didn't hand over bundle {}: its record can't be written", &disp(&wb)[..16]), None);
            return;
        }
        let req = obj(vec![("sidechainId", int(self.slot)), ("transaction", s(&crate::checker::base64(tx)))]);
        match self.act("ProposeWithdrawalBundle", &req, true) {
            Ok(_) => self.say("info", &format!("handed bundle {} to the enforcer", &disp(&wb)[..16]), None),
            Err(e) => {
                let t: String = e.0.chars().take(200).collect();
                self.say("ALARM", &format!("handing bundle {} to the enforcer failed: {}. It tries again in {} blocks", &disp(&wb)[..16], t, self.cfg.propose_every), None);
            }
        }
    }

    /// bundles eCash has settled leave both lists: the enforcer keeps a paid one as a tombstone it never backs, and a failed one comes
    /// back only if someone stores it again, which shows
    pub(crate) fn known_prune(&mut self) {
        let r = self.known.as_ref().unwrap().rec.clone();
        // each remembered bundle's last event, from one pass over eCash (not one pass a bundle: up to 256 of them, each cycle)
        let want: HashSet<&String> = r.handed.iter().chain(r.bad.iter()).collect();
        let mut last: HashMap<&String, &str> = HashMap::new();
        if !want.is_empty() {
            for m in &self.eca.chain {
                if let Some(i) = self.eca.info.get(m) {
                    for (x, e) in &i.events {
                        if let Some(k) = want.get(x) {
                            last.insert(k, e.as_str());
                        }
                    }
                }
            }
        }
        let done = |h: &String| matches!(last.get(h), Some(&"succeeded") | Some(&"failed"));
        let handed: Vec<String> = r.handed.iter().filter(|h| !done(h)).cloned().collect();
        let bad: Vec<String> = r.bad.iter().filter(|h| !done(h)).cloned().collect();
        if handed != r.handed || bad != r.bad {
            let k = self.known.as_mut().unwrap();
            k.rec.handed = handed;
            k.rec.bad = bad;
            self.known_keep();
        }
    }


    /// Hand-overs (known mode's, and ack mode's propose) only for FreeBank's kind of chain with a header that names its bundle: an
    /// allow-list (format.rs Kind). Thunder's own nodes propose its bundles, on Thunder's schedule, so
    /// none is handed over. -> true if it may not hand over; said
    /// once
    pub fn refuses_hand_over(&mut self) -> bool {
        if self.f.kind == Kind::FreeBank && self.f.header_names_bundle {
            return false;
        }
        let why = if self.f.kind != Kind::FreeBank {
            format!("its data file's kind is {:?}, and only FreeBank's kind is allowed", self.f.kind)
        } else {
            "its headers don't name its bundle (its data file has no \"bundle\" field)".to_string()
        };
        let t = format!(
            "slot {}: {}, so this checker hands the enforcer no bundle for it: the chain's own nodes propose its bundles{}",
            self.slot,
            why,
            if self.cfg.known { ". Known mode still guards against bundles it didn't hand over; KNOWN backs only what this enforcer stores, so while up this pool backs none of the slot's bundles" } else { "" }
        );
        self.say("info", &t, Some("no hand-over".into()));
        true
    }

    pub fn known_recheck(&self) -> bool {
        self.known.as_ref().map(|k| k.recheck).unwrap_or(false)
    }

    /// for status.json
    pub fn known_status(&self) -> Value {
        match &self.known {
            None => Value::Null,
            Some(k) => obj(vec![
                ("state", s(if k.up { "up" } else { "down" })),
                ("why", k.rec.down.as_ref().map(|w| s(w)).unwrap_or(Value::Null)),
                ("until", if k.up { Value::Null } else { k.until.as_ref().map(|w| s(w)).unwrap_or(Value::Null) }),
                ("backs", k.last.get(&self.slot).and_then(|x| x.backs.as_ref()).map(|b| s(&shown(b))).unwrap_or(Value::Null)),
                ("proposes", Value::Arr(k.last.get(&self.slot).map(|x| x.proposes.iter().map(|p| s(&shown(p))).collect()).unwrap_or_default())),
                ("bad", Value::Arr(k.rec.bad.iter().map(|b| s(&shown(b))).collect())),
            ]),
        }
    }
}
