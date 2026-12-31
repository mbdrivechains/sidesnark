//! The miner's own enforcer, over Connect's JSON form, and the eCash chain as it sees it, with this slot's commitments and
//! bundle events.

use crate::http;
use crate::json::{self, hexv, int, obj, Value};
use std::collections::HashMap;
use std::time::Duration;

/// The enforcer didn't answer, or its answer doesn't read. Never a reason to doubt the checker's own record.
#[derive(Debug, Clone)]
pub struct CallFailed(pub String);
/// The operator must look at this.
#[derive(Debug, Clone)]
pub struct Stop(pub String);

impl std::fmt::Display for CallFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub fn odd(what: &str) -> CallFailed {
    CallFailed(format!("the enforcer's answer doesn't read ({})", what))
}

/// Anything that answers the enforcer's calls: the real one, or a stand-in in tests.
pub trait Rpc {
    fn call(&self, service: &str, method: &str, req: &Value) -> Result<Value, CallFailed>;
    fn v(&self, m: &str, req: &Value) -> Result<Value, CallFailed> {
        self.call("ValidatorService", m, req)
    }
    fn p(&self, m: &str, req: &Value) -> Result<Value, CallFailed> {
        self.call("BlockProducerService", m, req)
    }
    /// at most secs, for a call made while the rules program waits: a stand-in in tests has no clock
    fn call_within(&self, service: &str, method: &str, req: &Value, _secs: f64) -> Result<Value, CallFailed> {
        self.call(service, method, req)
    }
}

pub struct Enforcer {
    pub addr: String,
}

/// FreeBank's nodes wait 60 s for a long window of peg events: wait longer.
pub fn timeout_for(method: &str) -> u64 {
    if method == "GetTwoWayPegData" {
        90
    } else {
        30
    }
}
/// The enforcer is the miner's own, but no answer may take all the memory.
const MAX_ANSWER: usize = 512 << 20;

impl Rpc for Enforcer {
    fn call(&self, service: &str, method: &str, req: &Value) -> Result<Value, CallFailed> {
        self.call_within(service, method, req, f64::INFINITY)
    }
    fn call_within(&self, service: &str, method: &str, req: &Value, secs: f64) -> Result<Value, CallFailed> {
        let t = Duration::from_secs_f64((timeout_for(method) as f64).min(secs).max(0.001));
        let fail = |e: std::io::Error| CallFailed(format!("{:?} {}", e.kind(), e));
        let addrs = http::resolve(&self.addr).map_err(fail)?;
        let s = http::connect(&addrs, t).map_err(fail)?;
        s.set_read_timeout(Some(t)).map_err(fail)?;
        s.set_write_timeout(Some(t)).map_err(fail)?;
        let path = format!("/cusf.mainchain.v1.{}/{}", service, method);
        let hs = [("Content-Type", "application/json".to_string()), ("Connect-Protocol-Version", "1".to_string())];
        let mut r = http::request(s, "POST", &self.addr, &path, &hs, json::dump(req).as_bytes()).map_err(fail)?;
        let body = r.read_all(MAX_ANSWER).map_err(fail)?;
        if r.status == 200 {
            return json::parse_bytes(&body).map_err(|e| CallFailed(format!("ValueError {}", e)));
        }
        Err(CallFailed(String::from_utf8_lossy(&body[..body.len().min(500)]).into_owned()))
    }
}

// ---------------------------------------------------------------- eCash as the enforcer sees it
#[derive(Clone, Debug)]
pub struct Info {
    pub time: i64,
    pub commit: Option<Vec<u8>>,
    pub events: Vec<(String, String)>, // (bundle ID in raw order, hex; what happened to it)
}

pub struct Ecash {
    pub slot: i64,
    pub chain: Vec<String>,
    pub pos: HashMap<String, usize>,
    pub info: HashMap<String, Info>,
    pub back: Option<String>,
    /// the highest eCash block seen, kept in the record: (height, its hash)
    pub top: (i64, Option<String>),
}

pub const NULL_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value, CallFailed> {
    v.get(k).ok_or_else(|| odd(&format!("KeyError '{}'", k)))
}
/// A key of an object: an error when it isn't an object at all, None when the key is missing.
pub fn dget<'a>(v: &'a Value, k: &str) -> Result<Option<&'a Value>, CallFailed> {
    if !v.is_obj() {
        return Err(odd(&format!("AttributeError .get('{}') on something that isn't an object", k)));
    }
    Ok(v.get(k))
}
fn hex_of(v: &Value) -> Result<String, CallFailed> {
    field(v, "hex")?.as_str().map(|s| s.to_string()).ok_or_else(|| odd("TypeError hex isn't text"))
}
/// a block hash or bundle ID: 64 lowercase hex digits, or the answer doesn't read
pub fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn hash_text(s: &str) -> Result<String, CallFailed> {
    if is_hash(s) {
        Ok(s.to_string())
    } else {
        Err(odd("ValueError a hash that isn't 64 hex digits"))
    }
}
fn hash_of(v: &Value) -> Result<String, CallFailed> {
    hash_text(&hex_of(v)?)
}

impl Ecash {
    pub fn new(slot: i64) -> Self {
        Ecash { slot, chain: vec![], pos: HashMap::new(), info: HashMap::new(), back: None, top: (-1, None) }
    }
    pub fn height(&self) -> i64 {
        self.chain.len() as i64 - 1
    }

    pub fn tip_hash(&self, enf: &dyn Rpc) -> Result<String, CallFailed> {
        let r = enf.v("GetChainTip", &obj(vec![]))?;
        hash_of(field(field(&r, "blockHeaderInfo")?, "blockHash")?)
    }

    /// -> how many blocks eCash undid. An answer that doesn't read is the enforcer not answering.
    pub fn sync(&mut self, enf: &dyn Rpc) -> Result<usize, CallFailed> {
        let mut new = vec![];
        let mut h = self.tip_hash(enf)?;
        if self.went_back(&h) {
            return Ok(0);
        }
        while !self.pos.contains_key(&h) && h != NULL_HASH {
            let req = obj(vec![("blockHash", hexv(&h)), ("sidechainId", int(self.slot)), ("maxAncestors", int(400))]);
            let r = enf.v("GetBlockInfo", &req)?;
            let got = match dget(&r, "infos")? {
                None => vec![],
                Some(v) => v.as_arr().ok_or_else(|| odd("TypeError infos isn't a list"))?.clone(),
            };
            if got.is_empty() {
                return Err(CallFailed(format!("no info for {}", h)));
            }
            for x in &got {
                // newest first
                let hi = field(x, "headerInfo")?;
                let empty = obj(vec![]);
                let bi = dget(x, "blockInfo")?.unwrap_or(&empty);
                if hash_of(field(hi, "blockHash")?)? != h {
                    return Err(CallFailed("the enforcer's blocks don't link".into()));
                }
                let mut ev = vec![];
                if let Some(es) = dget(bi, "events")? {
                    for e in es.as_arr().ok_or_else(|| odd("TypeError events isn't a list"))? {
                        if let Some(w) = dget(e, "withdrawalBundle")? {
                            if !is_truthy(w) {
                                continue;
                            }
                            let id = hash_of(field(w, "m6id")?)?;
                            let kind = field(w, "event")?.first_key().ok_or_else(|| odd("StopIteration an event of nothing"))?;
                            ev.push((id, kind.to_string()));
                        }
                    }
                }
                let commit = match dget(bi, "bmmCommitment")? {
                    None => None,
                    Some(c) => dget(c, "hex")?,
                };
                let commit = match commit {
                    None => None,
                    Some(c) => {
                        let c = c.as_str().ok_or_else(|| odd("TypeError commitment isn't text"))?;
                        if c.is_empty() {
                            None
                        } else {
                            Some(crate::util::unhex(c).map_err(|e| odd(&format!("ValueError {}", e)))?)
                        }
                    }
                };
                let time = match dget(hi, "timestamp")? {
                    None => 0,
                    Some(t) => t.as_int().ok_or_else(|| odd("ValueError a timestamp that isn't a number"))?,
                };
                self.info.insert(h.clone(), Info { time, commit, events: ev });
                new.push(h.clone());
                h = match dget(hi, "prevBlockHash")? {
                    None => NULL_HASH.to_string(),
                    Some(p) => match dget(p, "hex")? {
                        None => NULL_HASH.to_string(),
                        Some(x) => hash_text(x.as_str().ok_or_else(|| odd("TypeError prev isn't text"))?)?,
                    },
                };
                if self.pos.contains_key(&h) {
                    break;
                }
            }
        }
        let keep = self.pos.get(&h).map(|p| p + 1).unwrap_or(0);
        let reorg = self.chain.len().saturating_sub(keep);
        for x in self.chain.drain(keep.min(self.chain.len())..) {
            self.pos.remove(&x);
        }
        for x in new.into_iter().rev() {
            self.pos.insert(x.clone(), self.chain.len());
            self.chain.push(x);
        }
        self.note_top();
        Ok(reorg)
    }

    /// A tip that is an older block of the chain already seen is a rolled-back enforcer, not a reorg: a reorg brings a new tip. Keep
    /// the longer chain, with the payments in it, and vote for nothing until the enforcer moves on.
    pub fn went_back(&mut self, h: &str) -> bool {
        self.back = match self.pos.get(h) {
            Some(&p) if p + 1 < self.chain.len() => Some(h.to_string()),
            _ => None,
        };
        self.back.is_some()
    }

    /// After a restart nothing of the longer chain is in memory, so went_back can't see a restored enforcer. Any tip lower than the
    /// highest this checker has seen counts as gone back too, until the enforcer passes that height.
    pub fn note_top(&mut self) {
        let n = self.height();
        if n >= self.top.0 {
            if n >= 0 {
                self.top = (n, Some(self.chain[n as usize].clone()));
            }
        } else if self.back.is_none() {
            self.back = Some(self.chain.last().cloned().unwrap_or_else(|| NULL_HASH.to_string()));
        }
    }

    /// what eCash has said about this bundle, oldest first
    pub fn history(&self, m6id: &[u8]) -> Vec<String> {
        let id = crate::util::hex(m6id);
        let mut out = vec![];
        for h in &self.chain {
            if let Some(i) = self.info.get(h) {
                for (x, e) in &i.events {
                    if *x == id {
                        out.push(e.clone());
                    }
                }
            }
        }
        out
    }
}

/// Whether a JSON value counts as present: null, false, 0, empty text, an empty list and an empty object don't
pub fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Num(n) => n.parse::<f64>().map(|x| x != 0.0).unwrap_or(true),
        Value::Str(s) => !s.is_empty(),
        Value::Arr(a) => !a.is_empty(),
        Value::Obj(o) => !o.is_empty(),
    }
}

// ---------------------------------------------------------------- votes
/// Votes live in the enforcer's own database and outlast whoever set them, so clear them whenever in doubt.
#[cfg(test)] // the one-chain form; the program uses the one for every watched slot
pub fn clear_votes(enf: &dyn Rpc, slot: i64) -> Result<usize, CallFailed> {
    clear_votes_in(enf, &[slot])
}

/// clear_votes for every slot of a program of several chains
pub fn clear_votes_in(enf: &dyn Rpc, slots: &[i64]) -> Result<usize, CallFailed> {
    enf.p("SetWithdrawalBundlePolicy", &obj(vec![("policy", json::s("WITHDRAWAL_BUNDLE_POLICY_NONE"))]))?;
    let st = enf.p("GetBlockProducerState", &obj(vec![]))?;
    let mut n = 0;
    if let Some(acks) = dget(&st, "explicitBundleAcks")? {
        for a in acks.as_arr().ok_or_else(|| odd("TypeError acks isn't a list"))? {
            if !a.is_obj() {
                return Err(odd("AttributeError an ack that isn't an object"));
            }
            let sc = match dget(a, "sidechainNumber")? {
                None => 0,
                Some(x) => x.as_int().ok_or_else(|| odd("ValueError a slot that isn't a number"))?,
            };
            if slots.contains(&sc) {
                let id = field(a, "m6id")?.clone();
                enf.p("SetWithdrawalBundleAck", &obj(vec![("sidechainNumber", int(sc)), ("m6id", id), ("ack", Value::Bool(false))]))?;
                n += 1;
            }
        }
    }
    Ok(n)
}
