//! SideSnark's second opinion for Thunder (SideSnark's src/checker.rs, second_says): the bookkeeper, run the way SideSnark runs a
//! rules program. It takes the same job and asks the same question for eCash's events, and answers VALID with the bundles its books
//! hold after the block, which SideSnark requires to be the rules program's lines exactly; INVALID when the books can't take the
//! block; CANTTELL when it can't tell. It shares no code with the rules program: the header, the body, the events and the books are
//! read and kept here again. It hasn't been reviewed yet: don't rely on it before it is.
//!
//! The answer: `height <n>` (Thunder's height plus 1), `state <hex>` (its books and the eCash block the block named), `bundles <k>`,
//! then k lines of `bundle <status> <made> <since> <m6id> <tx>` with Thunder's own heights, then END.
use crate::{Books, Event};
use bitcoin::hashes::Hash as _;
use serde::{Deserialize, Serialize};
use std::str::FromStr as _;
use thunder_types::{Address, BlockHash, Body, Header, M6id, MerkleRoot, Output, OutputContent, UtreexoNodeHash};

/// what it keeps between blocks: the books, and the eCash block the last block named (eCash's events start after it)
#[derive(Default, Serialize, Deserialize)]
pub struct Saved {
    pub parent_main: Option<bitcoin::BlockHash>,
    pub books: Books,
}

const NULL: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("not hex".into());
    }
    Ok((0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect())
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// the bundle's bytes as its ID hashes them: version, no inputs, outputs, lock time, with no marker and flag (rust-bitcoin's own writer
/// adds them for a transaction with no inputs)
fn plain(tx: &bitcoin::Transaction) -> Vec<u8> {
    use bitcoin::consensus::serialize as s;
    [s(&tx.version), s(&tx.input), s(&tx.output), s(&tx.lock_time)].concat()
}

/// Thunder's header, as Thunder hashes it (borsh): its fields, and how long it is. It must write back the same bytes.
pub fn header(b: &[u8]) -> Result<(Header, usize), String> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<[u8; 32], String> {
        let s = b.get(at..at + n).ok_or("the header is cut short")?;
        at += n;
        let mut x = [0u8; 32];
        x[..n].copy_from_slice(s);
        Ok(x)
    };
    let merkle_root = MerkleRoot(take(32)?);
    let prev_side_hash = match take(1)?[0] {
        0 => None,
        1 => Some(BlockHash(take(32)?)),
        _ => return Err("the parent isn't an option".into()),
    };
    let prev_main_hash = bitcoin::BlockHash::from_byte_array(take(32)?);
    let c = take(4)?;
    let n = u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as usize;
    if n > 64 {
        return Err("too many roots".into());
    }
    let mut roots = vec![];
    for _ in 0..n {
        let r = take(32)?;
        roots.push(if r == [0; 32] { UtreexoNodeHash::Empty } else { UtreexoNodeHash::Some(r) });
    }
    let h = Header { merkle_root, prev_side_hash, prev_main_hash, roots };
    if borsh::to_vec(&h).map_err(|e| e.to_string())? != b[..at] {
        return Err("the header doesn't write back the same".into());
    }
    Ok((h, at))
}

/// eCash's events as the enforcer sends them (GetTwoWayPegData, proto3 JSON), in its order, as Thunder's node takes them
/// (lib/types/proto.rs): block hashes and txids in display order, bundle IDs in raw order, a deposit address that isn't text or isn't a
/// Thunder address taken as all zeros.
pub fn events(text: &str) -> Result<Vec<Event>, String> {
    let j: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let get = |v: &serde_json::Value, k: &str| -> Result<serde_json::Value, String> { v.get(k).filter(|x| !x.is_null()).cloned().ok_or(format!("no {k}")) };
    let text_of = |v: &serde_json::Value, k: &str| -> Result<String, String> { get(&get(v, k)?, "hex")?.as_str().map(String::from).ok_or(format!("{k} isn't text")) };
    let number = |v: &serde_json::Value, k: &str| -> Result<u64, String> {
        let x = get(v, k)?;
        x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())).ok_or(format!("{k} isn't a number"))
    };
    let mut out = vec![];
    let Ok(blocks) = get(&j, "blocks") else { return Ok(out) };
    for b in blocks.as_array().ok_or("blocks isn't a list")? {
        let info = get(b, "blockInfo")?;
        for e in info.get("events").and_then(|x| x.as_array()).cloned().unwrap_or_default() {
            if let Ok(d) = get(&e, "deposit") {
                let op = get(&d, "outpoint")?;
                let txid = bitcoin::Txid::from_str(&text_of(&op, "txid")?).map_err(|e| e.to_string())?;
                let vout = u32::try_from(number(&op, "vout")?).map_err(|_| "vout")?;
                let o = get(&d, "output")?;
                let address = String::from_utf8(unhex(&text_of(&o, "address")?)?).ok().and_then(|s| Address::from_str(&s).ok()).unwrap_or(Address::ALL_ZEROS);
                let value = bitcoin::Amount::from_sat(number(&o, "valueSats")?);
                out.push(Event::Deposit(bitcoin::OutPoint { txid, vout }, Output { address, content: OutputContent::Value(value) }));
            } else if let Ok(w) = get(&e, "withdrawalBundle") {
                let raw: [u8; 32] = unhex(&text_of(&w, "m6id")?)?.try_into().map_err(|_| "an m6id isn't 32 bytes")?;
                let id = M6id(bitcoin::Txid::from_byte_array(raw));
                let ev = get(&w, "event")?;
                out.push(if ev.get("submitted").is_some() {
                    Event::Listed(id)
                } else if ev.get("succeeded").is_some() {
                    Event::Paid(id)
                } else if ev.get("failed").is_some() {
                    Event::Failed(id)
                } else {
                    return Err("a bundle event of an unknown kind".into());
                });
            } else {
                return Err("an event of an unknown kind".into());
            }
        }
    }
    Ok(out)
}

type No = (&'static str, String);

/// One job: its lines up to "go". `ask` puts a question to SideSnark and returns the answer line. -> the lines to print.
pub fn run(job: &[String], ask: &mut dyn FnMut(&str) -> String) -> Vec<String> {
    match go(job, ask) {
        Ok(mut l) => {
            l.insert(0, "VALID".into());
            l.push("END".into());
            l
        }
        Err((w, why)) => vec![format!("{w} {}", why.replace('\n', " "))],
    }
}

fn go(job: &[String], ask: &mut dyn FnMut(&str) -> String) -> Result<Vec<String>, No> {
    let mut kv = std::collections::BTreeMap::new();
    for l in job {
        let (k, v) = l.split_once(' ').unwrap_or((l.as_str(), ""));
        if k != "arg" && kv.insert(k, v).is_some() {
            return Err(("CANTTELL", format!("{k} twice in the job")));
        }
    }
    let line = |k: &str| kv.get(k).copied().ok_or(("CANTTELL", format!("no {k} in the job")));
    let can = |e: String| ("CANTTELL", e);
    let state = unhex(line("state")?).map_err(can)?;
    let block = unhex(line("block")?).map_err(can)?;
    if !line("evidence")?.is_empty() {
        return Err(("REFUSED", "Thunder's blocks carry no evidence".into()));
    }
    let saved: Saved = if state.is_empty() {
        Saved::default()
    } else {
        use bincode::Options as _;
        bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes().deserialize(&state).map_err(|e| can(format!("its state can't be read: {e}")))?
    };
    let (h, n) = header(&block).map_err(|e| ("REFUSED", e))?;
    let body: Body = {
        use bincode::Options as _;
        bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes().with_limit(block.len() as u64).deserialize(&block[n..]).map_err(|e| ("REFUSED", format!("the body can't be read: {e}")))?
    };
    let to = h.prev_main_hash.to_string();
    let from = saved.parent_main.map_or(NULL.to_string(), |x| x.to_string());
    let evs = if from == to {
        vec![]
    } else {
        let a = ask(&format!("events {from} {to}"));
        let j = a.strip_prefix("OK ").ok_or_else(|| can(format!("no events: {a}")))?;
        events(j).map_err(|e| can(format!("eCash's events can't be read: {e}")))?
    };
    let mut books = saved.books;
    books.block(&h, &body, &evs).map_err(|e| ("INVALID", e))?;
    let live: Vec<String> = books.live().iter().map(|(s, made, since, id, tx)| format!("bundle {s} {made} {since} {id} {}", hex(&plain(tx)))).collect();
    let height = books.height.expect("a block was taken") as u64 + 1;
    let st = bincode::serialize(&Saved { parent_main: Some(h.prev_main_hash), books }).map_err(|e| can(e.to_string()))?;
    let mut out = vec![format!("height {height}"), format!("state {}", hex(&st)), format!("bundles {}", live.len())];
    out.extend(live);
    Ok(out)
}
