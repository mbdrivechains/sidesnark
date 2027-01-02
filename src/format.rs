//! What is per sidechain, apart from its rules program: how its headers are laid out and what eCash commits to. Data, not code,
//! pinned by the miner. The rules close four ways a checker could be made to read an attacker's bytes as the bundle name.
//!
//! Universal in shape: everything the shared checker asks of a sidechain goes through this type. Two kinds of header exist:
//! - FreeBank's (the default): fixed fields, one commitment per block, the bundle named in the header, a small fixed-size state.
//! - Thunder's (`"kind": "thunder"`): Thunder's own header, read by thunder_header.rs; eCash commits to its BLAKE3 hash, which is the
//!   block's hash. It names no bundle and no time, and its state can grow large, so the checker keeps it on disk and only its digest
//!   in the record (state.rs). Every switch between the two comes from the data file.

use crate::enforcer::Stop;
use crate::json::Value;
use crate::thunder_header;
use crate::util::{disp, raw, sha2, sl, H32, ZERO};

const FIELDS: [(&str, usize); 6] = [("version", 4), ("prev", 32), ("merkle", 32), ("time", 4), ("bundle", 32), ("l1", 32)];

/// The kind of chain a data file describes: how its headers are read, and what SideSnark may do for it. SideSnark hands a bundle
/// to the enforcer (known mode, or ack mode's propose) only for FreeBank's kind with a header that names the bundle: an allow-list, so
/// a new kind opts in only after review.
/// known.rs, refuses_hand_over; in ack mode, propose set for any other chain stops at start (checker.rs, propose_stop).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// fixed fields, one commitment per block, the bundle named in the header (no "kind", or "freebank")
    FreeBank,
    /// Thunder's own header (thunder_header.rs), named by its BLAKE3 hash, with a state that can grow large ("thunder")
    Thunder,
    /// tests only: a kind no parser makes, to show the allow-list refuses what it doesn't know. Read as FreeBank's fixed fields
    #[cfg(test)]
    Other(&'static str),
}

/// a Thunder state may be at most this big, whatever its data file says: the checker holds it, twice over as text, while the program runs
pub const MOST_STATE: usize = 1 << 30;

#[derive(Clone, Debug)]
pub struct Format {
    pub kind: Kind,
    pub slot: i64,
    #[allow(dead_code)] // shown by no one yet; kept because it is part of the pinned file
    pub name: String,
    pub genesis: H32,
    at: Vec<(String, usize, usize)>,
    pub size: usize,
    tag: Vec<u8>,
    cfields: Vec<String>,
    /// how many bytes of fingerprint the rules program keeps between blocks. FreeBank: two 32-byte roots. Thunder: its record keeps
    /// the 32-byte digest of the state, and the state itself is on disk (state.rs)
    pub state_len: usize,
    /// the most bytes of state the rules program may hand back: FreeBank's is its state_len. A Thunder state that outgrows it stops
    /// the voting
    pub state_max: usize,
    /// the header has a "bundle" field naming the chain's bundle, as FreeBank's does. Hand-overs need it too (known.rs,
    /// refuses_hand_over): it is what lets a checker match the bundle to the chain. Thunder's header doesn't.
    pub header_names_bundle: bool,
    /// the eCash height this chain's blocks start at ("start"; 0, eCash's first block, when the file has none). Commitments in its slot
    /// below it are another chain's, one that held the slot before: they are never fetched, and never counted for a hidden branch
    /// (checker.rs, floor). Too low only counts more; too late leaves the chain's first blocks unreachable, so it never votes, and a
    /// checked block below it stops the vote (checker.rs, start_too_late)
    pub start: usize,
}

fn stop(w: &str) -> Stop {
    Stop(format!("data file: {}", w))
}

/// the most "start" may say: far past any eCash height, so a typo of a few digits too many is refused rather than read as a chain that
/// never starts
pub const MOST_START: usize = 100_000_000;

/// "start", if the file has one: a whole number of eCash blocks from 0 to MOST_START
fn start_of(d: &Value) -> Result<usize, Stop> {
    let why = format!("start must be a whole number from 0 to {}", MOST_START);
    match d.get("start") {
        None => Ok(0),
        Some(Value::Num(n)) => match n.parse::<usize>() {
            Ok(v) if v <= MOST_START => Ok(v),
            _ => Err(stop(&why)),
        },
        Some(_) => Err(stop(&why)),
    }
}

impl Format {
    pub fn new(d: &Value) -> Result<Format, Stop> {
        match d.get("kind") {
            None => {}
            Some(Value::Str(k)) if k == "freebank" => {}
            Some(Value::Str(k)) if k == "thunder" => return Format::thunder(d),
            Some(_) => return Err(stop("an unknown kind")),
        }
        let mut keys: Vec<&str> = d.keys();
        keys.retain(|k| *k != "state_bytes" && *k != "kind" && *k != "start");
        keys.sort();
        if keys != ["commitment", "genesis", "header", "name", "slot"] || !d.is_obj() {
            return Err(stop("unknown or missing entries"));
        }
        // the size of a block's fingerprint, the state the rules program hands back: FreeBank's is 64 bytes. At least 32, its root
        let state_len = match d.get("state_bytes") {
            None => 64,
            Some(Value::Num(n)) => match n.parse::<usize>() {
                Ok(v) if (32..=1024).contains(&v) => v,
                _ => return Err(stop("state_bytes must be a whole number from 32 to 1024")),
            },
            Some(_) => return Err(stop("state_bytes must be a whole number from 32 to 1024")),
        };
        let slot = d.get("slot").and_then(|x| x.as_int()).ok_or_else(|| stop("a wrong slot"))?;
        let name = match d.get("name") {
            Some(Value::Str(s)) => s.clone(),
            Some(x) => crate::json::dump(x),
            None => String::new(),
        };
        let genesis = d.get("genesis").and_then(|x| x.as_str()).and_then(|x| raw(x).ok()).ok_or_else(|| stop("a wrong genesis"))?;
        let genesis: H32 = genesis.as_slice().try_into().map_err(|_| stop("the genesis must be 32 bytes"))?;
        let mut at: Vec<(String, usize, usize)> = vec![];
        let mut n = 0;
        for f in d.get("header").and_then(|x| x.as_arr()).ok_or_else(|| stop("the header must be a list"))? {
            // every byte of the header belongs to one known field, used once
            let f = f.as_str().ok_or_else(|| stop("a header field that isn't a name"))?;
            let len = FIELDS.iter().find(|x| x.0 == f).map(|x| x.1);
            match len {
                Some(l) if !at.iter().any(|x| x.0 == f) => {
                    at.push((f.to_string(), n, n + l));
                    n += l;
                }
                _ => return Err(stop(&format!("header field {:?}", f))),
            }
        }
        if at.len() != FIELDS.len() {
            return Err(stop("a header field is missing"));
        }
        let c = d.get("commitment").ok_or_else(|| stop("no commitment"))?;
        let mut ck = c.keys();
        ck.sort();
        if ck != ["fields", "hash", "tag"] || !c.is_obj() {
            return Err(stop("the commitment has an entry that isn't allowed"));
        }
        if c.get("hash").and_then(|x| x.as_str()) != Some("sha256d") {
            return Err(stop("unknown hash"));
        }
        // the commitment covers every field that eCash doesn't fix itself, and names no byte ranges
        let cf: Vec<String> = c
            .get("fields")
            .and_then(|x| x.as_arr())
            .ok_or_else(|| stop("the commitment must cover the whole header"))?
            .iter()
            .map(|x| x.as_str().map(|s| s.to_string()))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| stop("the commitment must cover the whole header"))?;
        let mut sorted = cf.clone();
        sorted.sort();
        if sorted != ["bundle", "merkle", "prev", "version"] {
            return Err(stop("the commitment must cover the whole header"));
        }
        let tag = c.get("tag").and_then(|x| x.as_str()).ok_or_else(|| stop("the tag must be text"))?.as_bytes().to_vec();
        if tag.len() > 255 {
            return Err(stop("the tag is too long"));
        }
        let header_names_bundle = at.iter().any(|x| x.0 == "bundle");
        let start = start_of(d)?;
        Ok(Format { kind: Kind::FreeBank, slot, name, genesis, at, size: n, tag, cfields: cf, state_len, state_max: state_len, header_names_bundle, start })
    }

    /// Thunder's kind: kind, slot, name, genesis (the parent its first block names by having none) and state_max_bytes, and start if
    /// it has one; nothing else
    fn thunder(d: &Value) -> Result<Format, Stop> {
        let mut keys: Vec<&str> = d.keys();
        keys.retain(|k| *k != "start");
        keys.sort();
        if keys != ["genesis", "kind", "name", "slot", "state_max_bytes"] || !d.is_obj() {
            return Err(stop("unknown or missing entries"));
        }
        let slot = d.get("slot").and_then(|x| x.as_int()).ok_or_else(|| stop("a wrong slot"))?;
        let name = match d.get("name") {
            Some(Value::Str(s)) => s.clone(),
            _ => return Err(stop("the name must be text")),
        };
        let genesis = d.get("genesis").and_then(|x| x.as_str()).and_then(|x| raw(x).ok()).ok_or_else(|| stop("a wrong genesis"))?;
        let genesis: H32 = genesis.as_slice().try_into().map_err(|_| stop("the genesis must be 32 bytes"))?;
        let why = format!("state_max_bytes must be a whole number from 1 to {}", MOST_STATE);
        let state_max = match d.get("state_max_bytes") {
            Some(Value::Num(n)) => match n.parse::<usize>() {
                Ok(v) if (1..=MOST_STATE).contains(&v) => v,
                _ => return Err(stop(&why)),
            },
            _ => return Err(stop(&why)),
        };
        let start = start_of(d)?;
        Ok(Format { kind: Kind::Thunder, slot, name, genesis, at: vec![], size: 0, tag: vec![], cfields: vec![], state_len: 32, state_max, header_names_bundle: false, start })
    }

    /// How long the header at the start of this block file is, or None if it can't be read. FreeBank's: the fixed size, if the file is
    /// at least that long. Thunder's: as long as its own layout says.
    pub fn header_len(&self, blk: &[u8]) -> Option<usize> {
        match self.kind {
            Kind::Thunder => thunder_header::read(blk).ok().map(|x| x.1),
            _ => (!blk.is_empty() && blk.len() >= self.size).then_some(self.size),
        }
    }
    /// Is this the whole of one header, no more and no less?
    pub fn whole(&self, h: &[u8]) -> bool {
        match self.kind {
            Kind::Thunder => thunder_header::read(h).map(|x| x.1 == h.len()).unwrap_or(false),
            _ => h.len() == self.size,
        }
    }
    /// The parent a header names. Thunder's first block names none, which is the data file's genesis; a header that names the genesis
    /// itself is no header, so every parent has one spelling.
    pub fn prev(&self, h: &[u8]) -> Option<H32> {
        match self.kind {
            Kind::Thunder => match thunder_header::read(h).ok()?.0.prev_side {
                None => Some(self.genesis),
                Some(p) if p == self.genesis => None,
                Some(p) => Some(p),
            },
            _ => self.get32(h, "prev"),
        }
    }
    /// The eCash block a Thunder header names as the one before its own (display order), or None for another kind. Thunder's BMM
    /// rule: a block counts only in the eCash block right after the one it names.
    pub fn prev_main(&self, h: &[u8]) -> Option<String> {
        match self.kind {
            Kind::Thunder => thunder_header::read(h).ok().map(|x| disp(&x.0.prev_main)),
            _ => None,
        }
    }

    /// A field of a header. A short header gives a short field, never a panic.
    pub fn get<'a>(&self, h: &'a [u8], f: &str) -> &'a [u8] {
        let x = self.at.iter().find(|x| x.0 == f).expect("a known field");
        sl(h, x.1, x.2)
    }
    pub fn get32(&self, h: &[u8], f: &str) -> Option<H32> {
        self.get(h, f).try_into().ok()
    }
    /// The most bytes the rules program may answer. Its state comes back as hex, so a Thunder state of state_max bytes needs twice that,
    /// with the usual room for the rest. Per chain, from the data file, not for every chain.
    pub fn max_reply(&self) -> usize {
        match self.kind {
            Kind::Thunder => 2 * self.state_max + crate::rules::MAX_REPLY,
            _ => crate::rules::MAX_REPLY,
        }
    }
    pub fn block_hash(&self, h: &[u8]) -> H32 {
        match self.kind {
            Kind::Thunder => crate::blake3::blake3(h),
            _ => sha2(h),
        }
    }
    pub fn commitment(&self, h: &[u8]) -> H32 {
        if self.kind == Kind::Thunder {
            return crate::blake3::blake3(h);
        }
        let mut d = vec![self.tag.len() as u8];
        d.extend_from_slice(&self.tag);
        d.extend_from_slice(&self.genesis);
        for f in &self.cfields {
            d.extend_from_slice(self.get(h, f));
        }
        sha2(&d)
    }
}

/// The blinded form eCash's miners vote on: the same transaction with no inputs. Its hash is the bundle ID (M6ID).
pub fn strip_inputs(tx: &[u8]) -> Result<Vec<u8>, String> {
    let at = |i: usize| tx.get(i).copied().ok_or_else(|| "index out of range".to_string());
    let cs = |i: usize| -> Result<(u64, usize), String> {
        let n = at(i)?;
        if n < 253 {
            return Ok((n as u64, i + 1));
        }
        let k = match n {
            253 => 2,
            254 => 4,
            _ => 8,
        };
        let mut v = 0u64;
        for (j, b) in sl(tx, i + 1, i + 1 + k).iter().enumerate() {
            v |= (*b as u64) << (8 * j);
        }
        Ok((v, i + 1 + k))
    };
    if sl(tx, 0, 4) != [2, 0, 0, 0] {
        return Err("unexpected bundle version".into());
    }
    let (n, i) = cs(4)?;
    if n != 1 {
        return Err("a bundle has one placeholder input".into());
    }
    let mut want = ZERO.to_vec();
    want.extend_from_slice(&[0xff; 4]);
    if sl(tx, i, i + 36) != want.as_slice() {
        return Err("the placeholder input isn't empty".into());
    }
    let (m, i) = cs(i + 36)?;
    let i = (i as u64).saturating_add(m).saturating_add(4).min(usize::MAX as u64) as usize;
    let mut out = tx[..4].to_vec();
    out.push(0);
    out.extend_from_slice(sl(tx, i, tx.len()));
    Ok(out)
}

/// A Thunder bundle as eCash's miners vote on it: a transaction with no inputs, written without witness data; its hash is the bundle
/// ID (thunder-rust types/lib.rs, compute_m6id). Every byte is accounted for, and it has at least two outputs (Thunder's has its fee
/// and inputs marks, then the payments), so its "no inputs" byte can't be followed by the 1 that would make it read as a
/// transaction with witness data.
pub fn zero_inputs(tx: &[u8]) -> Result<(), String> {
    zero_inputs_in(tx, true)
}

/// ext: whether to look for the extended form. The look is made once: the copy it reads is never looked at again, so a rules program's
/// answer can't make this recurse (a stack overflow would end the whole program before it clears any vote)
fn zero_inputs_in(tx: &[u8], ext: bool) -> Result<(), String> {
    let short = || "a bundle cut short".to_string();
    let cs = |i: &mut usize| -> Result<u64, String> {
        let n = *tx.get(*i).ok_or_else(short)?;
        let k = match n {
            0..=252 => {
                *i += 1;
                return Ok(n as u64);
            }
            253 => 2,
            254 => 4,
            _ => 8,
        };
        let b = tx.get(*i + 1..*i + 1 + k).ok_or_else(short)?;
        *i += 1 + k;
        Ok(b.iter().rev().fold(0u64, |v, x| v << 8 | *x as u64))
    };
    if sl(tx, 0, 4) != [2, 0, 0, 0] {
        return Err("unexpected bundle version".into());
    }
    if tx.get(4) != Some(&0) {
        return Err("a Thunder bundle has no inputs".into());
    }
    let mut i = 5usize;
    let n = cs(&mut i)?;
    if n < 2 {
        // the extended form (a marker and flag after the version), which rust-bitcoin writes for a transaction with no inputs: its hash
        // isn't the ID, so it is refused, but by name
        if ext && tx.get(5) == Some(&1) && tx.len() > 6 && zero_inputs_in(&[&tx[..4], &tx[6..]].concat(), false).is_ok() {
            return Err("a bundle in the extended form (a marker and flag after the version): send the plain form, which its ID hashes".into());
        }
        return Err("a Thunder bundle has at least two outputs".into());
    }
    for _ in 0..n {
        i = i.checked_add(8).filter(|&x| x <= tx.len()).ok_or_else(short)?;
        let l = cs(&mut i)?;
        i = usize::try_from(l).ok().and_then(|l| i.checked_add(l)).filter(|&x| x <= tx.len()).ok_or_else(short)?;
    }
    if i.checked_add(4) != Some(tx.len()) {
        return Err(if i + 4 > tx.len() { short() } else { "bytes after the bundle".into() });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;
    pub const FMT: &str = r#"{"slot": 130, "name": "sim", "genesis": "1111111111111111111111111111111111111111111111111111111111111111", "header": ["version", "prev", "merkle", "time", "bundle", "l1"], "commitment": {"hash": "sha256d", "tag": "sim", "fields": ["version", "prev", "merkle", "bundle"]}}"#;
    #[test]
    fn extended_form_probe_never_recurses() {
        // version, then '0001' repeated: each strip of marker and flag leaves another; once recursive, this overflowed the stack
        let mut tx = vec![2, 0, 0, 0];
        for _ in 0..200_000 {
            tx.extend_from_slice(&[0, 1]);
        }
        tx.extend_from_slice(&[0, 0]);
        let t = std::time::Instant::now();
        assert!(zero_inputs(&tx).is_err());
        assert!(t.elapsed().as_secs_f64() < 5.0);
    }

    #[test]
    fn reads_freebanks_kind() {
        let f = Format::new(&parse(FMT).unwrap()).unwrap();
        assert_eq!((f.slot, f.size), (130, 136));
        let h: Vec<u8> = (0..136u8).collect();
        assert_eq!(f.get(&h, "time"), &h[68..72]);
        assert_eq!(f.get(&h[..70], "time"), &h[68..70], "a short header gives a short field");
    }
    #[test]
    fn refuses_the_four_tricks() {
        let edits: [(&str, &str); 6] = [
            ("\"name\": \"sim\"", "\"name\": \"sim\", \"extra\": 1"),
            ("[\"version\", \"prev\"", "[\"version\", \"version\""),
            ("\"l1\"]", "\"l1\", \"time\"]"),
            ("\"fields\": [\"version\", \"prev\", \"merkle\", \"bundle\"]", "\"fields\": [\"version\", \"prev\", \"merkle\"]"),
            ("\"hash\": \"sha256d\"", "\"hash\": \"md5\""),
            ("\"tag\": \"sim\"", "\"tag\": \"sim\", \"from\": 3"),
        ];
        for (a, b) in edits {
            assert!(Format::new(&parse(&FMT.replace(a, b)).unwrap()).is_err(), "{}", b);
        }
    }
    /// "start": where the chain's blocks begin on eCash. Optional for both kinds, 0 without it, and only a whole number in range
    #[test]
    fn reads_start() {
        let with = |v: &str| FMT.replace("\"name\": \"sim\"", &format!("\"name\": \"sim\", \"start\": {}", v));
        assert_eq!(Format::new(&parse(FMT).unwrap()).unwrap().start, 0);
        for (v, want) in [("0", 0usize), ("9314", 9314), ("100000000", MOST_START)] {
            assert_eq!(Format::new(&parse(&with(v)).unwrap()).unwrap().start, want, "{}", v);
        }
        for v in ["-1", "1.5", "1e3", "100000001", "\"9314\"", "null", "[9314]", "18446744073709551616"] {
            // a number the JSON reader itself refuses is refused as well
            assert!(parse(&with(v)).map(|d| Format::new(&d).is_err()).unwrap_or(true), "{}", v);
        }
        let th = |x: &str| format!(r#"{{"kind": "thunder", "slot": 2, "name": "t", "genesis": "{}", "state_max_bytes": 1000{}}}"#, "11".repeat(32), x);
        assert_eq!(Format::new(&parse(&th("")).unwrap()).unwrap().start, 0);
        assert_eq!(Format::new(&parse(&th(", \"start\": 77")).unwrap()).unwrap().start, 77);
        assert!(Format::new(&parse(&th(", \"start\": -77")).unwrap()).is_err());
        assert!(Format::new(&parse(&th(", \"begin\": 77")).unwrap()).is_err(), "still nothing else");
    }
    #[test]
    fn bundle_id() {
        let mut tx = vec![2, 0, 0, 0, 1];
        tx.extend_from_slice(&[0; 32]);
        tx.extend_from_slice(&[0xff; 4]);
        tx.extend_from_slice(&[1, 0x51]);
        tx.extend_from_slice(&[0xff; 4]);
        tx.extend_from_slice(&[1, 9, 9]);
        let s = strip_inputs(&tx).unwrap();
        assert_eq!(s, vec![2, 0, 0, 0, 0, 1, 9, 9]);
        tx[0] = 1;
        assert!(strip_inputs(&tx).is_err());
        assert!(strip_inputs(&[2, 0, 0, 0]).is_err(), "too short: an error, not a crash");
    }
}
