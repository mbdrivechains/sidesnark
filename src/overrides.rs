//! The operator's override (0.1.4): the miner has the last word. SideSnark backs what each sidechain's own rules say, and holds
//! back by itself when unsure; `override.json` in its folder lets the miner hold a chain, never back a bundle, or back one the
//! check doesn't, without stopping SideSnark or turning the chain off. It is read every round, so a change needs no restart.
//!
//!   { "130": { "hold": true, "why": "waiting for the community vote" },
//!     "2":   { "back": "<bundle id>", "why": "the community vote of 5 January" },
//!     "98":  { "never": ["<bundle id>", "..."], "why": "..." } }
//!
//! Each entry has exactly one of hold, back or never, and a reason. Bundle IDs are written as SideSnark shows them (its log,
//! status.json's "backing"). The file is refused whole, and every chain then abstains, if anything in it is wrong: it doesn't
//! parse, a key or an ID is unknown or malformed, a reason is missing, it is a link or not a plain file, others can write it or its
//! folder, or it belongs to someone other than the folder's owner or root. A typo must never quietly do nothing, or quietly do
//! something else. While any entry (or a refused file) covers a chain, known mode stays down.
use crate::checker::Checker;
use crate::json::{self, Value};
use crate::util::{disp, unhex, H32};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

pub const FILE: &str = "override.json";
const MAX_BYTES: u64 = 65_536;
const WHY_MAX: usize = 200;

#[derive(Clone, Debug, PartialEq)]
pub enum Act {
    Hold,
    Back(H32),
    Never(Vec<H32>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub act: Act,
    pub why: String,
}

/// What the file says this round: there is none, its entries by slot, or why it can't be used (then every chain holds)
#[derive(Clone, Debug, PartialEq)]
pub enum Ovr {
    Absent,
    Entries(Vec<(i64, Entry)>),
    Refused(String),
}

fn short(x: &H32) -> String {
    disp(x)[..16].to_string()
}

/// a bundle ID as SideSnark shows it: 64 hex digits, byte order reversed
fn id(v: &Value) -> Result<H32, String> {
    let t = v.as_str().ok_or("a bundle ID that isn't a string")?;
    let b = if t.len() == 64 { unhex(&t.to_ascii_lowercase()).ok() } else { None };
    let mut b = b.ok_or_else(|| format!("a bundle ID that isn't 64 hex digits: {:?}", t.chars().take(70).collect::<String>()))?;
    b.reverse();
    let mut h = [0u8; 32];
    h.copy_from_slice(&b);
    Ok(h)
}

/// no control characters, line or paragraph separators, bidi marks or zero-width characters: the reason goes into the log and the
/// alarms as it is
fn plain(t: &str) -> bool {
    t.chars().all(|c| !c.is_control() && !matches!(c as u32, 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x2064 | 0x2066..=0x2069 | 0xfeff))
}

/// the file may belong to its folder's owner or to root, and to nobody else
pub fn owner_ok(file_uid: u32, dir_uid: u32) -> bool {
    file_uid == dir_uid || file_uid == 0
}

fn entry(slot: &str, v: &Value) -> Result<Entry, String> {
    let kv = match v {
        Value::Obj(kv) => kv,
        _ => return Err(format!("slot {}: not an object", slot)),
    };
    let mut seen: Vec<&str> = vec![];
    for (k, _) in kv {
        if !matches!(k.as_str(), "hold" | "back" | "never" | "why") {
            return Err(format!("slot {}: unknown key {:?} (hold, back, never, why)", slot, k.chars().take(40).collect::<String>()));
        }
        if seen.contains(&k.as_str()) {
            return Err(format!("slot {}: {} given twice", slot, k));
        }
        seen.push(k);
    }
    let why = match v.get("why") {
        Some(Value::Str(t)) if !t.trim().is_empty() && t.chars().count() <= WHY_MAX && plain(t) => t.trim().to_string(),
        Some(Value::Str(t)) if t.trim().is_empty() => return Err(format!("slot {}: the reason (why) is empty", slot)),
        Some(Value::Str(_)) => return Err(format!("slot {}: the reason (why) is over {} characters or holds control characters", slot, WHY_MAX)),
        Some(_) => return Err(format!("slot {}: the reason (why) isn't text", slot)),
        None => return Err(format!("slot {}: no reason (why)", slot)),
    };
    let acts = ["hold", "back", "never"].iter().filter(|k| v.get(k).is_some()).count();
    if acts != 1 {
        return Err(format!("slot {}: give exactly one of hold, back or never", slot));
    }
    let act = if let Some(h) = v.get("hold") {
        if *h != Value::Bool(true) {
            return Err(format!("slot {}: hold must be true (remove the entry to stop holding)", slot));
        }
        Act::Hold
    } else if let Some(b) = v.get("back") {
        Act::Back(id(b).map_err(|e| format!("slot {}: back: {}", slot, e))?)
    } else {
        let a = v.get("never").and_then(|n| n.as_arr()).ok_or_else(|| format!("slot {}: never must be a list of bundle IDs", slot))?;
        if a.is_empty() {
            return Err(format!("slot {}: never lists no bundle", slot));
        }
        let mut ids = vec![];
        for x in a {
            ids.push(id(x).map_err(|e| format!("slot {}: never: {}", slot, e))?);
        }
        Act::Never(ids)
    };
    Ok(Entry { act, why })
}

/// the file's entries, or why it is refused
pub fn parse(text: &str) -> Result<Vec<(i64, Entry)>, String> {
    let v = json::parse(text).map_err(|e| format!("it doesn't parse: {}", e.chars().take(120).collect::<String>()))?;
    let kv = match &v {
        Value::Obj(kv) => kv,
        _ => return Err("it isn't an object of slots".into()),
    };
    let mut out: Vec<(i64, Entry)> = vec![];
    for (k, x) in kv {
        let slot = if !k.is_empty() && k.len() <= 3 && k.bytes().all(|b| b.is_ascii_digit()) { k.parse::<i64>().ok() } else { None };
        let slot = slot.filter(|s| (0..=255).contains(s)).ok_or_else(|| format!("{:?} isn't a slot number (0 to 255)", k.chars().take(40).collect::<String>()))?;
        if out.iter().any(|(s, _)| *s == slot) {
            return Err(format!("slot {} is given twice", slot));
        }
        out.push((slot, entry(k, x)?));
    }
    Ok(out)
}

/// `<dir>/override.json`, read afresh each round. Links are refused at the look; then the file is opened without waiting (a FIFO or a
/// device put in its place would otherwise hold the one thread that also beats, and the watchdog would clear every chain) and
/// checked on the open handle: the same file as the look, a plain file, nobody else can write it, owned by the folder's owner or
/// root, and small. At most MAX_BYTES + 1 bytes are read (as checker.rs read_plain_file)
pub fn read(dir: &str) -> Ovr {
    const O_NONBLOCK: i32 = 0o4000;
    let p = format!("{}/{}", dir, FILE);
    let m = match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ovr::Absent,
        Err(e) => return Ovr::Refused(format!("it can't be read: {}", e)),
        Ok(m) => m,
    };
    if !m.file_type().is_file() {
        return Ovr::Refused("it isn't a plain file (a link, a folder or a device)".into());
    }
    let d = match std::fs::metadata(dir) {
        Err(e) => return Ovr::Refused(format!("its folder can't be read: {}", e)),
        Ok(d) => d,
    };
    if d.mode() & 0o022 != 0 {
        return Ovr::Refused("others can write its folder: chmod go-w on SideSnark's folder".into());
    }
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(&p) {
        Err(e) => return Ovr::Refused(format!("it can't be read: {}", e)),
        Ok(f) => f,
    };
    let h = match f.metadata() {
        Err(e) => return Ovr::Refused(format!("it can't be read: {}", e)),
        Ok(h) => h,
    };
    if h.dev() != m.dev() || h.ino() != m.ino() || !h.file_type().is_file() {
        return Ovr::Refused("it was replaced while being read".into());
    }
    if h.mode() & 0o022 != 0 {
        return Ovr::Refused("others can write it: chmod go-w".into());
    }
    if !owner_ok(h.uid(), d.uid()) {
        return Ovr::Refused(format!("it belongs to user {}, not to its folder's owner ({}) or root", h.uid(), d.uid()));
    }
    if h.len() > MAX_BYTES {
        return Ovr::Refused(format!("it is over {} bytes", MAX_BYTES));
    }
    let mut b = vec![];
    if let Err(e) = f.take(MAX_BYTES + 1).read_to_end(&mut b) {
        return Ovr::Refused(format!("it can't be read: {}", e));
    }
    if b.len() as u64 > MAX_BYTES {
        return Ovr::Refused(format!("it is over {} bytes", MAX_BYTES));
    }
    match String::from_utf8(b) {
        Err(_) => Ovr::Refused("it isn't UTF-8 text".into()),
        Ok(t) => match parse(&t) {
            Ok(es) => Ovr::Entries(es),
            Err(e) => Ovr::Refused(e),
        },
    }
}

/// an entry for a slot this checker doesn't watch is said once, and ignored
pub fn strays(c: &mut Checker, o: &Ovr, slots: &[i64]) {
    if let Ovr::Entries(es) = o {
        for (s, _) in es {
            if !slots.contains(s) {
                let t = std::mem::take(&mut c.tag);
                c.say("ALARM", &format!("the operator's override names slot {}, which this checker doesn't watch: ignored", s), Some(format!("override stray {}", s)));
                c.tag = t;
            }
        }
    }
}

/// this chain's entry applied to what the check decided. -> (want, its transaction, why). Said when what the override does here
/// changes (an ALARM while it acts, info once it is gone), and kept in Checker::ovr for status.json. An overridden bundle is
/// never handed over or proposed: the override only acks by ID what eCash lists.
pub fn apply(c: &mut Checker, o: &Ovr, want: Option<H32>, tx: Option<Vec<u8>>, why: String) -> (Option<H32>, Option<Vec<u8>>, String) {
    let e = match o {
        Ovr::Absent => None,
        Ovr::Refused(r) => Some(Err(r.clone())),
        Ovr::Entries(es) => es.iter().find(|(s, _)| *s == c.slot).map(|(_, e)| Ok(e.clone())),
    };
    let checks = match want {
        Some(w) => format!("the check backs {}", short(&w)),
        None => "the check backs nothing".to_string(),
    };
    let (now, out) = match e {
        None => (None, (want, tx, why)),
        Some(Err(r)) => {
            let t = format!("the override file can't be used ({}): every chain abstains until it is fixed or removed", r);
            (Some(t.clone()), (None, None, format!("held: {}", t)))
        }
        Some(Ok(Entry { act: Act::Hold, why: w })) => (Some(format!("hold: {}", w)), (None, None, format!("held by the operator's override: {} ({})", w, checks))),
        Some(Ok(Entry { act: Act::Back(x), why: w })) => {
            let t = format!("backing bundle {} by the operator's override: {} ({}); it votes once eCash lists it", short(&x), w, checks);
            (Some(format!("back {}: {}", short(&x), w)), (Some(x), None, t))
        }
        Some(Ok(Entry { act: Act::Never(ids), why: w })) => {
            let shown: Vec<String> = ids.iter().map(short).collect();
            let now = Some(format!("never {}: {}", shown.join(", "), w));
            match want {
                Some(x) if ids.contains(&x) => (now, (None, None, format!("the operator's override says never back {}: {}", short(&x), w))),
                _ => (now, (want, tx, why)),
            }
        }
    };
    if now.is_some() && c.in_doubt.is_none() {
        // known mode goes down while any override covers a chain, and comes back only after clean blocks once it is gone
        c.in_doubt = Some("the operator's override covers this chain".into());
    }
    if now != c.ovr {
        match &now {
            Some(t) => c.say("ALARM", &format!("the operator's override: {}", t), None),
            None => c.say("info", "the operator's override is gone: it votes by the check again", None),
        }
        c.ovr = now;
    }
    out
}
