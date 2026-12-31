//! The proof slot, for hash-based STARK proofs only (no elliptic-curve wrap, which needs a trusted setup and wouldn't survive a quantum
//! computer). Any number of proof systems, each one a pinned verifier program run in the same locked box as the
//! rules program, with the same limits. No proof-system code is here: it lives in the verifier, built in a container and pinned.
//!
//! The miner's switch, read once at start:
//!   re-run       the default: proofs are ignored;
//!   both         every system is checked and compared with the re-run, which alone decides;
//!   proof first  the systems in "decide" decide a block when each has a proof and they agree. Each such block is re-run in the
//!                background, and there is no vote while that falls 1,008 eCash blocks behind. A mismatch stops the voting, and
//!                that pin never decides again. Refused at start until a reviewed verifier exists.
//!
//! The verifier's job is the rules program's, line for line, with `evidence <hex>` swapped for `proof <hex>`. It asks the same eCash
//! questions, and gets the same answers. It answers VALID and the proof's answer lines unchanged, INVALID <why>, or REFUSED <why>.
//! Anything else is "failed". The proof's answer must equal the re-run's byte for byte: the word, the reason and every line.

use crate::enforcer::{Ecash, Rpc, Stop};
use crate::format::{Format, Kind};
use crate::json::{self, int, obj, s, Value};
use crate::mmr::Mmr;
use crate::rules::{platform_ok, Rules, RulesCfg, Verdict};
use crate::util::{hex, sha, wall};
use std::io::Write;

/// the most bytes of proof read from a source, unless the settings say "max_bytes". A larger one isn't read, and counts as missing
pub const MAX_PROOF: usize = 8 << 20;
/// proof first: no vote while the oldest block taken on a proof and not yet re-run is more than this many eCash blocks old (about a
/// week)
pub const RERUN_LAG: i64 = 1008;
/// a system's refused proofs: one ALARM line a day at most; every one is counted
pub const ALARM_EVERY: f64 = 86400.0;
/// Verifiers reviewed for this release, by verifier_sha256: "proof first" may use only these. None exists yet.
pub const REVIEWED: &[&str] = &[];
/// The five conditions for letting proofs decide (docs/DESIGN.md, "Proofs") hold for no proof system yet. Until they do, "proof first"
/// carries the warning.
pub const FIVE_CONDITIONS_MET: bool = false;
pub const WARNING: &str = "WARNING: proof first lets a proof decide a block before this checker has re-run it. The five conditions for letting proofs decide (12 months clean, an audit, 128 provable bits, three months of zero mismatches, no successful challenge) hold for no proof system yet. Every block is still re-run in the background, and voting stops if a proof and the re-run ever disagree";

#[cfg(test)]
thread_local! {
    /// tests only: stand-in verifiers counted as reviewed, so "proof first" can be tested before a real verifier exists
    pub static TEST_REVIEWED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(vec![]) };
}

pub fn reviewed(sha256: &str) -> bool {
    #[cfg(test)]
    if TEST_REVIEWED.with(|t| t.borrow().iter().any(|x| x == sha256)) {
        return true;
    }
    REVIEWED.contains(&sha256)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    Rerun,
    Both,
    ProofFirst,
}
impl Mode {
    pub fn name(&self) -> &'static str {
        match self {
            Mode::Rerun => "re-run",
            Mode::Both => "both",
            Mode::ProofFirst => "proof first",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Role {
    Compare,
    Decide,
}
impl Role {
    pub fn name(&self) -> &'static str {
        match self {
            Role::Compare => "compare",
            Role::Decide => "decide",
        }
    }
}

/// one entry of "proofs" in the settings
#[derive(Clone, Debug)]
pub struct ProofCfg {
    /// lowercase letters, digits and -, at most 32: the proof is `<eCash hash>.<name>.proof`
    pub name: String,
    /// the verifier: program and program_sha256 are the settings' "verifier" and "verifier_sha256"; the box and its limits are the
    /// rules program's
    pub verifier: RulesCfg,
    /// what the verifier says is compiled into it (its PINS line): the proof system and version, the image ID, the rules version
    pub pins: String,
    pub role: Role,
}

pub fn good_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The boundary, as rules::Judge is for the rules program. Tests put stand-ins behind it.
pub trait Verify {
    fn check_pin(&self) -> Result<(), Stop>;
    /// the verifier's pins job: Ok(the text of its PINS line), or Err(what it said instead)
    fn pins(&mut self, eca: &Ecash, enf: &dyn Rpc) -> Result<String, String>;
    /// one block's proof. Err only for a Stop: the pinned verifier changed under the checker
    #[allow(clippy::too_many_arguments)]
    fn run(&mut self, mmr: &Mmr, state: &[u8], m: &str, block: &[u8], proof: &[u8], eca: &Ecash, enf: &dyn Rpc) -> Result<Verdict, Stop>;
}

/// a real verifier program, run as the rules program is
pub struct Verifier {
    pub name: String,
    pub r: Rules,
}
impl Verify for Verifier {
    fn check_pin(&self) -> Result<(), Stop> {
        platform_ok(&self.r.cfg.sandbox, crate::sandbox::REVIEWED)?;
        let d = std::fs::read(&self.r.cfg.program).map_err(|e| Stop(format!("can't read the verifier for proof system {:?}: {}", self.name, e)))?;
        if hex(&sha(&d)) != self.r.cfg.program_sha256 {
            return Err(Stop(format!("the verifier for proof system {:?} is not the one you pinned", self.name)));
        }
        Ok(())
    }
    fn pins(&mut self, eca: &Ecash, enf: &dyn Rpc) -> Result<String, String> {
        self.r.pins(eca, enf)
    }
    fn run(&mut self, mmr: &Mmr, state: &[u8], m: &str, block: &[u8], proof: &[u8], eca: &Ecash, enf: &dyn Rpc) -> Result<Verdict, Stop> {
        self.check_pin()?;
        Ok(self.r.exchange(mmr, state, m, block, "proof", proof, eca, enf))
    }
}

/// what one system said about one block
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// no proof from that source
    Missing,
    /// REFUSED: the proof doesn't prove this claim
    Refused(String),
    /// anything but VALID, INVALID or REFUSED: a crash, too long, nonsense
    Failed(String),
    /// VALID or INVALID: what the proof shows the rules program said
    Said(Verdict),
}
pub fn outcome(v: Verdict) -> Outcome {
    match v.word.as_str() {
        "VALID" | "INVALID" => Outcome::Said(v),
        "REFUSED" => Outcome::Refused(v.rest),
        _ => Outcome::Failed(format!("{} {}", v.word, v.rest).trim().to_string()),
    }
}

/// the first difference between a proof's answer and the re-run's, for the ALARM
pub fn difference(p: &Verdict, r: &Verdict) -> String {
    let short = |x: &str| x.chars().take(120).collect::<String>();
    let all = |v: &Verdict| -> Vec<String> { std::iter::once(format!("{} {}", v.word, v.rest).trim().to_string()).chain(v.lines.iter().cloned()).collect() };
    let (a, b) = (all(p), all(r));
    let i = a.iter().zip(&b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()));
    let at = |v: &[String]| short(v.get(i).map(|x| x.as_str()).unwrap_or("(nothing)"));
    format!("the proof says {:?} where the re-run says {:?}", at(&a), at(&b))
}

/// One system's record for one pin (its verifier_sha256 and its PINS text), since the day it began. A new pin starts a new one
///, and old ones are kept.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Counts {
    pub name: String,
    pub sha: String,
    pub pins: String,
    pub since: i64,
    pub matched: u64,
    pub mismatched: u64,
    pub missing: u64,
    pub refused: u64,
    pub failed: u64,
    /// why this pin never decides again: a mismatch in proof first. Cleared only by hand, or by pinning a new verifier
    pub dropped: Option<String>,
}
impl Counts {
    pub fn json(&self) -> Value {
        obj(vec![
            ("name", s(&self.name)),
            ("verifier_sha256", s(&self.sha)),
            ("pins", s(&self.pins)),
            ("since", int(self.since)),
            ("match", int(self.matched as i64)),
            ("mismatch", int(self.mismatched as i64)),
            ("missing", int(self.missing as i64)),
            ("refused", int(self.refused as i64)),
            ("failed", int(self.failed as i64)),
            ("dropped", self.dropped.as_ref().map(|d| s(d)).unwrap_or(Value::Null)),
        ])
    }
    fn from(v: &Value) -> Option<Counts> {
        let t = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|x| x.to_string());
        let n = |k: &str| v.get(k).and_then(|x| x.as_int()).filter(|x| *x >= 0);
        Some(Counts {
            name: t("name")?,
            sha: t("verifier_sha256")?,
            pins: t("pins")?,
            since: n("since")?,
            matched: n("match")? as u64,
            mismatched: n("mismatch")? as u64,
            missing: n("missing")? as u64,
            refused: n("refused")? as u64,
            failed: n("failed")? as u64,
            dropped: match v.get("dropped") {
                None | Some(Value::Null) => None,
                Some(d) => Some(d.as_str()?.to_string()),
            },
        })
    }
}

/// The record file, `<dir>/proofs.json`: every system's counts, per pin. One that can't be read stops the start: it holds which pins may
/// no longer decide.
#[derive(Clone, Debug, Default)]
pub struct Record {
    pub path: String,
    pub all: Vec<Counts>,
}
impl Record {
    pub fn load(dir: &str) -> Result<Record, String> {
        let path = format!("{}/proofs.json", dir);
        let d = match std::fs::read(&path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Record { path, all: vec![] }),
            Err(e) => return Err(e.to_string()),
        };
        let j = json::parse_bytes(&d)?;
        let all = j
            .get("systems")
            .and_then(|x| x.as_arr())
            .ok_or("no \"systems\" list")?
            .iter()
            .map(Counts::from)
            .collect::<Option<Vec<_>>>()
            .ok_or("a system's record doesn't read")?;
        Ok(Record { path, all })
    }
    /// written whole: a temporary file, synced, then renamed over the old one
    pub fn save(&self) -> Result<(), String> {
        let j = json::dump(&obj(vec![("systems", Value::Arr(self.all.iter().map(|c| c.json()).collect()))]));
        let t = format!("{}.tmp", self.path);
        let w = || -> std::io::Result<()> {
            let mut o = std::fs::File::create(&t)?;
            o.write_all(j.as_bytes())?;
            o.sync_all()?;
            std::fs::rename(&t, &self.path)
        };
        w().map_err(|e| e.to_string())
    }
    /// this pin's record; a new one starts now if there is none (bool: it is new)
    pub fn at(&mut self, name: &str, sha256: &str, pins: &str) -> (&mut Counts, bool) {
        match self.all.iter().position(|c| c.name == name && c.sha == sha256 && c.pins == pins) {
            Some(i) => (&mut self.all[i], false),
            None => {
                self.all.push(Counts { name: name.into(), sha: sha256.into(), pins: pins.into(), since: wall() as i64, ..Counts::default() });
                let n = self.all.len() - 1;
                (&mut self.all[n], true)
            }
        }
    }
}

/// one configured system as the checker runs it
pub struct System {
    pub cfg: ProofCfg,
    pub v: Box<dyn Verify>,
    /// when its last refusal ALARM was said (the checker's clock)
    pub last_alarm: f64,
}

/// One chain's "proofs", beside its "rules": {"mode", "systems", "proof_first_ack", "max_bytes"}, every one optional. No "proofs" at
/// all is "re-run".
///   mode             "re-run" (the default), "both" or "proof first": the miner's switch, read once at start
///   systems          the proof systems, each {"name", "verifier", "verifier_sha256", "pins", "role"}, role "compare" (the default) or
///                    "decide". Each verifier runs as the rules program does, in the same box, with the same limits
///   proof_first_ack  the verifier_sha256 of each system the operator lets decide in "proof first"
///   max_bytes        the most bytes of proof read from a source (MAX_PROOF)
#[derive(Clone, Debug)]
pub struct Settings {
    pub mode: Mode,
    pub systems: Vec<ProofCfg>,
    pub ack: Vec<String>,
    pub max_bytes: usize,
}
impl Default for Settings {
    fn default() -> Settings {
        Settings { mode: Mode::Rerun, systems: vec![], ack: vec![], max_bytes: MAX_PROOF }
    }
}

/// a chain's "proofs", read from the object that holds its "rules". In "re-run" the systems are read but never run.
pub fn settings(chain: &Value, rules: &RulesCfg, dir: &str) -> Result<Settings, Stop> {
    let st = |w: &str| Stop(format!("settings: \"proofs\": {}", w));
    let p = match chain.get("proofs") {
        None | Some(Value::Null) => return Ok(Settings::default()),
        Some(p) => p,
    };
    let mut k = p.keys();
    k.retain(|x| !["mode", "systems", "proof_first_ack", "max_bytes"].contains(x));
    if !p.is_obj() || !k.is_empty() {
        return Err(st("it takes \"mode\", \"systems\", \"proof_first_ack\" and \"max_bytes\", nothing else"));
    }
    let mode = match p.get("mode") {
        None | Some(Value::Null) => Mode::Rerun,
        Some(Value::Str(m)) if m == "re-run" => Mode::Rerun,
        Some(Value::Str(m)) if m == "both" => Mode::Both,
        Some(Value::Str(m)) if m == "proof first" => Mode::ProofFirst,
        Some(_) => return Err(st("\"mode\" must be \"re-run\", \"both\" or \"proof first\"")),
    };
    let texts = |key: &str| -> Result<Vec<Value>, Stop> {
        match p.get(key) {
            None | Some(Value::Null) => Ok(vec![]),
            Some(l) => l.as_arr().cloned().ok_or_else(|| st(&format!("{:?} must be a list", key))),
        }
    };
    let text = |e: &Value, key: &str| -> Result<String, Stop> { e.get(key).and_then(|x| x.as_str()).map(|x| x.to_string()).ok_or_else(|| st(&format!("each system's {:?} must be text", key))) };
    let mut systems: Vec<ProofCfg> = vec![];
    for e in &texts("systems")? {
        let mut k = e.keys();
        k.retain(|x| *x != "role");
        k.sort();
        if !e.is_obj() || k != ["name", "pins", "verifier", "verifier_sha256"] {
            return Err(st("each system takes \"name\", \"verifier\", \"verifier_sha256\", \"pins\" and \"role\", nothing else"));
        }
        let name = text(e, "name")?;
        if !good_name(&name) || systems.iter().any(|x| x.name == name) {
            return Err(st(&format!("system {:?}: a name is lowercase letters, digits and -, at most 32, and each is used once", name)));
        }
        let role = match e.get("role") {
            None | Some(Value::Null) => Role::Compare,
            Some(Value::Str(r)) if r == "compare" => Role::Compare,
            Some(Value::Str(r)) if r == "decide" => Role::Decide,
            Some(_) => return Err(st(&format!("system {:?}: \"role\" must be \"compare\" or \"decide\"", name))),
        };
        let verifier = RulesCfg { program: text(e, "verifier")?, program_sha256: text(e, "verifier_sha256")?, crash: format!("{}/crash-{}.job", dir, name), save: None, ..rules.clone() };
        systems.push(ProofCfg { name, verifier, pins: text(e, "pins")?, role });
    }
    if mode != Mode::Rerun && systems.is_empty() {
        return Err(st(&format!("\"mode\" {:?} needs at least one system", mode.name())));
    }
    let ack = texts("proof_first_ack")?.iter().map(|a| a.as_str().map(|x| x.to_string())).collect::<Option<Vec<_>>>().ok_or_else(|| st("\"proof_first_ack\" must list text"))?;
    let max_bytes = match p.get("max_bytes") {
        None | Some(Value::Null) => MAX_PROOF,
        Some(Value::Num(n)) => n.parse::<usize>().ok().filter(|x| *x > 0).ok_or_else(|| st("\"max_bytes\" must be a whole number above 0"))?,
        Some(_) => return Err(st("\"max_bytes\" must be a whole number above 0")),
    };
    Ok(Settings { mode, systems, ack, max_bytes })
}

/// "proof first", for a chain or settings it can't be used with: a stop at start, never a quiet fall back to the re-run
pub fn proof_stop(c: &Settings, f: &Format) -> Option<String> {
    if c.mode != Mode::ProofFirst {
        return None;
    }
    if !(f.kind == Kind::FreeBank && f.header_names_bundle) {
        return Some("settings: \"proof first\" is for a chain whose header names its bundle (FreeBank's kind) only, for now. A Thunder-kind chain votes only once its second opinion agrees, and that runs with the re-run, so a proof can't make it vote sooner: use \"both\" to compare proofs with the re-run".into());
    }
    let decide: Vec<&ProofCfg> = c.systems.iter().filter(|p| p.role == Role::Decide).collect();
    if decide.is_empty() {
        return Some("settings: \"proof first\" needs a proof system with \"role\": \"decide\"".into());
    }
    for p in decide {
        let sha256 = &p.verifier.program_sha256;
        if !reviewed(sha256) {
            return Some(format!("settings: \"proof first\" is refused: the verifier for proof system {:?} is not on this release's list of reviewed verifiers, and no real verifier exists yet. Use \"both\" to compare its proofs with the re-run", p.name));
        }
        if !c.ack.iter().any(|a| a == sha256) {
            return Some(format!("settings: \"proof first\" lets proof system {:?} decide blocks before this checker has re-run them, and the five conditions for letting proofs decide hold for no proof system yet. To accept that, list its verifier_sha256 in \"proof_first_ack\". A new verifier needs a new acknowledgement", p.name));
        }
    }
    None
}
