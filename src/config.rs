//! The miner's settings file, read once at start. A missing setting the checker needs is a Stop at start, not a failure the first
//! time it is used.

use crate::enforcer::Stop;
use crate::json::Value;
use crate::rules::RulesCfg;

#[derive(Clone, Debug)]
pub struct Cfg {
    pub slot: i64,
    pub enforcer: String,
    pub dir: String,
    pub format: String,
    pub format_sha256: String,
    pub sources: Vec<String>,
    pub source_timeout: f64,
    pub max_block: usize,
    pub max_evidence: usize,
    pub rules: RulesCfg,
    pub depth: i64,
    pub min_lead: i64,
    pub max_unmatched: i64,
    pub propose: bool,
    pub propose_every: i64,
    pub poll: f64,
    pub retry_seconds: f64,
    pub cycle_seconds: Option<f64>,
    pub watchdog_seconds: f64,
    pub doubt_blocks: i64,
    pub doubt_seconds: f64,
    /// known mode (known.rs): "bundle_mode": "known", with "template_addr", the enforcer's template server (host:port), the one the pool
    /// mines from. Ack mode otherwise.
    pub known: bool,
    pub template_addr: Option<String>,
    /// "rules": {"second": {"program", "program_sha256"}}: a second program that must agree with the rules program on every block's
    /// bundles, for a chain whose header names no bundle (Thunder's kind). It runs as the rules program does, in the same box, with the
    /// same limits. It is written apart from the sidechain's own code, so one mistake would have to be made twice to pass.
    pub second: Option<RulesCfg>,
    /// "thunder_ack": true turns on a chain whose data file's kind is Thunder. Thunder support is off without it, because it hasn't yet
    /// been checked against a recording from Thunder's own node across a reorg (checker.rs, thunder_stop). Other kinds ignore it.
    pub thunder_ack: bool,
    /// "proofs": the proof slot's settings for this chain, beside "rules" (proofs.rs, Settings): the miner's switch and the proof systems
    pub proofs: crate::proofs::Settings,
    /// the folder for what belongs to the whole program, not one chain: the heartbeat, the takeover guard's record, known mode's record,
    /// alarms.log and the poke file. The chain's own folder in the one-chain shape; the top-level "dir" with "chains"
    pub gdir: String,
}

/// Why the checker can't read from this source, or None. It reads an http:// address, and anything else without "://" as a local
/// folder; a mistyped address would otherwise be read as a folder that never holds a block.
pub fn source_problem(src: &str) -> Option<&'static str> {
    if src.is_empty() {
        return Some("is empty");
    }
    if src.starts_with("http://") {
        return match crate::http::split_url(src) {
            Some(_) => None,
            None => Some("isn't an address it can use: http://host[:port][/path], with no user name or password"),
        };
    }
    if src.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        return Some("this checker has no TLS (it uses Rust's standard library only): use http:// or a local folder. Plain HTTP is enough: a block counts only if it matches what eCash committed to, so whoever sits on the link can hold the checker up but can't fool it");
    }
    if src.contains("://") {
        return Some("only http:// addresses (in lower case) and local folders are read; give a folder as a plain path");
    }
    None
}

fn need<'a>(v: &'a Value, k: &str) -> Result<&'a Value, Stop> {
    v.get(k).ok_or_else(|| Stop(format!("settings: {:?} is missing", k)))
}
fn text(v: &Value, k: &str) -> Result<String, Stop> {
    need(v, k)?.as_str().map(|s| s.to_string()).ok_or_else(|| Stop(format!("settings: {:?} must be text", k)))
}
fn num(v: &Value, k: &str) -> Result<f64, Stop> {
    need(v, k)?.as_f64().ok_or_else(|| Stop(format!("settings: {:?} must be a number", k)))
}
fn whole(v: &Value, k: &str) -> Result<i64, Stop> {
    need(v, k)?.as_int().ok_or_else(|| Stop(format!("settings: {:?} must be a whole number", k)))
}
fn opt_num(v: &Value, k: &str) -> Result<Option<f64>, Stop> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(x) => x.as_f64().map(Some).ok_or_else(|| Stop(format!("settings: {:?} must be a number", k))),
    }
}

impl Cfg {
    pub fn from_json(c: &Value) -> Result<Cfg, Stop> {
        let r = need(c, "rules")?;
        let cpu = need(r, "cpu_seconds")?;
        let mem = need(r, "memory_mb")?;
        let dir = text(c, "dir")?;
        let rules = RulesCfg {
            program: text(r, "program")?,
            program_sha256: text(r, "program_sha256")?,
            sandbox: match r.get("sandbox") {
                None | Some(Value::Null) => None,
                Some(s) => Some(s.as_str().ok_or_else(|| Stop("settings: \"sandbox\" must be text".into()))?.to_string()),
            },
            network: text(r, "network")?,
            family: text(r, "family")?,
            args: need(r, "args")?
                .as_arr()
                .ok_or_else(|| Stop("settings: \"args\" must be a list".into()))?
                .iter()
                .map(|a| a.as_str().map(|s| s.to_string()))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| Stop("settings: \"args\" must be text".into()))?,
            // whole numbers above 0, passed to the box as the checker read them, so its limits and the checker's deadline agree
            cpu_seconds: positive(cpu, "cpu_seconds")? as f64,
            cpu_text: positive(cpu, "cpu_seconds")?.to_string(),
            memory_mb: positive(mem, "memory_mb")?.to_string(),
            last_height: whole(r, "last_height")?,
            crash: format!("{}/crash.job", dir),
            save: r.get("save").and_then(|s| s.as_str()).map(|s| s.to_string()),
            max_reply: crate::rules::MAX_REPLY,
        };
        let second = match r.get("second") {
            None | Some(Value::Null) => None,
            Some(s2) => {
                let mut k = s2.keys();
                k.sort();
                if !s2.is_obj() || k != ["program", "program_sha256"] {
                    return Err(Stop("settings: \"second\" takes \"program\" and \"program_sha256\", nothing else".into()));
                }
                Some(RulesCfg { program: text(s2, "program")?, program_sha256: text(s2, "program_sha256")?, crash: format!("{}/crash2.job", dir), save: None, ..rules.clone() })
            }
        };
        let proofs = crate::proofs::settings(c, &rules, &dir)?;
        let sources = need(c, "sources")?
            .as_arr()
            .ok_or_else(|| Stop("settings: \"sources\" must be a list".into()))?
            .iter()
            .map(|a| a.as_str().map(|s| s.to_string()))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| Stop("settings: each source must be text".into()))?;
        // no sources, or no time for a cycle, would mean cycles back to back with no pause
        if sources.is_empty() {
            return Err(Stop("settings: \"sources\" must name at least one".into()));
        }
        for (i, src) in sources.iter().enumerate() {
            if let Some(why) = source_problem(src) {
                // a source with a user name in it is named by its place in the list, so its password isn't printed
                let shown = if src.contains('@') { format!("number {}", i + 1) } else { format!("{:?}", src) };
                return Err(Stop(format!("settings: source {}: {}", shown, why)));
            }
        }
        let budget = opt_num(c, "cycle_seconds")?.filter(|x| *x != 0.0).unwrap_or(opt_num(c, "watchdog_seconds")?.unwrap_or(120.0) / 2.0);
        if !(budget > 0.0 && budget.is_finite()) {
            return Err(Stop("settings: a cycle must have some time (cycle_seconds, or watchdog_seconds / 2, above 0)".into()));
        }
        let known = match c.get("bundle_mode") {
            None | Some(Value::Null) => false,
            Some(Value::Str(m)) if m == "ack" => false,
            Some(Value::Str(m)) if m == "known" => true,
            Some(_) => return Err(Stop("settings: \"bundle_mode\" must be \"ack\" or \"known\"".into())),
        };
        let template_addr = match c.get("template_addr") {
            None | Some(Value::Null) => None,
            Some(_) => Some(text(c, "template_addr")?),
        };
        if known && template_addr.is_none() {
            return Err(Stop("settings: known mode needs \"template_addr\", the address of the enforcer's template server (its --serve-rpc-addr, 127.0.0.1:8122 by default), which must be the server the pool mines from: it is how this checker sees what the pool's next block would back".into()));
        }
        Ok(Cfg {
            slot: whole(c, "slot")?,
            enforcer: text(c, "enforcer")?,
            dir,
            format: text(c, "format")?,
            format_sha256: text(c, "format_sha256")?,
            sources,
            source_timeout: num(c, "source_timeout")?,
            max_block: whole(c, "max_block")?.max(0) as usize,
            max_evidence: whole(c, "max_evidence")?.max(0) as usize,
            rules,
            depth: whole(c, "depth")?,
            min_lead: whole(c, "min_lead")?,
            max_unmatched: whole(c, "max_unmatched")?,
            propose: match (c.get("propose"), known) {
                // known mode backs a bundle only by handing it over
                (None | Some(Value::Null), true) => true,
                (Some(Value::Bool(b)), _) => known || *b,
                (None, false) => return Err(Stop("settings: \"propose\" is missing".into())),
                _ => return Err(Stop("settings: \"propose\" must be true or false, JSON's own (text such as \"false\" isn't read)".into())),
            },
            propose_every: whole(c, "propose_every")?,
            poll: num(c, "poll")?,
            retry_seconds: opt_num(c, "retry_seconds")?.unwrap_or(1.0),
            // 0 counts as unset
            cycle_seconds: opt_num(c, "cycle_seconds")?.filter(|x| *x != 0.0),
            watchdog_seconds: opt_num(c, "watchdog_seconds")?.unwrap_or(120.0),
            doubt_blocks: v_or(c, "doubt_blocks", 3)?,
            doubt_seconds: opt_num(c, "doubt_seconds")?.unwrap_or(600.0),
            known,
            template_addr,
            second,
            thunder_ack: match c.get("thunder_ack") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                _ => return Err(Stop("settings: \"thunder_ack\" must be true or false, JSON's own".into())),
            },
            proofs,
            gdir: text(c, "dir")?,
        })
    }
}

/// a JSON whole number above 0: not text, not true or false
fn positive(v: &Value, k: &str) -> Result<i64, Stop> {
    match v {
        Value::Num(n) => n.parse::<i64>().ok().filter(|n| *n > 0),
        _ => None,
    }
    .ok_or_else(|| Stop(format!("settings: {:?} must be a whole number above 0", k)))
}

fn v_or(c: &Value, k: &str, d: i64) -> Result<i64, Stop> {
    match c.get(k) {
        None | Some(Value::Null) => Ok(d),
        Some(x) => x.as_int().ok_or_else(|| Stop(format!("settings: {:?} must be a whole number", k))),
    }
}

/// Settings that hold for the whole program, never for one chain: with "chains", at the top only. One enforcer, one bundle mode, one
/// cycle, one watchdog.
pub const GLOBAL_KEYS: [&str; 10] = ["enforcer", "template_addr", "bundle_mode", "poll", "retry_seconds", "cycle_seconds", "watchdog_seconds", "doubt_blocks", "doubt_seconds", "chains"];

/// One program for every chain the miner backs. The settings of each chain, as a checker of one chain reads them: the
/// file itself in the one-chain shape; with "chains", each entry laid over the top-level keys, which are defaults for every chain (an
/// entry's key replaces the top-level one whole). An entry without "dir" gets the top-level "dir"/<slot>. -> (each chain's settings,
/// whether the file has "chains")
pub fn per_chain(c: &Value) -> Result<(Vec<Value>, bool), Stop> {
    let list = match c.get("chains") {
        None => return Ok((vec![c.clone()], false)),
        Some(l) => l.as_arr().filter(|l| !l.is_empty()).ok_or_else(|| Stop("settings: \"chains\" must be a list of at least one chain".into()))?,
    };
    if c.get("slot").is_some() || c.get("format").is_some() {
        return Err(Stop("settings: with \"chains\", each chain names its own \"slot\" and \"format\"; neither goes at the top".into()));
    }
    let top = text(c, "dir")?;
    let base: Vec<(String, Value)> = match c {
        Value::Obj(kv) => kv.iter().filter(|(k, _)| k != "chains").cloned().collect(),
        _ => return Err(Stop("settings: not an object".into())),
    };
    // a plain form: "/d/./9", "/d//9" and "/d/9/" are all "/d/9", and a relative path is taken from the folder it starts in. Two
    // paths to one folder by a link are caught at start, by what they are on disk (main.rs)
    let norm = |d: &str| {
        let p = std::path::Path::new(d);
        let whole = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().map(|c| c.join(p)).unwrap_or_else(|_| p.to_path_buf()) };
        whole.components().collect::<std::path::PathBuf>().to_string_lossy().trim_end_matches('/').to_string()
    };
    let (mut out, mut slots, mut dirs) = (vec![], vec![], vec![norm(&top)]);
    for (i, e) in list.iter().enumerate() {
        let n = i + 1;
        let kv = match e {
            Value::Obj(kv) => kv,
            _ => return Err(Stop(format!("settings: chain {} must be an object", n))),
        };
        if let Some(k) = GLOBAL_KEYS.iter().find(|k| e.get(k).is_some()) {
            return Err(Stop(format!("settings: chain {}: {:?} goes at the top, for every chain", n, k)));
        }
        let slot = e.get("slot").and_then(|x| x.as_int()).ok_or_else(|| Stop(format!("settings: chain {}: \"slot\" must be a whole number", n)))?;
        if slots.contains(&slot) {
            return Err(Stop(format!("settings: slot {} is named twice in \"chains\"", slot)));
        }
        slots.push(slot);
        let mut m = base.clone();
        for (k, v) in kv {
            m.retain(|(x, _)| x != k);
            m.push((k.clone(), v.clone()));
        }
        let m = Value::Obj(m);
        let dir = match e.get("dir") {
            None => format!("{}/{}", norm(&top), slot),
            Some(_) => text(&m, "dir")?,
        };
        if dirs.contains(&norm(&dir)) {
            return Err(Stop(format!("settings: slot {}'s \"dir\" ({}) is the top-level one or another chain's: each chain keeps its own record", slot, dir)));
        }
        dirs.push(norm(&dir));
        let mut m = match m {
            Value::Obj(kv) => kv,
            _ => unreachable!(),
        };
        m.retain(|(x, _)| x != "dir");
        m.push(("dir".into(), Value::Str(dir)));
        out.push(Value::Obj(m));
    }
    Ok((out, true))
}

/// Every chain's settings read whole, the slots checked against their data files (own_slot), and the program's folder set. -> (each
/// chain's settings, whether the file has "chains")
pub fn read_all(c: &Value) -> Result<(Vec<Cfg>, bool), Stop> {
    let (each, multi) = per_chain(c)?;
    let gdir = text(c, "dir")?;
    let mut out = vec![];
    for e in &each {
        let mut cfg = Cfg::from_json(e)?;
        cfg.gdir = gdir.clone();
        out.push(cfg);
    }
    Ok((out, multi))
}

/// The slots whose votes this program and its watchdog may touch: every chain's, each only when its data file names the same slot as its
/// settings (own_slot). A file whose chains don't read touches none.
pub fn own_slots(c: &Value) -> Result<Vec<i64>, Stop> {
    let (each, _) = per_chain(c).map_err(|e| Stop(format!("{}: no votes touched", e.0)))?;
    each.iter().map(own_slot).collect()
}

/// The slot whose votes this checker and its watchdog may touch: only when the data file names the same one as the settings.
/// Otherwise a settings file copied for another sidechain would clear that sidechain's votes.
pub fn own_slot(c: &Value) -> Result<i64, Stop> {
    let f = c.get("format").and_then(|x| x.as_str()).ok_or_else(|| Stop("can't read the data file's slot (no format setting): no votes touched".into()))?;
    let d = std::fs::read(f).map_err(|e| Stop(format!("can't read the data file's slot ({}): no votes touched", e)))?;
    let s = crate::json::parse_bytes(&d)
        .ok()
        .and_then(|j| j.get("slot").and_then(|x| x.as_int()))
        .ok_or_else(|| Stop("can't read the data file's slot (not a slot): no votes touched".into()))?;
    let want = c.get("slot").and_then(|x| x.as_int()).ok_or_else(|| Stop("can't read the settings' slot: no votes touched".into()))?;
    if s != want {
        return Err(Stop(format!("the data file is for another slot ({}; the settings say {}): no votes touched", s, want)));
    }
    Ok(s)
}

/// known mode, as the raw settings say: the watchdog and the ends read it there, where the settings may not read whole
pub fn is_known(c: &Value) -> bool {
    c.get("bundle_mode").and_then(|m| m.as_str()) == Some("known")
}
