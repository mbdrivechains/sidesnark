//! SideSnark: back a sidechain's withdrawal bundles by rule, not by judgment.
//!
//!   sidesnark run <settings.json> [--rebuild]   the checker
//!   sidesnark watchdog <settings.json>          clears the votes when the checker has stopped responding
//!   sidesnark box <cpu s> <MB> <program>        the sandbox the rules program runs in
//!
//! It votes by acking bundles one by one, so it sets the enforcer's bundle policy to NONE. That policy has no slot: it also turns off
//! automatic votes (Known or All) for every other sidechain this miner votes on. A policy per slot would be a change to the enforcer.
//!
//! Known mode ("bundle_mode": "known", known.rs) is for pools that keep the enforcer's default policy, KNOWN: it hands over only the
//! bundles it judges valid and checks the enforcer's template; on doubt it sets NONE, again for every sidechain, and acks by ID.
//!
//! It also guards its slot: a proposal to take it over is flagged, and never acked by the enforcer's own setting (checker.rs, "the
//! takeover guard").
//!
//! One program watches every chain the miner backs: a settings file with "chains" lists them, one ruleset each (group.rs). A file in the
//! one-chain shape runs as before.

mod blake3;
mod checker;
mod config;
mod enforcer;
mod fetch;
mod format;
mod group;
mod http;
mod json;
mod known;
mod mmr;
mod overrides;
mod proofs;
mod rules;
mod sandbox;
mod state;
mod sys;
mod thunder_header;
mod util;
#[cfg(test)]
mod tests;

use checker::{Checker, Fail, VOTE_LOCK};
use config::{is_known, own_slots, read_all, Cfg};
use enforcer::{clear_votes_in, CallFailed, Enforcer, Rpc};
use group::Group;
use std::io::Write;
use std::time::Duration;

fn out(s: &str) {
    // printing can fail too, on a full disk: never let that end anything
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{}", s);
    let _ = o.flush();
}

fn sleep(s: f64) {
    std::thread::sleep(Duration::from_secs_f64(s.max(0.0)));
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let code = match a.get(1).map(|s| s.as_str()) {
        Some("run") if a.len() >= 3 => run(&a[2], a[3..].iter().any(|x| x == "--rebuild")),
        Some("watchdog") if a.len() == 3 => watchdog(&a[2]),
        Some("box") => sandbox::run(&a[2..]),
        _ => {
            eprintln!("usage: sidesnark run <settings.json> [--rebuild] | watchdog <settings.json> | box <cpu s> <MB> <program>");
            2
        }
    };
    std::process::exit(code);
}

/// the settings and the hash of the very bytes read: a later change is an ALARM
fn read_settings_hashed(p: &str) -> Result<(json::Value, String), String> {
    let d = std::fs::read(p).map_err(|e| format!("can't read the settings ({})", e))?;
    let v = json::parse_bytes(&d).map_err(|e| format!("the settings don't read ({})", e))?;
    Ok((v, util::hex(&util::sha(&d))))
}

fn read_settings(p: &str) -> Result<json::Value, String> {
    let d = std::fs::read(p).map_err(|e| format!("can't read the settings ({})", e))?;
    json::parse_bytes(&d).map_err(|e| format!("the settings don't read ({})", e))
}

/// the enforcer may start later than this program, or be restarting
fn patiently<T>(poll: f64, mut f: impl FnMut() -> Result<T, CallFailed>) -> T {
    let mut said = false;
    loop {
        match f() {
            Ok(x) => return x,
            Err(e) => {
                if !said {
                    out(&format!("waiting for the enforcer: {}", e.0.chars().take(200).collect::<String>()));
                }
                said = true;
                sleep(poll.max(0.1));
            }
        }
    }
}

/// After an ordinary stop or a crash: try for half a minute, then the watchdog has to.
fn clear_for_a_while(enf: &dyn Rpc, slots: &[i64]) -> Option<usize> {
    let give_up = util::monotonic() + 30.0;
    loop {
        if let Ok(n) = clear_votes_in(enf, slots) {
            return Some(n);
        }
        if util::monotonic() >= give_up {
            return None;
        }
        sleep(1.0);
    }
}

/// An ack or proposal whose call timed out may still be applied by the enforcer after the clearing: clear once more after a call's time
///. The watchdog covers whatever is left.
fn clear_late(enf: &dyn Rpc, slots: &[i64], n: Option<usize>) -> Option<usize> {
    if !checker::UNSURE.load(std::sync::atomic::Ordering::SeqCst) {
        return n;
    }
    sleep(enforcer::timeout_for("SetWithdrawalBundleAck") as f64 + 1.0);
    match clear_votes_in(enf, slots) {
        Ok(m) => Some(n.unwrap_or(0) + m),
        Err(_) => n,
    }
}

fn cleared(n: Option<usize>) -> String {
    match n {
        Some(n) => format!("cleared ({})", n),
        None => "NOT cleared: the enforcer didn't answer".into(),
    }
}

fn run(path: &str, rebuild: bool) -> i32 {
    sys::ignore_file_size_signal();
    let (cj, settings_sha) = match read_settings_hashed(path) {
        Ok(c) => c,
        Err(e) => {
            out(&format!("STOPPED: {}: no votes touched", e));
            return 3;
        }
    };
    let slots = match own_slots(&cj) {
        Ok(s) => s,
        Err(e) => {
            out(&format!("STOPPED: {}", e.0));
            return 3;
        }
    };
    let poll = cj.get("poll").and_then(|x| x.as_f64()).unwrap_or(1.0);
    let addr = cj.get("enforcer").and_then(|x| x.as_str()).map(|s| s.to_string());
    let (cfgs, multi) = match read_all(&cj) {
        Ok(c) => c,
        Err(e) => {
            // old votes from an earlier run may still be in the enforcer: after a Stop the operator must look, so wait for it
            if addr.is_some() {
                known_end(&cj, "stopped: the settings don't read");
            }
            let n = addr.map(|a| patiently(poll, || clear_votes_in(&Enforcer { addr: a.clone() }, &slots)));
            out(&format!("STOPPED: {}: votes {}", e.0, cleared(n)));
            return 3;
        }
    };
    // what holds for the whole program is the same in every chain's settings (GLOBAL_KEYS)
    let cfg = cfgs[0].clone();
    // the program's folder: known mode writes its record there before any checker starts, so a first start mustn't find it missing
    if multi || cfg.known {
        if let Err(e) = std::fs::create_dir_all(&cfg.gdir) {
            let n = patiently(poll, || clear_votes_in(&Enforcer { addr: cfg.enforcer.clone() }, &slots));
            out(&format!("STOPPED: can't make {}: {}: votes {}", cfg.gdir, e, cleared(Some(n))));
            return 3;
        }
    }
    // A normal stop clears the votes like any other end. One thread waits for the stop signals; it ends the rules program,
    // takes the vote lock so no vote can follow, clears the votes and ends the process.
    let sigs = sys::block_stop_signals();
    {
        let (addr, slots, dir, cj) = (cfg.enforcer.clone(), slots.clone(), cfg.gdir.clone(), cj.clone());
        std::thread::spawn(move || {
            sys::wait_for_signal(&sigs);
            // no program starts after this, and the one running (if any) is named in CHILD
            let s = rules::SPAWN.lock().unwrap_or_else(|e| e.into_inner());
            let child = rules::CHILD.load(std::sync::atomic::Ordering::SeqCst);
            sys::kill_group(child);
            sys::kill_hard(child);
            std::mem::forget(s);
            checker::STOPPING.store(true, std::sync::atomic::Ordering::SeqCst);
            let g = VOTE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            known_end(&cj, "stopped");
            let e = Enforcer { addr };
            let n = clear_for_a_while(&e, &slots);
            let n = clear_late(&e, &slots, n);
            out(&format!("stopped: votes {}", cleared(n)));
            guard_said(&dir);
            known_said(&cj);
            std::mem::forget(g);
            std::process::exit(0);
        });
    }
    let enf = Enforcer { addr: cfg.enforcer.clone() };
    let pol = patiently(cfg.poll, || {
        let st = enf.p("GetBlockProducerState", &json::obj(vec![]))?;
        Ok(st.get("withdrawalBundlePolicy").and_then(|x| x.as_str()).unwrap_or("?").to_string())
    });
    if cfg.known {
        // before NONE: what the enforcer stores shows only while it is at KNOWN. Trouble found doesn't stop the start: it starts down,
        // at NONE (ack mode for its slot), and never leaves KNOWN behind
        let tpls = known::TemplateServer { addr: cfg.template_addr.clone().unwrap_or_default() };
        for l in patiently(cfg.poll, || known::at_start_all(&enf, &tpls, &cfg.gdir, &slots)) {
            out(&l);
        }
        out("known mode: a start begins at NONE, for every sidechain; the enforcer's bundle policy goes back to KNOWN once a cycle finds it clean");
        out(&format!("known mode: it reads the enforcer's templates at {}. The pool must mine from that same server (the enforcer's --serve-rpc-addr): KNOWN steers only blocks built from this enforcer's templates, and does nothing for a pool that mines from another server's", tpls.addr));
    } else if !pol.ends_with("NONE") {
        out(&format!(
            "note: the enforcer's bundle policy was {}. This checker sets it to NONE, which turns off automatic votes for every sidechain, not only {}",
            pol,
            slots_and(&slots)
        ));
    }
    let n = patiently(cfg.poll, || clear_votes_in(&enf, &slots));
    out(&format!("start: cleared {} old votes", n));

    let watch = Some((path.to_string(), settings_sha));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || body(cfgs, multi, rebuild, watch)));
    // Whatever ends it, the votes go first. After a Stop the operator must look, so wait for the enforcer as long as it takes; after a
    // crash, for half a minute, then the watchdog has to.
    checker::STOPPING.store(true, std::sync::atomic::Ordering::SeqCst);
    let g = VOTE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    known_end(
        &cj,
        match &r {
            Ok(Fail::Stop(_)) => "stopped",
            _ => "crashed",
        },
    );
    let code = match r {
        Ok(Fail::Stop(e)) => {
            let n = patiently(cfg.poll, || clear_votes_in(&enf, &slots));
            let n = clear_late(&enf, &slots, Some(n));
            out(&format!("STOPPED: {}: votes {}", e, cleared(n)));
            3
        }
        Ok(Fail::Crash(e)) => {
            let n = clear_late(&enf, &slots, clear_for_a_while(&enf, &slots));
            out(&format!("CRASHED: {}: votes {}", e, cleared(n)));
            1
        }
        Ok(Fail::Call(e)) => {
            let n = clear_late(&enf, &slots, clear_for_a_while(&enf, &slots));
            out(&format!("CRASHED: the enforcer: {}: votes {}", e.0, cleared(n)));
            1
        }
        Err(p) => {
            let why = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
            let n = clear_late(&enf, &slots, clear_for_a_while(&enf, &slots));
            out(&format!("CRASHED: {}: votes {}", why, cleared(n)));
            1
        }
    };
    guard_said(&cfg.gdir);
    known_said(&cj);
    drop(g);
    code
}

/// Known mode at an end: its record says down before the votes are cleared, which sets NONE (written first, like the takeover guard's)
fn known_end(cj: &json::Value, why: &str) {
    if let (true, Some(dir)) = (is_known(cj), cj.get("dir").and_then(|d| d.as_str())) {
        if let Some(t) = known::down_at(dir, why) {
            out(&format!("ALARM: {}", t));
        }
    }
}

/// Known mode's NONE outlasts the checker, on purpose: say so at every end, and when the watchdog finds it dead.
fn known_said(cj: &json::Value) {
    if let (true, Some(dir)) = (is_known(cj), cj.get("dir").and_then(|d| d.as_str())) {
        out(&known::note(dir));
    }
}

/// The takeover guard's changes outlast the checker, on purpose: say so at every end, and when the watchdog finds it dead.
fn guard_said(dir: &str) {
    if let Some(n) = checker::guard_note(dir) {
        out(&n);
    }
}

/// "slot 130"; "slots 2 and 130"
fn slots_and(v: &[i64]) -> String {
    let t: Vec<String> = v.iter().map(|x| x.to_string()).collect();
    match t.len() {
        1 => format!("slot {}", t[0]),
        n => format!("slots {} and {}", t[..n - 1].join(", "), t[n - 1]),
    }
}

/// Each chain keeps its own folder, and none is the program's: checked by what the folders are on disk (device and inode), so a
/// link or an odd spelling of one path can't make two chains share a record and delete each other's states
fn one_folder_each(cs: &[Checker]) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let id = |d: &str| std::fs::metadata(d).map(|m| (m.dev(), m.ino())).map_err(|e| format!("can't look at {}: {}", d, e));
    let mut seen = vec![(id(&cs[0].cfg.gdir)?, "the program's own folder".to_string())];
    for c in cs {
        let i = id(&c.dir)?;
        if let Some((_, who)) = seen.iter().find(|(x, _)| *x == i) {
            return Err(format!("slot {}: its folder ({}) is {}: each chain keeps its own record", c.slot, c.dir, who));
        }
        seen.push((i, format!("slot {}'s folder", c.slot)));
    }
    Ok(())
}

/// The checker's life, for every chain in the settings. Returns only how it ended.
fn body(cfgs: Vec<Cfg>, multi: bool, rebuild: bool, settings: Option<(String, String)>) -> Fail {
    let poll = cfgs[0].poll;
    let watchdog_seconds = cfgs[0].watchdog_seconds;
    let mk = |cfg: &Cfg| -> Result<Checker, Fail> {
        let rules = rules::Rules { cfg: cfg.rules.clone() };
        Checker::new(cfg.clone(), Box::new(Enforcer { addr: cfg.enforcer.clone() }), Box::new(rules), rebuild)
    };
    // in a program of several chains, a chain's trouble at start says which chain. A chain's own files (its folder, its record) that
    // fail at start stop the program with the chain named, for the operator to fix or take out of "chains": not a crash restarted
    // forever that never says which chain
    let named = |cfg: &Cfg, f: Fail| match f {
        Fail::Stop(e) if multi => Fail::Stop(format!("slot {}: {}", cfg.slot, e)),
        Fail::Crash(e) if multi => Fail::Stop(format!("slot {}: {}. Fix this chain's folder, or take it out of \"chains\", and start again", cfg.slot, e)),
        f => f,
    };
    // before any program runs, a verifier's pins job included: a clear stop, not CANTTELL for every block, and no crash's memory sent
    // to a core-dump handler
    if let Some(m) = sandbox::core_dump_risk() {
        return Fail::Stop(m);
    }
    let mut cs = vec![];
    let mut need: f64 = 0.0;
    for cfg in &cfgs {
        let c = loop {
            match mk(cfg) {
                Ok(c) => break c,
                Err(Fail::Call(e)) => {
                    out(&format!("waiting for the enforcer: {}", e.0));
                    sleep(poll.max(0.1));
                }
                Err(f) => return named(cfg, f),
            }
        };
        if c.slot != cfg.slot {
            return named(cfg, Fail::Stop("the data file is for another slot".into()));
        }
        if let Err(e) = c.rules.check_pin() {
            return named(cfg, e.into());
        }
        if let Some(Err(e)) = c.second.as_ref().map(|s| s.check_pin()) {
            return named(cfg, e.into());
        }
        for t in c.kind_notes() {
            out(&if multi { format!("slot {}: {}", c.slot, t) } else { t.to_string() });
        }
        // the proof slot: each verifier's pin and its PINS line, before any block (proofs.rs)
        let mut c = c;
        match c.start_proofs() {
            Ok(notes) => {
                for n in notes {
                    out(&if multi { format!("slot {}: {}", c.slot, n) } else { n });
                }
            }
            Err(e) => return named(cfg, e),
        }
        // the heartbeat follows each chain's judging, so the longest one counts
        need = need.max(c.budget + 4.0 * cfg.rules.cpu_seconds + 5.0 + rules::ASK_WAIT);
        // the start cleared every vote: a beat now tells a watchdog already clearing (the checker was down long) that one runs
        // again, so it doesn't undo the first cycle's KNOWN or acks. Making a checker can take a while, so after each
        c.beat_quietly();
        cs.push(c);
    }
    if multi {
        if let Err(e) = one_folder_each(&cs) {
            return Fail::Stop(e);
        }
    }
    if need > watchdog_seconds {
        out(&format!("careful: a slow block can take this checker {} s, and the watchdog waits only {} s", need as i64, watchdog_seconds as i64));
    }
    let mut g = Group::new(cs, multi);
    g.cs[0].settings = settings; // one settings file for the program
    let mut seen: Option<String> = None;
    loop {
        g.watch_settings();
        let step = (|| -> Result<(), Fail> {
            let tip = {
                let c = &mut g.cs[0];
                c.eca.tip_hash(c.enf.as_ref())?
            };
            let poke = format!("{}/poke", g.cs[0].cfg.gdir);
            if std::path::Path::new(&poke).exists() {
                // "try everything again now"
                let _ = std::fs::remove_file(&poke);
                for c in g.cs.iter_mut() {
                    c.again.clear();
                }
                seen = None;
            }
            // a takeover guard whose call failed is asked again at every poll, not only at the next block (it may have to keep a
            // takeover out of that block)
            // known mode's check, when eCash moved while it read: again at every poll, not only at the next block
            if Some(&tip) != seen.as_ref() || g.due() {
                g.cycle()?;
                seen = Some(tip);
            }
            // no beat while the last cycle failed: it runs again at the next poll (seen is cleared below), and beats once it ends
            if g.cs[0].ok {
                g.beat()?;
            }
            Ok(())
        })();
        match step {
            Ok(()) => {}
            Err(Fail::Call(e)) => {
                // the cycle runs again at the next poll, whatever the tip: a failed recheck (known mode's, say) isn't left until the
                // next eCash block
                seen = None;
                // always a pause: an enforcer that refuses at once must not be asked in a tight loop
                let t: String = e.0.chars().take(200).collect();
                let o: String = e.0.chars().take(60).collect();
                g.say("ALARM", &format!("the enforcer didn't answer: {}", t), Some(o));
                sleep(poll.max(0.1));
                continue;
            }
            Err(f) => return f,
        }
        if !g.asks() {
            sleep(poll);
        }
    }
}

/// A separate program that clears the votes when the checker has stopped responding. Votes stay in the enforcer's database, so
/// without this a dead checker would keep voting for whatever it last chose. It times the heartbeat by its own steady clock, from
/// when the file last changed, so a clock step can't fool it.
fn watchdog(path: &str) -> i32 {
    sys::ignore_file_size_signal();
    let cj = match read_settings(path) {
        Ok(c) => c,
        Err(e) => {
            out(&format!("STOPPED: {}", e));
            return 3;
        }
    };
    let slots = match own_slots(&cj) {
        // never clear another sidechain's votes
        Ok(s) => s,
        Err(e) => {
            out(&format!("STOPPED: {}", e.0));
            return 3;
        }
    };
    // the checker's own default: a missing setting must not stop the watchdog
    let wait = cj.get("watchdog_seconds").and_then(|x| x.as_f64()).unwrap_or(120.0);
    let (addr, dir) = match (cj.get("enforcer").and_then(|x| x.as_str()), cj.get("dir").and_then(|x| x.as_str())) {
        (Some(a), Some(d)) => (a.to_string(), d.to_string()),
        _ => {
            out("STOPPED: the settings need \"enforcer\" and \"dir\"");
            return 3;
        }
    };
    let enf = Enforcer { addr };
    let (mut seen, mut since, mut dead): (Option<Vec<u8>>, f64, bool) = (None, util::monotonic(), false);
    loop {
        let beat = std::fs::read(format!("{}/heartbeat", dir)).ok();
        if beat != seen {
            seen = beat;
            since = util::monotonic();
        }
        if util::monotonic() - since > wait {
            let first = !dead;
            // known mode: its record says down before NONE (clear_votes), so a restarted checker puts KNOWN back only once clean
            if is_known(&cj) {
                if let (Some(t), true) = (known::down_at(&dir, "no sign of the checker: the watchdog set NONE"), first) {
                    out(&format!("{} ALARM: {}", util::clock_text(), t));
                }
            }
            match clear_votes_in(&enf, &slots) {
                Ok(n) => {
                    if n > 0 || !dead {
                        out(&format!("{} ALARM: no sign of the checker: cleared {} votes", util::clock_text(), n));
                    }
                    dead = true;
                }
                Err(e) => out(&format!("ALARM: can't reach the enforcer: {}", e.0.chars().take(100).collect::<String>())),
            }
            // the proposal setting too: under ALL, a takeover of a watched slot that nobody guards would be acked
            match checker::watchdog_guard_all(&enf, &dir, &slots) {
                Ok(Some(t)) => {
                    let l = format!("{} ALARM: {}", util::clock_text(), t);
                    out(&l);
                    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(format!("{}/alarms.log", dir)) {
                        let _ = writeln!(f, "{}", l);
                    }
                }
                Ok(None) => {}
                Err(e) => out(&format!("ALARM: can't read or set the enforcer's proposal setting: {}", e.0.chars().take(100).collect::<String>())),
            }
            if first && dead {
                guard_said(&dir);
                known_said(&cj);
            }
        } else {
            dead = false;
        }
        sleep(1.0);
    }
}
