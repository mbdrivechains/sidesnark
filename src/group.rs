//! One program for every chain the miner backs, with one ruleset per sidechain. Each chain
//! keeps its own checker: its data file, rules program, mirrors, record and status.json, in its own folder. At each eCash block the
//! program runs them in turn: each follows and judges its blocks (the slow part), with a heartbeat after each; then each decides, on eCash
//! as it is then; then one vote step for all of them (ack mode: each acks its own slot; known mode: one decision for the enforcer, which
//! any chain's trouble takes down, known.rs); then the takeover guard, once, for every watched slot.
//!
//! A chain whose rules program, mirrors or data fail abstains as it always did, and the others vote on. A chain that can't go on (its
//! record can't be written, say) halts alone and abstains until a restart. What concerns the whole program stops all of it, as before:
//! the enforcer, the settings, the pins, the heartbeat, a crash.
//!
//! A settings file in the one-chain shape runs exactly as before (Checker::cycle), with its files where they always were.

use crate::checker::{Checker, Fail};
use crate::json::{self, float, int, obj, s, Value};
use crate::known::{known_status_all, known_vote_all, vote_all, Want};
use crate::overrides;
use crate::util::{monotonic, round3};

pub struct Group {
    pub cs: Vec<Checker>,
    /// the settings file has "chains": the program's own files go in the top-level folder, and status.json has a section per chain
    pub multi: bool,
    /// a chain halted in this cycle: cycle again at the next poll, so its slot's vote goes at once
    pub again: bool,
}

impl Group {
    /// The first chain keeps what belongs to the whole program: known mode's state and the takeover guard, which watches every slot.
    pub fn new(mut cs: Vec<Checker>, multi: bool) -> Group {
        if multi {
            let slots: Vec<i64> = cs.iter().map(|c| c.slot).collect();
            for (i, c) in cs.iter_mut().enumerate() {
                c.tag = format!("slot {}: ", c.slot);
                if i == 0 {
                    c.watch = slots.clone();
                } else {
                    c.watch = vec![];
                    c.known = None;
                    c.taken = None;
                }
            }
        }
        Group { cs, multi, again: false }
    }

    /// said for the whole program, not one chain
    pub fn say(&mut self, kind: &str, text: &str, once: Option<String>) {
        let t = std::mem::take(&mut self.cs[0].tag);
        self.cs[0].say(kind, text, once);
        self.cs[0].tag = t;
    }

    /// whether a cycle is due now, apart from a new eCash block: a guard call to try again, known mode's check to make again, a halt
    /// to act on, or a block some chain asks for again
    pub fn due(&self) -> bool {
        let c = &self.cs[0];
        self.again || c.guard_trouble.is_some() || c.known_recheck() || self.asks()
    }

    /// some chain asks a source again now
    pub fn asks(&self) -> bool {
        self.cs.iter().any(|c| {
            let now = c.now();
            c.why.keys().any(|m| c.due(m) <= now)
        })
    }

    /// the settings file changed while it runs: said once for the program
    pub fn watch_settings(&mut self) {
        let t = std::mem::take(&mut self.cs[0].tag);
        self.cs[0].watch_settings();
        self.cs[0].tag = t;
    }

    pub fn beat(&self) -> Result<(), Fail> {
        self.cs[0].beat()
    }

    /// A chain's own failure. A Crash (its record or its files) halts that chain alone: it abstains until a restart, and the others go
    /// on. A Stop is named by its chain and stops the program; anything else stops it as before.
    fn chain_failed(&mut self, i: usize, r: Result<(), Fail>) -> Result<(), Fail> {
        match r {
            Err(Fail::Crash(e)) => {
                let c = &mut self.cs[i];
                if c.halt.is_none() {
                    c.halt = Some(format!("this chain can't go on ({}): it abstains until a restart", e));
                    c.say("ALARM", &format!("can't go on: {}. This chain abstains until a restart; the others go on", e), None);
                    self.again = true;
                }
                Ok(())
            }
            Err(Fail::Stop(e)) => Err(Fail::Stop(format!("{}{}", self.cs[i].tag, e))),
            other => other,
        }
    }

    /// One cycle for every chain. Whether it ran to its end is kept (Checker::ok), and how many in a row failed after some chain's
    /// judging worked (Checker::fails): after FAILED_BEATS of them, no heartbeat until one runs to its end again.
    pub fn cycle(&mut self) -> Result<(), Fail> {
        self.cs[0].judged = false;
        let r = if self.multi { self.cycle_all() } else { self.cs[0].cycle() };
        let c = &mut self.cs[0];
        c.ok = r.is_ok();
        c.fails = if c.ok {
            0
        } else if c.judged {
            c.fails.saturating_add(1)
        } else {
            c.fails
        };
        r
    }

    fn cycle_all(&mut self) -> Result<(), Fail> {
        let t = monotonic();
        self.again = false;
        let n = self.cs.len();
        // the takeover guard first: it uses nothing the chains judge, and no slow or failing stage after it may delay or skip it
        let (takeovers, guard) = self.cs[0].guard_stage()?;
        // a takeover that went through halts the chain whose slot it took, before it judges or votes
        for i in 0..n {
            let now = self.cs[0].holders.get(&self.cs[i].slot).cloned();
            let r = self.cs[i].holder_check(now.as_ref());
            self.chain_failed(i, r)?;
        }
        for i in 0..n {
            let r = self.cs[i].follow_stage();
            let worked = r.is_ok();
            if worked {
                self.cs[0].judged = true;
            }
            self.chain_failed(i, r)?;
            // each chain's judging has its own time (its budget): the watchdog's wait is per chain. After a failed cycle, a beat only
            // for a chain whose judging worked, and only for FAILED_BEATS cycles in a row: one that keeps failing later must let the
            // watchdog clear
            if self.cs[0].ok || (worked && self.cs[0].may_beat()) {
                self.beat()?;
            }
        }
        let mut wants: Vec<Want> = vec![];
        let mut whys = vec![];
        for i in 0..n {
            let (w, tx, why) = self.cs[i].decide_stage()?;
            wants.push((w, tx));
            whys.push(why);
        }
        // the operator's override last: the miner has the last word (overrides.rs). One read for every chain
        let o = overrides::read(&self.cs[0].cfg.gdir);
        let slots: Vec<i64> = self.cs.iter().map(|c| c.slot).collect();
        overrides::strays(&mut self.cs[0], &o, &slots);
        for i in 0..n {
            let (w, tx) = std::mem::take(&mut wants[i]);
            let why = std::mem::take(&mut whys[i]);
            let (w, tx, why) = overrides::apply(&mut self.cs[i], &o, w, tx, why);
            wants[i] = (w, tx);
            whys[i] = why;
        }
        let voting = if self.cs[0].known.is_some() { known_vote_all(&mut self.cs, &wants)? } else { vote_all(&mut self.cs, &wants, true)? };
        let known = known_status_all(&self.cs);
        let mut chains = vec![];
        for i in 0..n {
            let st = self.cs[i].status(wants[i].0, &whys[i], voting[i], takeovers.as_deref(), &guard, known.clone(), t);
            let r = self.cs[i].finish(&st);
            self.chain_failed(i, r)?;
            let mut kv = match st {
                Value::Obj(kv) => kv,
                _ => vec![],
            };
            kv.retain(|(k, _)| !matches!(k.as_str(), "takeovers" | "guard" | "known"));
            kv.push(("halted".into(), self.cs[i].halt.as_ref().map(|h| s(h)).unwrap_or(Value::Null)));
            chains.push((self.cs[i].slot.to_string(), Value::Obj(kv)));
        }
        let c = &self.cs[0];
        let st = obj(vec![
            ("slots", Value::Arr(self.cs.iter().map(|c| int(c.slot)).collect())),
            ("mode", s(if c.cfg.known { "known" } else { "ack" })),
            ("l1", c.eca.chain.last().map(|x| s(x)).unwrap_or(Value::Null)),
            ("l1_height", int(c.eca.height())),
            ("voting", Value::Bool(voting.iter().any(|v| *v))),
            ("takeovers", Checker::takeovers_value(takeovers.as_deref())),
            ("guard", s(&guard)),
            ("known", known),
            ("chains", Value::Obj(chains)),
            ("seconds", float(round3(monotonic() - t))),
        ]);
        let tmp = format!("{}/status.tmp", c.cfg.gdir);
        std::fs::write(&tmp, json::dump(&st))
            .and_then(|_| std::fs::rename(&tmp, format!("{}/status.json", c.cfg.gdir)))
            .map_err(|e| Fail::Crash(format!("can't write its status: {}", e)))?;
        for c in self.cs.iter_mut() {
            c.switched = None; // this cycle acted on it
        }
        self.beat()
    }
}
