//! The takeover guard, one test per branch. A proposal for the checker's own slot while a sidechain is active there: flagged, and
//! never acked by the enforcer's own setting. Every other proposal acked as the pool set it. The stand-in enforcer keeps proposals as
//! enforcer ecash-mainnet-4 does (EnfS::m2s).

use super::*;
use crate::checker::{chain_limits, guard_note, network_limits, takeover_numbers, watchdog_guard, Fail, Taken, Takeover};

mod takeover_guard {
    use super::*;
    const ALL: &str = "ACK_ALL_PROPOSALS_POLICY_ALL";
    const NEW: &str = "ACK_ALL_PROPOSALS_POLICY_NEW_SLOTS";
    const NONE: &str = "ACK_ALL_PROPOSALS_POLICY_NONE";
    /// a takeover of slot 130; of slot 7, which this checker doesn't watch; slot 9, empty
    fn t() -> String {
        "11".repeat(32)
    }
    fn o() -> String {
        "22".repeat(32)
    }
    fn n() -> String {
        "33".repeat(32)
    }
    struct G {
        w: World,
        c: Checker,
    }
    impl G {
        fn new() -> G {
            let w = World::new();
            let c = w.checker();
            {
                let mut e = w.e.borrow_mut();
                e.held = vec![(130, "aa".into()), (7, "bb".into())];
                e.ack_policy = ALL.into();
                e.sc_props = vec![(130, t(), 40, 100), (7, o(), 3, 9), (9, n(), 1, 2)];
            }
            G { w, c }
        }
        fn e(&self) -> std::cell::RefMut<'_, EnfS> {
            self.w.e.borrow_mut()
        }
        fn guard(&mut self) -> Vec<Takeover> {
            self.c.guard().ok().unwrap()
        }
        fn policy(&self) -> String {
            self.w.e.borrow().ack_policy.clone()
        }
        fn acks(&self) -> Vec<(i64, String)> {
            self.w.e.borrow().sc_acks.clone()
        }
        fn sent(&self) -> Vec<String> {
            self.w.e.borrow().calls.iter().map(|(m, _)| m.clone()).filter(|m| m.starts_with("Set")).collect()
        }
        fn file(&self) -> Option<Value> {
            std::fs::read_to_string(format!("{}/guard", self.w.dir)).ok().map(|t| parse(&t))
        }
        fn heard(&self) -> Vec<(String, String)> {
            self.c.heard.clone().unwrap()
        }
        fn engaged(&mut self) {
            self.guard();
            assert_eq!((self.policy(), self.acks()), (NEW.to_string(), vec![(7, o())]), "set-up");
        }
        fn drop_takeover(&self) {
            self.e().sc_props.retain(|p| p.0 != 130);
        }
        fn asked(&self, m: &str) -> usize {
            self.w.e.borrow().calls.iter().filter(|(x, _)| x == m).count()
        }
        /// the enforcer refuses these calls
        fn refuse(&self, ms: &[&str]) {
            let ms: Vec<String> = ms.iter().map(|m| m.to_string()).collect();
            self.e().hook = Some(Box::new(move |m, _, b, _| if ms.iter().any(|x| x == m) { Err(CallFailed(format!("{}: unimplemented", m))) } else { b }));
        }
        fn status(&self) -> Value {
            parse(&std::fs::read_to_string(format!("{}/status.json", self.w.dir)).unwrap())
        }
    }
    fn tk(acks: i64, needs: i64, left: i64, by_hand: bool) -> Takeover {
        Takeover { hash: t(), acks, needs, blocks_left: left, by_hand }
    }

    /// no takeover of its own slot: a new slot, another slot's takeover, or a proposal for its slot while that slot is empty
    #[test]
    fn nothing_to_guard() {
        let mut g = G::new();
        g.e().sc_props = vec![(7, o(), 3, 9), (9, n(), 1, 2)];
        assert!(g.guard().is_empty());
        g.e().held.retain(|h| h.0 != 130);
        g.e().sc_props.push((130, t(), 4, 5));
        assert!(g.guard().is_empty());
        assert_eq!((g.policy(), g.acks(), g.sent(), g.heard(), g.file()), (ALL.to_string(), vec![], vec![], vec![], None));
    }
    /// under NONE and NEW_SLOTS the enforcer leaves a takeover to an ack by hand: flagged once, with how far it has to go; nothing changed
    #[test]
    fn flagged_where_the_enforcer_would_not_ack_it() {
        for pol in [NONE, NEW] {
            let mut g = G::new();
            g.e().ack_policy = pol.into();
            let r = g.guard();
            g.guard();
            assert_eq!(r, vec![tk(40, 6009, 5988, false)]);
            assert_eq!(alarms(&g.c, "a takeover of slot 130 is proposed"), 1);
            let a = g.heard().into_iter().find(|(k, _)| k == "ALARM").unwrap().1;
            assert!(a.contains(&t()) && a.contains("It has 40 acks and needs 6009 more; if no block acks it, the enforcer drops it in 5988 blocks"), "{}", a);
            assert!(a.contains("would inherit the slot's whole escrow and its pending bundles, with their votes"), "{}", a);
            assert_eq!((g.policy(), g.acks(), g.sent(), g.file()), (pol.to_string(), vec![], vec![], None));
        }
    }
    /// ALL would ack the takeover: NEW_SLOTS acks the same but takeovers, and the other slot's takeover is acked by name, as ALL did
    #[test]
    fn ack_all_becomes_new_slots() {
        let mut g = G::new();
        assert_eq!(g.e().m2s(), vec![(7, o()), (9, n()), (130, t())], "set-up: ALL acks the takeover");
        g.guard();
        assert_eq!((g.policy(), g.acks()), (NEW.to_string(), vec![(7, o())]));
        assert_eq!(g.e().m2s(), vec![(7, o()), (9, n())]);
        assert_eq!(g.file(), Some(parse(&format!(r#"{{"pool": "{}", "added": [[7, "{}"]]}}"#, ALL, o()))));
        assert_eq!(alarms(&g.c, "set to NEW_SLOTS"), 1);
        g.guard();
        assert_eq!(g.sent(), vec!["SetAckAllProposals", "SetSidechainAck"], "nothing more the second time");
    }
    #[test]
    fn an_ack_by_hand_is_left_alone() {
        let mut g = G::new();
        g.e().sc_acks = vec![(130, t())];
        let r = g.guard();
        assert!(r[0].by_hand);
        assert_eq!(alarms(&g.c, &format!("backed the takeover {} by hand", &t()[..16])), 1);
        assert!(g.acks().contains(&(130, t())));
        g.drop_takeover();
        g.guard();
        assert_eq!((g.acks(), g.policy()), (vec![(130, t())], ALL.to_string()));
    }
    #[test]
    fn ack_all_again_is_put_back() {
        let mut g = G::new();
        g.engaged();
        g.e().ack_policy = ALL.into();
        g.guard();
        assert_eq!(g.policy(), NEW);
        assert_eq!(alarms(&g.c, "again (ALL) while the takeover is pending: put back"), 1);
    }
    /// the pool chose NONE while the guard was on: the guard stands down, and takes back only its own acks
    #[test]
    fn another_setting_is_the_pools_to_keep() {
        let mut g = G::new();
        g.engaged();
        g.e().ack_policy = NONE.into();
        g.guard();
        assert_eq!((g.policy(), g.acks(), g.c.taken.clone(), g.file()), (NONE.to_string(), vec![], None, None));
        assert!(g.heard().last().unwrap().1.contains("leaves it"));
    }
    #[test]
    fn gone_puts_the_pools_setting_back() {
        let mut g = G::new();
        g.engaged();
        g.drop_takeover();
        assert!(g.guard().is_empty());
        assert_eq!((g.policy(), g.acks(), g.c.taken.clone(), g.file()), (ALL.to_string(), vec![], None, None));
        assert_eq!(g.e().m2s(), vec![(7, o()), (9, n())]);
        assert_eq!(alarms(&g.c, "changed"), 0, "failed on age: no new sidechain");
    }
    /// the takeover activated: the slot has a new holder
    #[test]
    fn went_through() {
        let mut g = G::new();
        g.engaged();
        g.drop_takeover();
        g.e().held[0].1 = "cc".into();
        g.guard();
        assert_eq!(alarms(&g.c, "the sidechain in slot 130 changed: a takeover went through"), 1);
        assert_eq!(g.policy(), ALL);
    }
    #[test]
    fn a_restart_remembers() {
        let mut g = G::new();
        g.engaged();
        let mut c = g.w.checker();
        assert_eq!(c.taken, Some(Taken { pool: ALL.into(), added: vec![(7, o())] }));
        g.drop_takeover();
        c.guard().ok().unwrap();
        assert_eq!((g.policy(), g.acks()), (ALL.to_string(), vec![]));
        let all = format!(r#"{{"pool": "{}"}}"#, ALL);
        let zz = format!(r#"{{"pool": "{}", "added": [[7, "zz"]]}}"#, ALL);
        for bad in [all.as_str(), r#"{"pool": "x", "added": []}"#, zz.as_str(), "[", "[]"] {
            std::fs::write(format!("{}/guard", g.w.dir), bad).unwrap();
            let c = g.w.checker();
            assert_eq!(c.taken, None, "{}", bad);
            let al = std::fs::read_to_string(format!("{}/alarms.log", g.w.dir)).unwrap();
            assert!(al.lines().last().unwrap().contains("can't be read"), "{}", bad);
        }
    }
    /// a record that is missing or can't be read fails safe: NEW_SLOTS, set before, is never taken for the pool's choice and turned into ALL,
    /// and never taken away either
    #[test]
    fn no_record_keeps_new_slots() {
        for bad in [None, Some("[")] {
            let mut g = G::new();
            g.engaged();
            match bad {
                None => std::fs::remove_file(format!("{}/guard", g.w.dir)).unwrap(),
                Some(b) => std::fs::write(format!("{}/guard", g.w.dir), b).unwrap(),
            }
            let mut c = g.w.checker();
            assert_eq!(c.taken, None);
            assert_eq!(c.guard().ok().unwrap().len(), 1, "still flagged");
            g.drop_takeover();
            c.guard().ok().unwrap();
            assert_eq!(g.policy(), NEW, "{:?}", bad);
            assert_eq!(g.sent(), vec!["SetAckAllProposals", "SetSidechainAck"], "nothing changed after the restart: {:?}", bad);
        }
    }
    /// a checker that stops leaves NEW_SLOTS in place and says so; with nothing changed it says nothing
    #[test]
    fn a_stop_says_new_slots_stays() {
        let mut g = G::new();
        assert_eq!(guard_note(&g.w.dir), None);
        g.engaged();
        let n = guard_note(&g.w.dir).unwrap();
        assert!(n.contains("stays at NEW_SLOTS, not the pool's own ALL"), "{}", n);
        std::fs::write(format!("{}/guard", g.w.dir), "[").unwrap();
        assert!(guard_note(&g.w.dir).unwrap().contains("can't be read"));
    }
    /// two proposals for the one slot it watches: both flagged, neither acked; the guard stays on until both are gone
    #[test]
    fn two_takeovers_of_its_slot() {
        let mut g = G::new();
        let t2 = "44".repeat(32);
        g.e().sc_props.push((130, t2.clone(), 0, 1));
        let r = g.guard();
        assert_eq!(r.iter().map(|x| x.hash.clone()).collect::<Vec<_>>(), vec![t(), t2.clone()]);
        assert_eq!(alarms(&g.c, "a takeover of slot 130 is proposed"), 2);
        assert_eq!((g.policy(), g.acks()), (NEW.to_string(), vec![(7, o())]));
        assert_eq!(g.e().m2s(), vec![(7, o()), (9, n())]);
        g.drop_takeover();
        g.e().sc_props.push((130, t2.clone(), 0, 2));
        assert_eq!(g.guard().len(), 1);
        assert_eq!(g.policy(), NEW, "one is still pending");
        g.drop_takeover();
        g.guard();
        assert_eq!((g.policy(), g.acks()), (ALL.to_string(), vec![]));
    }
    /// its ack by name is taken back, while the guard stays on
    #[test]
    fn another_slots_takeover_gone() {
        let mut g = G::new();
        g.engaged();
        g.e().sc_props.retain(|p| p.0 != 7);
        g.guard();
        assert_eq!((g.policy(), g.acks(), g.c.taken.clone().unwrap().added), (NEW.to_string(), vec![], vec![]));
    }
    /// the pool had acked the other slot's takeover by name: not acked twice (the enforcer refuses that), and still there afterwards
    #[test]
    fn the_pools_own_ack_by_name() {
        let mut g = G::new();
        g.e().sc_acks = vec![(7, o())];
        g.guard();
        assert_eq!((g.policy(), g.c.taken.clone().unwrap().added, g.sent()), (NEW.to_string(), vec![], vec!["SetAckAllProposals".to_string()]));
        g.drop_takeover();
        g.guard();
        assert_eq!((g.policy(), g.acks()), (ALL.to_string(), vec![(7, o())]));
    }
    #[test]
    fn odd_answers_are_failed_calls() {
        let cases: Vec<(&str, &str, String)> = vec![
            ("proposals a number", "GetSidechainProposals", r#"{"sidechainProposals": 5}"#.into()),
            ("a short hash", "GetSidechainProposals", r#"{"sidechainProposals": [{"descriptionSha256dHash": {"hex": "ab"}}]}"#.into()),
            ("a slot in words", "GetSidechains", r#"{"sidechains": [{"sidechainNumber": "x"}]}"#.into()),
            ("a description number", "GetSidechains", r#"{"sidechains": [{"description": {"hex": 5}}]}"#.into()),
            ("acks a list of numbers", "GetBlockProducerState", format!(r#"{{"ackPolicy": "{}", "explicitAcks": [5]}}"#, ALL)),
            ("a policy number", "GetBlockProducerState", r#"{"ackPolicy": 3}"#.into()),
        ];
        for (name, m, r) in cases {
            let mut g = G::new();
            let (m, r) = (m.to_string(), parse(&r));
            g.e().hook = Some(Box::new(move |mm, _, b, _| if mm == m { Ok(r.clone()) } else { b }));
            assert!(matches!(g.c.guard(), Err(Fail::Call(_))), "{}", name);
        }
    }
    /// in the log, in status.json and in the alarm file, with its description hash and how far it has to go
    #[test]
    fn a_cycle_says_it_everywhere() {
        let mut g = G::new();
        let gen = g.w.g;
        g.w.block(gen);
        g.c.cycle().ok().unwrap();
        let st = parse(&std::fs::read_to_string(format!("{}/status.json", g.w.dir)).unwrap());
        let want = parse(&format!(r#"[{{"hash": "{}", "acks": 40, "needs": 6009, "blocks_left": 5988, "backed_by_hand": false}}]"#, t()));
        assert_eq!(st.get("takeovers"), Some(&want));
        assert_eq!(g.policy(), NEW);
        assert!(std::fs::read_to_string(format!("{}/alarms.log", g.w.dir)).unwrap().contains(&t()));
        g.e().sc_props.clear();
        g.c.cycle().ok().unwrap();
        let st = parse(&std::fs::read_to_string(format!("{}/status.json", g.w.dir)).unwrap());
        assert_eq!(st.get("takeovers"), Some(&Value::Arr(vec![])));
    }

    // ---- each network's own numbers (needs and blocks_left, and the alarm's text)
    /// regtest's, as the enforcer reports them (GetChainInfo): more than 5 acks within 10 blocks, though the settings say mainnet.
    /// Asked once. (The other tests have mainnet's from the enforcer: 6,048 within 12,096.)
    #[test]
    fn limits_the_enforcer_reports() {
        let mut g = G::new();
        g.c.cfg.rules.network = "main".into();
        g.e().chain_info = chain_info("NETWORK_REGTEST", 5, 10);
        g.e().sc_props[0] = (130, t(), 1, 2);
        assert_eq!(g.guard(), vec![tk(1, 5, 4, false)]);
        assert!(g.heard().iter().any(|(k, x)| k == "ALARM" && x.contains("It has 1 acks and needs 5 more; if no block acks it, the enforcer drops it in 4 blocks")));
        assert!(g.heard().iter().any(|(k, x)| k == "info" && x.contains("more than 5 acks within 10 blocks, as the enforcer reports them")));
        g.e().sc_props[0] = (130, t(), 1, 5);
        assert_eq!(g.guard(), vec![tk(1, 5, 1, false)], "the next block without an ack drops it");
        g.e().sc_props[0] = (130, t(), 1, 9);
        assert_eq!(g.guard(), vec![tk(1, 5, 0, false)], "never below 0");
        assert_eq!(g.asked("GetChainInfo"), 1);
    }
    /// an enforcer that reports none, refuses, or answers oddly: the numbers for the settings' network, regtest's or mainnet's
    #[test]
    fn limits_from_the_settings() {
        let none = parse(r#"{"network": "NETWORK_REGTEST"}"#);
        let odd = parse(r#"{"bip300Constants": {"usedSidechainSlotActivationThreshold": "5"}}"#);
        for (net, answer, want) in [("regtest", Some(none.clone()), tk(1, 5, 4, false)), ("main", None, tk(1, 6048, 6047, false)), ("mainnet", Some(odd), tk(1, 6048, 6047, false)), ("signet", Some(none), tk(1, 5, 4, false))] {
            let mut g = G::new();
            g.c.cfg.rules.network = net.into();
            match answer {
                Some(a) => g.e().chain_info = a,
                None => g.refuse(&["GetChainInfo"]),
            }
            g.e().sc_props[0] = (130, t(), 1, 2);
            assert_eq!(g.guard(), vec![want.clone()], "{}", net);
            g.guard();
            let said: Vec<String> = g.heard().into_iter().filter(|(_, x)| x.starts_with("takeover limits")).map(|(_, x)| x).collect();
            assert_eq!(said.len(), 1, "{}: {:?}", net, said);
            assert!(said[0].contains(&format!("the numbers for network {} in its settings", net)), "{}", said[0]);
            assert_eq!(g.policy(), NEW, "{}: guarded all the same", net);
        }
        assert_eq!((network_limits("main"), network_limits("regtest"), network_limits("n")), ((6048, 12096), (5, 10), (5, 10)));
        assert_eq!(chain_limits(&chain_info("NETWORK_MAINNET", 6048, 12096)).ok().unwrap(), Some((6048, 12096)));
        assert_eq!(chain_limits(&parse(r#"{"bip300Constants": {"usedSidechainSlotProposalMaxAge": 10}}"#)).ok().unwrap(), None, "a 0 left out");
        assert!(chain_limits(&parse(r#"{"bip300Constants": 5}"#)).is_err());
    }

    // ---- when it can't tell (a call that fails, or an odd answer)
    /// under ALL a takeover it can't see would be acked: NEW_SLOTS until it can tell, saved as for one it sees; then ALL again
    #[test]
    fn in_doubt_under_all_holds_new_slots() {
        for m in ["GetSidechainProposals", "GetSidechains"] {
            let mut g = G::new();
            g.refuse(&[m]);
            assert!(matches!(g.c.guard(), Err(Fail::Call(_))), "{}", m);
            assert_eq!((g.policy(), g.acks()), (NEW.to_string(), vec![]), "{}: other slots' takeovers lose ALL's ack meanwhile", m);
            assert_eq!(g.file(), Some(parse(&format!(r#"{{"pool": "{}", "added": []}}"#, ALL))));
            assert_eq!(alarms(&g.c, "can't tell whether a takeover of slot 130 is pending"), 1);
            assert!(g.c.guard().is_err());
            assert_eq!(g.sent(), vec!["SetAckAllProposals"], "{}: once", m);
            g.e().hook = None;
            g.drop_takeover();
            assert!(g.guard().is_empty());
            assert_eq!((g.policy(), g.file()), (ALL.to_string(), None), "{}", m);
            assert!(g.heard().last().unwrap().1.contains("no takeover of slot 130 is pending: the enforcer's proposal setting is back to ALL"));
        }
    }
    /// it held NEW_SLOTS, someone set ALL again, and then it can't tell: NEW_SLOTS put back, its record and its acks by name kept
    #[test]
    fn in_doubt_while_holding() {
        let mut g = G::new();
        g.engaged();
        g.e().ack_policy = ALL.into();
        g.refuse(&["GetSidechainProposals"]);
        assert!(g.c.guard().is_err());
        assert_eq!((g.policy(), g.acks()), (NEW.to_string(), vec![(7, o())]));
        assert_eq!(g.c.taken, Some(Taken { pool: ALL.into(), added: vec![(7, o())] }));
        assert_eq!(g.file(), Some(parse(&format!(r#"{{"pool": "{}", "added": [[7, "{}"]]}}"#, ALL, o()))));
        g.e().hook = None;
        g.drop_takeover();
        g.guard();
        assert_eq!((g.policy(), g.acks()), (ALL.to_string(), vec![]), "and all of it undone once it can tell");
    }
    /// not under ALL, or already holding NEW_SLOTS, or the policy can't be read either: nothing changes
    #[test]
    fn in_doubt_otherwise_changes_nothing() {
        for pol in [NONE, NEW] {
            let mut g = G::new();
            g.e().ack_policy = pol.into();
            g.refuse(&["GetSidechainProposals"]);
            assert!(g.c.guard().is_err());
            assert_eq!((g.policy(), g.sent(), g.file()), (pol.to_string(), vec![], None));
        }
        let mut g = G::new();
        g.engaged();
        let before = g.file();
        g.refuse(&["GetSidechains"]);
        assert!(g.c.guard().is_err());
        assert_eq!((g.policy(), g.acks(), g.file(), g.sent().len()), (NEW.to_string(), vec![(7, o())], before, 2), "its ack by name stays too");
        let mut g = G::new();
        g.refuse(&["GetSidechainProposals", "GetBlockProducerState"]);
        assert!(g.c.guard().is_err());
        assert_eq!((g.policy(), g.sent(), g.file()), (ALL.to_string(), vec![], None));
    }
    /// The bundle vote, status.json and the heartbeat go on while the guard's calls fail; it says so once, and when they work again.
    /// status.json: "takeovers" null, "guard" why
    #[test]
    fn a_cycle_goes_on_when_the_guard_cant_tell() {
        let mut g = G::new();
        let gen = g.w.g;
        g.w.block(gen);
        g.refuse(&["GetSidechainProposals"]);
        for _ in 0..2 {
            g.c.cycle().ok().expect("the cycle goes on");
        }
        let st = g.status();
        assert_eq!(st.get("takeovers"), Some(&Value::Null));
        assert!(st.get("guard").unwrap().as_str().unwrap().starts_with("failed: GetSidechainProposals: unimplemented"));
        assert!(std::fs::metadata(format!("{}/heartbeat", g.w.dir)).is_ok());
        assert_eq!(g.asked("SetWithdrawalBundlePolicy"), 1, "the vote step ran");
        assert_eq!(alarms(&g.c, "the takeover guard's call to the enforcer failed"), 1);
        assert!(g.c.guard_trouble.is_some());
        assert_eq!(g.policy(), NEW);
        g.e().hook = None;
        g.c.cycle().ok().unwrap();
        let st = g.status();
        assert_eq!((st.get("guard"), g.c.guard_trouble.clone()), (Some(&json::s("holding NEW_SLOTS")), None));
        assert_eq!(st.get("takeovers").unwrap().as_arr().unwrap().len(), 1);
        assert!(g.heard().iter().any(|(k, x)| k == "info" && x == "the takeover guard's calls work again"));
        g.drop_takeover();
        g.c.cycle().ok().unwrap();
        assert_eq!((g.status().get("guard"), g.policy()), (Some(&json::s("watching")), ALL.to_string()));
    }
    /// The switch to NEW_SLOTS fails: the cycle goes on, and the next one makes it. The record was saved first, so it isn't ALL by hand
    #[test]
    fn a_failed_switch_is_tried_again() {
        let mut g = G::new();
        let gen = g.w.g;
        g.w.block(gen);
        g.e().hook = Some(Box::new(|m, _, b, e| {
            if m == "SetAckAllProposals" {
                e.ack_policy = ALL.into(); // refused: not applied
                Err(CallFailed("refused".into()))
            } else {
                b
            }
        }));
        g.c.cycle().ok().unwrap();
        assert_eq!((g.policy(), g.c.guard_trouble.is_some(), g.file().is_some()), (ALL.to_string(), true, true));
        g.e().hook = None;
        g.c.cycle().ok().unwrap();
        assert_eq!((g.policy(), g.acks(), g.c.guard_trouble.clone()), (NEW.to_string(), vec![(7, o())], None));
        assert_eq!(alarms(&g.c, "again (ALL) while the takeover is pending: put back"), 1);
    }

    // ---- the watchdog, when the checker is dead
    /// under ALL: the record first (the pool's ALL), then NEW_SLOTS, said loudly; a restarted checker puts ALL back once no takeover of
    /// its slot is pending, and keeps NEW_SLOTS while one is
    #[test]
    fn the_watchdog_holds_new_slots() {
        for pending in [false, true] {
            let g = G::new();
            if !pending {
                g.drop_takeover();
            }
            let enf = Enf(g.w.e.clone());
            let t = watchdog_guard(&enf, &g.w.dir, 130).ok().unwrap().expect("it says what it did");
            assert!(t.contains("no sign of the checker, and the enforcer acks every proposal (ALL)") && t.contains("Set to NEW_SLOTS"), "{}", t);
            assert!(t.contains("A restarted checker puts ALL back once no takeover of slot 130 is pending"), "{}", t);
            assert_eq!((g.policy(), g.file()), (NEW.to_string(), Some(parse(&format!(r#"{{"pool": "{}", "added": []}}"#, ALL)))));
            assert_eq!(watchdog_guard(&enf, &g.w.dir, 130).ok().unwrap(), None, "once: NEW_SLOTS now");
            let mut c = g.w.checker();
            c.guard().ok().unwrap();
            if pending {
                assert_eq!((g.policy(), g.acks()), (NEW.to_string(), vec![(7, o())]), "the takeover is pending: held, and slot 7's acked by name");
            } else {
                assert_eq!((g.policy(), g.file()), (ALL.to_string(), None));
            }
        }
    }
    /// under NONE or NEW_SLOTS the watchdog does nothing
    #[test]
    fn the_watchdog_leaves_other_settings() {
        for pol in [NONE, NEW] {
            let g = G::new();
            g.e().ack_policy = pol.into();
            assert_eq!(watchdog_guard(&Enf(g.w.e.clone()), &g.w.dir, 130).ok().unwrap(), None);
            assert_eq!((g.policy(), g.sent(), g.file()), (pol.to_string(), vec![], None));
        }
    }
    /// a record already there (the checker held NEW_SLOTS, then someone set ALL) is kept, with its acks by name; one it can't read is left
    /// alone; one it can't write: NEW_SLOTS all the same, and it says ALL must come back by hand
    #[test]
    fn the_watchdog_and_the_record() {
        let mut g = G::new();
        g.engaged();
        g.e().ack_policy = ALL.into();
        let t = watchdog_guard(&Enf(g.w.e.clone()), &g.w.dir, 130).ok().unwrap().unwrap();
        assert!(t.contains("was there already, and is kept"), "{}", t);
        assert_eq!((g.policy(), g.file()), (NEW.to_string(), Some(parse(&format!(r#"{{"pool": "{}", "added": [[7, "{}"]]}}"#, ALL, o())))));
        let g = G::new();
        std::fs::write(format!("{}/guard", g.w.dir), "[").unwrap();
        let t = watchdog_guard(&Enf(g.w.e.clone()), &g.w.dir, 130).ok().unwrap().unwrap();
        assert!(t.contains("can't be read") && t.contains("by hand"), "{}", t);
        assert_eq!((g.policy(), std::fs::read_to_string(format!("{}/guard", g.w.dir)).unwrap()), (NEW.to_string(), "[".to_string()));
        let g = G::new();
        let gone = format!("{}/no-such-folder", g.w.dir);
        let t = watchdog_guard(&Enf(g.w.e.clone()), &gone, 130).ok().unwrap().unwrap();
        assert!(t.contains("can't be written") && t.contains("set ALL again by hand"), "{}", t);
        assert_eq!(g.policy(), NEW, "the takeover is kept out all the same");
        let g = G::new();
        g.refuse(&["SetAckAllProposals"]);
        assert!(watchdog_guard(&Enf(g.w.e.clone()), &g.w.dir, 130).is_err(), "a refused switch is an error: the watchdog says so");
        assert_eq!(g.file(), Some(parse(&format!(r#"{{"pool": "{}", "added": []}}"#, ALL))), "the record was written first");
    }
    /// The watchdog acted while this checker was alive but silent (a slow block): the running checker takes the record on, and puts ALL
    /// back once no takeover of its slot is pending
    #[test]
    fn a_running_checker_takes_the_watchdogs_record_on() {
        let mut g = G::new();
        g.drop_takeover();
        assert!(g.guard().is_empty());
        watchdog_guard(&Enf(g.w.e.clone()), &g.w.dir, 130).ok().unwrap().unwrap();
        assert_eq!(g.policy(), NEW);
        g.guard();
        assert_eq!((g.policy(), g.file(), g.c.taken.clone()), (ALL.to_string(), None, None));
        assert!(g.heard().iter().any(|(k, x)| k == "info" && x.contains("the watchdog held NEW_SLOTS while this checker was silent")));
    }

    // ---- when the enforcer drops a takeover: the earlier of its two deadlines, as seen on a test network
    /// enforcer ecash-mainnet-4's lib/validator/task/mod.rs:436-442, as written there: checked at each block's age, after that block's acks
    fn enforcer_drops((threshold, max_age): (i64, i64), acks: i64, age: i64) -> bool {
        let max_fails = (max_age - threshold).max(0);
        let fails = (age - acks).max(0);
        age > max_age || (age > max_fails && fails >= max_fails)
    }
    /// eCash mainnet's limits (6,048 within 12,096) and every other network's (5 within 10): at age 0, partway, and one block before
    /// each deadline. The second (missed too many) always comes first while a takeover is pending; the first (max age) only with odd limits
    #[test]
    fn when_the_enforcer_drops_it() {
        let (main, other) = ((6048, 12096), (5, 10));
        for (lim, acks, age, want, why) in [
            (main, 0, 0, (6049, 6049), "mainnet, just proposed: gone at age 6,049, not 12,097"),
            (main, 1000, 3000, (5049, 4048), "mainnet, partway: 1,000 acks move it to age 7,048"),
            (main, 0, 6048, (6049, 1), "mainnet, one block before"),
            (main, 1000, 7047, (5049, 1), "mainnet, one block before, with acks"),
            (main, 6048, 12095, (1, 1), "mainnet, as many acks as it can have while pending: the two deadlines meet, gone at age 12,096"),
            (other, 0, 0, (6, 6), "regtest, just proposed: gone at age 6, as seen on a test network"),
            (other, 2, 3, (4, 4), "regtest, partway"),
            (other, 0, 5, (6, 1), "regtest, one block before"),
            (other, 3, 7, (3, 1), "regtest, one block before, with acks"),
            ((0, 10), 0, 10, (1, 1), "odd limits where the max age comes first: one block before it"),
            ((0, 10), 2, 10, (0, 1), "and with more acks than its threshold"),
            ((10, 10), 3, 0, (8, 1), "no missed block allowed: gone at age 1"),
        ] {
            assert_eq!(takeover_numbers(lim, acks, age), want, "{}", why);
        }
    }
    /// the same against the rule itself, block by block with no more acks: for each limits, each number of acks it can have while pending,
    /// and every age at which it is still pending, the enforcer drops it at exactly age + blocks_left
    #[test]
    fn the_enforcers_own_rule_block_by_block() {
        let mut checked = 0;
        for (lim, acks_list) in [
            ((6048, 12096), vec![0, 1, 2, 3, 100, 3000, 6047, 6048]),
            ((5, 10), (0..=5).collect::<Vec<i64>>()),
            ((0, 10), vec![0, 1, 2, 3]), // more acks than its threshold: the max age comes first
            ((10, 10), (0..=10).collect()),
            ((12, 10), vec![0, 5]),
            ((1, 1), vec![0, 1]),
        ] {
            for acks in acks_list {
                let gone = (acks..).find(|&a| enforcer_drops(lim, acks, a)).unwrap(); // acks take as many blocks after the M1
                for age in acks..gone {
                    let (needs, left) = takeover_numbers(lim, acks, age);
                    assert_eq!((needs, age + left), ((lim.0 + 1 - acks).max(0), gone), "{:?}: {} acks at age {}", lim, acks, age);
                    checked += 1;
                }
                assert_eq!(takeover_numbers(lim, acks, gone).1, 0, "{:?}: {} acks: past it, never below 0", lim, acks);
            }
        }
        assert!(checked > 40_000, "{}", checked);
    }
}
