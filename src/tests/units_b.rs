//! Unit tests: the state's size, judging a block, deciding, one cycle, voting.

use super::*;
use crate::mmr::Mmr;
use crate::checker::{PARENT, UNPUBLISHED};
use crate::util::disp;

fn fetch_from(w: &World) -> crate::checker::Fetch {
    let s = w.s.clone();
    Box::new(move |_src: &str, name: &str, _cap: usize| s.borrow().files.get(name).cloned())
}
/// a mirror that takes 10 s of the made-up clock to answer
fn slow_fetch(w: &World, secs: f64) -> crate::checker::Fetch {
    let s = w.s.clone();
    Box::new(move |_src: &str, name: &str, _cap: usize| {
        s.borrow_mut().clock += secs;
        s.borrow().files.get(name).cloned()
    })
}

// ---------------------------------------------------------------- settings refused at start
/// no sources, or no time for a cycle, would cycle with no pause; the box's limits must be whole numbers
mod settings {
    use super::*;
    use crate::config::Cfg;
    #[test]
    fn settings_that_spin_or_mislead_the_box() {
        let d = tmpdir();
        let base = crate::json::dump(&world_cfg(&d, 2, 2, 3));
        assert!(Cfg::from_json(&parse(&base)).is_ok(), "the usual settings are fine");
        for (from, to) in [
            (r#""sources": ["sim"]"#, r#""sources": []"#),
            (r#""poll": 1"#, r#""poll": 1, "cycle_seconds": -1"#),
            (r#""poll": 1"#, r#""poll": 1, "watchdog_seconds": 0"#),
            (r#""cpu_seconds": 1"#, r#""cpu_seconds": 1.5"#),
            (r#""cpu_seconds": 1"#, r#""cpu_seconds": 2e3"#),
            (r#""memory_mb": 99"#, r#""memory_mb": 0"#),
            (r#""memory_mb": 99"#, r#""memory_mb": "99""#),
        ] {
            assert_eq!(base.matches(from).count(), 1, "{}", from);
            assert!(Cfg::from_json(&parse(&base.replace(from, to))).is_err(), "refused: {}", to);
        }
        let ok = Cfg::from_json(&parse(&base.replace(r#""cpu_seconds": 1"#, r#""cpu_seconds": 7"#))).unwrap();
        assert_eq!((ok.rules.cpu_text.as_str(), ok.rules.cpu_seconds, ok.rules.memory_mb.as_str()), ("7", 7.0, "99"), "the box gets what the checker read");
    }
    /// A source it can't read stops the start, with the reason: https (no TLS), any other scheme, an address split_url refuses, an
    /// empty one. Anything else without "://" is a folder. A source with a user name is named by its place, not printed, since a
    /// password may follow it.
    #[test]
    fn sources_it_cant_read() {
        let d = tmpdir();
        let base = crate::json::dump(&world_cfg(&d, 2, 2, 3));
        let with = |srcs: &str| Cfg::from_json(&parse(&base.replace(r#""sources": ["sim"]"#, &format!(r#""sources": [{}]"#, srcs))));
        for ok in [r#""sim""#, r#""/srv/mirror", "http://example.org/fb""#, r#""http://example.org""#, r#""http://[::1]:8080/x""#, r#""./relative/folder""#] {
            assert!(with(ok).is_ok(), "read: {}", ok);
        }
        for (bad, why) in [
            (r#""sim", "https://example.org/fb""#, "no TLS"),
            (r#""HTTPS://example.org/fb""#, "no TLS"),
            (r#""ftp://example.org/fb""#, "only http:// addresses"),
            (r#""HTTP://example.org/fb""#, "in lower case"),
            (r#""file:///srv/mirror""#, "give a folder as a plain path"),
            (r#""http://""#, "isn't an address it can use"),
            (r#""http:///fb""#, "isn't an address it can use"),
            (r#""""#, "is empty"),
        ] {
            let e = with(bad).err().map(|e| e.0).unwrap_or_default();
            assert!(e.starts_with("settings: source ") && e.contains(why), "{}: {}", bad, e);
        }
        let e = with(r#""sim", "http://someone@example.org/fb""#).err().unwrap().0;
        assert!(e.contains("source number 2") && e.contains("no user name") && !e.contains("someone"), "{}", e);
    }
    /// "propose" is JSON's true or false: text such as "false" used to count as true. Ack mode needs it; known mode may leave it out,
    /// and always hands over
    #[test]
    fn propose_is_true_or_false() {
        let d = tmpdir();
        let base = crate::json::dump(&world_cfg(&d, 2, 2, 3));
        let with = |v: &str| Cfg::from_json(&parse(&base.replace(r#""propose": true"#, v)));
        assert_eq!(base.matches(r#""propose": true"#).count(), 1);
        assert!(with(r#""propose": true"#).unwrap().propose);
        assert!(!with(r#""propose": false"#).unwrap().propose);
        for bad in [r#""propose": "false""#, r#""propose": "true""#, r#""propose": 0"#, r#""propose": 1"#, r#""propose": null"#, r#""propose": []"#] {
            let e = with(bad).err().map(|e| e.0).unwrap_or_default();
            assert!(e.contains("\"propose\" must be true or false"), "{}: {}", bad, e);
        }
        assert!(with(r#""x": 0"#).unwrap_err().0.contains("\"propose\" is missing"), "ack mode needs it");
        let known = |v: &str| Cfg::from_json(&parse(&base.replace(r#""propose": true"#, &format!(r#"{}, "bundle_mode": "known", "template_addr": "127.0.0.1:8122""#, v))));
        for v in [r#""x": 0"#, r#""propose": null"#, r#""propose": false"#, r#""propose": true"#] {
            assert!(known(v).unwrap().propose, "known mode always hands over: {}", v);
        }
        assert!(known(r#""propose": "no""#).is_err(), "known mode still refuses text");
    }
    /// only a missing record means "start afresh"; one that can't be read ends the run
    #[test]
    fn a_record_that_cant_be_read_ends_the_run() {
        let w = World::new();
        let mut c = w.checker();
        assert!(c.load().is_ok(), "no record yet: fine");
        std::fs::create_dir_all(format!("{}/state", w.dir)).unwrap(); // reading a directory fails, and not with NotFound
        match c.load() {
            Err(crate::checker::Fail::Crash(e)) => assert!(e.contains("can't read its record"), "{}", e),
            _ => panic!("a record that can't be read must end the run"),
        }
        std::fs::remove_dir(format!("{}/state", w.dir)).unwrap();
    }
}

// ---------------------------------------------------------------- a chain with its own state size
/// a chain whose fingerprint is 96 bytes: followed, judged and backed as FreeBank's 64 are; a 64-byte one is a broken answer
mod state_size {
    use super::*;
    fn world() -> World {
        World::shaped(&FMT.replacen('{', r#"{"state_bytes": 96, "#, 1), 2, 2, 3)
    }
    #[test]
    fn a_96_byte_chain() {
        let w = world();
        let mut c = w.checker();
        assert_eq!(c.blocks[&w.g].state, vec![0; 96]);
        let t = run(&w, &mut c, w.g, 4);
        let t = w.make(t, "b");
        let t = run(&w, &mut c, t, 3);
        let (a, why) = look(&mut c, &w);
        assert_eq!((c.tip(), c.blocks[&t].state.len(), a), (t, 96, Some(m6("b"))), "{}", why);
        c.save().ok().unwrap();
        let c2 = w.checker();
        assert_eq!((c2.loaded, c2.blocks.len()), (true, c.blocks.len()), "its record, with 96-byte states, is read back");
    }
    #[test]
    fn the_wrong_size_is_refused() {
        let w = world();
        let mut c = w.checker();
        let t = run(&w, &mut c, w.g, 3);
        w.block(t);
        let s = w.s.clone();
        w.over(Box::new(move |h: &Mmr, st: &[u8], m: &str, b: &[u8], e: &[u8]| {
            let mut v = judge(&s, h, st, m, b, e);
            for l in v.lines.iter_mut() {
                if l.starts_with("state ") {
                    l.truncate(l.len() - 64); // 64 bytes, not 96
                }
            }
            v
        }));
        look(&mut c, &w);
        assert_eq!(c.tip(), t, "a 64-byte state on a 96-byte chain");
        assert!(c.halt.as_deref().unwrap_or("").contains("broken answer"), "{:?}", c.halt);
        assert_eq!(c.decide().0, None);
    }
}

// ---------------------------------------------------------------- judging a block
mod judging_a_block {
    use super::*;
    struct J {
        w: World,
        c: Checker,
        t: H32,
    }
    impl J {
        fn new() -> J {
            let w = World::new();
            let mut c = w.checker();
            let t = run(&w, &mut c, w.g, 3);
            J { w, c, t }
        }
        fn fresh_with(&mut self, ok: bool, hide: bool) -> (H32, String) {
            let t = self.w.blk(self.t, ok, None, hide);
            self.c.sync().unwrap();
            (t, self.w.l1(t))
        }
        fn fresh(&mut self) -> (H32, String) {
            self.fresh_with(true, false)
        }
        fn try_(&mut self, m: &str) -> (bool, Option<String>) {
            self.w.tick(5000.0);
            self.c.end = f64::INFINITY;
            let r = self.c.try_block(m).ok().unwrap();
            (r, self.c.why.get(m).cloned())
        }
    }
    fn why(x: &str) -> Option<String> {
        Some(x.into())
    }
    #[test]
    fn good() {
        let mut j = J::new();
        let (t, m) = j.fresh();
        assert_eq!(j.try_(&m), (true, None));
        assert_eq!(j.c.tip(), t);
        assert_eq!(j.c.blocks[&t].height, 4);
    }
    #[test]
    fn what_the_program_is_handed() {
        type Got = Rc<RefCell<Vec<(Mmr, Vec<u8>, String, Vec<u8>, Vec<u8>)>>>;
        let rec = |got: &Got| -> Over {
            let g = got.clone();
            Box::new(move |h: &Mmr, s: &[u8], m: &str, b: &[u8], e: &[u8]| {
                g.borrow_mut().push((h.clone(), s.to_vec(), m.to_string(), b.to_vec(), e.to_vec()));
                Verdict::no("CANTTELL", "")
            })
        };
        let got: Got = Rc::new(RefCell::new(vec![]));
        let mut j = J::new();
        let (t, m) = j.fresh();
        j.w.over(rec(&got));
        j.try_(&m);
        let path: Vec<Vec<u8>> = j.w.s.borrow().order[1..4].iter().map(|b| j.w.hdr(*b)).collect();
        let mut r = Mmr::default();
        for x in &path {
            r = r.add(x);
        }
        assert_eq!(*got.borrow(), vec![(r, World::state_of(&j.t), m, j.w.hdr(t), b"e".to_vec())]);
        let leaves: Vec<Vec<u8>> = (0..3).map(|i| got.borrow()[0].0.leaf(i).unwrap().0.to_vec()).collect();
        assert_eq!(leaves, path);
        let w = World::new();
        let mut c = w.checker();
        w.over(rec(&got));
        w.block(w.g);
        look(&mut c, &w);
        let g = got.borrow();
        assert_eq!((g[1].0.clone(), g[1].1.clone()), (Mmr::default(), vec![0; 64]), "the first block starts from the empty ledger");
    }
    #[test]
    fn header_must_be_the_one_ecash_committed_to() {
        let mut j = J::new();
        let (t, m) = j.fresh();
        let h = j.w.hdr(t);
        let runs = j.w.runs();
        for i in [0, 5, 40, 68, 80, 110] {
            let mut x = h.clone();
            x[i] ^= 1;
            j.w.put_file(&format!("{}.blk", m), x);
            let r = j.try_(&m);
            assert!(!r.0, "{}", i);
            assert!(r.1.unwrap().contains("never committed to"));
        }
        assert_eq!(j.w.runs(), runs, "the program must not even see it");
        assert!(j.c.bad.is_empty());
    }
    #[test]
    fn missing_pieces() {
        let mut j = J::new();
        let (_t, m) = j.fresh();
        let (blk, evd) = (format!("{}.blk", m), format!("{}.evd", m));
        let b = j.w.file(&blk).unwrap();
        j.w.take_file(&evd);
        assert_eq!(j.try_(&m), (false, why("no usable evidence")));
        assert_eq!(j.c.got, [(("sim".to_string(), m.clone()), b.clone())].into_iter().collect(), "kept for the next try");
        j.c.got.clear();
        j.w.put_file(&evd, b"e".to_vec());
        j.w.put_file(&blk, b"short".to_vec());
        assert_eq!(j.try_(&m), (false, why("nobody published the block")));
        j.w.take_file(&blk);
        assert_eq!(j.try_(&m), (false, why("nobody published the block")));
    }
    #[test]
    fn unknown_parent() {
        let mut j = J::new();
        j.w.hidden(j.t);
        let t = j.w.block(j.w.last_block());
        j.c.sync().unwrap();
        let m = j.w.l1(t);
        assert_eq!(j.try_(&m), (false, why(PARENT)));
    }
    #[test]
    fn second_source() {
        let mut j = J::new();
        let (t, m) = j.fresh();
        let good = j.w.s.borrow().files.clone();
        j.c.cfg.sources = vec!["bad".into(), "sim".into()];
        let (blk, evd) = (format!("{}.blk", m), format!("{}.evd", m));
        let cases: Vec<(&str, HashMap<String, Vec<u8>>)> = vec![
            ("nothing", HashMap::new()),
            ("junk", [(blk.clone(), vec![b'x'; 200]), (evd.clone(), b"e".to_vec())].into_iter().collect()),
            ("no evidence", [(blk.clone(), good[&blk].clone())].into_iter().collect()),
        ];
        for (name, bad) in cases {
            j.c.blocks.remove(&t);
            let g = good.clone();
            j.c.fetch_fn = Some(Box::new(move |src: &str, n: &str, _cap: usize| if src == "bad" { bad.get(n).cloned() } else { g.get(n).cloned() }));
            assert_eq!(j.try_(&m), (true, None), "{}", name);
        }
    }
    /// an old reason left behind would keep the checker working for ever, and mislead whoever reads its status
    #[test]
    fn waiting_list_is_cleared() {
        let mut j = J::new();
        let (t, m) = j.fresh_with(true, true);
        j.try_(&m);
        assert!(j.c.why.contains_key(&m));
        j.w.publish(t);
        assert_eq!(j.try_(&m), (true, None));
        assert!(j.c.why.is_empty());
        let (_t, m) = j.fresh_with(false, false);
        let evd = format!("{}.evd", m);
        let f = j.w.take_file(&evd).unwrap();
        j.try_(&m);
        assert!(j.c.why.contains_key(&m));
        j.w.put_file(&evd, f);
        j.try_(&m);
        assert!(j.c.bad.contains_key(&m));
        assert!(j.c.why.is_empty());
    }
    #[test]
    fn oldest_possible_bundle() {
        let mut j = J::new();
        let (t, m) = j.fresh();
        let tx = hex(&bundle_tx("q"));
        j.w.over(Box::new(move |m, _, _, b, _| Verdict::valid(vec!["height 4".into(), format!("headers {}", after(m, b)), format!("state {}", "00".repeat(64)), format!("bundle pending 1 1 {}", tx), "END".into()])));
        j.try_(&m);
        assert_eq!(j.c.halt, None);
        assert_eq!(j.c.blocks[&t].bundle.as_ref().unwrap().height, 1);
    }
    /// 1 s, 2 s, 4 s... up to ten minutes for what can't be had, up to an hour for what made the program run. For each source on its own
    #[test]
    fn waiting_times() {
        for (word, top) in [(None, 600i64), (Some("CANTTELL"), 3600)] {
            let mut j = J::new();
            let (t, m) = j.fresh_with(true, word.is_none());
            j.w.set_lie(t, Lie { word: word.map(|x| x.to_string()), said: None });
            j.c.end = f64::INFINITY;
            let key = (m.clone(), "sim".to_string());
            let mut at = vec![];
            for _ in 0..20000 {
                j.w.tick(1.0);
                let n = j.c.again.get(&key).cloned();
                j.c.try_block(&m).ok().unwrap();
                assert!(j.c.why[&m].contains(word.unwrap_or("nobody published")), "the reason stays while it waits");
                if j.c.again.get(&key).cloned() != n {
                    at.push(j.w.clock());
                }
            }
            let gaps: Vec<i64> = at.windows(2).map(|x| (x[1] - x[0]).round() as i64).collect();
            assert_eq!(&gaps[..6], &[1, 2, 4, 8, 16, 32]);
            assert_eq!(*gaps.last().unwrap(), top);
            j.w.no_lies();
            j.w.publish(t);
            j.c.cfg.sources.push("sim2".into());
            assert!(j.c.try_block(&m).ok().unwrap(), "another source is asked at once");
            assert!(j.c.again.is_empty());
        }
    }
    /// one mirror sends the block and the rules program can't tell; two mirrors never had it (s4's stand-in E, 1-02). The reason kept is
    /// the program's answer, in whatever order the mirrors are asked, whether each is asked or waiting its turn. Each mirror's own reason
    /// stays its own, and with nobody sending the block the reason is that nobody published it. A cycle that finds the block not due yet
    /// shows the same
    #[test]
    fn empty_mirrors_keep_the_programs_answer() {
        for order in [["sim", "e1", "e2"], ["e1", "sim", "e2"], ["e1", "e2", "sim"]] {
            let mut j = J::new();
            let (t, m) = j.fresh();
            j.w.set_lie(t, lie("CANTTELL", "the program's own answer"));
            j.c.cfg.sources = order.iter().map(|x| x.to_string()).collect();
            let s = j.w.s.clone();
            j.c.fetch_fn = Some(Box::new(move |src: &str, n: &str, _cap: usize| if src == "sim" { s.borrow().files.get(n).cloned() } else { None }));
            j.c.end = f64::INFINITY;
            let mut asked = 0;
            for round in 0..12 {
                if round % 4 == 3 {
                    j.c.again.retain(|k, _| k.1 == "sim"); // the empty mirrors are asked while the one that sent it waits
                }
                let n = j.w.runs();
                j.c.try_block(&m).ok().unwrap();
                asked += j.w.runs() - n;
                let why = &j.c.why[&m];
                assert!(why.contains("CANTTELL") && why.contains("the program's own answer"), "{:?}, round {}: {}", order, round, why);
                j.w.tick(1.0);
            }
            assert!(asked >= 3, "the program ran more than once: {}", asked);
            for e in ["e1", "e2"] {
                assert_eq!(j.c.again[&(m.clone(), e.to_string())].2.as_deref(), Some(UNPUBLISHED), "{:?}", order);
            }
            assert!(j.c.again[&(m.clone(), "sim".to_string())].2.as_deref().unwrap().contains("CANTTELL"));
            // not due yet: a cycle shows what the mirrors said without asking them, by the same rule, wherever the one that sent it is listed
            j.c.try_block(&m).ok().unwrap();
            assert!(j.c.due(&m) > j.w.clock(), "{:?}", order);
            let n = j.w.runs();
            j.c.follow(None).ok().unwrap();
            assert_eq!(j.w.runs(), n, "{:?}: nobody was asked", order);
            let why = &j.c.why[&m];
            assert!(why.contains("CANTTELL") && why.contains("the program's own answer"), "{:?}, not due: {}", order, why);
            j.w.take_file(&format!("{}.blk", m));
            j.c.again.clear();
            j.c.try_block(&m).ok().unwrap();
            assert_eq!(j.c.why[&m], UNPUBLISHED, "{:?}", order);
        }
    }
    /// the parent comes late: its child is judged right after it, not when its own waiting time is over
    #[test]
    fn children_of_a_late_parent() {
        let mut j = J::new();
        let t = j.w.hidden(j.t);
        let u = j.w.block(t);
        j.w.step(0.01);
        for _ in 0..400 {
            look(&mut j.c, &j.w);
        }
        assert!(j.c.again[&(j.w.l1(u), "sim".to_string())].1 > 1.0);
        j.w.publish(t);
        j.w.step(5.0);
        look(&mut j.c, &j.w);
        j.w.step(0.0);
        look(&mut j.c, &j.w);
        assert_eq!(j.c.tip(), u);
        assert!(j.c.why.is_empty() && j.c.again.is_empty());
    }
    /// thirty commitments that nobody published, and a mirror that takes its time to say so. A new block must not wait for them
    #[test]
    fn new_blocks_come_before_old_trouble() {
        let mut j = J::new();
        j.c.budget = 60.0;
        j.c.share = 1e9;
        for _ in 0..30 {
            j.w.hidden(j.t);
        }
        j.c.fetch_fn = Some(slow_fetch(&j.w, 10.0));
        j.w.step(0.0);
        for _ in 0..4 {
            look(&mut j.c, &j.w); // six a cycle
        }
        assert_eq!((j.c.why.len(), j.c.why.values().filter(|x| *x == "not reached yet").count()), (30, 6));
        let mut t = j.w.block(j.t);
        look(&mut j.c, &j.w);
        look(&mut j.c, &j.w);
        assert_eq!(j.c.tip(), t);
        for _ in 0..5 {
            t = j.w.block(t);
            let s = j.w.clock();
            look(&mut j.c, &j.w);
            assert_eq!(j.c.tip(), t, "the new block first");
            assert!(j.w.clock() - s < 60.0 + 21.0);
        }
    }
    /// catching up on many blocks: what a mirror takes is charged also when it was right, so a slow one can't set the pace.
    /// Alone, it still gets there
    #[test]
    fn a_slow_good_mirror_costs_its_share_only() {
        let mut j = J::new();
        j.c.budget = 1000.0;
        j.c.share = 5.0;
        j.c.fetch_fn = Some(slow_fetch(&j.w, 2.0)); // the made-up clock's time is charged to the mirror, as the real fetch does
        j.w.step(0.0);
        let mut t = j.t;
        for _ in 0..12 {
            t = j.w.block(t);
        }
        let mut n = 0;
        while j.c.tip() != t {
            look(&mut j.c, &j.w);
            n += 1;
            assert!(n < 9);
            assert!(j.c.slow["sim"] <= 5.0 + 3.0);
        }
        assert!(n > 2);
    }
    /// half a cycle is shared by the sources, and a cycle is half the watchdog's time unless the settings say otherwise
    #[test]
    fn shares() {
        for (wd, cycle, sources, budget, share) in [(Some(600.0), None, vec!["a", "b", "c"], 300.0, 50.0), (Some(600.0), Some(100.0), vec!["a"], 100.0, 50.0), (None, None, vec!["a", "b"], 60.0, 15.0)] {
            let mut w = World::new();
            if let Some(x) = wd {
                w.cfg.watchdog_seconds = x;
            }
            w.cfg.cycle_seconds = cycle;
            w.cfg.sources = sources.iter().map(|x| x.to_string()).collect();
            let c = Checker::new(w.cfg.clone(), Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true).ok().unwrap();
            assert_eq!((c.budget, c.share), (budget, share));
        }
    }
    /// asked once, then never again once the chain has passed them by the whole life of a bundle
    #[test]
    fn old_losers_are_let_go() {
        let mut j = J::new();
        let old = j.w.hidden(j.t);
        let m = j.w.l1(old);
        j.c.window = 20;
        let t0 = j.t;
        let t = run(&j.w, &mut j.c, t0, 10);
        let asked = Rc::new(RefCell::new(Vec::<String>::new()));
        let (a, s) = (asked.clone(), j.w.s.clone());
        j.c.fetch_fn = Some(Box::new(move |_src: &str, name: &str, _cap: usize| {
            a.borrow_mut().push(name[..64].to_string());
            s.borrow().files.get(name).cloned()
        }));
        look(&mut j.c, &j.w);
        assert!(asked.borrow().contains(&m));
        run(&j.w, &mut j.c, t, 12);
        asked.borrow_mut().clear();
        look(&mut j.c, &j.w);
        assert_eq!((asked.borrow().clone(), j.c.why.keys().cloned().collect::<Vec<_>>()), (vec![], vec![m.clone()]));
        assert_eq!(j.c.due(&m), f64::INFINITY);
        let w = World::new();
        let mut c = w.checker();
        c.window = 5;
        let t = w.hidden(w.g);
        let mut u = t;
        for _ in 0..9 {
            u = w.block(u);
        }
        look(&mut c, &w);
        look(&mut c, &w);
        w.publish(t);
        look(&mut c, &w);
        look(&mut c, &w);
        assert_eq!(c.tip(), u, "but never the blocks its own chain still needs");
    }
    /// eCash drops a block after the checker asked for it. What it still waits for must not end the checker
    #[test]
    fn a_reorg_while_judging() {
        let mut j = J::new();
        let (_t, m) = j.fresh_with(true, true);
        look(&mut j.c, &j.w);
        assert!(j.c.again.contains_key(&(m.clone(), "sim".to_string())));
        j.w.remove(&m);
        j.w.ecash();
        j.c.sync().unwrap();
        assert_eq!(j.c.due(&m), f64::INFINITY);
    }
    #[test]
    fn waits_of_undone_blocks_are_forgotten() {
        let mut j = J::new();
        let (_t, m) = j.fresh_with(true, true);
        look(&mut j.c, &j.w);
        assert_eq!(j.c.again.len(), 1);
        j.w.remove(&m);
        j.w.ecash();
        look(&mut j.c, &j.w); // a reorg brings a new tip
        assert!(j.c.again.is_empty() && j.c.why.is_empty());
    }
    #[test]
    fn last_height_itself_is_fine() {
        let mut j = J::new();
        let (t, m) = j.fresh();
        j.c.cfg.rules.last_height = 4;
        assert_eq!(j.try_(&m), (true, None));
        let t2 = j.w.block(t);
        j.c.sync().unwrap();
        let m2 = j.w.l1(t2);
        assert!(!j.try_(&m2).0);
        assert!(j.c.halt.as_ref().unwrap().contains("height 4"));
    }
    #[test]
    fn last_height() {
        let mut j = J::new();
        let (_t, m) = j.fresh();
        j.c.cfg.rules.last_height = 3;
        assert!(!j.try_(&m).0);
        assert!(j.c.halt.as_ref().unwrap().contains("pin a newer one"));
        assert_eq!(j.c.decide().0, None);
    }
    #[test]
    fn broken_answers_stop_the_checker() {
        let tx = hex(&bundle_tx("q"));
        let nine = "9".repeat(5000);
        let cases: Vec<(&str, &str, Option<String>)> = vec![
            ("wrong height", "height", Some("5".into())),
            ("not a number", "height", Some("x".into())),
            ("no height", "height", None),
            ("short state", "state", Some("00".repeat(63))),
            ("bad state", "state", Some("zz".repeat(64))),
            ("odd status", "bundle", Some(format!("maybe 1 1 {}", tx))),
            ("future bundle", "bundle", Some(format!("pending 5 1 {}", tx))),
            ("height 0", "bundle", Some(format!("pending 0 1 {}", tx))),
            ("not a bundle", "bundle", Some("pending 1 1 0102".into())),
            ("half a bundle", "bundle", Some("pending 1".into())),
            ("no bundle line", "bundle", None),
            ("huge number", "height", Some(nine)),
            ("no headers line", "headers", None),
            ("another commitment", "headers", Some(format!("4 {}", "ab".repeat(32)))),
            ("another count", "headers", Some("COUNT".into())),
        ];
        for (name, k, v) in cases {
            let mut j = J::new();
            let (t, m) = j.fresh();
            let mut a: Vec<(String, Option<String>)> =
                vec![("height".into(), Some("4".into())), ("headers".into(), Some("RIGHT".into())), ("state".into(), Some("00".repeat(64))), ("bundle".into(), Some("none".into()))];
            for x in a.iter_mut() {
                if x.0 == k {
                    x.1 = v.clone();
                }
            }
            j.w.over(Box::new(move |mm, _, _, b, _| {
                let right = after(mm, b);
                let fill = |v: &String| if v == "RIGHT" { right.clone() } else if v == "COUNT" { format!("5 {}", right.split(' ').nth(1).unwrap()) } else { v.clone() };
                Verdict::valid(a.iter().filter_map(|(k, v)| v.as_ref().map(|v| format!("{} {}", k, fill(v)))).chain(["END".to_string()]).collect())
            }));
            assert!(!j.try_(&m).0, "{}", name);
            assert!(j.c.halt.as_ref().unwrap().contains("broken answer"), "{}", name);
            assert!(!j.c.blocks.contains_key(&t));
            assert_eq!(j.c.decide().0, None);
        }
    }
    #[test]
    fn condemned() {
        let mut j = J::new();
        let (t, m) = j.fresh_with(false, false);
        assert_eq!(j.try_(&m), (true, None));
        assert_eq!(j.c.bad, [(m.clone(), "breaks a rule".to_string())].into_iter().collect());
        let u = j.w.block(t);
        j.c.sync().unwrap();
        let n = j.w.l1(u);
        assert_eq!(j.try_(&n), (false, why("it extends a block that breaks the rules")));
        assert!(!j.c.bad.contains_key(&n));
    }
}

// ---------------------------------------------------------------- deciding: each voting rule one below, at, and one past its limit
mod deciding {
    use super::*;
    fn world(depth: i64, min_lead: i64, max_unmatched: i64) -> (World, Checker, H32) {
        let w = World::with(depth, min_lead, max_unmatched);
        let mut c = w.checker();
        let t = run(&w, &mut c, w.g, 5);
        (w, c, t)
    }
    fn plain() -> (World, Checker, H32) {
        world(2, 2, 3)
    }
    #[test]
    fn depth() {
        for depth in [1i64, 2, 5] {
            let (w, mut c, t) = world(depth, 2, 3);
            let mut t = w.make(t, "b"); // made here; the next block is the first to name it
            for i in 1..depth + 3 {
                let (a, why) = look(&mut c, &w);
                let (buried, need) = (i - 1, depth.max(1)); // the lead of 2 counts the block that made it, and one more
                assert_eq!(a.is_some(), buried >= need, "depth {}, buried {}: {}", depth, buried, why);
                t = w.block(t);
            }
        }
    }
    #[test]
    fn unmatched() {
        for limit in [1i64, 3, 6] {
            let (w, mut c, t) = world(2, 2, limit);
            let t = w.make(t, "b");
            let t = run(&w, &mut c, t, 20);
            for i in 0..=limit {
                let (a, why) = look(&mut c, &w);
                assert_eq!(a.is_none(), i >= limit, "{} of {}: {}", i, limit, why);
                w.hidden(t);
            }
            let x = w.block(t);
            w.publish(x);
            assert!(look(&mut c, &w).0.is_some(), "one matched block clears it");
        }
    }
    #[test]
    fn lead() {
        for lead in [2i64, 4] {
            for ahead in 1i64..8 {
                let (w, mut c, t) = world(2, lead, 99);
                let t = w.make(t, "b");
                let t = run(&w, &mut c, t, (ahead + 2) as usize); // ahead + 3 matched since the bundle
                for hidden in 0..ahead + 4 {
                    let (a, why) = look(&mut c, &w);
                    assert_eq!(a.is_some(), ahead + 3 - hidden >= lead, "{} ahead, {} hidden, lead {}: {}", ahead + 3, hidden, lead, why);
                    w.hidden(t);
                }
            }
        }
    }
    #[test]
    fn bundle_in_the_first_block_waits_as_long() {
        let wait = |n: usize| -> Option<usize> {
            let w = World::with(1, 4, 3);
            let mut c = w.checker();
            let t = run(&w, &mut c, w.g, n);
            let mut t = w.make(t, "b");
            look(&mut c, &w);
            for i in 1..12 {
                t = run(&w, &mut c, t, 1);
                if look(&mut c, &w).0.is_some() {
                    return Some(i);
                }
            }
            None
        };
        assert_eq!(wait(0), wait(5));
        assert!(wait(0).is_some());
    }
    /// the program claims that the bundle was made later than the block that first names it. A wrong height may only make it wait
    #[test]
    fn a_later_height_means_a_longer_wait() {
        let (w, mut c, t) = plain();
        let t = w.make(t, "b");
        let mut t = run(&w, &mut c, t, 3);
        assert!(look(&mut c, &w).0.is_some());
        let top = c.blocks[&t].height;
        for i in 0..4 {
            c.blocks.get_mut(&t).unwrap().bundle.as_mut().unwrap().height = top;
            let got = c.decide().0;
            assert_eq!(got.is_some(), i >= 2, "{}", i);
            t = run(&w, &mut c, t, 1);
        }
    }
    /// a checker whose mirrors never had anything: one alarm, no vote, no crash
    #[test]
    fn nothing_matches_at_all() {
        let w = World::new();
        let mut c = w.checker();
        let mut t = w.g;
        for _ in 0..6 {
            t = w.hidden(t);
            assert_eq!(look(&mut c, &w).0, None);
        }
        assert!(look(&mut c, &w).1.contains("paused"));
        assert_eq!(alarms(&c, "match no checked block"), 1);
    }
    /// eCash blocks where nobody won the slot, and single blocks that break the rules, however many: they may neither pause the vote nor
    /// help it
    #[test]
    fn what_does_not_count() {
        let (w, mut c, t) = plain();
        let t = w.make(t, "b");
        let early = look(&mut c, &w).0;
        for _ in 0..30 {
            w.ecash();
        }
        assert_eq!((early, look(&mut c, &w).0), (None, None), "waiting alone isn't burial");
        let t = run(&w, &mut c, t, 1);
        assert_eq!(look(&mut c, &w).0, None);
        let t = run(&w, &mut c, t, 1);
        assert!(look(&mut c, &w).0.is_some());
        for _ in 0..30 {
            w.ecash();
            assert!(look(&mut c, &w).0.is_some());
        }
        for _ in 0..30 {
            w.bad(t);
            assert!(look(&mut c, &w).0.is_some());
        }
        w.hidden(t);
        w.hidden(t);
        assert_eq!(look(&mut c, &w).0, None, "two hidden wins do count");
        assert!(look(&mut c, &w).1.contains("hidden branch"));
    }
    /// a hidden branch can start before the bundle
    #[test]
    fn old_hidden_blocks_count() {
        let (w, mut c, t) = world(2, 2, 99);
        for _ in 0..4 {
            w.hidden(t);
        }
        let t = w.make(t, "b");
        let t = run(&w, &mut c, t, 4);
        assert_eq!(look(&mut c, &w).0, None);
        run(&w, &mut c, t, 1);
        assert!(look(&mut c, &w).0.is_some());
    }
    #[test]
    fn bundle_status() {
        for st in ["paid", "failed"] {
            let (w, mut c, t) = plain();
            let t = w.make(t, "b");
            let t = run(&w, &mut c, t, 3);
            let u = w.block(t);
            w.set_status(u, st);
            assert_eq!(look(&mut c, &w), (None, "no bundle is due".into()));
        }
    }
    #[test]
    fn ecash_says_settled() {
        for (ev, back) in [("submitted", true), ("succeeded", false), ("failed", false)] {
            let (w, mut c, t) = plain();
            let t = w.make(t, "b");
            run(&w, &mut c, t, 3);
            w.event(&hex(&m6("b")), ev);
            assert_eq!(look(&mut c, &w).0.is_some(), back, "{}", ev);
        }
    }
    #[test]
    fn nothing_yet() {
        let w = World::new();
        let mut c = w.checker();
        assert_eq!(look(&mut c, &w), (None, "no bundle is due".into()));
        w.ecash();
        assert_eq!(look(&mut c, &w).0, None);
    }
    #[test]
    fn alarm_counts() {
        let (w, mut c, t) = plain();
        c.heard = Some(vec![]);
        let t = run(&w, &mut c, t, 3);
        assert_eq!(alarms(&c, ""), 0);
        let s = w.parent(t);
        let x = w.block(s);
        let x = w.block(x);
        look(&mut c, &w);
        assert_eq!((alarms(&c, "another branch"), c.tip()), (1, x));
        let x = run(&w, &mut c, x, 2);
        assert_eq!(alarms(&c, "another branch"), 1);
        for i in 0..5 {
            w.hidden(x);
            look(&mut c, &w);
            assert_eq!(alarms(&c, "match no checked block"), (i >= 2) as usize, "said once");
        }
        let x = run(&w, &mut c, x, 1);
        for _ in 0..3 {
            w.hidden(x);
        }
        look(&mut c, &w);
        assert_eq!(alarms(&c, "match no checked block"), 2, "a new run is said again");
    }
    #[test]
    fn undone_by_ecash_is_no_branch_switch() {
        let (w, mut c, t) = plain();
        c.heard = Some(vec![]);
        run(&w, &mut c, t, 2);
        w.drop_last(2);
        w.skip(5);
        let x = w.block(t);
        let t = w.block(x);
        look(&mut c, &w);
        assert_eq!(c.tip(), t);
        assert_eq!(alarms(&c, ""), 0);
    }
}

// ---------------------------------------------------------------- everything it does for one new eCash block, put together
mod one_cycle {
    use super::*;
    struct O {
        w: World,
        c: Checker,
        t: H32,
    }
    impl O {
        fn new() -> O {
            let w = World::new();
            let c = w.checker();
            let t = w.g;
            O { w, c, t }
        }
        fn go(&mut self, n: usize) {
            for _ in 0..n {
                self.t = self.w.block(self.t);
                self.c.cycle().ok().unwrap();
            }
        }
        fn go_make(&mut self, tag: &str) {
            self.t = self.w.make(self.t, tag);
            self.c.cycle().ok().unwrap();
        }
        fn status(&self) -> Value {
            parse(&std::fs::read_to_string(format!("{}/status.json", self.w.dir)).unwrap())
        }
        fn acks(&self) -> Vec<String> {
            self.w.e.borrow().acks.clone()
        }
    }
    #[test]
    fn a_bundle_from_start_to_end() {
        let mut o = O::new();
        o.go(3);
        o.go_make("b");
        let m = hex(&m6("b"));
        o.go(1);
        assert_eq!((o.acks(), o.w.e.borrow().proposed.len()), (vec![], 0));
        o.go(1);
        assert_eq!(o.w.e.borrow().proposed.len(), 1);
        let s = o.status();
        let g = |k: &str| s.get(k).unwrap().clone();
        assert_eq!((g("backing"), g("voting"), g("height").as_int(), g("blocks").as_int(), g("bad").as_int(), g("l1"), g("l1_height").as_int()), (json::s(&disp(&m6("b"))), Value::Bool(false), Some(6), Some(6), Some(0), json::s(&o.w.tip_l1()), Some(5)));
        assert_eq!((g("root"), json::dump(&g("waiting")), g("ran").as_int()), (json::s(&disp(&sha2(&o.t))), "{}".to_string(), Some(6)));
        let secs = g("seconds").as_f64().unwrap();
        assert!((0.0..5.0).contains(&secs));
        assert!(g("why").as_str().unwrap().contains("backing bundle"));
        o.w.e.borrow_mut().props.push(m.clone());
        o.go(1);
        assert_eq!(o.acks(), vec![m.clone()]);
        assert_eq!(o.status().get("voting"), Some(&Value::Bool(true)));
        assert!(o.w.e.borrow().policy.ends_with("NONE"));
        o.w.event(&m, "succeeded");
        o.w.e.borrow_mut().props.retain(|x| *x != m);
        o.w.ecash();
        o.c.cycle().ok().unwrap();
        assert!(o.acks().is_empty());
        assert_eq!(o.status().get("backing"), Some(&Value::Null));
        assert_eq!(o.status().get("l1_height").unwrap().as_int(), Some(7));
        assert_eq!(alarms(&o.c, ""), 0);
        let why: Vec<String> = o.c.heard.as_ref().unwrap().iter().filter(|(k, _)| k == "vote").map(|(_, t)| t.clone()).collect();
        assert!(why.windows(2).all(|x| x[0] != x[1]), "each reason said once");
        assert!(why.len() >= 4);
        let beat: f64 = std::fs::read_to_string(format!("{}/heartbeat", o.w.dir)).unwrap().parse().unwrap();
        assert!((crate::util::wall() - beat).abs() < 5.0);
        assert_eq!(o.w.checker().tip(), o.t, "saved");
    }
    /// to the next bundle after a payment: nothing to say. To another one before that: an alarm
    #[test]
    fn the_vote_moves() {
        for paid in [true, false] {
            let mut o = O::new();
            o.go(3);
            let s = o.t;
            o.go_make("one");
            o.go(3);
            let m = hex(&m6("one"));
            o.w.event(&m, "submitted");
            if paid {
                o.w.event(&m, "succeeded");
                o.w.set_status(o.t, "paid");
                o.go_make("two");
                o.go(3);
            } else {
                o.t = s;
                o.go_make("two");
                o.go(9);
            }
            assert_eq!(o.status().get("backing"), Some(&json::s(&disp(&m6("two")))));
            assert_eq!(alarms(&o.c, "the bundle changed"), if paid { 0 } else { 1 });
        }
    }
    #[test]
    fn reorg_is_said() {
        let mut o = O::new();
        o.go(1);
        o.c.sync_fn = Some(Box::new(|_| Ok(2)));
        o.c.cycle().ok().unwrap();
        assert!(o.c.heard.as_ref().unwrap().contains(&("info".to_string(), "eCash reorganised".to_string())));
    }
}

// ---------------------------------------------------------------- voting, through the miner's own enforcer
mod voting {
    use super::*;
    use crate::enforcer::clear_votes;
    fn a() -> String {
        "aa".repeat(32)
    }
    fn b() -> String {
        "bb".repeat(32)
    }
    fn x() -> String {
        "cc".repeat(32)
    }
    struct V {
        w: World,
        c: Checker,
    }
    impl V {
        fn new() -> V {
            let w = World::new();
            let c = w.checker();
            w.e.borrow_mut().policy = "WITHDRAWAL_BUNDLE_POLICY_NONE".into();
            V { w, c }
        }
        fn vote(&mut self, id: Option<&str>) -> Result<bool, CallFailed> {
            let id = id.map(|i| h32(&unhex(i)));
            self.c.vote(id, Some(b"tx"))
        }
        fn alarms(&self) -> usize {
            alarms(&self.c, "")
        }
        fn e(&self) -> std::cell::RefMut<'_, EnfS> {
            self.w.e.borrow_mut()
        }
        fn acks(&self) -> Vec<String> {
            self.w.e.borrow().acks.clone()
        }
        fn enf(&self) -> Enf {
            Enf(self.w.e.clone())
        }
        fn acks_sent(&self) -> Vec<Value> {
            self.w.e.borrow().calls.iter().filter(|(m, _)| m.ends_with("Ack")).map(|(_, r)| r.clone()).collect()
        }
    }
    #[test]
    fn adds_and_removes() {
        let mut v = V::new();
        v.e().props = vec![a(), b()];
        assert!(v.vote(Some(&a())).unwrap());
        assert_eq!(v.acks(), vec![a()]);
        v.vote(Some(&b())).unwrap();
        assert_eq!(v.acks(), vec![b()]);
        assert!(!v.vote(None).unwrap());
        assert!(v.acks().is_empty());
        assert_eq!(v.alarms(), 0);
    }
    #[test]
    fn starts_clean_without_alarms() {
        let mut v = V::new();
        v.e().policy = "WITHDRAWAL_BUNDLE_POLICY_ALL".into();
        v.e().acks = vec![x()];
        v.vote(None).unwrap();
        assert!(v.acks().is_empty());
        assert!(v.e().policy.ends_with("NONE"));
        assert_eq!(v.alarms(), 0);
    }
    /// each vote it sets, and each of its own it takes off, is said once, with why (a stranger's removal is an ALARM instead)
    #[test]
    fn says_each_vote_it_sets_and_takes_off() {
        let mut v = V::new();
        let from = v.c.heard.as_ref().unwrap().len();
        let said = |v: &V| -> Vec<String> { v.c.heard.as_ref().unwrap()[from..].iter().filter(|(k, _)| k == "info").map(|(_, t)| t.clone()).collect() };
        let (sa, sb) = ("a".repeat(16), "b".repeat(16));
        v.e().props = vec![a(), b()];
        v.vote(Some(&a())).unwrap();
        v.vote(Some(&a())).unwrap();
        assert_eq!(said(&v), vec![format!("voted for bundle {} in slot 130", sa)], "a vote already there isn't said again");
        v.vote(Some(&b())).unwrap();
        v.e().props = vec![b()];
        v.vote(Some(&b())).unwrap();
        v.e().props = vec![];
        v.vote(Some(&b())).unwrap();
        v.vote(None).unwrap();
        assert_eq!(
            said(&v)[1..],
            [
                format!("took its vote off bundle {}: it no longer backs it", sa),
                format!("voted for bundle {} in slot 130", sb),
                format!("took its vote off bundle {}: eCash no longer lists it", sb),
                // this world proposes (propose: true), and eCash shows no event for b here, so it is handed over again
                format!("proposed bundle {}", sb),
            ]
        );
        v.e().props = vec![a()];
        v.vote(Some(&a())).unwrap();
        v.c.abstain().unwrap();
        assert_eq!(said(&v)[5..], [format!("voted for bundle {} in slot 130", sa), format!("took the vote off bundle {}: its vote call failed, so it abstains", sa)]);
        assert_eq!(v.alarms(), 0);
    }
    #[test]
    fn interference() {
        let mut v = V::new();
        v.e().props = vec![a()];
        v.vote(Some(&a())).unwrap();
        v.e().policy = "WITHDRAWAL_BUNDLE_POLICY_KNOWN".into();
        v.e().acks = vec![x()];
        v.vote(Some(&a())).unwrap();
        assert_eq!(v.acks(), vec![a()]);
        assert!(v.e().policy.ends_with("NONE"));
        assert_eq!(v.alarms(), 3);
    }
    /// the enforcer leaves the number 0 out of its answers. Such a vote belongs to slot 0 and to nobody else
    #[test]
    fn slot_0_goes_unsaid() {
        let mut v = V::new();
        v.e().hook = Some(Box::new(|m, _, b, _| {
            if m == "GetBlockProducerState" {
                Ok(parse(&format!(r#"{{"withdrawalBundlePolicy": "WITHDRAWAL_BUNDLE_POLICY_NONE", "explicitBundleAcks": [{{"m6id": {{"hex": "{}"}}}}]}}"#, "cc".repeat(32))))
            } else {
                b
            }
        }));
        for (slot, n) in [(1i64, 0usize), (130, 0), (0, 1)] {
            v.e().calls.clear();
            v.c.slot = slot;
            v.vote(None).unwrap();
            assert_eq!(v.acks_sent().len(), n, "{}", slot);
            assert_eq!(clear_votes(&v.enf(), slot).unwrap(), n);
        }
    }
    /// after a payment, someone adds the vote for the paid bundle again: that is interference too
    #[test]
    fn the_old_bundle_put_back() {
        let mut v = V::new();
        v.e().props = vec![a()];
        v.vote(Some(&a())).unwrap();
        v.vote(None).unwrap();
        assert_eq!(v.alarms(), 0);
        v.e().acks = vec![a()];
        v.vote(None).unwrap();
        assert_eq!((v.acks(), v.alarms()), (vec![], 1));
    }
    #[test]
    fn other_sidechains_votes_are_left_alone() {
        let mut v = V::new();
        v.e().hook = Some(Box::new(|m, _, b, _| {
            let mut b = b?;
            if m == "GetBlockProducerState" {
                arr_mut(at(&mut b, "explicitBundleAcks")).push(parse(&format!(r#"{{"sidechainNumber": 9, "m6id": {{"hex": "{}"}}}}"#, "cc".repeat(32))));
            }
            Ok(b)
        }));
        v.e().props = vec![a()];
        v.vote(Some(&a())).unwrap();
        v.vote(None).unwrap();
        clear_votes(&v.enf(), 130).unwrap();
        let sent = v.acks_sent();
        assert!(!sent.is_empty());
        assert!(sent.iter().all(|r| r.get("sidechainNumber").unwrap().as_int() == Some(130) && r.get("m6id").unwrap().get("hex").unwrap().as_str() != Some(&x())));
    }
    #[test]
    fn only_votes_for_what_is_pending() {
        let mut v = V::new();
        assert!(!v.vote(Some(&a())).unwrap());
        assert!(v.acks().is_empty());
        let p = v.e().proposed.clone();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0], parse(r#"{"sidechainId": 130, "transaction": "dHg="}"#));
    }
    #[test]
    fn proposes_now_and_then() {
        let mut v = V::new();
        let mut n = vec![];
        for i in 0..7 {
            v.vote(Some(&a())).unwrap();
            n.push(v.e().proposed.len());
            let k = format!("x{}", i);
            v.c.eca.chain.push(k.clone());
            v.c.eca.info.insert(k, Info { time: 0, commit: None, events: vec![] });
        }
        assert_eq!(n, vec![1, 1, 1, 2, 2, 2, 3]);
        v.c.cfg.propose = false;
        v.e().proposed.clear();
        v.c.sent_at = -99;
        v.vote(Some(&a())).unwrap();
        assert!(v.e().proposed.is_empty());
    }
    /// listed, failed or paid: eCash knows it, so sending it again could only bring back a bundle that is over
    #[test]
    fn never_proposes_what_ecash_has_had() {
        let mut v = V::new();
        for ev in ["submitted", "failed", "succeeded"] {
            v.e().proposed.clear();
            v.c.sent_at = -99;
            v.c.eca.chain.push(ev.into());
            v.c.eca.info.insert(ev.into(), Info { time: 0, commit: None, events: vec![(a(), ev.into())] });
            v.vote(Some(&a())).unwrap();
            assert!(v.e().proposed.is_empty(), "{}", ev);
            v.c.eca.chain.pop();
        }
    }
    /// an answer about votes that doesn't read is the enforcer not answering, never the end of the checker
    #[test]
    fn odd_answers_are_failed_calls() {
        for (name, st) in [("acks a number", r#"{"explicitBundleAcks": 5}"#), ("an ack with no id", r#"{"explicitBundleAcks": [{"sidechainNumber": 130}]}"#), ("a list", "[]")] {
            let mut v = V::new();
            let st = parse(st);
            v.e().hook = Some(Box::new(move |m, _, b, _| if m == "GetBlockProducerState" { Ok(st.clone()) } else { b }));
            assert!(v.vote(Some(&a())).is_err(), "{}", name);
            assert!(clear_votes(&v.enf(), 130).is_err(), "{}", name);
        }
    }
    #[test]
    fn clear_them() {
        let v = V::new();
        v.e().acks = vec![a(), b()];
        v.e().policy = "WITHDRAWAL_BUNDLE_POLICY_ALL".into();
        assert_eq!(clear_votes(&v.enf(), 130).unwrap(), 2);
        assert!(v.acks().is_empty());
        assert!(v.e().policy.ends_with("NONE"));
    }
}

#[allow(unused)]
fn unused(w: &World) -> crate::checker::Fetch {
    fetch_from(w)
}
