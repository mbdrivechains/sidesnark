//! Unit tests: the data file, bundle IDs, following eCash, talking to the rules program, talking to the enforcer, fetching blocks.

use super::*;
use crate::enforcer::{timeout_for, Enforcer};
use crate::rules::{Rules, RulesCfg};
use crate::util::monotonic;
use std::sync::Mutex;
use std::time::Instant;

fn header(prev: &[u8], bundle: &[u8], l1: &[u8], t: u32, merkle: &[u8], version: &[u8]) -> Vec<u8> {
    cat(&[version, prev, merkle, &t.to_le_bytes(), bundle, l1])
}
fn hdr() -> Vec<u8> {
    header(&[1; 32], &ZERO, &[2; 32], 1000, &[3; 32], b"\x00\x00\x00\x20")
}
fn fmt_with(k: &str, v: Value) -> Value {
    let mut d = parse(FMT);
    set(&mut d, k, v);
    d
}

// ---------------------------------------------------------------- the settings file that says how a sidechain's headers are laid out
mod data_file {
    use super::*;
    fn bad(d: Value, why: &str) {
        match Format::new(&d) {
            Err(e) => assert!(e.0.contains(why), "{} not in {}", why, e.0),
            Ok(_) => panic!("taken: {}", json::dump(&d)),
        }
    }
    #[test]
    fn layout() {
        let f = Format::new(&parse(FMT)).unwrap();
        let h = hdr();
        assert_eq!((f.size, h.len()), (136, 136));
        for (k, v) in [("version", b"\x00\x00\x00\x20".to_vec()), ("prev", vec![1; 32]), ("merkle", vec![3; 32]), ("time", 1000u32.to_le_bytes().to_vec()), ("bundle", ZERO.to_vec()), ("l1", vec![2; 32])] {
            assert_eq!(f.get(&h, k), v.as_slice(), "{}", k);
        }
    }
    #[test]
    fn commitment_by_hand() {
        let h = header(&[1; 32], &[4; 32], &[2; 32], 1000, &[3; 32], b"\x00\x00\x00\x20");
        let want = cat(&[b"\x03sim", &[0x11; 32], b"\x00\x00\x00\x20", &[1; 32], &[3; 32], &[4; 32]]);
        assert_eq!(Format::new(&parse(FMT)).unwrap().commitment(&h), sha(&sha(&want)));
    }
    /// per chain: FreeBank's 64 bytes unless the file says otherwise, from 32 (the root) to 1024
    #[test]
    fn state_size() {
        let with = |x: &str| parse(&FMT.replacen('{', &format!(r#"{{"state_bytes": {}, "#, x), 1));
        assert_eq!(Format::new(&parse(FMT)).unwrap().state_len, 64);
        assert_eq!(Format::new(&with("96")).unwrap().state_len, 96);
        assert_eq!(Format::new(&with("32")).unwrap().state_len, 32);
        for x in ["31", "1025", "0", "-64", r#""64""#, "64.0", "true", "null", "[64]", "6.4e1"] {
            bad(with(x), "state_bytes must be");
        }
        bad(parse(&FMT.replacen('{', r#"{"state": 64, "#, 1)), "unknown or missing entries");
    }
    #[test]
    fn every_byte_of_the_header_is_covered() {
        let f = Format::new(&parse(FMT)).unwrap();
        let h = hdr();
        for i in 0..136 {
            let mut x = h.clone();
            x[i] ^= 1;
            let fixed_by_ecash = (68..72).contains(&i) || i >= 104; // the time and the eCash block: compared with eCash directly
            assert_eq!(f.commitment(&x) == f.commitment(&h), fixed_by_ecash, "{}", i);
            assert_ne!(f.block_hash(&x), f.block_hash(&h));
        }
    }
    #[test]
    fn refused() {
        bad(fmt_with("extra", json::int(1)), "unknown or missing");
        let mut d = parse(FMT);
        del(&mut d, "name");
        bad(d, "unknown or missing");
        let h0 = || parse(FMT).get("header").unwrap().as_arr().unwrap().clone();
        let with = |extra: &str| {
            let mut a = h0();
            a.push(s(extra));
            Value::Arr(a)
        };
        bad(fmt_with("header", with("bundle")), "header field");
        bad(fmt_with("header", with("bits")), "header field");
        let mut a = h0();
        a.pop();
        bad(fmt_with("header", Value::Arr(a)), "is missing");
        let c = || parse(FMT).get("commitment").unwrap().clone();
        let mut x = c();
        set(&mut x, "range", parse("[8, 144]"));
        bad(fmt_with("commitment", x), "isn't allowed");
        let mut x = c();
        set(&mut x, "hash", s("identity"));
        bad(fmt_with("commitment", x), "unknown hash");
        for f in [r#"["prev", "merkle", "bundle"]"#, r#"["version", "prev", "merkle"]"#, r#"["version", "prev", "merkle", "bundle", "prev"]"#, r#"["version", "prev", "merkle", "bundle", "time"]"#, "[]"] {
            let mut x = c();
            set(&mut x, "fields", parse(f));
            bad(fmt_with("commitment", x), "whole header");
        }
    }
    #[test]
    fn pinned() {
        let w = World::new();
        let mut o = std::fs::OpenOptions::new().append(true).open(&w.cfg.format).unwrap();
        o.write_all(b" ").unwrap();
        let r = Checker::new(w.cfg.clone(), Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true);
        assert!(matches!(r, Err(crate::checker::Fail::Stop(_))));
    }
}

// ---------------------------------------------------------------- working out the ID eCash's miners vote on
mod bundle_id {
    use super::*;
    fn t() -> Vec<u8> {
        bundle_tx("x")
    }
    #[test]
    fn by_hand() {
        let t = t();
        let outs = &t[4 + 1 + 36 + 1 + 1 + 4..];
        assert_eq!(strip_inputs(&t).unwrap(), cat(&[b"\x02\x00\x00\x00", b"\x00", outs]));
        assert_eq!(outs[0], 2);
    }
    #[test]
    fn long_script() {
        let t = t();
        let want = strip_inputs(&t).unwrap();
        for n in [b"\xfd\x2c\x01".to_vec(), b"\xfe\x2c\x01\x00\x00".to_vec(), cat(&[b"\xff\x2c\x01", &[0; 6]])] {
            let x = cat(&[&t[..41], &n, &[0x51; 300], &t[43..]]);
            assert_eq!(strip_inputs(&x).unwrap(), want);
        }
        for n in [252usize, 253] {
            let len = if n < 253 { vec![n as u8] } else { b"\xfd\xfd\x00".to_vec() };
            let x = cat(&[&t[..41], &len, &vec![0x51; n], &t[43..]]);
            assert_eq!(strip_inputs(&x).unwrap(), want);
        }
    }
    #[test]
    fn refused() {
        let t = t();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("version 1", cat(&[b"\x01", &t[1..]])),
            ("version 3", cat(&[b"\x03", &t[1..]])),
            ("no input", cat(&[&t[..4], b"\x00", &t[5..]])),
            ("two inputs", cat(&[&t[..4], b"\x02", &t[5..]])),
            ("a real input", cat(&[&t[..5], b"\x07", &t[6..]])),
            ("a real index", cat(&[&t[..37], b"\x00", &t[38..]])),
            ("empty", vec![]),
            ("cut short", t[..20].to_vec()),
        ];
        for (name, x) in cases {
            assert!(strip_inputs(&x).is_err(), "{}", name);
        }
    }
    #[test]
    fn every_payout_byte_counts() {
        let t = t();
        let i = t.len() - 30;
        let x = cat(&[&t[..i], b"\xee", &t[i + 1..]]);
        assert_ne!(strip_inputs(&t).unwrap(), strip_inputs(&x).unwrap());
    }
}

// ---------------------------------------------------------------- following eCash
mod following_ecash {
    use super::*;
    fn same(e: &Ecash, c: &Chain) {
        assert_eq!(e.chain, c.path());
        let want: HashMap<String, usize> = e.chain.iter().enumerate().map(|(i, h)| (h.clone(), i)).collect();
        assert_eq!(e.pos, want);
    }
    #[test]
    fn grows() {
        let (c, mut e) = (Chain::new(), Ecash::new(130));
        c.add(3, &[], "");
        assert_eq!(e.sync(&c).unwrap(), 0);
        same(&e, &c);
        c.add(1, &[], "");
        assert_eq!(e.sync(&c).unwrap(), 0);
        same(&e, &c);
        assert_eq!(e.sync(&c).unwrap(), 0);
        same(&e, &c);
        let p = c.path();
        assert_eq!(e.info[&p[0]].commit, Some(unhex(&p[0])));
        assert_eq!(e.info[&p[0]].time, 5001);
        assert_eq!(e.info[&p[1]].commit, None);
    }
    #[test]
    fn long_first_sync() {
        for n in [399, 400, 401, 1203] {
            let (c, mut e) = (Chain::new(), Ecash::new(130));
            c.add(n, &[], "");
            e.sync(&c).unwrap();
            same(&e, &c);
        }
    }
    #[test]
    fn undone_blocks() {
        for (back, on) in [(1, 1), (1, 2), (3, 1), (5, 1), (20, 25), (20, 1)] {
            let (c, mut e) = (Chain::new(), Ecash::new(130));
            c.add(20, &[], "");
            e.sync(&c).unwrap();
            c.back(back);
            c.add(on, &[], "b");
            assert_eq!(e.sync(&c).unwrap(), back, "{} undone, {} new", back, on);
            same(&e, &c);
        }
    }
    /// the enforcer's tip goes back to an older block of the same chain. Not a reorg: keep the longer chain, with what it
    /// saw paid, and say so. Once the enforcer moves on, from there or back to where it was, follow it as usual
    #[test]
    fn a_rolled_back_enforcer() {
        let (c, mut e) = (Chain::new(), Ecash::new(130));
        c.add(20, &[], "");
        e.sync(&c).unwrap();
        let old = e.chain.clone();
        c.back(5);
        let a = c.path().last().unwrap().clone();
        assert_eq!((e.sync(&c).unwrap(), e.back.clone(), e.chain.clone()), (0, Some(a), old));
        c.add(2, &[], "b");
        assert_eq!(e.sync(&c).unwrap(), 5);
        same(&e, &c);
        assert_eq!(e.back, Some(c.tip()), "still lower than it had seen");
        c.add(3, &[], "b");
        e.sync(&c).unwrap();
        same(&e, &c);
        assert_eq!(e.back, None);
    }
    /// nothing of the longer chain is in memory, only the height the record kept. Lower than that is gone back too
    #[test]
    fn a_rolled_back_enforcer_after_a_restart() {
        let (c, mut e) = (Chain::new(), Ecash::new(130));
        c.add(20, &[], "");
        e.sync(&c).unwrap();
        let top = e.top.clone();
        assert_eq!(top, (19, Some(c.tip())));
        c.back(5);
        let mut e = Ecash::new(130);
        e.top = top;
        e.sync(&c).unwrap();
        same(&e, &c);
        assert_eq!(e.back, Some(c.tip()));
        c.add(4, &[], "b");
        e.sync(&c).unwrap();
        assert_eq!(e.back, Some(c.tip()));
        c.add(1, &[], "b");
        e.sync(&c).unwrap();
        assert_eq!(e.back, None);
    }
    /// an odd answer is the enforcer not answering, never the checker's own trouble
    #[test]
    fn answers_that_do_not_read_are_failed_calls() {
        let mk = |name: &str| -> CHook {
            match name {
                "empty tip" => Box::new(|m, _, b| if m == "GetChainTip" { Ok(obj(vec![])) } else { b }),
                "a list" => Box::new(|m, _, b| if m == "GetChainTip" { Ok(Value::Arr(vec![])) } else { b }),
                "odd time" => Box::new(|m, _, b| {
                    let mut b = b?;
                    if m == "GetBlockInfo" {
                        for x in arr_mut(at(&mut b, "infos")) {
                            set(at(x, "headerInfo"), "timestamp", s("soon"));
                        }
                    }
                    Ok(b)
                }),
                _ => Box::new(|m, _, b| {
                    let mut b = b?;
                    if m == "GetBlockInfo" {
                        for x in arr_mut(at(&mut b, "infos")) {
                            set(x, "blockInfo", parse(&format!(r#"{{"events": [{{"withdrawalBundle": {{"m6id": {{"hex": "{}"}}, "event": {{}}}}}}]}}"#, "ab".repeat(32))));
                        }
                    }
                    Ok(b)
                }),
            }
        };
        for name in ["empty tip", "a list", "odd time", "an event of nothing"] {
            let c = Chain::new();
            c.add(5, &[], "");
            let mut e = Ecash::new(130);
            c.hook(mk(name));
            assert!(e.sync(&c).is_err(), "{}", name);
            if name.contains("tip") || name.contains("list") {
                assert!(e.tip_hash(&c).is_err(), "{}", name);
            }
        }
    }
    #[test]
    fn long_reorg() {
        let (c, mut e) = (Chain::new(), Ecash::new(130));
        c.add(1000, &[], "");
        e.sync(&c).unwrap();
        c.back(850);
        c.add(900, &[], "b");
        assert_eq!(e.sync(&c).unwrap(), 850);
        same(&e, &c);
    }
    #[test]
    fn a_failed_call_changes_nothing() {
        let (c, mut e) = (Chain::new(), Ecash::new(130));
        c.add(10, &[], "");
        e.sync(&c).unwrap();
        let old = e.chain.clone();
        c.back(5);
        c.add(900, &[], "b");
        let n = c.0.borrow().calls;
        c.0.borrow_mut().fail_at = Some(n + 2);
        assert!(e.sync(&c).is_err());
        assert_eq!(e.chain, old);
        e.sync(&c).unwrap();
        same(&e, &c);
    }
    #[test]
    fn settled_bundles_follow_the_active_chain() {
        let (c, mut e) = (Chain::new(), Ecash::new(130));
        let (m, cd) = ("ab".repeat(32), "cd".repeat(32));
        c.add(3, &[], "");
        c.add(1, &[(&m, "submitted")], "");
        c.add(2, &[], "");
        c.add(1, &[(&cd, "failed"), (&m, "succeeded")], "");
        e.sync(&c).unwrap();
        assert_eq!(e.history(&unhex(&m)), ["submitted", "succeeded"]);
        c.back(1);
        c.add(3, &[], "b");
        e.sync(&c).unwrap();
        assert_eq!(e.history(&unhex(&m)), ["submitted"], "eCash undid the payment");
        assert!(e.history(&unhex(&cd)).is_empty());
    }
    #[test]
    fn wrong_answers() {
        let c = Chain::new();
        c.add(5, &[], "");
        let mut e = Ecash::new(130);
        c.hook(Box::new(|m, _, b| if m == "GetBlockInfo" { Ok(parse(r#"{"infos": []}"#)) } else { b }));
        assert!(e.sync(&c).is_err());
        c.hook(Box::new(|m, _, b| {
            let mut b = b?;
            if m == "GetBlockInfo" {
                arr_mut(at(&mut b, "infos")).remove(0);
            }
            Ok(b)
        }));
        assert!(e.sync(&c).is_err());
        c.hook(Box::new(|m, _, b| {
            let mut b = b?;
            if m == "GetBlockInfo" {
                let a = arr_mut(at(&mut b, "infos"));
                let k: Vec<Value> = a.iter().step_by(2).cloned().collect();
                *a = k;
            }
            Ok(b)
        }));
        assert!(e.sync(&c).is_err());
        assert!(e.chain.is_empty());
    }
}

// ---------------------------------------------------------------- talking to the rules program
pub mod talking_to_the_rules_program {
    use super::*;
    pub struct T {
        pub c: Chain,
        pub e: Ecash,
        pub m: String,
        pub d: String,
        pub cfg: Option<RulesCfg>,
    }
    /// a stand-in rules program. It reads the job first; J is the job's lines
    pub fn script(d: &str, body: &str) -> String {
        let p = format!("{}/prog{}", d, N.fetch_add(1, Ordering::SeqCst));
        std::fs::write(&p, format!("#!/usr/bin/python3 -I\nimport sys, time\nJ = []\nfor l in sys.stdin:\n    J.append(l.rstrip('\\n'))\n    if J[-1] == 'go': break\ndef say(s): print(s, flush=True)\ndef ask(q): say('ASK ' + q); return sys.stdin.readline().rstrip('\\n')\n{}\n", body)).unwrap();
        chmod(&p, 0o755);
        p
    }
    pub fn chmod(p: &str, m: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    }
    /// no locks: these tests are about the talk between the two
    pub fn open_box(d: &str) -> String {
        let p = format!("{}/openbox", d);
        std::fs::write(&p, "#!/bin/sh\nexec \"$3\"\n").unwrap();
        chmod(&p, 0o755);
        p
    }
    pub fn pinned(p: &str) -> String {
        hex(&sha(&std::fs::read(p).unwrap()))
    }
    impl T {
        pub fn new() -> T {
            let c = Chain::new();
            c.add(9, &[], "");
            let mut e = Ecash::new(130);
            e.sync(&c).unwrap();
            let m = e.chain[4].clone();
            T { c, e, m, d: tmpdir(), cfg: None }
        }
        pub fn cfg_for(&self, p: &str, cpu: f64) -> RulesCfg {
            RulesCfg {
                program: p.into(),
                program_sha256: pinned(p),
                sandbox: Some(open_box(&self.d)),
                network: "n".into(),
                family: "f".into(),
                args: vec!["-a=1".into()],
                cpu_seconds: cpu,
                cpu_text: format!("{}", cpu),
                memory_mb: "100".into(),
                last_height: 1000,
                crash: format!("{}/crash.job", self.d),
                save: None,
                max_reply: crate::rules::MAX_REPLY,
            }
        }
        pub fn go(&mut self, body: &str) -> Verdict {
            self.go_with(body, 20.0, b"\x05\x06")
        }
        pub fn go_with(&mut self, body: &str, cpu: f64, block: &[u8]) -> Verdict {
            let p = script(&self.d, body);
            let cfg = self.cfg_for(&p, cpu);
            self.cfg = Some(cfg.clone());
            let mut r = Rules { cfg };
            r.run(&Mmr::default().add(b"\x01\x02").add(b"\x03"), &[4; 64], &self.m, block, b"\x07", &self.e, &self.c).unwrap()
        }
        pub fn go_mmr(&mut self, body: &str, block: &[u8], mmr: &Mmr) -> Verdict {
            let p = script(&self.d, body);
            let cfg = self.cfg_for(&p, 20.0);
            self.cfg = Some(cfg.clone());
            Rules { cfg }.run(mmr, &[4; 64], &self.m, block, b"\x07", &self.e, &self.c).unwrap()
        }
        pub fn again(&self, cfg: RulesCfg, headers: &Mmr, state: &[u8], block: &[u8], evd: &[u8]) -> Result<Verdict, Stop> {
            Rules { cfg }.run(headers, state, &self.m, block, evd, &self.e, &self.c)
        }
    }
    fn no(w: &str, r: &str) -> Verdict {
        Verdict::no(w, r)
    }
    #[test]
    fn valid() {
        assert_eq!(T::new().go("say('VALID'); say('height 3'); say('END')"), Verdict::valid(vec!["height 3".into(), "END".into()]));
    }
    #[test]
    fn the_job() {
        let mut t = T::new();
        let v = t.go(&format!("open('{}/job', 'w').write('\\n'.join(J)); say('VALID'); say('END')", t.d));
        assert_eq!(v.word, "VALID");
        // two headers: one peak, from scratch
        let peak = sha(&[&[1u8][..], &sha(b"\x00\x01\x02"), &sha(b"\x00\x03")].concat());
        let root = sha(&[&[2u8, 2, 0, 0, 0, 0, 0, 0, 0][..], &peak].concat());
        let want = vec!["network n".to_string(), "family f".into(), "arg -a=1".into(), format!("state {}", "04".repeat(64)), format!("headers 2 {}", hex(&root)), format!("peaks {}", hex(&peak)), format!("l1 4 {}", t.e.chain[4]), "block 0506".into(), "evidence 07".into(), "go".into()];
        assert_eq!(std::fs::read_to_string(format!("{}/job", t.d)).unwrap().split('\n').map(|x| x.to_string()).collect::<Vec<_>>(), want);
    }
    #[test]
    fn other_words() {
        for w in ["INVALID", "CANTTELL", "MISSING", "REFUSED"] {
            assert_eq!(T::new().go(&format!("say('{} because of this')", w)), no(w, "because of this"));
        }
    }
    #[test]
    fn cut_short() {
        let mut t = T::new();
        assert_eq!(t.go("say('VALID'); say('height 3')").word, "CANTTELL");
        assert_eq!(t.go("say('VALID'); say('END'); say('more')").word, "CANTTELL");
        assert_eq!(t.go("sys.stdout.write('VALID')").word, "CANTTELL", "no line end");
    }
    /// the box's reason, on stdout with exit 125, reaches the verdict; the same line with another exit is nonsense
    #[test]
    fn the_box_says_why() {
        let mut t = T::new();
        assert_eq!(t.go("say('sandbox: setrlimit: no'); sys.exit(125)"), no("CANTTELL", "the locked box didn't start the program: setrlimit: no"));
        assert_eq!(t.go("say('sandbox: setrlimit: no'); sys.exit(1)"), no("CANTTELL", "the program talks nonsense"));
    }
    /// the checker ignores SIGXFSZ and blocks the stop signals; a sandbox setting must not inherit either, as the built-in
    /// box's program doesn't. This test's thread is set up as the checker's are (the mask is per thread), with a sandbox that records
    /// what it got; both are put back after
    #[test]
    fn a_sandbox_setting_gets_the_signals_back() {
        let t = T::new();
        let p = script(&t.d, "say('CANTTELL fine')");
        let mut cfg = t.cfg_for(&p, 20.0);
        let sb = format!("{}/sigbox", t.d);
        std::fs::write(&sb, format!("#!/bin/sh\ngrep -E '^Sig(Ign|Blk)' /proc/self/status > {}/sig\nexec \"$3\"\n", t.d)).unwrap();
        chmod(&sb, 0o755);
        cfg.sandbox = Some(sb);
        crate::sys::ignore_file_size_signal();
        let _ = crate::sys::block_stop_signals();
        let mut r = Rules { cfg };
        let v = r.run(&Mmr::default().add(b"\x01"), &[4; 64], &t.m, b"\x05", b"\x07", &t.e, &t.c).unwrap();
        unsafe {
            crate::sys::signal(crate::sys::SIGXFSZ, crate::sys::SIG_DFL);
            let empty: crate::sys::sigset_t = [0; 16];
            crate::sys::pthread_sigmask(crate::sys::SIG_SETMASK, &empty, std::ptr::null_mut());
        }
        assert_eq!(v, no("CANTTELL", "fine"));
        let got = std::fs::read_to_string(format!("{}/sig", t.d)).unwrap();
        let mask = |k: &str| got.lines().find(|l| l.starts_with(k)).and_then(|l| u64::from_str_radix(l[k.len()..].trim(), 16).ok()).unwrap();
        assert_eq!(mask("SigIgn:") & (1 << (crate::sys::SIGXFSZ - 1)), 0, "{}", got);
        assert_eq!(mask("SigBlk:"), 0, "{}", got);
    }
    #[test]
    fn nonsense() {
        let mut t = T::new();
        for x in ["hello", "valid", "", " VALID", "VALIDATED", "INVALIDATED x"] {
            assert_eq!(t.go(&format!("say({:?}); say('END')", x)).word, "CANTTELL", "{:?}", x);
        }
    }
    fn numbered(n: u64) -> Mmr {
        let mut m = Mmr::default();
        for i in 0..n {
            let mut h = vec![0u8; 136];
            h[..8].copy_from_slice(&i.to_le_bytes());
            m = m.add(&h);
        }
        m
    }
    /// 2016 headers a run, and 12 more for each 41 bytes of block; a repeat is charged too; a question they refuse costs no headers
    #[test]
    fn headers_have_their_own_budget() {
        let big = numbered(3300);
        let ok = |qs: &[&str]| format!("a = [ask(q)[:2] for q in {:?}]; say('CANTTELL ' + ' '.join(a))", qs);
        let mut t = T::new();
        let many = no("CANTTELL", "the program asked for too many headers");
        assert_eq!(t.go_mmr(&ok(&["headers 1 2016", "headers 1 3000", "headers 1 1"]), b"\x05", &big), many);
        assert_eq!(t.go_mmr(&ok(&["headers 1 2016", "headers 1 3000"]), b"\x05", &big), no("CANTTELL", "OK UN"));
        assert_eq!(t.go_mmr(&ok(&["headers 1 2016", "headers 1 1200", "headers 1 1"]), &[b'b'; 4100], &big), many);
        assert_eq!(t.go_mmr(&ok(&["headers 1 2016", "headers 1 1200"]), &[b'b'; 4100], &big), no("CANTTELL", "OK OK"));
        assert_eq!(t.go_mmr(&ok(&["headers 1 1000", "headers 1 1000", "headers 1 17"]), b"\x05", &big), many);
    }
    #[test]
    fn header_questions_count_as_questions() {
        let mut t = T::new();
        let many = |n: usize| format!("[ask('headers 1 1') for i in range({})]; say('CANTTELL done')", n);
        assert_eq!(t.go(&many(200)), no("CANTTELL", "done"));
        assert_eq!(t.go(&many(201)), no("CANTTELL", "the program asked too much"));
    }
    /// kept whole, to find out why away from the miner, until they pass 8 MB
    #[test]
    fn header_answers_in_the_crash_file() {
        let big = numbered(2100);
        let mut t = T::new();
        t.go_mmr("ask('headers 1 3'); sys.exit(7)", b"\x05", &big);
        let f = std::fs::read_to_string(format!("{}/crash.job", t.d)).unwrap();
        let last: Vec<&str> = f.split('\n').rev().nth(1).unwrap().split(' ').collect();
        let want: Vec<u8> = (0..3).map(|i| big.leaf(i).unwrap().0.to_vec()).collect::<Vec<_>>().concat();
        assert_eq!(&last[..2], &["OK", hex(&want).as_str()]);
        t.go_mmr("[ask('headers 1 2016') for _ in range(16)]; sys.exit(7)", &vec![b'b'; 110000], &big);
        let f = std::fs::read_to_string(format!("{}/crash.job", t.d)).unwrap();
        let got: Vec<&str> = f.split('\n').collect();
        let n = got.len();
        let long: Vec<bool> = got[n - 17..n - 1].iter().map(|x| x.len() > 500000).collect();
        assert_eq!(long, [vec![true; 15], vec![false]].concat());
        assert!(got[n - 2].contains("not kept"));
    }
    #[test]
    fn dies() {
        let mut t = T::new();
        let v = t.go("sys.exit(7)");
        assert_eq!((v.word.as_str(), v.rest.contains("exit 7")), ("CANTTELL", true), "{:?}", v);
        assert!(std::fs::read_to_string(format!("{}/crash.job", t.d)).unwrap().contains("block 0506"));
    }
    #[test]
    fn no_reading() {
        assert_eq!(T::new().go("import os; os.close(0); say('CANTTELL fine')"), no("CANTTELL", "fine"));
    }
    #[test]
    fn questions() {
        let mut t = T::new();
        let e = t.e.chain.clone();
        let q: Vec<(String, String)> = vec![
            (format!("time {}", e[4]), t.e.info[&e[4]].time.to_string()),
            (format!("time {}", e[5]), "UNKNOWN".into()),
            (format!("time {}", "ab".repeat(32)), "UNKNOWN".into()),
            (format!("commitment {}", e[4]), format!("YES {}", e[4])),
            (format!("commitment {}", e[3]), "NONE".into()),
            (format!("commitment {}", e[6]), "UNKNOWN".into()),
            (format!("events {} {}", e[2], e[5]), "UNKNOWN".into()),
            (format!("events {} {}", e[5], e[4]), "UNKNOWN".into()),
            (format!("events {}", e[2]), "UNKNOWN".into()),
            ("balance x".into(), "UNKNOWN".into()),
            ("time".into(), "UNKNOWN".into()),
        ];
        let d = json::dump(&Value::Obj(q.into_iter().map(|(a, b)| (a, s(&b))).collect()));
        assert_eq!(t.go(&format!("bad = [q for q, a in {}.items() if ask(q) != a]; say('CANTTELL %s' % bad)", d)), no("CANTTELL", "[]"));
    }
    #[test]
    fn events_and_errors() {
        let mut t = T::new();
        let e = t.e.chain.clone();
        let got = Rc::new(RefCell::new(vec![]));
        let g = got.clone();
        t.c.hook(Box::new(move |m, q, b| {
            if m == "GetTwoWayPegData" {
                g.borrow_mut().push(json::dump(q));
                Ok(parse(r#"{"a": 1}"#))
            } else {
                b
            }
        }));
        assert_eq!(t.go(&format!("say('CANTTELL ' + ask('events {} {}'))", NULL, e[4])), no("CANTTELL", r#"OK {"a": 1}"#));
        assert_eq!(*got.borrow(), vec![format!(r#"{{"sidechainId": 130, "endBlockHash": {{"hex": "{}"}}, "startBlockHash": {{"hex": "{}"}}}}"#, e[4], NULL)]);
        t.c.hook(Box::new(|_, _, _| Err(CallFailed("two\nlines".into()))));
        assert_eq!(t.go(&format!("say('CANTTELL ' + ask('events {} {}'))", e[1], e[4])), no("CANTTELL", "ERR two lines"));
    }
    #[test]
    fn an_empty_question() {
        assert_eq!(T::new().go("a = ask(''); say('CANTTELL ' + a)"), no("CANTTELL", "UNKNOWN"));
    }
    #[test]
    fn too_many_questions() {
        let many = |n: usize| format!("[ask('time x%d' % i) for i in range({})]; say('CANTTELL done')", n);
        let mut t = T::new();
        assert_eq!(t.go(&many(200)), no("CANTTELL", "done"));
        assert_eq!(t.go(&many(201)), no("CANTTELL", "the program asked too much"));
    }
    /// FreeBank asks once per deposit. A block of 198 deposits from one eCash block asks the same thing 198 times; one of
    /// 250 deposits from 250 eCash blocks asks 250 different things, and is big enough to be allowed them
    #[test]
    fn a_big_block_may_ask_more_and_repeats_are_free() {
        let mut t = T::new();
        assert_eq!(t.go("[ask('time x') for _ in range(1000)]; say('CANTTELL done')"), no("CANTTELL", "done"));
        let many = "[ask('time x%d' % i) for i in range(250)]; say('CANTTELL done')";
        assert_eq!(t.go_with(many, 20.0, &vec![b'd'; 250 * 60]), no("CANTTELL", "done"));
        assert_eq!(t.go(many), no("CANTTELL", "the program asked too much"));
    }
    #[test]
    fn too_much_said() {
        assert_eq!(T::new().go("say('VALID'); say('x' * (8 << 20)); say('END')"), no("CANTTELL", "the program said too much"));
    }
    #[test]
    fn too_slow() {
        let mut t = T::new();
        let s = Instant::now();
        let v = t.go_with(&format!("open('{}/pid', 'w').write(str(__import__('os').getpid())); time.sleep(60)", t.d), -1.0, b"\x05\x06");
        assert_eq!(v, no("CANTTELL", "the program ran too long"));
        assert!(s.elapsed().as_secs_f64() < 5.0);
        let pid = std::fs::read_to_string(format!("{}/pid", t.d)).unwrap();
        assert!(!std::path::Path::new(&format!("/proc/{}", pid)).exists(), "still running");
    }
    /// both sides writing at once must not lock up, and every byte must arrive
    #[test]
    fn a_large_block_and_a_program_that_talks_first() {
        let mut t = T::new();
        let p = format!("{}/chatty", t.d);
        std::fs::write(&p, format!("#!/usr/bin/python3 -I\nimport sys, hashlib, os\nj = bytearray(os.read(0, 4096)); sys.stdout.write(('x' * 1023 + '\\n') * 1000); sys.stdout.flush()\nwhile not j.endswith(b'\\ngo\\n'):\n    d = os.read(0, 65536)\n    if not d: break\n    j += d\nopen('{}/got', 'w').write(hashlib.sha256(j).hexdigest())\n", t.d)).unwrap();
        chmod(&p, 0o755);
        t.go("say('CANTTELL')");
        let mut cfg = t.cfg.clone().unwrap();
        cfg.program = p.clone();
        cfg.program_sha256 = pinned(&p);
        let blk = urandom(3 << 20);
        let s = Instant::now();
        let v = t.again(cfg, &Mmr::default(), &[1; 64], &blk, b"\x02").unwrap();
        assert!(s.elapsed().as_secs_f64() < 8.0, "locked up");
        assert_eq!(v.word, "CANTTELL");
        let want = format!("network n\nfamily f\narg -a=1\nstate {}\nheaders 0 {}\npeaks \nl1 4 {}\nblock {}\nevidence 02\ngo\n", "01".repeat(64), hex(&sha(&[2u8, 0, 0, 0, 0, 0, 0, 0, 0])), t.e.chain[4], hex(&blk));
        assert_eq!(std::fs::read_to_string(format!("{}/got", t.d)).unwrap(), hex(&sha(want.as_bytes())));
    }
    #[test]
    fn nothing_left_open() {
        if !alone(module_path!(), "nothing_left_open") {
            return; // it counts every open file of the process
        }
        let mut t = T::new();
        t.go("say('CANTTELL')");
        // what is open, by number and by what it is: a pipe or socket a run leaves shows as new, while one an earlier test's mirror still
        // held may close meanwhile without counting
        let fds = || -> std::collections::HashSet<(String, String)> {
            std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read_link(e.path()).map(|p| p.display().to_string()).unwrap_or_default()))
                .filter(|x| !x.1.starts_with("/proc/")) // the listing itself
                .collect()
        };
        let before = fds();
        for _ in 0..4 {
            t.again(t.cfg.clone().unwrap(), &Mmr::default(), b"", b"", b"").unwrap();
        }
        // the reader and writer threads let go of their pipes as soon as they see the program gone
        let new = || fds().difference(&before).cloned().collect::<Vec<_>>();
        let s = Instant::now();
        while !new().is_empty() && s.elapsed().as_secs_f64() < 2.0 {
            sleep(0.01);
        }
        assert_eq!(new(), vec![], "left open");
    }
    #[test]
    fn pinned_every_time() {
        let mut t = T::new();
        t.go("say('CANTTELL x')");
        let cfg = t.cfg.clone().unwrap();
        let mut o = std::fs::OpenOptions::new().append(true).open(&cfg.program).unwrap();
        o.write_all(b"#\n").unwrap();
        assert!(t.again(cfg, &Mmr::default(), b"", b"", b"").is_err());
    }
    /// with no sandbox named, a platform without a reviewed locked box stops the checker
    #[test]
    fn only_a_reviewed_box() {
        use crate::rules::platform_ok;
        assert!(platform_ok(&None, true).is_ok() && platform_ok(&Some("/x".into()), false).is_ok());
        assert!(platform_ok(&None, false).unwrap_err().0.contains("no reviewed locked box"));
        assert!(crate::sandbox::REVIEWED, "this machine is Linux on x86_64");
    }
    /// a stop holds SPAWN for good. No program starts while it is held, and the one started is named in CHILD
    #[test]
    fn a_stop_holds_back_new_programs() {
        use crate::rules::{CHILD, SPAWN};
        let t = T::new();
        let mark = format!("{}/started", t.d);
        let p = script(&t.d, &format!("open({:?}, 'w').close(); say('CANTTELL x')", mark));
        let cfg = t.cfg_for(&p, 20.0);
        let held = SPAWN.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let th = std::thread::spawn(move || {
            let t = T::new();
            let _ = tx.send(t.again(cfg, &Mmr::default(), &[4; 64], b"\x05", b"\x07").map(|v| v.word));
        });
        sleep(0.5);
        assert!(!std::path::Path::new(&mark).exists() && rx.try_recv().is_err(), "a program started while a stop held SPAWN");
        drop(held);
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(20)).unwrap().unwrap(), "CANTTELL");
        th.join().unwrap();
        assert!(std::path::Path::new(&mark).exists());
        assert_eq!(CHILD.load(Ordering::SeqCst), 0, "nobody named once it is done");
    }
    #[test]
    fn long_reason() {
        assert_eq!(T::new().go("say('INVALID ' + 'x' * 9999)").rest.len(), 300);
    }
    /// a question asked again is free, but its answer is not. A program that asks and never reads is stopped before the
    /// queue grows
    #[test]
    fn a_program_that_asks_without_reading() {
        let mut t = T::new();
        t.c.hook(Box::new(|m, _, b| if m == "GetTwoWayPegData" { Ok(obj(vec![("pad", s(&"x".repeat(20000)))])) } else { b }));
        let q = format!("ASK events {} {}\\n", NULL, t.m);
        assert_eq!(t.go(&format!("sys.stdout.write('{}' * 3000); sys.stdout.flush(); time.sleep(60)", q)), no("CANTTELL", "the program asks without reading its answers"));
    }
    /// and one that reads every answer still gets only so many bytes of them in one run
    #[test]
    fn answers_have_a_limit() {
        let mut t = T::new();
        t.c.hook(Box::new(|m, _, b| if m == "GetTwoWayPegData" { Ok(obj(vec![("pad", s(&"x".repeat(200000)))])) } else { b }));
        let m = t.m.clone();
        assert_eq!(t.go(&format!("[ask('events {} {}') for _ in range(400)]; say('CANTTELL done')", NULL, m)), no("CANTTELL", "the program asked for too much"));
        assert_eq!(t.go(&format!("[ask('events {} {}') for _ in range(300)]; say('CANTTELL done')", NULL, m)), no("CANTTELL", "done"));
    }
    /// FreeBank's nodes wait up to 60 s for a long window of peg events. The program's time limit is for its own time
    #[test]
    fn waiting_for_the_enforcer_is_not_the_programs_time() {
        let mut t = T::new();
        t.c.hook(Box::new(|m, _, b| {
            if m == "GetTwoWayPegData" {
                sleep(2.0);
                Ok(parse(r#"{"a": 1}"#))
            } else {
                b
            }
        }));
        let m = t.m.clone();
        assert_eq!(t.go_with(&format!("a = ask('events {} {}'); say('CANTTELL ' + a[:2])", NULL, m), -1.0, b"\x05\x06"), no("CANTTELL", "OK"));
        assert!(timeout_for("GetTwoWayPegData") > 60);
    }
    /// what a hostile program says goes into the miner's log: no colour codes, no line tricks
    #[test]
    fn reason_is_plain_text() {
        let v = T::new().go("sys.stdout.buffer.write(b'INVALID a\\x1b[2Jb\\rc\\x00d\\xff\\xc3\\xa9\\n')");
        assert_eq!(v.word, "INVALID");
        assert!(v.rest.chars().all(|x| (' '..'\x7f').contains(&x)), "{:?}", v.rest);
    }
}

// ---------------------------------------------------------------- talking to the enforcer
mod talking_to_the_enforcer {
    use super::*;
    fn ask(f: impl Fn(&Req, &mut TcpStream) + Send + Sync + 'static) -> Result<Value, CallFailed> {
        let s = Server::new(f);
        Enforcer { addr: s.addr.clone() }.v("GetThing", &parse(r#"{"a": 1}"#))
    }
    #[test]
    fn call() {
        let got = Arc::new(Mutex::new(vec![]));
        let g = got.clone();
        let r = ask(move |h, c| {
            g.lock().unwrap().push((h.path.clone(), String::from_utf8_lossy(&h.body).into_owned(), h.header("Content-Type").unwrap_or("").to_string()));
            reply(c, br#"{"b": 2}"#)
        });
        assert_eq!(r.unwrap(), parse(r#"{"b": 2}"#));
        let g = got.lock().unwrap();
        assert_eq!(g.len(), 1);
        assert_eq!((g[0].0.as_str(), parse(&g[0].1), g[0].2.as_str()), ("/cusf.mainchain.v1.ValidatorService/GetThing", parse(r#"{"a": 1}"#), "application/json"));
    }
    /// the main loop only survives CallFailed. An enforcer that is restarted can stop in the middle of an answer
    #[test]
    fn failures_are_all_the_same_kind() {
        assert!(ask(|_, c| reply_full(c, b"no", 500, None, &[])).is_err(), "an error");
        assert!(ask(|_, c| reply_full(c, br#"{"b""#, 200, Some(100), &[])).is_err(), "cut off");
        assert!(ask(|_, c| {
            let _ = c.write_all(b"\x16\x03 what\r\n\r\n");
        })
        .is_err(), "not HTTP");
        assert!(ask(|_, c| {
            let _ = c.shutdown(std::net::Shutdown::Both);
        })
        .is_err(), "closed");
        assert!(ask(|_, c| reply(c, b"<html>")).is_err(), "not JSON");
        assert!(Enforcer { addr: "127.0.0.1:1".into() }.v("x", &obj(vec![])).is_err());
    }
    #[test]
    fn long_error_is_cut() {
        let e = ask(|_, c| reply_full(c, &[b'x'; 9999], 500, None, &[])).unwrap_err();
        assert!(e.0.len() <= 500);
    }
}

// ---------------------------------------------------------------- fetching blocks: mirrors are run by anyone; nothing they do may crash, flood or hold up the checker
mod fetching_blocks {
    use super::*;
    fn setup() -> (World, Checker) {
        let mut w = World::new();
        w.cfg.source_timeout = 0.4;
        w.cfg.cycle_seconds = Some(2.0);
        let c = Checker::new(w.cfg.clone(), Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true).ok().unwrap();
        (w, c)
    }
    fn get(c: &mut Checker, f: impl Fn(&Req, &mut TcpStream) + Send + Sync + 'static, cap: usize) -> Option<Vec<u8>> {
        let s = Server::new(f);
        c.fetch(&s.url(), "a.blk", cap)
    }
    fn drip_body(c: &mut TcpStream) {
        let _ = c.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 900\r\n\r\n");
        for _ in 0..900 {
            if c.write_all(b"x").is_err() {
                return;
            }
            sleep(0.1);
        }
    }
    #[test]
    fn good() {
        let (_w, mut c) = setup();
        assert_eq!(get(&mut c, |h, c| reply(c, h.path.as_bytes()), 1000), Some(b"/a.blk".to_vec()));
    }
    #[test]
    fn size() {
        let (_w, mut c) = setup();
        assert_eq!(get(&mut c, |_, c| reply(c, &[b'x'; 1000]), 1000), Some(vec![b'x'; 1000]));
        assert_eq!(get(&mut c, |_, c| reply(c, &[b'x'; 1001]), 1000), None);
    }
    #[test]
    fn flood_is_not_read_to_the_end() {
        let (_w, mut c) = setup();
        let s = Instant::now();
        let r = get(
            &mut c,
            |_, c| {
                let _ = c.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
                while c.write_all(&[b'x'; 65536]).is_ok() {}
            },
            1000,
        );
        assert_eq!(r, None);
        assert!(s.elapsed().as_secs_f64() < 1.0);
    }
    #[test]
    fn broken() {
        let (w, mut c) = setup();
        assert_eq!(get(&mut c, |_, c| reply_full(c, b"no", 404, None, &[]), 1000), None, "missing");
        assert_eq!(get(&mut c, |_, c| reply_full(c, b"no", 500, None, &[]), 1000), None, "error");
        assert_eq!(get(&mut c, |_, c| { let _ = c.write_all(b"what\r\n"); }, 1000), None, "not HTTP");
        assert_eq!(get(&mut c, |_, c| reply_full(c, b"abc", 200, Some(100), &[]), 1000), None, "cut off");
        assert_eq!(get(&mut c, |_, _| sleep(1.0), 1000), None, "silent");
        assert_eq!(c.fetch("http://127.0.0.1:1", "a", 10), None);
        assert_eq!(c.fetch(&format!("{}/nowhere", w.dir), "a", 10), None);
    }
    /// one second here. All its time counts, junk that comes just in time included; once it is used up the mirror isn't even asked
    #[test]
    fn a_mirror_has_a_share_of_the_time() {
        let (_w, mut c) = setup();
        let hits = Arc::new(AtomicUsize::new(0));
        let h2 = hits.clone();
        let s = Server::new(move |_, c| {
            h2.fetch_add(1, Ordering::SeqCst);
            sleep(0.3);
            let _ = c.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\na");
            sleep(0.3);
            let _ = c.write_all(b"b");
        });
        let src = s.url();
        assert_eq!(c.fetch(&src, "a", 9), Some(b"ab".to_vec()));
        assert_eq!((c.slow[&src] * 10.0).round() / 10.0, 0.6);
        let t = Instant::now();
        assert_eq!(c.fetch(&src, "a", 9), None);
        assert!(t.elapsed().as_secs_f64() < 0.6);
        assert_eq!(c.fetch(&src, "a", 9), None);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
    fn ranged(body: Arc<Vec<u8>>, h: &Req, c: &mut TcpStream, chunk: usize, pause: f64) {
        let mut a = 0;
        let mut head = String::new();
        if let Some(rg) = h.header("Range") {
            a = rg.split('=').nth(1).unwrap().trim_end_matches('-').parse().unwrap();
            head.push_str(&format!("HTTP/1.0 206 X\r\nContent-Range: bytes {}-{}/{}\r\n", a, body.len() - 1, body.len()));
        } else {
            head.push_str("HTTP/1.0 200 OK\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len() - a));
        if c.write_all(head.as_bytes()).is_err() {
            return;
        }
        for x in body[a..].chunks(chunk) {
            if c.write_all(x).is_err() {
                return;
            }
            if pause > 0.0 {
                sleep(pause);
            }
        }
    }
    /// each try has only its share of the time, so what came is kept and the next try asks for the rest
    #[test]
    fn a_big_file_on_a_slow_link_comes_in_parts() {
        let (_w, mut c) = setup();
        let body: Arc<Vec<u8>> = Arc::new((0..=255u8).cycle().take(256 * 12).collect());
        let b2 = body.clone();
        let s = Server::new(move |h, c| ranged(b2.clone(), h, c, 128, 0.04));
        let src = s.url();
        c.share = 0.4; // the whole file takes about a second
        let (mut got, mut tries) = (None, 0);
        while got.is_none() && tries < 12 {
            sleep(0.1);
            c.slow.clear();
            c.end = monotonic() + 9.0; // a new cycle each time
            got = c.fetch(&src, "a.blk", 4000);
            tries += 1;
        }
        assert_eq!(got.as_deref(), Some(body.as_slice()));
        assert!(tries > 1, "it came in one go: the test shows nothing");
        assert!(c.dl.part.is_empty());
    }
    /// a try that gets no usable answer (busy, a refused range) must not lose the part already here
    #[test]
    fn a_failed_try_keeps_what_came_before() {
        let (_w, mut c) = setup();
        let body: Arc<Vec<u8>> = Arc::new((0..=255u8).cycle().take(256 * 12).collect());
        let busy = Arc::new(AtomicBool::new(true));
        let (b2, busy2) = (body.clone(), busy.clone());
        let s = Server::new(move |h, c| {
            if busy2.load(Ordering::SeqCst) {
                return reply_full(c, b"busy", 503, None, &[]);
            }
            ranged(b2.clone(), h, c, 1 << 20, 0.0)
        });
        let src = s.url();
        c.dl.part.insert((src.clone(), "a.blk".into()), body[..1000].to_vec());
        c.end = monotonic() + 9.0;
        assert_eq!(c.fetch(&src, "a.blk", 4000), None);
        assert_eq!(c.dl.part, [((src.clone(), "a.blk".to_string()), body[..1000].to_vec())].into_iter().collect(), "kept");
        busy.store(false, Ordering::SeqCst);
        c.slow.clear();
        assert_eq!(c.fetch(&src, "a.blk", 4000).as_deref(), Some(body.as_slice()));
        assert!(c.dl.part.is_empty());
    }
    /// each file keeps its part, another block's part never pushes one out, and a source keeps at most room bytes
    #[test]
    fn parts_of_several_blocks_are_kept_within_room() {
        let (_w, mut c) = setup();
        let (m, o, p) = ("ab".repeat(32), "cd".repeat(32), "ef".repeat(32));
        let s = Server::new(|_, c| {
            let _ = c.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 4000\r\n\r\n");
            let _ = c.write_all(&[b'x'; 500]);
            let _ = c.flush();
            sleep(1.0);
        });
        let src = s.url();
        c.share = 0.3;
        c.dl.room = 1200;
        for n in [format!("{}.blk", m), format!("{}.evd", m), format!("{}.blk", o), format!("{}.blk", p)] {
            c.slow.clear();
            c.end = monotonic() + 9.0;
            assert_eq!(c.fetch(&src, &n, 4000), None);
            while c.dl.is_stuck(&src) {
                sleep(0.02);
            }
        }
        let want: HashMap<(String, String), Vec<u8>> =
            [((src.clone(), format!("{}.blk", m)), vec![b'x'; 500]), ((src.clone(), format!("{}.evd", m)), vec![b'x'; 500]), ((src.clone(), format!("{}.blk", o)), vec![b'x'; 200])].into_iter().collect();
        assert_eq!(c.dl.part, want);
    }
    #[test]
    fn never_past_the_end_of_the_cycle() {
        let (_w, mut c) = setup();
        c.end = monotonic() + 0.2;
        let t = Instant::now();
        assert_eq!(
            get(
                &mut c,
                |_, c| {
                    sleep(0.35);
                    reply(c, b"x")
                },
                1000
            ),
            None
        );
        assert!(t.elapsed().as_secs_f64() < 0.5);
        assert_eq!(get(&mut c, |_, c| reply(c, b"x"), 1000), None);
    }
    /// no length promised and still sending when the time is up: what came so far is not the file
    #[test]
    fn cut_off_by_our_own_clock() {
        let (_w, mut c) = setup();
        let r = get(
            &mut c,
            |_, c| {
                let _ = c.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
                for _ in 0..30 {
                    if c.write_all(b"x").is_err() {
                        return;
                    }
                    sleep(0.1);
                }
            },
            1000,
        );
        assert_eq!(r, None);
    }
    #[test]
    fn files() {
        let (w, mut c) = setup();
        for n in [10, 11, 12] {
            std::fs::write(format!("{}/{}.blk", w.dir, n), vec![b'x'; n]).unwrap();
        }
        let got: Vec<Option<Vec<u8>>> = [10, 11, 12].iter().map(|n| c.fetch(&w.dir, &format!("{}.blk", n), 11)).collect();
        assert_eq!(got, vec![Some(vec![b'x'; 10]), Some(vec![b'x'; 11]), None]);
    }
    /// one byte at a time, each just inside the time limit
    #[test]
    fn dripping_mirror() {
        let (_w, mut c) = setup();
        let t = Instant::now();
        assert_eq!(get(&mut c, |_, c| drip_body(c), 1000), None, "body");
        assert!(t.elapsed().as_secs_f64() < 3.0);
        let t = Instant::now();
        let r = get(
            &mut c,
            |_, c| {
                for x in cat(&[b"HTTP/1.1 200 OK\r\nX: ", &[b'y'; 900]]) {
                    if c.write_all(&[x]).is_err() {
                        return;
                    }
                    sleep(0.1);
                }
            },
            1000,
        );
        assert_eq!(r, None, "headers");
        assert!(t.elapsed().as_secs_f64() < 3.0);
    }
    /// a mirror must not be able to send the checker to other addresses, the miner's own machine included
    #[test]
    fn no_redirects() {
        let (_w, mut c) = setup();
        let hit = Arc::new(AtomicUsize::new(0));
        let h2 = hit.clone();
        let inside = Server::new(move |_, c| {
            h2.fetch_add(1, Ordering::SeqCst);
            reply(c, b"secret")
        });
        let loc = format!("http://{}/inside", inside.addr);
        assert_eq!(get(&mut c, move |_, c| reply_full(c, b"", 302, None, &[("Location", loc.clone())]), 1000), None);
        assert_eq!(hit.load(Ordering::SeqCst), 0);
    }

    fn file_server(files: Arc<Mutex<HashMap<String, Vec<u8>>>>) -> Server {
        Server::new(move |h, c| {
            let d = files.lock().unwrap().get(&h.path[1..]).cloned();
            match d {
                Some(d) => reply(c, &d),
                None => reply_full(c, b"", 404, None, &[]),
            }
        })
    }
    fn copy_files(w: &World, to: &Arc<Mutex<HashMap<String, Vec<u8>>>>) {
        *to.lock().unwrap() = w.s.borrow().files.clone();
    }

    /// ten missing blocks, two files each: one slow mirror may cost one time limit, not twenty
    #[test]
    fn a_slow_mirror_is_left_alone_for_the_rest_of_the_cycle() {
        let hits = Arc::new(AtomicUsize::new(0));
        let w = World::new();
        let mut c = w.checker();
        c.cfg.source_timeout = 0.4;
        c.budget = 2.4;
        c.share = 0.6;
        c.fetch_fn = None;
        c.now_fn = None;
        let h2 = hits.clone();
        let bad = Server::new(move |_, c| {
            h2.fetch_add(1, Ordering::SeqCst);
            drip_body(c)
        });
        let files = Arc::new(Mutex::new(HashMap::new()));
        let good = file_server(files.clone());
        c.cfg.sources = vec![bad.url(), good.url()];
        let mut t = w.g;
        for _ in 0..10 {
            t = w.block(t);
        }
        copy_files(&w, &files);
        let s = Instant::now();
        look(&mut c, &w);
        assert_eq!(c.tip(), t, "the good mirror's blocks count");
        assert!(s.elapsed().as_secs_f64() < 2.0);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        w.block(t);
        copy_files(&w, &files);
        look(&mut c, &w);
        assert_eq!(hits.load(Ordering::SeqCst), 2, "tried again next cycle");
    }
    /// junk that comes just inside the time limit, for commitments that can't be settled. No round may outlast its
    /// time, and new blocks get through
    #[test]
    fn junk_just_in_time() {
        let bad = Server::new(|_, c| {
            sleep(0.3);
            reply(c, &b"junk".repeat(99))
        });
        let files = Arc::new(Mutex::new(HashMap::new()));
        let good = file_server(files.clone());
        let mut w = World::with(2, 2, 99);
        w.cfg.source_timeout = 0.4;
        w.cfg.cycle_seconds = Some(1.6);
        w.cfg.sources = vec![bad.url(), good.url()];
        let budget = w.cfg.cycle_seconds.unwrap();
        let mut c = w.checker();
        assert_eq!(c.budget, budget);
        c.fetch_fn = None;
        c.now_fn = None;
        let mut t = w.g;
        for _ in 0..8 {
            w.hidden(w.g);
        }
        for _ in 0..4 {
            t = w.block(t);
            copy_files(&w, &files);
            let s = Instant::now();
            look(&mut c, &w);
            assert!(s.elapsed().as_secs_f64() < 1.6 + 0.4);
            look(&mut c, &w);
            assert_eq!(c.tip(), t);
        }
    }
}
