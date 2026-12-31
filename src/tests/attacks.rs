//! Attacks that reach into the checker's insides, one test each, with their set-up checks.

use super::units_a::talking_to_the_rules_program::{open_box, pinned, script};
use super::*;
use crate::mmr::Mmr;
use crate::checker::Fetch;
use crate::rules::{Rules, RulesCfg};
use crate::util::monotonic;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;

const LIE: &[u8] = b"lie";

/// a mirror that serves the attacker's own block x with junk evidence, and is honest otherwise
fn evil_fetch(w: &World, x: H32, cost: f64, all: bool) -> Fetch {
    let (s, xl1, xh) = (w.s.clone(), w.l1(x), w.hdr(x));
    Box::new(move |src: &str, name: &str, _cap: usize| {
        s.borrow_mut().clock += cost;
        let d = s.borrow().files.get(name).cloned();
        if src == "evil" {
            if all && name.ends_with(".evd") && d.is_some() {
                return Some(LIE.to_vec()); // the real block, evidence of the wrong ledger
            }
            if !all && name.starts_with(&xl1) {
                return Some(if name.ends_with(".blk") { xh.clone() } else { LIE.to_vec() });
            }
        }
        d
    })
}
/// what FreeBank's rules program says for evidence whose fingerprint doesn't fit: counted as a run of the program
fn lie_refused(w: &World) -> Over {
    let s = w.s.clone();
    Box::new(move |h: &Mmr, st: &[u8], m: &str, b: &[u8], e: &[u8]| {
        if e == LIE {
            s.borrow_mut().runs += 1;
            return Verdict::no("REFUSED", "evidence: wrong fingerprint");
        }
        judge(&s, h, st, m, b, e)
    })
}
fn restarted(blocks: usize) -> (World, Checker, H32, usize) {
    let w = World::new();
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, blocks);
    c.save().ok().unwrap();
    let n = c.blocks.len();
    let c = w.checker();
    assert!(c.loaded && c.blocks.len() == n, "set-up: restarted from its record of {} blocks", n - 1);
    (w, c, t, n)
}

/// one odd answer from the miner's own enforcer at start-up mustn't throw away a good record
#[test]
fn enforcer_hiccup_drops_record() {
    let w = World::new();
    let mut c = w.checker();
    run(&w, &mut c, w.g, 20);
    c.save().ok().unwrap();
    let n = c.blocks.len();
    let mut c2 = Checker::new(w.cfg.clone(), Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true).ok().unwrap();
    w.seams(&mut c2);
    let mut real = c2.sync_fn.take().unwrap();
    let calls = Rc::new(RefCell::new(0));
    let k = calls.clone();
    c2.sync_fn = Some(Box::new(move |e: &mut Ecash| {
        *k.borrow_mut() += 1;
        if *k.borrow() == 1 {
            return Err(crate::enforcer::odd("KeyError 'blockHeaderInfo'")); // GetChainTip answered {}
        }
        real(e)
    }));
    c2.load().ok().expect("load");
    assert_eq!(*calls.borrow(), 1, "set-up: the enforcer's odd answer reached load()");
    assert!(c2.loaded && c2.blocks.len() == n, "one odd answer at start-up kept {} of {} blocks", c2.blocks.len() - 1, n - 1);
}

/// the enforcer falls back to an older tip; the checker mustn't back a bundle it has already seen paid
#[test]
fn enforcer_rollback_forgets_payment() {
    let w = World::new();
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, 4);
    let t = w.make(t, "b");
    let t = run(&w, &mut c, t, 3);
    let m = m6("b");
    assert_eq!(look(&mut c, &w).0, Some(m), "set-up: the bundle is backed");
    w.event(&hex(&m), "submitted");
    let keep = w.chain().len();
    w.ecash();
    w.event(&hex(&m), "succeeded"); // eCash pays it
    let u = w.block(t);
    w.set_status(u, "paid");
    run(&w, &mut c, u, 2);
    assert_eq!(look(&mut c, &w).0, None, "set-up: paid, seen by the checker: not backed");
    let n = w.chain().len();
    w.drop_last(n - keep); // the enforcer now reports an older tip: an ancestor
    let got = look(&mut c, &w);
    assert_eq!(got.0, None, "the bundle it saw paid is backed again: {}", got.1);
}

/// the simulation's example: two level branches with a bundle each; no vote for either until one pulls ahead
#[test]
fn example_two_branches() {
    let w = World::new();
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, 6);
    let (mut a, mut b) = (w.make(t, "one"), w.make(t, "two"));
    let mut backed = std::collections::HashSet::new();
    for _ in 0..15 {
        a = w.block(a);
        backed.insert(look(&mut c, &w).0);
        b = w.block(b);
        backed.insert(look(&mut c, &w).0);
    }
    assert_eq!(backed, [None].into_iter().collect(), "two level branches, 15 blocks each: no bundle is backed");
    for _ in 0..3 {
        a = w.block(a);
    }
    assert_eq!(look(&mut c, &w).0, Some(m6("one")), "once one pulls ahead, only its bundle is");
}

/// evidence that fitted the record (an INVALID verdict) keeps the record; and the control, with a valid block
#[test]
fn invalid_proof_still_wipes() {
    for ok in [false, true] {
        let (w, mut c, t, _n) = restarted(30);
        let x = w.blk(t, ok, None, true); // the attacker's own block, invalid (or, in the control, valid)
        let xl1 = w.l1(x);
        c.cfg.sources = vec!["evil".into(), "sim".into()];
        c.share = c.budget / 2.0 / 2.0;
        c.fetch_fn = Some(evil_fetch(&w, x, 0.0, false));
        w.over(lie_refused(&w));
        w.step(300.0);
        look(&mut c, &w);
        look(&mut c, &w);
        assert!(c.doubt.contains_key(&xl1) && c.loaded, "set-up: the lie was heard, the record still kept at 300 s");
        w.publish(x);
        w.step(350.0); // the true copy arrives, 650 s after the lie
        look(&mut c, &w);
        if !ok {
            assert!(c.bad.contains_key(&xl1) || !c.loaded, "set-up: the true copy was judged INVALID");
        }
        assert!(c.loaded, "evidence that fitted the record keeps it (valid block: {})", ok);
    }
}

/// a lie about a block no honest mirror serves doesn't wipe the record, and nothing old is judged again
#[test]
fn lie_about_unserved_block_wipes_record() {
    let (w, mut c, t, n) = restarted(30);
    let x = w.hidden(t); // a slot win on the tip that no honest feed ever publishes
    let xl1 = w.l1(x);
    c.cfg.sources = vec!["evil".into(), "sim".into()];
    c.share = c.budget / 2.0 / 2.0;
    c.fetch_fn = Some(evil_fetch(&w, x, 0.0, false));
    w.over(lie_refused(&w));
    w.step(60.0);
    look(&mut c, &w);
    assert!(c.doubt.contains_key(&xl1), "set-up: the lie was heard");
    let runs = w.runs();
    for _ in 0..11 {
        look(&mut c, &w); // 12 minutes in all, no new honest block yet
    }
    assert!(c.loaded, "a lie about a block no honest mirror serves wiped the record");
    assert!(w.runs() - runs <= 11, "{} runs of the rules program for a {}-block record", w.runs() - runs, n - 1);
}

/// one lie from one mirror, contradicted by an honest copy that fits: the record is kept, the vote never paused
#[test]
fn lying_mirror_wipes_record() {
    let w = World::new();
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, 36);
    let t = w.make(t, "b");
    let t = run(&w, &mut c, t, 4);
    let want = m6("b");
    assert_eq!(look(&mut c, &w).0, Some(want), "set-up: the honest bundle is backed");
    c.save().ok().unwrap();
    let n_record = c.blocks.len();
    let mut c = w.checker(); // restarted: carries on from its own record
    assert!(c.loaded && c.blocks.len() == n_record, "set-up: restarted from its record");
    c.cfg.sources = vec!["evil".into(), "sim".into()];
    c.share = c.budget / 2.0 / 2.0;
    c.budget = 10.0;
    c.fetch_fn = Some(evil_fetch(&w, t, 0.5, true)); // a fetch takes 0.5 made-up seconds
    w.over(lie_refused(&w));
    let runs0 = w.runs();
    let t = w.block(t); // one new honest block, published by both mirrors
    w.step(0.0);
    let mut got = vec![look(&mut c, &w)];
    c.save().ok().unwrap();
    let saved = w.checker().blocks.len(); // what cycle() writes at the end of this cycle
    assert_eq!(c.tip(), t, "the honest copy of the new block fits the record and is accepted");
    assert!(c.loaded && c.blocks.len() >= n_record, "the record is kept");
    assert!(w.runs() - runs0 <= 2, "and nothing is judged again but the new block: {} runs", w.runs() - runs0);
    for _ in 0..20 {
        if got.last().unwrap().0 == Some(want) {
            break;
        }
        got.push(look(&mut c, &w));
    }
    let paused = got.iter().filter(|x| x.0.is_none()).count();
    assert_eq!(paused, 0, "the vote was paused by the lie: {}", got[0].1);
    assert!(saved >= n_record, "the record on disk still holds the whole chain: {} blocks", saved - 1);
}

/// a mirror's odd Content-Type header: fetch() returns, and the cycle carries on
#[test]
fn mirror_header_typeerror() {
    let s = Server::new(|_, c| {
        let _ = c.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: multipart/mixed; boundary*=x; boundary*0=y\r\nContent-Length: 2\r\n\r\nok");
    });
    let mut w = World::new();
    w.cfg.source_timeout = 1.0;
    w.cfg.cycle_seconds = Some(2.0);
    let mut c = Checker::new(w.cfg.clone(), Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true).ok().unwrap();
    c.end = f64::INFINITY;
    assert_eq!(c.fetch(&format!("{}/fb", s.url()), "a.blk", 1000), Some(b"ok".to_vec()));
    let mut w2 = World::new();
    w2.cfg.source_timeout = 1.0;
    w2.cfg.cycle_seconds = Some(2.0);
    w2.cfg.sources = vec![format!("{}/fb", s.url())];
    let mut c2 = w2.checker();
    c2.fetch_fn = None;
    c2.now_fn = None;
    w2.block(w2.g);
    look(&mut c2, &w2);
}

extern "C" {
    fn listen(fd: i32, backlog: i32) -> i32;
}
/// a mirror's own name server hands out many addresses that drop every connection, or answers slowly. One fetch stays
/// within its time limit, and a cycle with that mirror listed first still ends in time and checks the honest mirror's blocks
#[test]
fn mirror_name_outlasts_limit() {
    use std::os::unix::io::AsRawFd;
    // a black hole: a listener whose queue is full, so new connections hang
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    unsafe { listen(l.as_raw_fd(), 0) };
    let black = l.local_addr().unwrap().port();
    let mut fill = vec![];
    for _ in 0..4 {
        if let Ok(s) = TcpStream::connect_timeout(&format!("127.0.0.1:{}", black).parse().unwrap(), std::time::Duration::from_millis(200)) {
            fill.push(s);
        }
    }
    let dns = Arc::new(Mutex::new((1usize, 0.0f64)));
    let d2 = dns.clone();
    *crate::http::RESOLVE_HOOK.lock().unwrap() = Some(Arc::new(move |hp: &str| {
        if !hp.starts_with("evil.mirror:") {
            return None;
        }
        let (n, delay) = *d2.lock().unwrap();
        sleep(delay); // a slow answer from the mirror's own name server
        let a: SocketAddr = format!("127.0.0.1:{}", black).parse().unwrap();
        Some(Ok(vec![a; n]))
    }));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut w = World::new();
        w.cfg.source_timeout = 0.4;
        w.cfg.cycle_seconds = Some(2.0);
        let mut c = Checker::new(w.cfg.clone(), Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true).ok().unwrap();
        let limit = c.share.min(c.budget);
        let one_fetch = |c: &mut Checker| {
            c.slow.clear();
            c.end = monotonic() + c.budget;
            let t = Instant::now();
            let r = c.fetch(&format!("http://evil.mirror:{}", black), "a.blk", 1000);
            (r, t.elapsed().as_secs_f64())
        };
        let (r, took) = one_fetch(&mut c);
        assert!(r.is_none() && took < 0.6, "set-up: one address that drops connections: bounded by the per-try timeout ({:.1} s)", took);
        // a new source name each time: the last try's thread may still hang, and a hanging source isn't asked
        *dns.lock().unwrap() = (20, 0.0);
        let mut c = Checker::new(w.cfg.clone(), Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true).ok().unwrap();
        let (_, took) = one_fetch(&mut c);
        assert!(took <= limit + 0.3, "20 addresses: one fetch took {:.1} s, its limit is {:.1} s", took, limit);
        *dns.lock().unwrap() = (1, 3.0);
        let mut c = Checker::new(w.cfg.clone(), Box::new(Enf(w.e.clone())), Box::new(R { s: w.s.clone() }), true).ok().unwrap();
        let (_, took) = one_fetch(&mut c);
        assert!(took <= limit + 0.3, "a 3 s name server: one fetch took {:.1} s, its limit is {:.1} s", took, limit);
        // the whole cycle: the honest mirror on 127.0.0.1 has everything; the attacker's mirror is listed first
        *dns.lock().unwrap() = (20, 0.0);
        let files = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
        let f2 = files.clone();
        let honest = Server::new(move |h, c| {
            let d = f2.lock().unwrap().get(h.path.rsplit('/').next().unwrap()).cloned();
            match d {
                Some(d) => reply(c, &d),
                None => reply_full(c, b"", 404, None, &[]),
            }
        });
        let mut w2 = World::new();
        w2.cfg.source_timeout = 0.4;
        w2.cfg.cycle_seconds = Some(2.0);
        w2.cfg.sources = vec![format!("http://evil.mirror:{}/fb", black), format!("{}/fb", honest.url())];
        let mut c2 = w2.checker();
        c2.budget = 2.0;
        c2.share = 0.5;
        c2.fetch_fn = None;
        c2.now_fn = None;
        let mut t = w2.g;
        for _ in 0..4 {
            t = w2.block(t);
        }
        *files.lock().unwrap() = w2.s.borrow().files.clone();
        let s = Instant::now();
        look(&mut c2, &w2);
        let took = s.elapsed().as_secs_f64();
        assert!(took <= 2.5, "a cycle with that mirror listed took {:.1} s, its budget is 2 s", took);
        assert_eq!(c2.tip(), t, "and the honest mirror's 4 blocks are checked in that cycle (height {}; waiting {:?}; slow {:?})", c2.blocks[&c2.tip()].height, c2.why, c2.slow);
    }));
    *crate::http::RESOLVE_HOOK.lock().unwrap() = None;
    drop(fill);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

/// a 150 kB block with 80 kB of evidence at 100 kB/s, 1 s a try: settled within 4 tries
#[test]
fn partial_evicted_never_settles() {
    const RATE: f64 = 100_000.0;
    let (pad_b, pad_e) = (150_000usize, 80_000usize);
    let files = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
    let f2 = files.clone();
    let s = Server::new(move |h, c| {
        let name = h.path.rsplit('/').next().unwrap().to_string();
        let d = f2.lock().unwrap().get(&name).cloned().map(|d| if name.ends_with(".blk") { cat(&[&d, &vec![0; pad_b]]) } else { vec![b'e'; pad_e + 1] });
        let Some(d) = d else { return reply_full(c, b"", 404, None, &[]) };
        let mut a = 0;
        let mut head = String::new();
        if let Some(rg) = h.header("Range") {
            a = rg.split('=').nth(1).unwrap().trim_end_matches('-').parse().unwrap();
            head.push_str(&format!("HTTP/1.0 206 X\r\nContent-Range: bytes {}-{}/{}\r\n", a, d.len() - 1, d.len()));
        } else {
            head.push_str("HTTP/1.0 200 OK\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", d.len() - a));
        if c.write_all(head.as_bytes()).is_err() {
            return;
        }
        for x in d[a..].chunks(4096) {
            if c.write_all(x).is_err() {
                return;
            }
            sleep(4096.0 / RATE);
        }
    });
    let mut w = World::new();
    w.cfg.source_timeout = 1.0;
    w.cfg.cycle_seconds = Some(2.0);
    let src = format!("{}/fb", s.url());
    w.cfg.sources = vec![src.clone()];
    let mut c = w.checker();
    c.fetch_fn = None;
    c.now_fn = None;
    let s2 = w.s.clone();
    w.over(Box::new(move |h: &Mmr, st: &[u8], m: &str, blk: &[u8], evd: &[u8]| {
        let e: &[u8] = if evd == vec![b'e'; pad_e + 1].as_slice() { b"e" } else { evd };
        judge(&s2, h, st, m, &blk[..136], e)
    }));
    assert_eq!(c.share, 1.0, "set-up: one source, a 1 s share");
    let t = w.block(w.g);
    *files.lock().unwrap() = w.s.borrow().files.clone();
    let m = w.l1(t);
    c.sync().unwrap();
    let (mut got, mut n) = ((false, None), 0);
    let mut seen = vec![];
    while !got.0 && n < 8 {
        // tries 0.5 s apart (the real retry waits >= 1 s): the cut-off thread must have ended, or the source is skipped
        sleep(0.5);
        c.slow.clear();
        c.end = monotonic() + c.budget;
        got = c.ask(&src, &m).ok().unwrap();
        n += 1;
        seen.push(c.dl.part.iter().map(|(k, v)| format!("{} {}", &k.1[k.1.len() - 3..], v.len())).collect::<Vec<_>>().join(","));
    }
    assert!(got.0 && n <= 4, "settled: {} after {} tries ({:?}); partial kept after each try: {}", got.0, n, got.1, seen.join(" / "));
}

/// 20 blocks to catch up, a fast honest mirror in the list beside a slow one: done in 2 cycles
#[test]
fn slow_correct_mirror_not_charged() {
    let files = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
    let asked = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let mirror = |k: usize, delay: f64| {
        let (f2, a2) = (files.clone(), asked.clone());
        Server::new(move |h, c| {
            a2[k].fetch_add(1, Ordering::SeqCst);
            sleep(delay);
            let d = f2.lock().unwrap().get(h.path.rsplit('/').next().unwrap()).cloned();
            match d {
                Some(d) => reply(c, &d),
                None => reply_full(c, b"", 404, None, &[]),
            }
        })
    };
    let (slow, fast) = (mirror(0, 0.2), mirror(1, 0.0));
    let mut w = World::new();
    w.cfg.source_timeout = 1.0;
    w.cfg.cycle_seconds = Some(2.0);
    w.cfg.sources = vec![format!("{}/fb", slow.url()), format!("{}/fb", fast.url())];
    let mut c = w.checker();
    c.fetch_fn = None;
    c.now_fn = None;
    assert_eq!((c.budget, c.share), (2.0, 0.5), "set-up: the cycle and share are as new() sets them");
    let mut t = w.g;
    for _ in 0..20 {
        t = w.block(t);
    }
    *files.lock().unwrap() = w.s.borrow().files.clone();
    let (mut cycles, s) = (0, Instant::now());
    while c.tip() != t && cycles < 40 {
        look(&mut c, &w);
        cycles += 1;
    }
    assert_eq!(c.tip(), t, "set-up: all 20 blocks checked in the end");
    assert!(cycles <= 2, "{} cycles, {:.1} s; the slow mirror was asked {} times, the fast one {}", cycles, s.elapsed().as_secs_f64(), asked[0].load(Ordering::SeqCst), asked[1].load(Ordering::SeqCst));
}

/// eCash pays (or gives up on) the bundle while a block is judged: not proposed again, no ack left
#[test]
fn stale_snapshot_reproposes_failed() {
    for how in ["failed", "succeeded"] {
        let w = World::new();
        let mut c = w.checker();
        let mut t = w.g;
        let step = |t: &mut H32, c: &mut Checker, make: Option<&str>| {
            *t = w.blk(*t, true, make, false);
            c.cycle().ok().unwrap();
        };
        for _ in 0..3 {
            step(&mut t, &mut c, None);
        }
        step(&mut t, &mut c, Some("x"));
        for _ in 0..3 {
            step(&mut t, &mut c, None);
        }
        let m = hex(&m6("x"));
        let proposed = w.e.borrow().proposed.len();
        w.event(&m, "submitted"); // eCash takes it up
        w.e.borrow_mut().props.push(m.clone());
        for _ in 0..4 {
            step(&mut t, &mut c, None);
        }
        assert!(proposed == 1 && w.e.borrow().acks == vec![m.clone()] && w.e.borrow().proposed.len() == 1, "set-up ({}): proposed once, then voted for while pending", how);
        w.block(t);
        let (s, e, once, m2) = (w.s.clone(), w.e.clone(), Rc::new(RefCell::new(false)), m.clone());
        w.over(Box::new(move |h: &Mmr, st: &[u8], mm: &str, b: &[u8], ev: &[u8]| {
            let r = judge(&s, h, st, mm, b, ev);
            if !*once.borrow() {
                // a new eCash block lands while the block is judged
                *once.borrow_mut() = true;
                ecash_in(&s, None);
                event_in(&s, &m2, how);
                e.borrow_mut().props.retain(|x| *x != m2);
            }
            r
        }));
        let n = w.e.borrow().proposed.len();
        c.cycle().ok().unwrap();
        assert_eq!(w.e.borrow().proposed.len(), n, "eCash {} the bundle during the cycle: proposed again", how);
        assert!(w.e.borrow().acks.is_empty(), "and no ack is left in the enforcer for it");
        w.s.borrow_mut().over = None;
        c.cycle().ok().unwrap();
        assert!(w.e.borrow().acks.is_empty(), "(the next cycle sees it and takes the ack away)");
    }
}

/// an eCash reorg during the cycle (after follow(), before deciding) mustn't end the checker
#[test]
fn second_sync_reorg_crash() {
    let w = World::new();
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, 4);
    let e = w.hidden(t); // won, not published yet
    let el1 = w.l1(e);
    let mut real = c.sync_fn.take().unwrap();
    let (s, calls, el) = (w.s.clone(), Rc::new(RefCell::new(0)), el1.clone());
    let k = calls.clone();
    c.sync_fn = Some(Box::new(move |x: &mut Ecash| {
        *k.borrow_mut() += 1;
        if *k.borrow() == 2 {
            // the cycle's second sync: while the cycle ran on, eCash orphaned E
            let i = s.borrow().chain.iter().position(|m| *m == el);
            if let Some(i) = i {
                s.borrow_mut().chain.truncate(i);
                ecash_in(&s, None);
            }
        }
        real(x)
    }));
    let st = w.s.borrow().step;
    w.tick(st);
    let r = c.cycle();
    assert!(r.is_ok() && c.why.contains_key(&el1) && c.cfg.sources.iter().all(|x| c.again.contains_key(&(el1.clone(), x.clone()))), "set-up: the cycle ran, E waits with a retry for every source");
    assert!(!c.eca.pos.contains_key(&el1), "set-up: the second sync dropped E");
    let now = c.now();
    let _ = c.why.keys().any(|m| c.due(m) <= now); // main()'s test: it must not panic
    assert_eq!(c.due(&el1), f64::INFINITY);
}

/// restarted with a restored enforcer: the bundle it saw paid is neither backed nor proposed again
#[test]
fn restart_forgets_rollback() {
    let w = World::new();
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, 4);
    let t = w.make(t, "b");
    let t = run(&w, &mut c, t, 3);
    let m = m6("b");
    assert_eq!(look(&mut c, &w).0, Some(m), "set-up: the bundle is backed");
    let keep = w.chain().len();
    w.ecash();
    w.event(&hex(&m), "submitted");
    w.ecash();
    w.event(&hex(&m), "succeeded"); // eCash pays it
    let u = w.block(t);
    w.set_status(u, "paid");
    run(&w, &mut c, u, 2);
    assert_eq!(look(&mut c, &w).0, None, "set-up: paid, seen by the checker: not backed");
    let n = w.chain().len();
    w.drop_last(n - keep); // restored enforcer: its tip is from before the payment
    assert_eq!(look(&mut c, &w).0, None, "set-up: the same process sees the rollback");
    c.save().ok().unwrap();
    let mut c2 = w.checker(); // the stack is restarted with the restored enforcer
    assert!(c2.loaded, "set-up: the restarted checker carried on from its record");
    let got = look(&mut c2, &w);
    assert_eq!(got.0, None, "after a restart with the restored enforcer, the bundle it saw paid is backed: {}", got.1);
    w.e.borrow_mut().props.clear();
    let (want, tx, _) = c2.decide();
    c2.vote(want, tx.as_deref()).unwrap();
    assert!(w.e.borrow().proposed.is_empty(), "and not proposed again");
}

/// a 31 MB evidence file (62 MB of hex) is handed to the rules program in under 3 s
#[test]
fn job_feed_quadratic() {
    let d = tmpdir();
    let ch = Chain::new();
    ch.add(9, &[], "");
    let mut e = Ecash::new(130);
    e.sync(&ch).unwrap();
    let m = e.chain[4].clone();
    let p = script(&d, "say('REFUSED evidence: junk')");
    let cfg = RulesCfg { program: p.clone(), program_sha256: pinned(&p), sandbox: Some(open_box(&d)), network: "n".into(), family: "f".into(), args: vec![], cpu_seconds: 60.0, cpu_text: "60".into(), memory_mb: "2000".into(), last_height: 99, crash: format!("{}/crash.job", d), save: None, max_reply: crate::rules::MAX_REPLY };
    let ev = urandom(31 << 20);
    let t = Instant::now();
    let v = Rules { cfg }.run(&Mmr::default().add(b"\x01"), &[4; 64], &m, b"\x05\x06", &ev, &e, &ch).unwrap();
    let dt = t.elapsed().as_secs_f64();
    assert_eq!(v.word, "REFUSED", "set-up: the program got the whole job and answered");
    assert!(dt < 3.0, "{:.1} s", dt);
}

fn peak_kb() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find(|l| l.starts_with("VmHWM:")).unwrap().split_whitespace().nth(1).unwrap().parse().unwrap()
}
/// a program asking one question 3,000 times without reading makes the checker hold under 16 MB
#[test]
fn repeated_question_memory() {
    if !alone(module_path!(), "repeated_question_memory") {
        return; // it measures the process's peak memory, and resets it
    }
    let d = tmpdir();
    let ch = Chain::new();
    ch.add(9, &[], "");
    ch.hook(Box::new(|m, _, b| {
        if m == "GetTwoWayPegData" {
            let ev = format!("[{}]", vec![format!(r#"{{"pad": "{}"}}"#, "x".repeat(200)); 90].join(", "));
            return Ok(parse(&format!(r#"{{"blocks": [{{"blockHash": {{"hex": "{}"}}, "events": {}}}]}}"#, "ab".repeat(32), ev))); // ~20 kB
        }
        b
    }));
    let mut e = Ecash::new(130);
    e.sync(&ch).unwrap();
    let m = e.chain[4].clone();
    let q = format!("ASK events {} {}\\n", NULL, m);
    let p = script(&d, &format!("sys.stdout.write('{}' * 3000); sys.stdout.flush(); time.sleep(60)", q));
    let cfg = RulesCfg { program: p.clone(), program_sha256: pinned(&p), sandbox: Some(open_box(&d)), network: "n".into(), family: "f".into(), args: vec![], cpu_seconds: 1.0, cpu_text: "1".into(), memory_mb: "200".into(), last_height: 99, crash: format!("{}/crash.job", d), save: None, max_reply: crate::rules::MAX_REPLY };
    std::fs::write("/proc/self/clear_refs", "5").unwrap(); // the peak starts again from now
    let before = peak_kb();
    let v = Rules { cfg }.run(&Mmr::default().add(b"\x01"), &[4; 64], &m, b"\x05\x06", b"\x07", &e, &ch).unwrap();
    let grew = (peak_kb() - before) as f64 / 1024.0;
    assert_eq!(v.word, "CANTTELL", "set-up: the run ended (the program never reads its answers)");
    assert!(grew < 16.0, "the checker grew by {:.0} MB", grew);
}

/// Slow blocks in several shapes: 2 and 3 slow 80 kB blocks, in a row (the block is big) and side by side (the evidence is),
/// on one source and on two, each at 100 kB/s and 0.5 s a cycle. All are checked within 20 cycles
#[test]
fn slow_blocks_push_each_other_out() {
    for row in [true, false] {
        for n in [2usize, 3] {
            for nsrc in [1usize, 2] {
                let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Default::default();
                let srvs: Vec<Server> = (0..nsrc)
                    .map(|_| {
                        let f = files.clone();
                        Server::new(move |h, c| {
                            let Some(d) = f.lock().unwrap().get(&h.path[1..]).cloned() else { return reply_full(c, b"", 404, None, &[]) };
                            let from = h.header("range").and_then(|r| r.strip_prefix("bytes=")).and_then(|r| r.strip_suffix('-')).and_then(|x| x.parse::<usize>().ok());
                            let (head, body) = match from {
                                Some(a) if a >= d.len() => (format!("HTTP/1.1 416 X\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\n\r\n", d.len()), vec![]),
                                Some(a) => (format!("HTTP/1.1 206 X\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\n\r\n", a, d.len() - 1, d.len(), d.len() - a), d[a..].to_vec()),
                                None => (format!("HTTP/1.1 200 X\r\nContent-Length: {}\r\n\r\n", d.len()), d),
                            };
                            if c.write_all(head.as_bytes()).is_err() {
                                return;
                            }
                            for p in body.chunks(2000) {
                                if c.write_all(p).is_err() {
                                    return;
                                }
                                sleep(0.02);
                            }
                        })
                    })
                    .collect();
                let w = World::with(2, 2, 99);
                let mut c = w.checker();
                c.fetch_fn = None;
                c.now_fn = None;
                c.cfg.sources = srvs.iter().map(|s| s.url()).collect();
                c.cfg.source_timeout = 1.0;
                c.share = 0.5;
                c.budget = 2.0;
                c.retry = 0.05;
                let s2 = w.s.clone();
                w.over(Box::new(move |hs: &Mmr, st: &[u8], m: &str, b: &[u8], e: &[u8]| judge(&s2, hs, st, m, b, if e.len() == 80_000 { b"e" } else { e })));
                let make = |p: H32| {
                    let t = w.block(p);
                    if row {
                        let mut b = w.hdr(t);
                        b.extend(vec![7u8; 80_000]);
                        w.put_file(&format!("{}.blk", w.l1(t)), b);
                    } else {
                        w.put_file(&format!("{}.evd", w.l1(t)), vec![9u8; 80_000]);
                    }
                    *files.lock().unwrap() = w.s.borrow().files.clone();
                    t
                };
                let urls = c.cfg.sources.clone();
                let settle = |c: &Checker| {
                    // the thread a try cut off ends, as it does between cycles while the real loop asks the enforcer
                    let s = Instant::now();
                    while urls.iter().any(|u| c.dl.is_stuck(u)) && s.elapsed().as_secs_f64() < 2.0 {
                        sleep(0.005);
                    }
                };
                let mut bs = vec![make(w.g)];
                c.sync().unwrap();
                c.follow(None).unwrap();
                settle(&c);
                for _ in 1..n {
                    let p = if row { *bs.last().unwrap() } else { w.g };
                    bs.push(make(p));
                }
                let mut k = 0;
                while k < 20 && !bs.iter().all(|b| c.blocks.contains_key(b)) {
                    k += 1;
                    c.sync().unwrap();
                    let next = c.why.keys().map(|m| c.due(m)).fold(f64::INFINITY, f64::min);
                    let now = c.now();
                    if next.is_finite() && next > now {
                        sleep(next - now + 0.01);
                    }
                    c.follow(None).unwrap();
                    settle(&c);
                }
                let done = bs.iter().filter(|b| c.blocks.contains_key(*b)).count();
                assert_eq!(done, n, "{} slow blocks {}, {} source(s): {} checked after {} cycles ({:?})", n, if row { "in a row" } else { "side by side" }, nsrc, done, k, c.why.values().collect::<Vec<_>>());
            }
        }
    }
}
