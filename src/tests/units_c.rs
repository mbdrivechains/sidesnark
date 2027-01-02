//! Unit tests, remembering: its own record, right, or started again from the empty ledger. Never trusted, never a crash.

use super::*;
use crate::util::disp;

struct M {
    w: World,
    c: Checker,
    t: H32,
    f: String,
    good: Vec<u8>,
}
impl M {
    fn new() -> M {
        let w = World::new();
        let mut c = w.checker();
        let t = run(&w, &mut c, w.g, 4);
        let t = w.make(t, "b");
        let t = run(&w, &mut c, t, 3);
        w.bad(t);
        look(&mut c, &w);
        c.save().ok().unwrap();
        let f = format!("{}/state", w.dir);
        let good = std::fs::read(&f).unwrap();
        M { w, c, t, f, good }
    }
    fn again(&self) -> Checker {
        self.w.checker()
    }
    fn json(&self) -> Value {
        let nl = self.good.iter().position(|&x| x == b'\n').unwrap();
        json::parse_bytes(&self.good[nl + 1..]).unwrap()
    }
    /// the record changed, with a correct checksum
    fn edit(&self, f: impl FnOnce(&mut Value) -> Option<Value>) {
        let mut j = self.json();
        if let Some(k) = f(&mut j) {
            j = k;
        }
        let d = json::dump(&j);
        std::fs::write(&self.f, cat(&[hex(&sha(d.as_bytes())).as_bytes(), b"\n", d.as_bytes()])).unwrap();
    }
    fn first_said(c: &Checker) -> String {
        c.heard.as_ref().unwrap()[0].1.clone()
    }
}
fn blocks(j: &mut Value) -> &mut Vec<Value> {
    arr_mut(at(j, "blocks"))
}
fn last(j: &mut Value) -> &mut Vec<Value> {
    arr_mut(blocks(j).last_mut().unwrap())
}
fn text_of(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

#[test]
fn round_trip() {
    let m = M::new();
    let mut c = m.again();
    assert_eq!(c.blocks, m.c.blocks);
    assert_eq!(c.tip(), m.t);
    assert!(c.bad.is_empty(), "verdicts of 'bad' are made again");
    assert_eq!(look(&mut c, &m.w).0, Some(m6("b")));
    assert_eq!(m.w.runs(), 1);
}
#[test]
fn damage() {
    let m = M::new();
    let n = m.good.len();
    let mut bit = m.good.clone();
    bit[n / 2] ^= 1;
    for (name, d) in [("empty", vec![]), ("one line", m.good[..64].to_vec()), ("cut", m.good[..n / 2].to_vec()), ("a bit", bit), ("junk", urandom(500)), ("zeros", vec![0; 500])] {
        std::fs::write(&m.f, d).unwrap();
        let mut c = m.again();
        assert_eq!(c.blocks.len(), 1, "{}", name);
        assert_eq!(kinds(&c), vec!["ALARM"], "{}", name);
        assert_eq!(look(&mut c, &m.w).0, Some(m6("b")), "{}", name);
    }
}
#[test]
fn edited_with_a_correct_checksum() {
    type E = Box<dyn Fn(&mut Value) -> Option<Value>>;
    fn hdr(j: &mut Value) {
        let x = arr_mut(&mut blocks(j)[2]);
        let h = text_of(&x[1]);
        x[1] = s(&format!("{}ff{}", &h[..20], &h[22..]));
    }
    let set_last = |k: &'static str, v: Value| -> E {
        Box::new(move |j| {
            set(&mut last(j)[3], k, v.clone());
            None
        })
    };
    let cases: Vec<(&str, E)> = vec![
        ("header", Box::new(|j| {
            hdr(j);
            None
        })),
        ("header and hash", Box::new(|j| {
            hdr(j);
            let x = arr_mut(&mut blocks(j)[2]);
            x[0] = s(&disp(&sha2(&unhex(&text_of(&x[1])))));
            None
        })),
        ("bundle", Box::new(|j| {
            // the one copy in "txs", under its old key
            let t = at(j, "txs");
            let Value::Obj(kv) = t else { panic!("txs") };
            let tx = text_of(&kv[0].1);
            kv[0].1 = s(&format!("{}{}", &tx[..tx.len() - 10], "00".repeat(5)));
            None
        })),
        ("bundle, held whole as an older record does", Box::new(|j| {
            let tx = {
                let Value::Obj(kv) = at(j, "txs") else { panic!("txs") };
                text_of(&kv[0].1)
            };
            let b = blocks(j).iter_mut().find(|x| x.as_arr().unwrap()[3] != Value::Null).unwrap();
            let bu = &mut arr_mut(b)[3];
            del(bu, "txref");
            set(bu, "tx", s(&format!("{}{}", &tx[..tx.len() - 10], "00".repeat(5))));
            None
        })),
        ("a block gone", Box::new(|j| {
            blocks(j).remove(1);
            None
        })),
        ("other slot", Box::new(|j| {
            set(j, "slot", json::int(9));
            None
        })),
        ("other program", Box::new(|j| {
            set(j, "program", s("y"));
            None
        })),
        ("a list", Box::new(|_| Some(parse("[1]")))),
        ("no blocks", Box::new(|j| {
            del(j, "blocks");
            None
        })),
        ("blocks a number", Box::new(|j| {
            set(j, "blocks", json::int(5));
            None
        })),
        ("bundle a word", Box::new(|j| {
            last(j)[3] = s("x");
            None
        })),
        ("bundle height a word", set_last("height", s("x"))),
        ("bundle height gone", Box::new(|j| {
            del(&mut last(j)[3], "height");
            None
        })),
        ("odd status", set_last("status", s("maybe"))),
        ("short state", Box::new(|j| {
            last(j)[2] = s("00");
            None
        })),
    ];
    for (name, f) in cases {
        let m = M::new();
        m.edit(|j| f(j));
        let mut c = m.again();
        assert_eq!(c.blocks.len(), 1, "trusted it: {}", name);
        assert!(kinds(&c).contains(&"ALARM".to_string()), "{}", name);
        assert_eq!(look(&mut c, &m.w).0, Some(m6("b")), "{}", name);
    }
}
fn other_block(j: &mut Value) {
    // its Merkle root: a real-looking block that eCash never committed to
    let x = last(j);
    let h = text_of(&x[1]);
    let b = if &h[80..82] != "00" { "00" } else { "11" };
    let h = format!("{}{}{}", &h[..80], b, &h[82..]);
    x[0] = s(&disp(&sha2(&unhex(&h))));
    x[1] = s(&h);
}
/// changes that only one of the checks can see
#[test]
fn each_check_on_its_own() {
    let m = M::new();
    m.edit(|j| {
        last(j)[0] = s(&"ab".repeat(32));
        None
    });
    let c = m.again();
    assert_eq!(c.blocks.len(), 1);
    assert!(M::first_said(&c).contains("doesn't match its hash"));
    m.edit(|j| {
        other_block(j);
        None
    });
    let c = m.again();
    assert_eq!(c.blocks.len(), 1);
    assert!(M::first_said(&c).contains("never committed to"));
    let nl = m.good.iter().position(|&x| x == b'\n').unwrap();
    let mut k = m.json();
    last(&mut k)[2] = s(&"77".repeat(64));
    std::fs::write(&m.f, cat(&[&m.good[..nl], b"\n", json::dump(&k).as_bytes()])).unwrap();
    let c = m.again();
    assert_eq!(c.blocks.len(), 1);
    assert!(M::first_said(&c).contains("damaged"));
}
#[test]
fn undone_blocks_stay_in_the_record() {
    let m = M::new();
    m.w.drop_last(3);
    m.w.skip(9);
    let c = m.again();
    assert_eq!(c.blocks.len(), 9);
    assert!(c.blocks[&c.tip()].height < 8);
}
#[test]
fn other_trouble_is_no_reason_to_start_again() {
    let m = M::new();
    let mut c = m.again();
    let t = m.w.block(m.t);
    for (w, said) in [("CANTTELL", "x"), ("REFUSED", "the block doesn't parse"), ("CANTTELL", "wrong fingerprint")] {
        m.w.set_lie(t, lie(w, said));
        c.again.clear();
        look(&mut c, &m.w);
        assert_eq!(c.blocks.len(), 9);
        assert!(c.loaded);
    }
}
/// the last fingerprint was changed: nothing shows until the next block's evidence doesn't fit. Then everything is checked again, once
#[test]
fn a_record_the_evidence_contradicts() {
    let m = M::new();
    m.edit(|j| {
        last(j)[2] = s(&"77".repeat(64));
        None
    });
    let mut c = m.again();
    assert_eq!(c.blocks.len(), 9);
    look(&mut c, &m.w);
    let t = m.w.block(m.t);
    look(&mut c, &m.w);
    let t = run(&m.w, &mut c, t, 2);
    look(&mut c, &m.w);
    assert_eq!(c.tip(), t);
    assert_eq!(alarms(&c, "doesn't fit"), 1);
    assert!(!c.loaded);
    assert_eq!(c.blocks[&m.t].state, World::state_of(&m.t));
}
/// one mirror's evidence doesn't fit. The record goes only if nobody sends any that does for ten minutes
#[test]
fn a_lie_does_not_cost_the_record() {
    let m = M::new();
    m.w.step(0.0);
    let mut c = m.again();
    let t = m.w.block(m.t);
    m.w.set_lie(t, fp_lie());
    look(&mut c, &m.w);
    assert!(c.loaded);
    let n = c.blocks.len();
    m.w.tick(500.0);
    c.again.clear();
    look(&mut c, &m.w);
    assert_eq!(c.blocks.len(), n);
    m.w.no_lies();
    c.again.clear();
    look(&mut c, &m.w);
    assert_eq!(c.tip(), t);
    assert_eq!(m.w.runs(), 4, "the bad block once, the lie twice, the honest copy once");
    let t2 = m.w.block(t);
    m.w.set_lie(t2, fp_lie());
    for _ in 0..4 {
        m.w.tick(700.0);
        c.again.clear();
        look(&mut c, &m.w);
    }
    assert_eq!(c.tip(), t, "once some evidence fitted, the record is right for good");
    assert_eq!(c.blocks.len(), n + 1);
}
#[test]
fn a_wrong_record_goes_in_the_end() {
    let m = M::new();
    m.w.set_lie(m.w.last_block(), fp_lie()); // the bad block's evidence would prove the record
    let mut c = m.again();
    let t = m.w.block(m.t);
    m.w.set_lie(t, fp_lie());
    run(&m.w, &mut c, t, 2);
    m.w.tick(601.0);
    c.again.clear();
    look(&mut c, &m.w);
    assert!(!c.loaded);
    assert_eq!(c.tip(), m.t);
    let n = m.w.runs();
    assert!(n > 5);
    c.again.clear();
    m.w.tick(601.0);
    look(&mut c, &m.w);
    assert_eq!(m.w.runs(), n + 2, "only one fresh start: the two lied-about blocks again, nothing more");
}
#[test]
fn older_record() {
    let m = M::new();
    m.edit(|j| {
        blocks(j).truncate(4);
        None
    });
    let mut c = m.again();
    assert_eq!(c.blocks.len(), 5);
    assert_eq!(look(&mut c, &m.w).0, Some(m6("b")));
    assert_eq!(c.tip(), m.t);
}
#[test]
fn no_record() {
    let m = M::new();
    std::fs::remove_file(&m.f).unwrap();
    let c = m.again();
    assert_eq!((c.blocks.len(), c.heard.clone().unwrap()), (1, vec![]));
}
/// the enforcer comes back from a backup, behind what the checker had seen, and the checker restarts with it. No vote until
/// the enforcer has passed the height the record kept
#[test]
fn a_restored_enforcer_after_a_restart() {
    let m = M::new();
    m.w.drop_last(3);
    let mut c = m.again();
    let (a, why) = look(&mut c, &m.w);
    assert_eq!(a, None);
    assert!(why.contains("went back"), "{}", why);
    for _ in 0..3 {
        m.w.ecash();
    }
    assert!(!look(&mut c, &m.w).1.contains("went back"));
}
/// the enforcer's first answer doesn't read. The record is kept, and checked against eCash once the enforcer answers; a
/// block in it that eCash never committed to is still found then
#[test]
fn an_odd_answer_at_the_start_keeps_the_record() {
    let m = M::new();
    let fresh = || {
        let mut c = Checker::new(m.w.cfg.clone(), Box::new(Enf(m.w.e.clone())), Box::new(R { s: m.w.s.clone() }), true).ok().unwrap();
        m.w.seams(&mut c);
        let real = c.sync_fn.take();
        c.sync_fn = Some(Box::new(|_| Err(CallFailed("the enforcer's answer doesn't read (KeyError 'blockHeaderInfo')".into()))));
        c.load().ok().expect("load");
        c.sync_fn = real;
        c
    };
    let never = |c: &Checker| c.heard.as_ref().unwrap().iter().any(|(k, t)| k == "ALARM" && t.contains("never committed to"));
    let mut c = fresh();
    assert_eq!((c.loaded, c.blocks.len(), c.unchecked.len()), (true, 9, 8));
    look(&mut c, &m.w);
    assert_eq!((c.unchecked.len(), c.loaded, c.tip()), (0, true, m.t));
    assert!(!never(&c));
    m.edit(|j| {
        other_block(j);
        None
    });
    let mut c = fresh();
    assert!(c.loaded);
    look(&mut c, &m.w);
    assert!(never(&c));
    assert!(!c.loaded);
    assert_eq!(c.tip(), m.t);
}
/// a record block whose eCash block only a cycle's second sync brings in is checked before that cycle votes, not a cycle
/// later
#[test]
fn a_record_block_is_checked_after_the_second_sync_too() {
    let m = M::new();
    m.edit(|j| {
        other_block(j);
        None
    });
    let mut c = Checker::new(m.w.cfg.clone(), Box::new(Enf(m.w.e.clone())), Box::new(R { s: m.w.s.clone() }), true).ok().unwrap();
    m.w.seams(&mut c);
    let mut real = c.sync_fn.take().unwrap();
    c.sync_fn = Some(Box::new(|_| Err(CallFailed("the enforcer's answer doesn't read (KeyError 'blockHeaderInfo')".into()))));
    c.load().ok().expect("load");
    assert_eq!((c.loaded, c.unchecked.len()), (true, 8));
    let last = *c.unchecked.iter().max_by_key(|x| c.blocks[*x].height).unwrap();
    let at = c.blocks[&last].l1.clone().unwrap(); // the eCash block of the record's last block
    let n = std::rc::Rc::new(std::cell::Cell::new(0));
    let n2 = n.clone();
    // the cycle's first sync sees eCash only up to before that block; the second sees all of it
    c.sync_fn = Some(Box::new(move |e: &mut Ecash| {
        n2.set(n2.get() + 1);
        let r = real(e);
        if n2.get() == 1 {
            let k = e.pos[&at];
            e.chain.truncate(k);
            e.pos = e.chain.iter().enumerate().map(|(i, x)| (x.clone(), i)).collect();
            let keep: std::collections::HashSet<String> = e.chain.iter().cloned().collect();
            e.info.retain(|x, _| keep.contains(x));
        }
        r
    }));
    let _ = c.cycle();
    assert_eq!(n.get(), 2, "set-up: two syncs in the cycle");
    let never = c.heard.as_ref().unwrap().iter().any(|(k, t)| k == "ALARM" && t.contains("never committed to"));
    assert!(never, "found before this cycle's vote");
}
/// after a restart one mirror lies about commitments no honest mirror serves: an old side branch, and blocks on the tip with
/// nothing built on them. However long it waits, the record stays
#[test]
fn a_lie_about_a_block_nobody_else_serves_keeps_the_record() {
    let m = M::new();
    m.w.set_lie(m.w.last_block(), fp_lie()); // the bad block's evidence would prove the record
    let mut c = m.again();
    let side = m.w.block(m.w.parent(m.t));
    let on = m.w.block(m.t);
    m.w.set_lie(side, fp_lie());
    m.w.set_lie(on, fp_lie());
    for _ in 0..5 {
        m.w.tick(700.0);
        c.again.clear();
        look(&mut c, &m.w);
    }
    assert!(c.loaded);
    assert_eq!(c.blocks.len(), 9);
    assert!(!c.doubt.contains_key(&m.w.l1(side)), "only a block on the tip casts doubt");
    assert!(c.doubt.contains_key(&m.w.l1(on)));
}
/// an INVALID verdict means the evidence fitted the record. After that no lie can cost it, even with blocks built on it
#[test]
fn an_invalid_block_proves_the_record() {
    let m = M::new();
    let mut c = m.again();
    let t = m.w.block(m.t);
    m.w.set_lie(t, fp_lie());
    run(&m.w, &mut c, t, 2);
    m.w.tick(700.0);
    c.again.clear();
    look(&mut c, &m.w);
    assert_eq!((c.proved, c.loaded, c.bad.len()), (true, true, 1));
}
/// this new process never asked for the old commitments nobody published. A new block on the tip must not wait for them
#[test]
fn new_blocks_first_after_a_restart() {
    let mut m = M::new();
    for _ in 0..20 {
        m.w.hidden(m.t);
    }
    let t0 = m.t;
    let t = run(&m.w, &mut m.c, t0, 2);
    m.c.save().ok().unwrap();
    let mut c = m.again();
    c.budget = 60.0;
    c.share = 1e9;
    m.w.step(0.0);
    let s = m.w.s.clone();
    c.fetch_fn = Some(Box::new(move |_src: &str, name: &str, _cap: usize| {
        s.borrow_mut().clock += 10.0;
        s.borrow().files.get(name).cloned()
    }));
    let u = m.w.block(t);
    look(&mut c, &m.w);
    assert_eq!(c.tip(), u);
}

// ---------------------------------------------------------------- the job window: the checker keeps every branch's headers as one commitment
mod header_commitment {
    use super::*;
    use crate::mmr::Mmr;
    use crate::rules::answer;
    use crate::tests::units_a::talking_to_the_rules_program::T;

    /// the peaks and commitment from scratch, as the rules program's interface defines them, without the checker's shared store
    fn ref_mmr(hs: &[Vec<u8>]) -> (Vec<H32>, H32) {
        fn tree(xs: &[Vec<u8>]) -> H32 {
            if xs.len() == 1 {
                return sha(&[&[0u8][..], &xs[0]].concat());
            }
            let k = xs.len() / 2;
            sha(&[&[1u8][..], &tree(&xs[..k]), &tree(&xs[k..])].concat())
        }
        let (mut peaks, mut i) = (vec![], 0usize);
        for k in (0..64).rev() {
            if hs.len() >> k & 1 == 1 {
                peaks.push(tree(&hs[i..i + (1 << k)]));
                i += 1 << k;
            }
        }
        let mut b = vec![2u8];
        b.extend_from_slice(&(hs.len() as u64).to_le_bytes());
        for p in &peaks {
            b.extend_from_slice(p);
        }
        (peaks, sha(&b))
    }
    /// which peak leaf i of n reaches with these siblings, and the hash it reaches
    fn climb(n: u64, i: u64, header: &[u8], sib: &[H32]) -> (usize, H32) {
        let (mut s, mut p) = (0u64, 0usize);
        for k in (0..64).rev() {
            if n >> k & 1 == 1 {
                if i < s + (1 << k) {
                    break;
                }
                s += 1 << k;
                p += 1;
            }
        }
        let (mut h, j) = (sha(&[&[0u8][..], header].concat()), i - s);
        for (l, x) in sib.iter().enumerate() {
            h = if j >> l & 1 == 1 { sha(&[&[1u8][..], x, &h].concat()) } else { sha(&[&[1u8][..], &h, x].concat()) };
        }
        (p, h)
    }
    fn split(h: &str) -> Vec<H32> {
        (0..h.len()).step_by(64).map(|k| unhex32(&h[k..k + 64])).collect()
    }
    fn unhex32(h: &str) -> H32 {
        let mut o = [0u8; 32];
        o.copy_from_slice(&crate::util::unhex(h).unwrap());
        o
    }
    #[test]
    fn against_a_build_from_scratch() {
        let hs: Vec<Vec<u8>> = (0..70).map(|_| urandom(136)).collect();
        let mut m = Mmr::default();
        for n in 0..=70usize {
            let (peaks, root) = ref_mmr(&hs[..n]);
            assert_eq!((m.peaks(), m.root(), m.n), (peaks.clone(), root, n as u64), "{}", n);
            for i in 0..n {
                let (h, sib) = m.leaf(i as u64).unwrap();
                let (p, top) = climb(n as u64, i as u64, h, &sib);
                assert_eq!((h.to_vec(), top), (hs[i].clone(), peaks[p]), "{} {}", n, i);
            }
            if n < 70 {
                m = m.add(&hs[n]);
            }
        }
        assert!(m.leaf(70).is_none());
    }
    #[test]
    fn branches_share_but_never_mix() {
        let hs: Vec<Vec<u8>> = (0..30).map(|_| urandom(136)).collect();
        let mut base = Mmr::default();
        for x in &hs[..10] {
            base = base.add(x);
        }
        let (mut a, mut b) = (base.clone(), base.clone());
        for x in &hs[10..15] {
            a = a.add(x);
        }
        for x in &hs[15..22] {
            b = b.add(x);
        }
        let other: Vec<Vec<u8>> = [&hs[..10], &hs[15..22]].concat();
        assert_eq!((a.root(), b.root(), base.root()), (ref_mmr(&hs[..15]).1, ref_mmr(&other).1, ref_mmr(&hs[..10]).1));
        assert_eq!((0..17).map(|i| b.leaf(i).unwrap().0.to_vec()).collect::<Vec<_>>(), other);
    }
    #[test]
    fn a_leaf_cant_pass_for_a_node() {
        let (x, y) = (urandom(136), urandom(136));
        let two = Mmr::default().add(&x).add(&y);
        let one = Mmr::default().add(&[sha(&[&[0u8][..], &x].concat()), sha(&[&[0u8][..], &y].concat())].concat());
        assert_ne!(two.peaks()[0], one.peaks()[0]);
        assert_ne!(Mmr::default().add(&x).root(), Mmr::default().add(&x).add(&x).root());
    }
    fn forty() -> (Vec<Vec<u8>>, Mmr) {
        let hs: Vec<Vec<u8>> = (0..40).map(|_| urandom(136)).collect();
        let mut m = Mmr::default();
        for x in &hs {
            m = m.add(x);
        }
        (hs, m)
    }
    #[test]
    fn header_questions() {
        let t = T::new();
        let (hs, m) = forty();
        let ask = |q: &str, mm: Option<&Mmr>| answer(q, 4, &t.e, &t.c, 1.0, mm);
        let a = ask("headers 1 40", Some(&m));
        let a: Vec<&str> = a.split(' ').collect();
        assert_eq!((a[0], crate::util::unhex(a[1]).unwrap()), ("OK", hs.concat()));
        let (p, h) = climb(40, 39, &hs[39], &split(a[2]));
        assert_eq!(h, ref_mmr(&hs).0[p]);
        let a = ask("headers 7 7", Some(&m));
        let a: Vec<&str> = a.split(' ').collect();
        assert_eq!(crate::util::unhex(a[1]).unwrap(), hs[6]);
        let (p, h) = climb(40, 6, &hs[6], &split(a[2]));
        assert_eq!(h, ref_mmr(&hs).0[p]);
        let one = Mmr::default().add(&hs[0]);
        assert_eq!(ask("headers 1 1", Some(&one)), format!("OK {}", hex(&hs[0])), "a peak of one: no siblings");
        let huge = format!("headers 1 {}", "9".repeat(30));
        for q in ["headers 0 3", "headers 5 41", "headers 6 5", "headers 1 x", "headers 1", "headers 1 2 3", "headers -1 2", huge.as_str(), "headers +1 2"] {
            assert_eq!(ask(q, Some(&m)), "UNKNOWN", "{}", q);
        }
        assert_eq!(ask("headers 1 2", None), "UNKNOWN");
        let mut big = Mmr::default();
        for i in 0..2100u64 {
            let mut h = vec![0u8; 136];
            h[..8].copy_from_slice(&i.to_le_bytes());
            big = big.add(&h);
        }
        assert!(ask("headers 1 2016", Some(&big)).starts_with("OK "));
        assert_eq!(ask("headers 1 2017", Some(&big)), "UNKNOWN", "at most 2016 a range");
    }
    #[test]
    fn ecash_questions() {
        let t = T::new();
        let e = &t.e.chain;
        let huge = format!("l1at {}", "9".repeat(30));
        let cases: Vec<(String, String)> = vec![
            (format!("l1 {}", e[3]), "3".into()),
            (format!("l1 {}", e[4]), "4".into()),
            (format!("l1 {}", e[0]), "0".into()),
            (format!("l1 {}", e[5]), "NONE".into()),
            (format!("l1 {}", "ab".repeat(32)), "NONE".into()),
            ("l1".into(), "UNKNOWN".into()),
            ("l1at 4".into(), e[4].clone()),
            ("l1at 0".into(), e[0].clone()),
            ("l1at 5".into(), "NONE".into()),
            ("l1at -1".into(), "NONE".into()),
            ("l1at +4".into(), "NONE".into()),
            ("l1at x".into(), "NONE".into()),
            (huge, "NONE".into()),
            ("l1at".into(), "UNKNOWN".into()),
        ];
        for (q, a) in cases {
            assert_eq!(answer(&q, 4, &t.e, &t.c, 1.0, None), a, "{}", q);
        }
    }
}
