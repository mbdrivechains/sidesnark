//! Attacks on the Rust port, set A: everything that parses or reacts to outside input. Each test asserts the correct behaviour, and
//! each failed before its fix.

use super::*;
use crate::mmr::Mmr;
use crate::fetch::Downloader;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

type Files = Arc<Mutex<HashMap<String, Vec<u8>>>>;

fn copy_files(w: &World, to: &Files) {
    *to.lock().unwrap() = w.s.borrow().files.clone();
}

/// An honest mirror on a slow link that does Range the way nginx does: 206 with the rest, 416 when the range starts at or past the
/// end. It sends `piece` bytes every 20 ms.
fn slow_range_server(files: Files, piece: usize) -> Server {
    Server::new(move |h, c| {
        let d = match files.lock().unwrap().get(&h.path[1..]).cloned() {
            Some(d) => d,
            None => return reply_full(c, b"", 404, None, &[]),
        };
        let from = h.header("range").and_then(|r| r.strip_prefix("bytes=")).and_then(|r| r.strip_suffix('-')).and_then(|n| n.parse::<usize>().ok());
        let (head, body) = match from {
            Some(n) if n >= d.len() => (format!("HTTP/1.1 416 X\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\n\r\n", d.len()), vec![]),
            Some(n) => (format!("HTTP/1.1 206 X\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\n\r\n", n, d.len() - 1, d.len(), d.len() - n), d[n..].to_vec()),
            None => (format!("HTTP/1.1 200 X\r\nContent-Length: {}\r\n\r\n", d.len()), d),
        };
        if c.write_all(head.as_bytes()).is_err() {
            return;
        }
        for p in body.chunks(piece) {
            if c.write_all(p).is_err() {
                return;
            }
            sleep(0.02);
        }
    })
}

/// A big file on a slow link is meant to arrive over several cycles, but a source keeps the parts of one block
/// only (fetch.rs, `part.retain`). Two unsettled commitments whose files each need more than one share of a source's time then push
/// each other's parts out, every cycle: a block never asked for comes first (due 0), and after that the two take turns by due time
/// (the one skipped for want of share is always the one due first next). Neither arrives, every later block waits for its parent, and
/// the checker pauses. The only way out is an accident of timing (a try that ends at once because the last cut-off thread hasn't
/// ended yet shifts the turns); between cycles the real loop asks the enforcer twice, which is time enough for that thread to end, so
/// this test waits for it the same way. Set BCR_TRACE=1 to see the parts take turns.
#[test]
fn bcr_a_1_two_slow_blocks_push_each_other_out_for_ever() {
    let files: Files = Default::default();
    // 2 kB every 20 ms: 100 kB/s at best, so each 80 kB block needs two shares of 0.5 s
    let srv = slow_range_server(files.clone(), 2000);
    let w = World::with(2, 2, 99);
    let mut c = w.checker();
    c.fetch_fn = None;
    c.now_fn = None;
    c.cfg.sources = vec![srv.url()];
    c.cfg.source_timeout = 1.0;
    c.share = 0.5;
    c.budget = 2.0;
    c.retry = 0.05;
    let big = |bh: H32| {
        let mut b = w.hdr(bh);
        b.extend(vec![7u8; 80_000]);
        w.put_file(&format!("{}.blk", w.l1(bh)), b);
        copy_files(&w, &files);
    };
    let url = srv.url();
    let settle = |c: &Checker| {
        let s = std::time::Instant::now();
        while c.dl.is_stuck(&url) && s.elapsed().as_secs_f64() < 2.0 {
            sleep(0.005);
        }
    };
    let b1 = w.block(w.g);
    big(b1);
    c.sync().unwrap();
    c.follow(None).unwrap(); // about half of b1
    settle(&c);
    let b2 = w.block(b1);
    big(b2);
    for _ in 0..12 {
        c.sync().unwrap();
        let next = c.why.keys().map(|m| c.due(m)).fold(f64::INFINITY, f64::min);
        let now = c.now();
        if next.is_finite() && next > now {
            sleep(next - now + 0.01);
        }
        let t0 = c.now();
        c.follow(None).unwrap();
        if std::env::var("BCR_TRACE").is_ok() {
            let parts: Vec<(String, usize)> = c.dl.part.iter().map(|(k, v)| (k.1[60..].to_string(), v.len())).collect();
            eprintln!("cycle took {:.2} s, parts {:?}, b1 {} b2 {}", c.now() - t0, parts, c.blocks.contains_key(&b1), c.blocks.contains_key(&b2));
        }
        settle(&c);
        if c.blocks.contains_key(&b1) {
            break;
        }
    }
    assert!(
        c.blocks.contains_key(&b1),
        "an honest mirror that sends b1 at 100 kB/s, with 0.5 s a cycle, never got it through in 12 cycles: b1 and b2 keep pushing each \
         other's parts out ({:?})",
        c.why.values().collect::<Vec<_>>()
    );
}

/// A second shape: two blocks on the same checked parent (two branches, each a paid eCash win) whose evidence each needs more than
/// one share. Both get as far as their evidence, and `got` (the whole block kept while its evidence comes) and `part` both keep one
/// block a source, so each pushes the other's block and evidence out. Evidence is where the sizes are (max_evidence is 64 MB in
/// the network tests' settings, max_block 8 MB).
#[test]
fn bcr_a_1b_two_branches_with_big_evidence_push_each_other_out() {
    let files: Files = Default::default();
    let srv = slow_range_server(files.clone(), 2000);
    let w = World::with(2, 2, 99);
    let mut c = w.checker();
    c.fetch_fn = None;
    c.now_fn = None;
    c.cfg.sources = vec![srv.url()];
    c.cfg.source_timeout = 1.0;
    c.share = 0.5;
    c.budget = 2.0;
    c.retry = 0.05;
    // the stand-in rules program takes 80 kB of evidence as its usual "e"
    let s2 = w.s.clone();
    w.over(Box::new(move |hs: &Mmr, st: &[u8], m: &str, blk: &[u8], evd: &[u8]| {
        let e: &[u8] = if evd == vec![9u8; 80_000].as_slice() { b"e" } else { b"wrong" };
        judge(&s2, hs, st, m, blk, e)
    }));
    let url = srv.url();
    let settle = |c: &Checker| {
        let s = std::time::Instant::now();
        while c.dl.is_stuck(&url) && s.elapsed().as_secs_f64() < 2.0 {
            sleep(0.005);
        }
    };
    let big = |bh: H32| {
        w.put_file(&format!("{}.evd", w.l1(bh)), vec![9u8; 80_000]);
        copy_files(&w, &files);
    };
    let a = w.block(w.g);
    big(a);
    c.sync().unwrap();
    c.follow(None).unwrap();
    settle(&c);
    let b = w.block(w.g);
    big(b);
    for _ in 0..12 {
        c.sync().unwrap();
        let next = c.why.keys().map(|m| c.due(m)).fold(f64::INFINITY, f64::min);
        let now = c.now();
        if next.is_finite() && next > now {
            sleep(next - now + 0.01);
        }
        c.follow(None).unwrap();
        settle(&c);
        if c.blocks.contains_key(&a) || c.blocks.contains_key(&b) {
            break;
        }
    }
    assert!(
        c.blocks.contains_key(&a) || c.blocks.contains_key(&b),
        "neither branch's evidence got through in 12 cycles at 100 kB/s, 0.5 s a cycle ({:?})",
        c.why.values().collect::<Vec<_>>()
    );
}

/// When the whole file has come but its end wasn't seen in time (a chunked answer whose last chunk is late, or an HTTP/1.0
/// answer whose connection stays open), all of it is kept as the part, and every later try asks for `bytes=<its length>-`. A server
/// that follows RFC 9110 answers 416 to that, which ends the try, and the part is kept again (`keep = have`). That source never
/// delivers that file again, until the commitment stops mattering.
#[test]
fn bcr_a_2_a_whole_file_kept_as_a_part_never_arrives_again() {
    let body = vec![5u8; 3000];
    let first = Arc::new(AtomicBool::new(true));
    let ended = Arc::new(AtomicBool::new(false));
    let (b2, ended2) = (body.clone(), ended.clone());
    let srv = Server::new(move |h, c| {
        if let Some(n) = h.header("range").and_then(|r| r.strip_prefix("bytes=")).and_then(|r| r.strip_suffix('-')).and_then(|n| n.parse::<usize>().ok()) {
            if n >= b2.len() {
                let _ = c.write_all(format!("HTTP/1.1 416 X\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\n\r\n", b2.len()).as_bytes());
            } else {
                let _ = c.write_all(format!("HTTP/1.1 206 X\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\n\r\n", n, b2.len() - 1, b2.len(), b2.len() - n).as_bytes());
                let _ = c.write_all(&b2[n..]);
            }
            return;
        }
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        let _ = c.write_all(format!("{:x}\r\n", b2.len()).as_bytes());
        let _ = c.write_all(&b2);
        let _ = c.write_all(b"\r\n");
        let _ = c.flush();
        if first.swap(false, Ordering::SeqCst) {
            sleep(1.5); // the upstream it streams from is slow to say "that's all", this once
        }
        let _ = c.write_all(b"0\r\n\r\n");
        ended2.store(true, Ordering::SeqCst);
    });
    let mut dl = Downloader::default();
    let src = srv.url();
    let mut got = None;
    for _ in 0..4 {
        got = dl.download(&src, "x.blk", 1 << 20, 0.5, 1.0);
        if got.is_some() {
            break;
        }
        sleep(0.3); // the thread that was cut off ends
    }
    let s = std::time::Instant::now();
    while !ended.load(Ordering::SeqCst) && s.elapsed().as_secs_f64() < 3.0 {
        sleep(0.02); // the slow answer's thread ends here, not during a later test that counts open files
    }
    assert_eq!(got.map(|g| g.len()), Some(body.len()), "after one late ending, the honest server's file never arrives again: each try asks for bytes=3000- and gets 416");
}

/// `\u` must be followed by four hex digits. hex4 hands them to u32::from_str_radix, which takes a leading '+', so
/// "\u+041" reads as U+0041. RFC 8259 refuses it.
#[test]
fn bcr_a_3_json_refuses_a_sign_in_a_unicode_escape() {
    assert!(json::parse(r#""\u+041""#).is_err(), "\\u+041 is not JSON (RFC 8259); from_str_radix would read 'A'");
    assert!(json::parse(r#"{"slot": "\u+031\u+0330"}"#).is_err());
}

/// Answers an honest mirror may send, which HTTP/1.1 allows and the client once refused outright.
fn one_answer(raw: &'static [u8]) -> Option<Vec<u8>> {
    let srv = Server::new(move |_, c| {
        let _ = c.write_all(raw);
    });
    let mut dl = Downloader::default();
    dl.download(&srv.url(), "x.blk", 1 << 20, 2.0, 1.0)
}
#[test]
fn bcr_a_4a_a_latin1_byte_in_a_header() {
    // a head with a byte past ASCII is read as ISO-8859-1, not refused for not being UTF-8
    assert_eq!(one_answer(b"HTTP/1.0 200 OK\r\nServer: caf\xe9\r\nContent-Length: 5\r\n\r\nhello"), Some(b"hello".to_vec()));
}
#[test]
fn bcr_a_4b_an_interim_100_answer() {
    // a 1xx answer is skipped and the one after it read, not taken as the answer
    assert_eq!(one_answer(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"), Some(b"hello".to_vec()));
}
#[test]
fn bcr_a_4c_bare_lf_line_ends() {
    // lines end at a bare LF too, so the end of the head is found without CRLF CRLF
    assert_eq!(one_answer(b"HTTP/1.0 200 OK\nContent-Length: 5\n\nhello"), Some(b"hello".to_vec()));
}
