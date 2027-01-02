//! The data file's start: the eCash height a chain's blocks begin at. A reused slot's older commitments, another chain's, then
//! neither pause the vote nor get fetched; a start that is too late never lets a vote through.

use super::*;

fn from(start: usize) -> String {
    FMT.replace("\"name\": \"sim\"", &format!("\"name\": \"sim\", \"start\": {}", start))
}

/// `old` commitments from a chain that held the slot before (one an eCash block, from eCash's first block on), then this chain's:
/// three blocks, a bundle, and three more, buried as deep as the vote needs
fn reused(start: Option<usize>, old: usize) -> (World, Checker, H32) {
    let fmt = start.map(from).unwrap_or_else(|| FMT.to_string());
    let w = World::shaped(&fmt, 2, 2, 3);
    // the earlier chain's blocks nobody publishes any more: to the checker, commitments it can't match (made on this genesis here)
    for _ in 0..old {
        w.hidden(w.g);
    }
    let mut c = w.checker();
    let t = run(&w, &mut c, w.g, 3);
    let t = w.make(t, "b");
    let t = run(&w, &mut c, t, 3);
    (w, c, t)
}

#[test]
fn an_earlier_chains_commitments_pause_the_vote_without_a_start() {
    let (w, mut c, _) = reused(None, 8);
    let (a, why) = look(&mut c, &w);
    assert!(a.is_none() && why.contains("hidden branch"), "{}", why);
}

#[test]
fn a_start_past_them_lets_it_vote_and_never_asks_for_them() {
    let (w, mut c, _) = reused(Some(8), 8);
    let (a, why) = look(&mut c, &w);
    assert_eq!(a, Some(m6("b")), "{}", why);
    let old: Vec<String> = w.s.borrow().chain[..8].to_vec();
    assert!(old.iter().all(|m| !c.why.contains_key(m)), "the earlier chain's commitments aren't waited for");
    let (w, mut c, _) = reused(None, 8);
    look(&mut c, &w);
    assert!(old.len() == 8 && w.s.borrow().chain[..8].iter().all(|m| c.why.contains_key(m)), "without a start they are");
}

/// the start says where this chain begins; the count still covers everything from there, so a branch hidden after it still pauses
#[test]
fn a_hidden_branch_after_the_start_still_pauses() {
    let (w, mut c, t) = reused(Some(8), 8);
    for _ in 0..6 {
        w.hidden(t);
    }
    let t = w.block(t);
    w.publish(t);
    let (a, why) = look(&mut c, &w);
    assert!(a.is_none() && why.contains("hidden branch"), "{}", why);
}

/// a record holds blocks committed below the start, as after a start set or moved past this chain's first blocks
#[test]
fn a_checked_block_below_the_start_stops_the_vote() {
    let (w, mut c, _) = reused(Some(8), 8);
    assert!(look(&mut c, &w).0.is_some());
    c.f.start = 10;
    let (a, why) = look(&mut c, &w);
    assert!(a.is_none(), "{}", why);
    assert!(why.contains("start (10) is too late") && why.contains("block 1 is committed in eCash block 8"), "{}", why);
    look(&mut c, &w);
    assert_eq!(alarms(&c, "is too late"), 1, "said once");
    c.f.start = 8;
    assert!(look(&mut c, &w).0.is_some(), "a right start lets it vote again");
}

/// a fresh run whose start is past this chain's first blocks never fetches them, so nothing after them connects: no vote, ever
#[test]
fn a_start_too_late_never_reaches_the_chain() {
    let (w, mut c, t) = reused(Some(10), 8);
    run(&w, &mut c, t, 5);
    let (a, why) = look(&mut c, &w);
    assert_eq!(a, None, "{}", why);
    assert!(c.blocks.values().all(|b| b.height == 0), "nothing past the genesis is checked");
}

// ---------------------------------------------------------------- a listed bundle the checked chain doesn't name: said once, never backed

#[test]
fn a_listed_bundle_the_chain_never_names_is_said_once() {
    let (w, mut c, _) = reused(Some(8), 8);
    let (a, why) = look(&mut c, &w);
    let good = hex(&a.expect(&why));
    let stranger = "ee".repeat(32);
    w.e.borrow_mut().policy = "WITHDRAWAL_BUNDLE_POLICY_NONE".into();
    w.e.borrow_mut().props = vec![stranger, good.clone()];
    assert!(c.vote(a, None).unwrap());
    assert!(c.vote(a, None).unwrap());
    assert_eq!(alarms(&c, "which no block of the checked chain names"), 1, "once");
    assert_eq!(c.unnamed, vec!["ee".repeat(32)]);
    assert_eq!(w.e.borrow().acks, vec![good], "only the chain's own bundle gets its vote");
}

/// the chain's own next bundle, listed before the checker has reached the block that names it, is no stranger's
#[test]
fn not_while_catching_up() {
    let (w, mut c, t) = reused(Some(8), 8);
    look(&mut c, &w);
    w.e.borrow_mut().policy = "WITHDRAWAL_BUNDLE_POLICY_NONE".into();
    let u = w.blk(t, true, Some("c"), true); // committed, not yet published
    look(&mut c, &w);
    w.e.borrow_mut().props = vec![hex(&m6("c"))];
    c.vote(None, None).unwrap();
    assert_eq!(alarms(&c, "no block of the checked chain names"), 0, "behind: not said");
    w.publish(u);
    look(&mut c, &w);
    c.vote(None, None).unwrap();
    assert_eq!(alarms(&c, "no block of the checked chain names"), 0, "caught up: the chain names it");
    assert!(c.unnamed.is_empty());
}
