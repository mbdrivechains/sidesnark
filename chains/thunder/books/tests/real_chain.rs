//! Thunder's real chain, from a copy of a stopped node's data (THUNDER_DATA: its data.mdb folder). The bookkeeper takes every block of the
//! node's best chain in order, each with the eCash news Thunder itself gave it, read from the node's own archive: the eCash blocks after the
//! parent's eCash block, up to this block's. Every fingerprint must match its header. At the end, the bookkeeper's coins and bundles must
//! equal the node's own. Without THUNDER_DATA it does nothing.
use books::{Books, Event, Status};
use fallible_iterator::FallibleIterator as _;
use std::collections::BTreeMap;
use thunder::{archive::Archive, state::State, types::{*, proto::mainchain::BlockEvent}};

fn status(s: WithdrawalBundleStatus) -> Status { use WithdrawalBundleStatus::*; match s { Confirmed => Status::Paid, Dropped => Status::Dropped, Failed => Status::Failed, Pending => Status::Waiting, Submitted => Status::Voting, SubmittedUnexpected => Status::Stray } }

#[test]
fn real_chain() {
    let Ok(dir) = std::env::var("THUNDER_DATA") else { println!("THUNDER_DATA not set: skipped"); return };
    let t0 = std::time::Instant::now();
    let mut o = thunder::heed::EnvOpenOptions::new(); o.map_size(128 << 30).max_dbs(64);
    let env = unsafe { sneed::Env::open(&o, std::path::Path::new(&dir)) }.expect("open the copy");
    let (archive, state) = (Archive::new(&env).unwrap(), State::new(&env).unwrap());
    let t = env.read_txn().unwrap();
    let tip = state.try_get_tip(&t).unwrap().expect("the node has no blocks");
    let mut chain: Vec<BlockHash> = archive.ancestors(&t, tip).collect().unwrap(); chain.reverse();
    assert_eq!(chain.len() as u32, state.try_get_height(&t).unwrap().unwrap() + 1, "the walk back from the tip isn't the whole chain");
    let (mut books, mut prev_main, mut deposits, mut seen) = (Books::default(), None, 0, BTreeMap::new());
    for (i, h) in chain.iter().enumerate() {
        let (header, body) = (archive.get_header(&t, *h).unwrap(), archive.get_body(&t, *h).unwrap());
        let (mut news, mut it) = (vec![], archive.main_ancestors(&t, header.prev_main_hash));
        let mut met = prev_main.is_none();
        while let Some(m) = it.next().unwrap() { if Some(m) == prev_main { met = true; break; } news.push(m); }
        assert!(met, "block {i}: its eCash block doesn't descend from its parent's");
        let mut events = vec![];
        for m in news.iter().rev() {
            for e in archive.get_main_block_info(&t, m).unwrap().events {
                events.push(match e {
                    BlockEvent::Deposit(d) => { deposits += 1; Event::Deposit(d.outpoint, d.output) }
                    BlockEvent::WithdrawalBundle(w) => { seen.entry(w.m6id).or_insert_with(Vec::new).push((i, w.status)); match w.status {
                        WithdrawalBundleEventStatus::Submitted => Event::Listed(w.m6id), WithdrawalBundleEventStatus::Confirmed => Event::Paid(w.m6id), WithdrawalBundleEventStatus::Failed => Event::Failed(w.m6id) } }
                });
            }
        }
        books.block(&header, &body, &events).unwrap_or_else(|e| panic!("block {i} ({h}): {e}"));
        prev_main = Some(header.prev_main_hash);
    }
    // the node's own books at its tip
    let coins: BTreeMap<OutPoint, Output> = state.utxos.iter(&t).unwrap().map(|(k, o)| Ok((k.into(), o))).collect().unwrap();
    assert_eq!(coins.len(), books.coins.len(), "number of coins"); assert!(coins == books.coins, "coins differ");
    assert_eq!(state.try_get_pending_withdrawal_bundle(&t).unwrap().map(|(b, _)| b.compute_m6id()), books.waiting, "the waiting bundle");
    for (id, (b, s)) in &books.bundles {
        let (_, st) = state.try_get_withdrawal_bundle(&t, id).unwrap().unwrap_or_else(|| panic!("the node doesn't know {id}"));
        assert_eq!(status(st), *s, "{id}");
        if let Some(b) = b { println!("bundle {id}: made at {}, {} payments, {:?}, on eCash {:?}", b.made, b.tx.output.len() - 2, s, seen.get(id)); }
    }
    for (id, ev) in &seen { if books.bundles.get(id).is_none_or(|(b, _)| b.is_none()) { println!("bundle {id}: not Thunder's, on eCash {ev:?}"); } }
    println!("{} blocks, {} deposits, {} coins, {} bundles made, {} seen on eCash; the same as the node. Votable now: {:?}. {:.0} s",
        chain.len(), deposits, coins.len(), books.bundles.values().filter(|b| b.0.is_some()).count(), seen.len(), books.votable().iter().map(|(id, _)| id.to_string()).collect::<Vec<_>>(), t0.elapsed().as_secs_f64());
}
