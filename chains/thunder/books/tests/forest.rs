//! The bookkeeper's coin fingerprint against the library Thunder uses, on random coins made and spent.
use books::forest::Forest;
use thunder_types::{Accumulator, AccumulatorDiff, UtreexoNodeHash};

fn next(s: &mut u64) -> u64 { *s = s.wrapping_add(0x9e3779b97f4a7c15); let mut z = *s; z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9); z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb); z ^ (z >> 31) }
fn h(n: u64) -> [u8; 32] { let mut b = [7; 32]; b[..8].copy_from_slice(&n.to_le_bytes()); b }
fn roots(a: &Accumulator) -> Vec<Option<[u8; 32]>> { a.get_roots().iter().map(|r| match r { UtreexoNodeHash::Some(h) => Some(*h), _ => None }).collect() }

/// `store`: write Thunder's out and read it back after every step, as its database does
fn compare(store: bool) -> Result<u64, String> {
    let mut steps = 0;
    for seed in 0..400u64 {
        let (mut s, mut mine, mut theirs, mut live, mut n) = (seed, Forest::default(), Accumulator::default(), vec![], 0);
        let most = 1 + next(&mut s) % 12; let mut log = vec![];
        for step in 0..120 {
            let (mut d, mut add, mut del) = (AccumulatorDiff::default(), vec![], vec![]);
            for _ in 0..next(&mut s) % (most + 1) { if live.is_empty() { break; } let i = next(&mut s) as usize % live.len(); let c = live.swap_remove(i); del.push(c); d.remove(h(c).into()); }
            for _ in 0..next(&mut s) % (most + 1) { n += 1; add.push(n); d.insert(h(n).into()); }
            for c in &del { assert!(mine.remove(&h(*c))); } for c in &add { mine.add(h(*c)); live.push(*c); }
            log.push(format!("-{del:?} +{add:?}"));
            if let Err(e) = theirs.apply_diff(d) { return Err(format!("seed {seed} step {step}: Thunder's library fails: {e:?}\n{}", log.join("\n"))); }
            if store { theirs = bincode_like(&theirs); }
            if mine.roots() != roots(&theirs) { return Err(format!("seed {seed} step {step}: they differ\nmine {:?}\ntheirs {:?}\n{}", mine.roots(), roots(&theirs), log.join("\n"))); }
            steps += 1;
        }
    }
    Ok(steps)
}
fn bincode_like(a: &Accumulator) -> Accumulator { let mut b = vec![]; a.0.serialize(&mut b).unwrap(); Accumulator(rustreexo::accumulator::mem_forest::MemForest::deserialize(&b[..]).unwrap()) }

#[test]
fn kept_in_memory() { println!("{} steps the same", compare(false).unwrap()); }
#[test]
fn stored_and_read_back() { println!("{} steps the same", compare(true).unwrap()); }
