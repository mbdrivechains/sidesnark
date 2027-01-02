//! Where each checked block's state lives: the state the rules program hands back after the block and gets again for its children.
//! One interface for every kind of chain, so a different coin store can replace one without touching the checker.
//! - Inline (FreeBank's kind): the state is small and fixed in size, so the record holds it as it is.
//! - OnDisk (Thunder's kind): Thunder's state is every coin, and grows with the chain: 7.7 KB on a regtest recording, 9.0 MB after
//!   one full block. The record
//!   holds its 32-byte SHA-256 digest, and the state is a file named by that digest in the checker's folder, `states/`. Only the
//!   states of recent blocks are kept. A block whose parent's state is gone can't be judged, so its commitment stays unmatched and can
//!   only pause the vote, never move it.
use crate::util::{hex, sha, H32};
use std::collections::HashSet;

pub trait States {
    /// what a block's record holds for this state; the state itself is safe on disk first
    fn keep(&self, state: &[u8]) -> Result<Vec<u8>, String>;
    /// the state behind what a record holds, or None if it is no longer kept or doesn't match
    fn get(&self, kept: &[u8]) -> Option<Vec<u8>>;
    /// what the record holds for the state before the first block
    fn genesis(&self) -> Vec<u8>;
    /// forget every state but these (what records hold)
    fn prune(&self, keep: &HashSet<Vec<u8>>);
}

/// FreeBank's kind: the state before the first block is all zeros, as many bytes as the data file says
pub struct Inline {
    pub len: usize,
}
impl States for Inline {
    fn keep(&self, state: &[u8]) -> Result<Vec<u8>, String> {
        Ok(state.to_vec())
    }
    fn get(&self, kept: &[u8]) -> Option<Vec<u8>> {
        Some(kept.to_vec())
    }
    fn genesis(&self) -> Vec<u8> {
        vec![0u8; self.len]
    }
    fn prune(&self, _keep: &HashSet<Vec<u8>>) {}
}

/// Thunder's kind: the state before Thunder's first block is empty (the rules program's own rule: thunder/rules/src/job.rs, load).
/// A state over `most` bytes is never read back.
pub struct OnDisk {
    pub dir: String,
    pub most: usize,
}
impl OnDisk {
    fn path(&self, d: &[u8]) -> String {
        format!("{}/{}", self.dir, hex(d))
    }
}
impl States for OnDisk {
    fn keep(&self, state: &[u8]) -> Result<Vec<u8>, String> {
        let d: H32 = sha(state);
        if state.is_empty() {
            return Ok(d.to_vec());
        }
        let p = self.path(&d);
        if self.get(&d).is_some() {
            return Ok(d.to_vec());
        }
        std::fs::create_dir_all(&self.dir)
            .and_then(|_| crate::util::durable_write(&p, state))
            .map_err(|e| format!("can't keep a state on disk: {}", e))?;
        Ok(d.to_vec())
    }
    fn get(&self, kept: &[u8]) -> Option<Vec<u8>> {
        if kept.len() != 32 {
            return None;
        }
        if kept == sha(b"") {
            return Some(vec![]);
        }
        use std::io::Read;
        let f = std::fs::File::open(self.path(kept)).ok()?;
        let mut b = vec![];
        f.take(self.most as u64 + 1).read_to_end(&mut b).ok()?;
        (b.len() <= self.most && sha(&b) == kept).then_some(b)
    }
    fn genesis(&self) -> Vec<u8> {
        sha(b"").to_vec()
    }
    /// only files this store would have written: 64 hex digits, alone or with a temporary name's ending (`.tmp`, or durable_write's
    /// `.tmp<pid>.<n>.<nanos>`, which a crash mid-write leaves behind)
    fn prune(&self, keep: &HashSet<Vec<u8>>) {
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            let (stem, rest) = match n.split_once('.') {
                Some((a, b)) => (a.to_string(), Some(b.to_string())),
                None => (n.clone(), None),
            };
            let tmp = match rest.as_deref() {
                None => false,
                Some(r) => match r.strip_prefix("tmp") {
                    Some(t) => t.is_empty() || (t.split('.').count() == 3 && t.split('.').all(|x| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit()))),
                    None => continue,
                },
            };
            if rest.is_some() && !tmp {
                continue;
            }
            let ours = stem.len() == 64 && stem.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
            if !ours {
                continue;
            }
            let d = crate::util::unhex(&stem).unwrap_or_default();
            if tmp || !keep.contains(&d) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// How many blocks below the tip keep their state on disk. A branch that leaves the chain further down than this can't be judged:
/// its commitments stay unmatched, which pauses the vote (decide). Thunder's own nodes undo blocks without limit, but a checker that
/// keeps every state keeps up to 9 MB per full block.
pub const KEPT_BELOW_TIP: i64 = 144;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inline_is_the_state_itself() {
        let s = Inline { len: 64 };
        assert_eq!(s.genesis(), vec![0; 64]);
        assert_eq!(s.keep(b"abc").unwrap(), b"abc");
        assert_eq!(s.get(b"abc").unwrap(), b"abc");
    }
    #[test]
    fn on_disk_by_digest() {
        let dir = format!("{}/states", crate::tests::tmpdir());
        let s = OnDisk { dir: dir.clone(), most: 100 };
        assert_eq!(s.get(&s.genesis()), Some(vec![]), "the empty state needs no file");
        let k = s.keep(b"coins").unwrap();
        assert_eq!(k, sha(b"coins"));
        assert_eq!(s.get(&k).unwrap(), b"coins");
        assert_eq!(s.keep(b"coins").unwrap(), k, "the same state, the same file");
        // a file that doesn't match its name, or is too big, is not read back
        std::fs::write(format!("{}/{}", dir, hex(&k)), b"other").unwrap();
        assert_eq!(s.get(&k), None);
        assert_eq!(s.keep(b"coins").unwrap(), k, "a damaged file is written again");
        assert_eq!(s.get(&k).unwrap(), b"coins");
        let big = vec![1u8; 101];
        let kb = s.keep(&big).unwrap();
        assert_eq!(s.get(&kb), None);
        assert_eq!(s.get(b"short"), None);
        // pruning removes only its own files that no record holds
        let k2 = s.keep(b"more").unwrap();
        std::fs::write(format!("{}/{}.tmp", dir, hex(&k2)), b"half").unwrap();
        std::fs::write(format!("{}/notes", dir), b"mine").unwrap();
        s.prune(&[k.clone()].into_iter().collect());
        assert_eq!(s.get(&k).unwrap(), b"coins");
        assert_eq!(s.get(&k2), None);
        let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        left.sort();
        assert_eq!(left, vec![hex(&k), "notes".to_string()]);
    }
    #[test]
    fn a_write_a_crash_left_half_done_is_pruned() {
        let dir = format!("{}/states", crate::tests::tmpdir());
        let s = OnDisk { dir: dir.clone(), most: 100 };
        let k = s.keep(b"coins").unwrap();
        let h = hex(&k);
        // durable_write's own temporary names, as a crash leaves them, and some that only look like them
        for n in [format!("{}.tmp4242.7.1767225600000000000", h), format!("{}.tmp1.0.5", h), format!("{}.tmp", h)] {
            std::fs::write(format!("{}/{}", dir, n), b"half").unwrap();
        }
        let theirs = [format!("{}.tmpx.0.5", h), format!("{}.tmp1.0", h), format!("{}.bak", h), format!("{}.tmp1.2.3.4", h), "notes.tmp1.2.3".to_string()];
        for n in &theirs {
            std::fs::write(format!("{}/{}", dir, n), b"mine").unwrap();
        }
        s.prune(&[k.clone()].into_iter().collect());
        let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        left.sort();
        let mut want: Vec<String> = theirs.to_vec();
        want.push(h.clone());
        want.sort();
        assert_eq!(left, want, "only the store's own temporary files go; the kept state and anything else stay");
        assert_eq!(s.get(&k).unwrap(), b"coins");
    }
}
