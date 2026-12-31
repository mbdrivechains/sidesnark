//! The headers, as one commitment: one branch's headers as a Merkle mountain range, which the rules program can ask about. Leaf i is
//! the header at height i + 1. Each block's range shares all it can with its parent's, so a block adds one leaf and a few nodes. The
//! tags keep a leaf from passing for a node.

use crate::util::{sha, H32};
use std::sync::Arc;

enum Kids {
    Leaf(Vec<u8>),
    Two(Arc<Node>, Arc<Node>),
}

pub struct Node {
    pub hash: H32,
    level: u32,
    kids: Kids,
}

/// the peaks, smallest first
struct Peak {
    node: Arc<Node>,
    rest: Option<Arc<Peak>>,
}

#[derive(Clone, Default)]
pub struct Mmr {
    /// how many headers: the height of the block it ends at
    pub n: u64,
    top: Option<Arc<Peak>>,
}

fn tagged(tag: u8, parts: &[&[u8]]) -> H32 {
    let mut b = vec![tag];
    for p in parts {
        b.extend_from_slice(p);
    }
    sha(&b)
}

impl Mmr {
    pub fn add(&self, header: &[u8]) -> Mmr {
        let mut node = Arc::new(Node { hash: tagged(0, &[header]), level: 0, kids: Kids::Leaf(header.to_vec()) });
        let mut top = self.top.clone();
        while let Some(p) = top.clone() {
            if p.node.level != node.level {
                break;
            }
            let hash = tagged(1, &[&p.node.hash, &node.hash]);
            node = Arc::new(Node { hash, level: node.level + 1, kids: Kids::Two(p.node.clone(), node) });
            top = p.rest.clone();
        }
        Mmr { n: self.n + 1, top: Some(Arc::new(Peak { node, rest: top })) }
    }

    /// largest first
    pub fn peaks(&self) -> Vec<H32> {
        let mut r = vec![];
        let mut t = self.top.clone();
        while let Some(p) = t {
            r.push(p.node.hash);
            t = p.rest.clone();
        }
        r.reverse();
        r
    }

    pub fn root(&self) -> H32 {
        let p = self.peaks();
        let mut parts: Vec<&[u8]> = vec![];
        let n = self.n.to_le_bytes();
        parts.push(&n);
        for x in &p {
            parts.push(x);
        }
        tagged(2, &parts)
    }

    /// -> (the header at height i + 1, the siblings on its way up to its peak, bottom up)
    pub fn leaf(&self, i: u64) -> Option<(&[u8], Vec<H32>)> {
        let mut nodes: Vec<&Arc<Node>> = vec![];
        let mut t = self.top.as_ref();
        while let Some(p) = t {
            nodes.push(&p.node);
            t = p.rest.as_ref();
        }
        nodes.reverse();
        let mut s = 0u64;
        for p in nodes {
            let size = 1u64 << p.level;
            if i < s + size {
                let (mut node, j) = (p.as_ref(), i - s);
                let mut sib = vec![];
                for l in (0..p.level).rev() {
                    let Kids::Two(a, b) = &node.kids else { return None };
                    if j >> l & 1 == 1 {
                        sib.push(a.hash);
                        node = b;
                    } else {
                        sib.push(b.hash);
                        node = a;
                    }
                }
                sib.reverse();
                return match &node.kids {
                    Kids::Leaf(h) => Some((h, sib)),
                    _ => None,
                };
            }
            s += size;
        }
        None
    }
}

impl PartialEq for Mmr {
    fn eq(&self, o: &Mmr) -> bool {
        self.n == o.n && self.root() == o.root()
    }
}

impl std::fmt::Debug for Mmr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Mmr({}, {})", self.n, crate::util::hex(&self.root()))
    }
}
