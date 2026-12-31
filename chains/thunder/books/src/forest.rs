//! The coin fingerprint: a list of perfect binary trees over the coins ever made, as Utreexo defines it. A new coin is added at the
//! right; two trees of one size join. When a coin goes, its neighbour takes their parent's place. Written from that rule, not from
//! the library Thunder uses.
use bitcoin::hashes::{Hash as _, HashEngine as _, sha512_256};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type H = [u8; 32];
const NONE: u32 = u32::MAX;

#[derive(Clone, Serialize, Deserialize)]
struct Node { hash: H, up: u32, kids: [u32; 2] }

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Forest { nodes: Vec<Node>, free: Vec<u32>, roots: Vec<u32>, added: u64, at: BTreeMap<H, Vec<u32>> }

fn join(a: &H, b: &H) -> H {
    let mut e = sha512_256::Hash::engine();
    e.input(a);
    e.input(b);
    sha512_256::Hash::from_engine(e).to_byte_array()
}

impl Forest {
    fn node(&mut self, n: Node) -> u32 {
        if let Some(i) = self.free.pop() { self.nodes[i as usize] = n; return i; }
        self.nodes.push(n);
        (self.nodes.len() - 1) as u32
    }

    pub fn add(&mut self, hash: H) {
        let mut n = self.node(Node { hash, up: NONE, kids: [NONE; 2] });
        self.at.entry(hash).or_default().push(n);
        let mut c = self.added;
        while c & 1 == 1 {
            let left = self.roots.pop().expect("a tree for every bit");
            if left != NONE {
                let h = join(&self.nodes[left as usize].hash, &self.nodes[n as usize].hash);
                let p = self.node(Node { hash: h, up: NONE, kids: [left, n] });
                self.nodes[left as usize].up = p;
                self.nodes[n as usize].up = p;
                n = p;
            }
            c >>= 1;
        }
        self.roots.push(n);
        self.added += 1;
    }

    /// false: there is no such coin
    pub fn remove(&mut self, hash: &H) -> bool {
        let Some(l) = self.at.get_mut(hash) else { return false };
        let n = l.pop().expect("never left empty");
        if l.is_empty() { self.at.remove(hash); }
        let p = self.nodes[n as usize].up;
        self.free.push(n);
        if p == NONE { self.swap_root(n, NONE); return true; }
        let [a, b] = self.nodes[p as usize].kids;
        let other = if a == n { b } else { a };
        let mut g = self.nodes[p as usize].up;
        self.nodes[other as usize].up = g;
        self.free.push(p);
        if g == NONE { self.swap_root(p, other); return true; }
        let k = &mut self.nodes[g as usize].kids;
        if k[0] == p { k[0] = other } else { k[1] = other }
        while g != NONE {
            let [a, b] = self.nodes[g as usize].kids;
            let h = join(&self.nodes[a as usize].hash, &self.nodes[b as usize].hash);
            self.nodes[g as usize].hash = h;
            g = self.nodes[g as usize].up;
        }
        true
    }

    fn swap_root(&mut self, old: u32, new: u32) {
        let i = self.roots.iter().position(|r| *r == old).expect("a node without a parent is a root");
        self.roots[i] = new;
    }

    /// None: every coin of that tree is gone
    pub fn roots(&self) -> Vec<Option<H>> {
        self.roots.iter().map(|r| (*r != NONE).then(|| self.nodes[*r as usize].hash)).collect()
    }
}
