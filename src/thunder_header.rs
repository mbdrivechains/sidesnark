//! Thunder's block header (thunder-rust types/block/header.rs, v0.19.4), read with the standard library only. Borsh, in field order:
//! merkle_root (32 bytes), prev_side_hash (an Option: 0, or 1 then 32 bytes), prev_main_hash (32 bytes, eCash's raw order), roots (a
//! u32 count, then 32 bytes each; an empty root is written as 32 zero bytes). The block hash, which eCash's BMM commitment holds, is
//! the BLAKE3 hash of exactly these bytes (blake3.rs). Checked against Thunder's own types on 20,000 random headers, in a container.

use crate::util::H32;

#[derive(Debug, PartialEq, Eq)]
pub struct ThunderHeader {
    pub merkle_root: H32,
    pub prev_side: Option<H32>,
    pub prev_main: H32,
    pub roots: Vec<H32>,
}

/// at most this many roots: Utreexo has one per set bit of the coin count, so 64 covers any count
pub const MAX_ROOTS: u32 = 64;

/// -> the header and its length in bytes. Every byte must be accounted for by the caller: the length tells where the body starts.
pub fn read(b: &[u8]) -> Result<(ThunderHeader, usize), String> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<&[u8], String> {
        let s = b.get(at..at + n).ok_or("a short header")?;
        at += n;
        Ok(s)
    };
    let merkle_root: H32 = take(32)?.try_into().unwrap();
    let prev_side = match take(1)?[0] {
        0 => None,
        1 => Some(take(32)?.try_into().unwrap()),
        _ => return Err("prev_side_hash isn't an option".into()),
    };
    let prev_main: H32 = take(32)?.try_into().unwrap();
    let n = u32::from_le_bytes(take(4)?.try_into().unwrap());
    if n > MAX_ROOTS {
        return Err("too many roots".into());
    }
    let mut roots = Vec::with_capacity(n as usize);
    for _ in 0..n {
        roots.push(take(32)?.try_into().unwrap());
    }
    Ok((ThunderHeader { merkle_root, prev_side, prev_main, roots }, at))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_every_byte() {
        let mut h = vec![7u8; 32];
        h.push(0);
        h.extend_from_slice(&[8; 32]);
        h.extend_from_slice(&2u32.to_le_bytes());
        h.extend_from_slice(&[9; 64]);
        let (t, n) = read(&h).unwrap();
        assert_eq!((t.merkle_root, t.prev_side, t.prev_main, t.roots.len(), n), ([7; 32], None, [8; 32], 2, h.len()));
        let mut with = h[..32].to_vec();
        with.push(1);
        with.extend_from_slice(&[5; 32]);
        with.extend_from_slice(&h[33..]);
        assert_eq!(read(&with).unwrap().0.prev_side, Some([5; 32]));
        assert_eq!(read(&with).unwrap().1, h.len() + 32);
        // a body after it isn't the header's
        let mut more = h.clone();
        more.extend_from_slice(b"body");
        assert_eq!(read(&more).unwrap().1, h.len());
        for cut in 0..h.len() {
            assert!(read(&h[..cut]).is_err(), "cut at {}", cut);
        }
        let mut odd = h.clone();
        odd[32] = 2;
        assert!(read(&odd).is_err(), "an option is 0 or 1");
        let mut many = h[..65].to_vec();
        many.extend_from_slice(&(MAX_ROOTS + 1).to_le_bytes());
        many.extend_from_slice(&vec![0; 32 * (MAX_ROOTS as usize + 1)]);
        assert!(read(&many).is_err());
    }
}
