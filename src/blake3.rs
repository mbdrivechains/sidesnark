//! BLAKE3 (hash mode only, 32-byte output), written from the BLAKE3 paper's reference implementation, standard library only. Thunder
//! names blocks by the BLAKE3 hash of their header (thunder-rust types/block/header.rs, `hash`), and eCash's commitment holds it.
//! Checked against the official test vectors (below) and, in a container, against the blake3 crate Thunder uses, on random inputs
//! and on Thunder's own headers.

const IV: [u32; 8] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
const PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;
const BLOCK: usize = 64;
const CHUNK: usize = 1024;

fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

fn compress(cv: &[u32; 8], m: &[u32; 16], counter: u64, len: u32, flags: u32) -> [u32; 16] {
    let mut s = [cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], IV[0], IV[1], IV[2], IV[3], counter as u32, (counter >> 32) as u32, len, flags];
    let mut m = *m;
    for r in 0..7 {
        g(&mut s, 0, 4, 8, 12, m[0], m[1]);
        g(&mut s, 1, 5, 9, 13, m[2], m[3]);
        g(&mut s, 2, 6, 10, 14, m[4], m[5]);
        g(&mut s, 3, 7, 11, 15, m[6], m[7]);
        g(&mut s, 0, 5, 10, 15, m[8], m[9]);
        g(&mut s, 1, 6, 11, 12, m[10], m[11]);
        g(&mut s, 2, 7, 8, 13, m[12], m[13]);
        g(&mut s, 3, 4, 9, 14, m[14], m[15]);
        if r < 6 {
            let mut p = [0u32; 16];
            for i in 0..16 {
                p[i] = m[PERM[i]];
            }
            m = p;
        }
    }
    for i in 0..8 {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
    }
    s
}

fn words(b: &[u8]) -> [u32; 16] {
    let mut full = [0u8; BLOCK];
    full[..b.len()].copy_from_slice(b);
    let mut w = [0u32; 16];
    for i in 0..16 {
        w[i] = u32::from_le_bytes(full[4 * i..4 * i + 4].try_into().unwrap());
    }
    w
}
fn first8(s: [u32; 16]) -> [u32; 8] { s[..8].try_into().unwrap() }

/// a chunk's last block, or a parent node, not yet compressed: it becomes either a chaining value or the root
struct Out {
    cv: [u32; 8],
    m: [u32; 16],
    counter: u64,
    len: u32,
    flags: u32,
}
impl Out {
    fn cv(&self) -> [u32; 8] { first8(compress(&self.cv, &self.m, self.counter, self.len, self.flags)) }
    fn root(&self) -> [u8; 32] {
        let s = compress(&self.cv, &self.m, 0, self.len, self.flags | ROOT);
        let mut o = [0u8; 32];
        for i in 0..8 {
            o[4 * i..4 * i + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        o
    }
}

/// one chunk (up to 1024 bytes): its blocks, all but the last compressed
fn chunk(data: &[u8], counter: u64) -> Out {
    let mut cv = IV;
    let blocks: Vec<&[u8]> = if data.is_empty() { vec![&[][..]] } else { data.chunks(BLOCK).collect() };
    let last = blocks.len() - 1;
    for (i, b) in blocks.iter().enumerate() {
        let flags = if i == 0 { CHUNK_START } else { 0 } | if i == last { CHUNK_END } else { 0 };
        if i == last {
            return Out { cv, m: words(b), counter, len: b.len() as u32, flags };
        }
        cv = first8(compress(&cv, &words(b), counter, BLOCK as u32, flags));
    }
    unreachable!()
}
fn parent(l: [u32; 8], r: [u32; 8]) -> Out {
    let mut m = [0u32; 16];
    m[..8].copy_from_slice(&l);
    m[8..].copy_from_slice(&r);
    Out { cv: IV, m, counter: 0, len: BLOCK as u32, flags: PARENT }
}

pub fn blake3(data: &[u8]) -> [u8; 32] {
    let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[][..]] } else { data.chunks(CHUNK).collect() };
    let mut stack: Vec<[u32; 8]> = vec![];
    let last = chunks.len() - 1;
    for (i, c) in chunks[..last].iter().enumerate() {
        // a finished chunk merges with the subtrees it completes: as many as there are trailing zeros in the count so far
        let mut cv = chunk(c, i as u64).cv();
        let mut total = i as u64 + 1;
        while total & 1 == 0 {
            cv = parent(stack.pop().unwrap(), cv).cv();
            total >>= 1;
        }
        stack.push(cv);
    }
    let mut out = chunk(chunks[last], last as u64);
    while let Some(l) = stack.pop() {
        out = parent(l, out.cv());
    }
    out.root()
}

#[cfg(test)]
mod tests {
    use super::blake3;
    use crate::util::hex;
    /// BLAKE3's official test vectors (github.com/BLAKE3-team/BLAKE3, test_vectors/test_vectors.json, sha256 dcb91ea8...f624): hash
    /// mode, the first 32 bytes of each output. The input of length n is the bytes 0, 1, ..., 250, 0, 1, ... (i mod 251).
    const VECTORS: [(usize, &str); 35] = [
        (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
        (1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"),
        (2, "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63"),
        (3, "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f"),
        (4, "f30f5ab28fe047904037f77b6da4fea1e27241c5d132638d8bedce9d40494f32"),
        (5, "b40b44dfd97e7a84a996a91af8b85188c66c126940ba7aad2e7ae6b385402aa2"),
        (6, "06c4e8ffb6872fad96f9aaca5eee1553eb62aed0ad7198cef42e87f6a616c844"),
        (7, "3f8770f387faad08faa9d8414e9f449ac68e6ff0417f673f602a646a891419fe"),
        (8, "2351207d04fc16ade43ccab08600939c7c1fa70a5c0aaca76063d04c3228eaeb"),
        (63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"),
        (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"),
        (65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"),
        (127, "d81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640d"),
        (128, "f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef"),
        (129, "683aaae9f3c5ba37eaaf072aed0f9e30bac0865137bae68b1fde4ca2aebdcb12"),
        (1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11"),
        (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
        (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
        (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"),
        (2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"),
        (3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"),
        (3073, "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3"),
        (4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"),
        (4097, "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995"),
        (5120, "9cadc15fed8b5d854562b26a9536d9707cadeda9b143978f319ab34230535833"),
        (5121, "628bd2cb2004694adaab7bbd778a25df25c47b9d4155a55f8fbd79f2fe154cff"),
        (6144, "3e2e5b74e048f3add6d21faab3f83aa44d3b2278afb83b80b3c35164ebeca205"),
        (6145, "f1323a8631446cc50536a9f705ee5cb619424d46887f3c376c695b70e0f0507f"),
        (7168, "61da957ec2499a95d6b8023e2b0e604ec7f6b50e80a9678b89d2628e99ada77a"),
        (7169, "a003fc7a51754a9b3c7fae0367ab3d782dccf28855a03d435f8cfe74605e7817"),
        (8192, "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63"),
        (8193, "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b"),
        (16384, "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4"),
        (31744, "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47"),
        (102400, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085"),
    ];
    #[test]
    fn official_vectors() {
        for (n, want) in VECTORS {
            let input: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            assert_eq!(hex(&blake3(&input)), want, "input length {}", n);
        }
    }
}
