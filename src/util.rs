//! Small pieces with no outside crates: SHA-256, hex, the two byte orders hashes are shown in, and time.

use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub type H32 = [u8; 32];
pub const ZERO: H32 = [0u8; 32];

// ---------------------------------------------------------------- SHA-256 (FIPS 180-4), checked against NIST's vectors below
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    n: usize,
    len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            buf: [0; 64],
            n: 0,
            len: 0,
        }
    }
    fn block(&mut self, b: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b_, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b_) ^ (a & c) ^ (b_ & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b_;
            b_ = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in self.h.iter_mut().zip([a, b_, c, d, e, f, g, h]) {
            *x = x.wrapping_add(y);
        }
    }
    pub fn update(&mut self, mut d: &[u8]) {
        self.len = self.len.wrapping_add(d.len() as u64);
        if self.n > 0 {
            let k = (64 - self.n).min(d.len());
            self.buf[self.n..self.n + k].copy_from_slice(&d[..k]);
            self.n += k;
            d = &d[k..];
            if self.n < 64 {
                return;
            }
            let b = self.buf;
            self.block(&b);
            self.n = 0;
        }
        while d.len() >= 64 {
            self.block(&d[..64]);
            d = &d[64..];
        }
        self.buf[..d.len()].copy_from_slice(d);
        self.n = d.len();
    }
    pub fn finish(mut self) -> H32 {
        let bits = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.n != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, x) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
        }
        out
    }
}

pub fn sha(d: &[u8]) -> H32 {
    let mut s = Sha256::new();
    s.update(d);
    s.finish()
}
pub fn sha2(d: &[u8]) -> H32 {
    sha(&sha(d))
}

// ---------------------------------------------------------------- hex and byte orders
pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * b.len());
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

/// Hex to bytes: pairs of hex digits only. Spaces, which no answer here uses, are refused.
pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("non-hex character {:?}", c as char)),
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for p in b.chunks(2) {
        out.push(v(p[0])? << 4 | v(p[1])?);
    }
    Ok(out)
}

/// The way hashes are shown: byte order reversed.
pub fn disp(b: &[u8]) -> String {
    let mut r = b.to_vec();
    r.reverse();
    hex(&r)
}
/// The other way round: a shown hash to its bytes.
pub fn raw(s: &str) -> Result<Vec<u8>, String> {
    let mut r = unhex(s)?;
    r.reverse();
    Ok(r)
}

/// What a rules program says may end up in the miner's log: plain letters only, anything else becomes '?'.
pub fn plain(b: &[u8]) -> String {
    b.iter().map(|&x| if (32..127).contains(&x) { x as char } else { '?' }).collect()
}

/// b[a..b], but never out of range: just shorter.
pub fn sl(b: &[u8], from: usize, to: usize) -> &[u8] {
    let to = to.min(b.len());
    &b[from.min(to)..to]
}

// ---------------------------------------------------------------- time
static START: OnceLock<Instant> = OnceLock::new();
/// A steady clock in seconds, like time.monotonic().
pub fn monotonic() -> f64 {
    START.get_or_init(Instant::now).elapsed().as_secs_f64() + 1000.0
}
/// Wall-clock seconds, like time.time().
pub fn wall() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}
/// HH:MM:SS in UTC: the machine's time zone isn't the checker's business.
pub fn clock_text() -> String {
    let s = wall() as u64 % 86400;
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// x rounded to 3 decimals, for status.json.
pub fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nist_vectors() {
        assert_eq!(hex(&sha(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            hex(&sha(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(&sha(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
        let mut s = Sha256::new();
        let a = [b'a'; 1000];
        for _ in 0..1000 {
            s.update(&a);
        }
        assert_eq!(hex(&s.finish()), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }
    #[test]
    fn pieces_of_any_size() {
        let d: Vec<u8> = (0..2000u32).map(|i| (i * 7 + i / 13) as u8).collect();
        let want = sha(&d);
        for step in [1, 3, 55, 56, 63, 64, 65, 127, 1000] {
            let mut s = Sha256::new();
            for c in d.chunks(step) {
                s.update(c);
            }
            assert_eq!(s.finish(), want, "step {}", step);
        }
        assert_eq!(hex(&sha2(b"hello")), "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50");
    }
    #[test]
    fn hex_and_orders() {
        assert_eq!(unhex("00ffA0").unwrap(), vec![0, 255, 160]);
        assert!(unhex("0").is_err() && unhex("zz").is_err());
        assert_eq!(disp(&[1, 2, 3]), "030201");
        assert_eq!(raw("030201").unwrap(), vec![1, 2, 3]);
        assert_eq!(plain(b"ok\x00\xff\n"), "ok???");
        assert_eq!(sl(b"abc", 2, 10), b"c");
        assert_eq!(sl(b"abc", 5, 10), b"");
    }
}

/// What a crash or a kill mid-write leaves of durable_write: `<name>.tmp<pid>.<n>.<nanos>`, for these names in this folder only, and
/// only plain files. A writer still running keeps its own (the watchdog writes the known and guard records too).
pub fn remove_leftovers(dir: &str, names: &[&str]) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let me = std::process::id().to_string();
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        for name in names {
            let Some(t) = n.strip_prefix(&format!("{}.tmp", name)) else { continue };
            let p: Vec<&str> = t.split('.').collect();
            if p.len() != 3 || !p.iter().all(|x| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit())) {
                continue;
            }
            if p[0] != me && std::path::Path::new(&format!("/proc/{}", p[0])).exists() {
                continue;
            }
            if e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// Write a file so that a crash or a power loss leaves the old one or the new one whole, never a mix: a temporary file of this write's
/// own (a name no other write uses, in this process or another, opened only if new), synced, renamed over the old one, then the folder
/// synced so the rename itself survives. Records are written "before the enforcer is changed", which counts only once this returns.
pub fn durable_write(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut tries = 0;
    let (t, mut o) = loop {
        let t = format!("{}.tmp{}.{}.{}", path, std::process::id(), N.fetch_add(1, Ordering::SeqCst), nanos);
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&t) {
            Ok(o) => break (t, o),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && tries < 8 => tries += 1,
            Err(e) => return Err(e),
        }
    };
    let r = (|| -> std::io::Result<()> {
        o.write_all(data)?;
        o.flush()?;
        o.sync_all()?;
        std::fs::rename(&t, path)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&t);
    }
    r?;
    sync_dir_of(path)
}

/// Remove a file so the removal survives a power loss: the folder synced after. A file already gone is no error.
pub fn durable_remove(path: &str) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    sync_dir_of(path)
}

/// sync the folder a file is in, so a rename or removal in it is on disk
pub fn sync_dir_of(path: &str) -> std::io::Result<()> {
    let p = std::path::Path::new(path);
    let d = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    std::fs::File::open(d)?.sync_all()
}
