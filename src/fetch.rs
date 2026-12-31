//! Downloads from mirrors, which anyone can run. All of it, name lookup and connecting too, in a thread of its own: a lookup can't be
//! cut short, only left behind. A source whose last thread still hangs isn't asked. What came before the time ran out is kept,
//! and the next try asks for the rest, so a big file on a slow link arrives over several cycles. A source that ignores
//! the request for the rest sends it all again; one that sends a wrong first part only gets a file that is refused.

use crate::http;
use crate::util::monotonic;
use std::collections::HashMap;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Shared {
    stream: Option<TcpStream>,
    buf: Option<Vec<u8>>,
    d: Option<Vec<u8>>,
    /// a 416 to a request for the rest: what was kept is all of it, or more, so it starts again
    reset: bool,
}

pub struct Downloader {
    /// source -> is its last download thread still running
    pub stuck: HashMap<String, Arc<AtomicBool>>,
    /// (source, file) -> what came before its time ran out, for any block not settled yet
    pub part: HashMap<(String, String), Vec<u8>>,
    /// what one source may hold in all: parts here, and whole blocks the checker keeps while their evidence comes
    pub room: usize,
}

impl Default for Downloader {
    fn default() -> Downloader {
        Downloader { stuck: HashMap::new(), part: HashMap::new(), room: usize::MAX }
    }
}

impl Downloader {
    /// the bytes of parts kept from one source
    pub fn held(&self, src: &str) -> usize {
        self.part.iter().filter(|(k, _)| k.0 == src).map(|(_, v)| v.len()).sum()
    }

    #[cfg(test)]
    pub fn download(&mut self, src: &str, name: &str, cap: usize, limit: f64, source_timeout: f64) -> Option<Vec<u8>> {
        self.download_within(src, name, cap, limit, source_timeout, 0)
    }

    /// elsewhere: what the checker holds from this source outside the downloader, counted against its room
    pub fn is_stuck(&self, src: &str) -> bool {
        self.stuck.get(src).map(|a| a.load(Ordering::SeqCst)).unwrap_or(false)
    }

    pub fn download_within(&mut self, src: &str, name: &str, cap: usize, limit: f64, source_timeout: f64, elsewhere: usize) -> Option<Vec<u8>> {
        if self.is_stuck(src) {
            return None;
        }
        let (hostport, host, path) = http::split_url(src)?;
        let end = monotonic() + limit;
        let have = self.part.remove(&(src.to_string(), name.to_string())).unwrap_or_default();
        let shared = Arc::new(Mutex::new(Shared::default()));
        let cut = Arc::new(AtomicBool::new(false));
        let alive = Arc::new(AtomicBool::new(true));
        let (done_tx, done_rx) = mpsc::channel::<()>();
        {
            let (shared, cut, alive, have) = (shared.clone(), cut.clone(), alive.clone(), have.clone());
            let url_path = format!("{}/{}", path, name);
            std::thread::spawn(move || {
                // nothing a mirror sends may end the checker: any error just ends this try
                let _ = work(&hostport, &host, &url_path, &have, cap, end, source_timeout, &shared, &cut);
                if let Ok(mut s) = shared.lock() {
                    s.stream = None;
                }
                alive.store(false, Ordering::SeqCst);
                let _ = done_tx.send(());
            });
        }
        self.stuck.insert(src.to_string(), alive.clone());
        let finished = done_rx.recv_timeout(Duration::from_secs_f64(limit.max(0.0))).is_ok();
        if finished {
            if let Some(d) = shared.lock().ok().and_then(|mut s| s.d.take()) {
                return Some(d);
            }
        }
        cut.store(true, Ordering::SeqCst);
        let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
        let mut keep = s.buf.as_ref().map(|b| b[..b.len().min(cap)].to_vec()).unwrap_or_default();
        let floor = if s.reset { 0 } else { have.len() };
        if keep.len() < floor {
            keep = have; // a try that failed early, or started again and got less, keeps what came before
        }
        // within the source's room, and never in place of another block's part: two slow blocks would push each other out for good
        keep.truncate(self.room.saturating_sub(self.held(src) + elsewhere).max(floor));
        if !keep.is_empty() {
            self.part.insert((src.to_string(), name.to_string()), keep);
        }
        if let Some(st) = &s.stream {
            let _ = st.shutdown(Shutdown::Both);
        }
        s.stream = None;
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn work(hostport: &str, host: &str, path: &str, have: &[u8], cap: usize, end: f64, source_timeout: f64, shared: &Mutex<Shared>, cut: &AtomicBool) -> Option<()> {
    let addrs = http::resolve(hostport).ok()?;
    let mut stream = None;
    for a in addrs {
        let left = end - monotonic();
        if cut.load(Ordering::SeqCst) || left <= 0.0 {
            return None;
        }
        let t = Duration::from_secs_f64(source_timeout.min(left).max(0.001));
        if let Ok(s) = TcpStream::connect_timeout(&a, t) {
            let _ = s.set_read_timeout(Some(t));
            let _ = s.set_write_timeout(Some(t));
            stream = Some(s);
            break;
        }
    }
    let s = stream?;
    if cut.load(Ordering::SeqCst) {
        return None;
    }
    shared.lock().ok()?.stream = s.try_clone().ok();
    let hs: Vec<(&str, String)> = if have.is_empty() { vec![] } else { vec![("Range", format!("bytes={}-", have.len()))] };
    let mut r = http::request(s, "GET", host, path, &hs, b"").ok()?;
    let start = if r.status == 206 && !have.is_empty() && r.header("content-range").unwrap_or("").starts_with(&format!("bytes {}-", have.len())) {
        have.to_vec()
    } else if r.status == 200 {
        vec![]
    } else {
        if r.status == 416 && !have.is_empty() {
            shared.lock().ok()?.reset = true; // what was kept is all of it, or more: start again
        }
        return None;
    };
    let mut len = start.len();
    shared.lock().ok()?.buf = Some(start); // one copy only: the main thread keeps it if the time runs out
    while len <= cap && !cut.load(Ordering::SeqCst) {
        // what has come so far, not a full buffer: kept if the time runs out
        let k = match r.read_some((1 << 16).min(cap + 1 - len)) {
            Ok(k) => k,
            Err(_) => break,
        };
        if k.is_empty() {
            break;
        }
        len += k.len();
        let mut sh = shared.lock().ok()?;
        sh.buf.as_mut()?.extend_from_slice(&k);
    }
    if !cut.load(Ordering::SeqCst) && (len > cap || r.complete()) {
        let mut sh = shared.lock().ok()?; // else cut off before its promised length
        sh.d = sh.buf.take();
    }
    Some(())
}
