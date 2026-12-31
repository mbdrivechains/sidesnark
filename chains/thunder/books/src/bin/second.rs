//! SideSnark's second opinion for Thunder, as a program: see ../second.rs. Reads the job from standard input up to "go", asks its
//! questions on standard output ("ASK ..."), reads each answer, and prints its answer.
use std::io::{BufRead as _, Write as _};

fn main() {
    let stdin = std::io::stdin();
    let mut input = stdin.lock().lines();
    let mut job = vec![];
    for l in input.by_ref() {
        let Ok(l) = l else { break };
        if l == "go" {
            break;
        }
        job.push(l);
    }
    let out = std::io::stdout();
    let mut ask = |q: &str| -> String {
        let mut o = out.lock();
        let _ = writeln!(o, "ASK {q}");
        let _ = o.flush();
        input.next().and_then(|l| l.ok()).unwrap_or_default()
    };
    let said = books::second::run(&job, &mut ask);
    let mut o = std::io::stdout().lock();
    for l in said {
        let _ = writeln!(o, "{l}");
    }
    let _ = o.flush();
}
