//! The rules program: one job on stdin, questions and the answer on stdout (sidesnark/src/rules.rs). No files, no network, no threads.
use std::io::{BufRead, Write};
use thunderrules::job;

fn main() {
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let out = std::io::stdout();
    let say = |s: &str| {
        let mut o = out.lock();
        let _ = writeln!(o, "{s}");
        let _ = o.flush();
    };
    let mut job_lines = vec![];
    loop {
        match lines.next() {
            Some(Ok(l)) if l == "go" => break,
            Some(Ok(l)) => job_lines.push(l),
            _ => return say("CANTTELL the job ended before go"),
        }
    }
    let j = match job::parse_job(&job_lines) {
        Ok(j) => j,
        Err(e) => return say(&format!("CANTTELL a broken job: {e}")),
    };
    let mut ask = |q: &str| -> String {
        say(&format!("ASK {q}"));
        match lines.next() {
            Some(Ok(a)) => a,
            _ => {
                say("CANTTELL no answer from the shared part");
                std::process::exit(0)
            }
        }
    };
    match job::run(&j, &mut ask).answer {
        job::Answer::Valid(v) => {
            say("VALID");
            for l in v {
                say(&l);
            }
        }
        job::Answer::No(w, why) => say(&format!("{w} {}", why.replace('\n', " "))),
    }
}
