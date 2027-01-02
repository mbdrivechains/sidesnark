//! The operator's override (overrides.rs): the file refused whole when anything in it is wrong, hold / back / never over what the
//! check backs, said when it changes and shown in status.json, read afresh each round, and known mode down while it covers a chain.

use super::*;
use crate::overrides::{owner_ok, parse, read, Act, Ovr, FILE};
use crate::util::disp;
use std::os::unix::fs::PermissionsExt;

fn put(w: &World, text: &str) {
    std::fs::set_permissions(&w.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = format!("{}/{}", w.dir, FILE);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
}
fn gone(w: &World) {
    std::fs::remove_file(format!("{}/{}", w.dir, FILE)).unwrap();
}
fn shown(tag: &str) -> String {
    disp(&m6(tag))
}

// ---------------------------------------------------------------- the file
#[test]
fn reads_each_kind_of_entry() {
    let t = format!(
        r#"{{"130": {{"hold": true, "why": " the vote "}}, "2": {{"back": "{}", "why": "x"}}, "98": {{"never": ["{}", "{}"], "why": "y"}}}}"#,
        shown("a").to_uppercase(),
        shown("b"),
        shown("c")
    );
    let es = parse(&t).unwrap();
    assert_eq!(es.len(), 3);
    assert_eq!((es[0].0, &es[0].1.act, es[0].1.why.as_str()), (130, &Act::Hold, "the vote"), "the reason trimmed");
    assert_eq!((es[1].0, &es[1].1.act), (2, &Act::Back(m6("a"))), "IDs as SideSnark shows them, either case");
    assert_eq!((es[2].0, &es[2].1.act), (98, &Act::Never(vec![m6("b"), m6("c")])));
    assert_eq!(parse("{}").unwrap(), vec![], "an empty file overrides nothing");
}

#[test]
fn refuses_the_whole_file_for_anything_wrong() {
    let a = shown("a");
    let bad = [
        ("[]".to_string(), "isn't an object of slots"),
        ("{".to_string(), "doesn't parse"),
        (r#"{"x": {"hold": true, "why": "w"}}"#.to_string(), "isn't a slot number"),
        (r#"{"256": {"hold": true, "why": "w"}}"#.to_string(), "isn't a slot number"),
        (r#"{"-1": {"hold": true, "why": "w"}}"#.to_string(), "isn't a slot number"),
        (r#"{"13": {"hold": true, "why": "w"}, "013": {"hold": true, "why": "w"}}"#.to_string(), "given twice"),
        (r#"{"0130": {"hold": true, "why": "w"}}"#.to_string(), "isn't a slot number"),
        (r#"{"130": {"hold": true}}"#.to_string(), "no reason"),
        (r#"{"130": {"hold": true, "why": "  "}}"#.to_string(), "is empty"),
        (r#"{"130": {"hold": true, "why": 5}}"#.to_string(), "isn't text"),
        (format!(r#"{{"130": {{"hold": true, "why": "{}"}}}}"#, "w".repeat(201)), "over 200"),
        ("{\"130\": {\"hold\": true, \"why\": \"a\\u202eb\"}}".to_string(), "control characters"),
        ("{\"130\": {\"hold\": true, \"why\": \"a\\nb\"}}".to_string(), "control characters"),
        ("{\"130\": {\"hold\": true, \"why\": \"a\\u2028b\"}}".to_string(), "control characters"),
        ("{\"130\": {\"hold\": true, \"why\": \"a\\u2029b\"}}".to_string(), "control characters"),
        ("{\"130\": {\"hold\": true, \"why\": \"a\\u200bb\"}}".to_string(), "control characters"),
        ("{\"130\": {\"hold\": true, \"why\": \"\\ufeffab\"}}".to_string(), "control characters"),
        (r#"{"130": {"hold": false, "why": "w"}}"#.to_string(), "hold must be true"),
        (r#"{"130": {"nevr": [], "why": "w"}}"#.to_string(), "unknown key"),
        (r#"{"130": {"why": "w"}}"#.to_string(), "exactly one"),
        (format!(r#"{{"130": {{"hold": true, "back": "{}", "why": "w"}}}}"#, a), "exactly one"),
        (r#"{"130": {"back": "ab", "why": "w"}}"#.to_string(), "isn't 64 hex"),
        (format!(r#"{{"130": {{"back": "{}zz", "why": "w"}}}}"#, &a[..62]), "isn't 64 hex"),
        (r#"{"130": {"never": [], "why": "w"}}"#.to_string(), "lists no bundle"),
        (r#"{"130": {"never": "x", "why": "w"}}"#.to_string(), "must be a list"),
        (r#"{"130": "hold"}"#.to_string(), "not an object"),
    ];
    for (t, why) in bad {
        let e = parse(&t).expect_err(&t);
        assert!(e.contains(why), "{}: {}", t, e);
    }
}

#[test]
fn a_file_others_can_write_a_link_or_a_huge_one_is_refused() {
    let w = World::new();
    assert_eq!(read(&w.dir), Ovr::Absent);
    put(&w, r#"{"130": {"hold": true, "why": "w"}}"#);
    assert!(matches!(read(&w.dir), Ovr::Entries(ref e) if e.len() == 1));
    let p = format!("{}/{}", w.dir, FILE);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(matches!(read(&w.dir), Ovr::Refused(ref e) if e.contains("others can write it")));
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(read(&w.dir), Ovr::Entries(_)));
    gone(&w);
    std::fs::write(format!("{}/real.json", w.dir), r#"{"130": {"hold": true, "why": "w"}}"#).unwrap();
    std::os::unix::fs::symlink(format!("{}/real.json", w.dir), &p).unwrap();
    assert!(matches!(read(&w.dir), Ovr::Refused(ref e) if e.contains("isn't a plain file")));
    gone(&w);
    put(&w, &format!("{{\"130\": {{\"hold\": true, \"why\": \"w\"}}}}{}", " ".repeat(70_000)));
    assert!(matches!(read(&w.dir), Ovr::Refused(ref e) if e.contains("over 65536 bytes")));
    // a folder others can write: anyone could put their own 0644 file there
    put(&w, r#"{"130": {"hold": true, "why": "w"}}"#);
    std::fs::set_permissions(&w.dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(matches!(read(&w.dir), Ovr::Refused(ref e) if e.contains("others can write its folder")));
    std::fs::set_permissions(&w.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(read(&w.dir), Ovr::Entries(_)));
    // not UTF-8
    std::fs::write(&p, b"{\"130\": {\"hold\": true, \"why\": \"\xff\"}}").unwrap();
    assert!(matches!(read(&w.dir), Ovr::Refused(ref e) if e.contains("isn't UTF-8")));
}

#[test]
fn a_fifo_in_its_place_is_refused_without_waiting() {
    let w = World::new();
    std::fs::set_permissions(&w.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = format!("{}/{}", w.dir, FILE);
    let ok = std::process::Command::new("mkfifo").arg(&p).status().map(|s| s.success()).unwrap_or(false);
    assert!(ok, "mkfifo");
    assert!(matches!(read(&w.dir), Ovr::Refused(ref e) if e.contains("isn't a plain file")));
}

#[test]
fn only_the_folders_owner_or_root_may_own_it() {
    assert!(owner_ok(1000, 1000) && owner_ok(0, 1000) && owner_ok(0, 0));
    assert!(!owner_ok(1001, 1000) && !owner_ok(1000, 0));
}

// ---------------------------------------------------------------- its effect on the votes, one chain, whole cycles
struct O {
    w: World,
    c: Checker,
    t: H32,
}
impl O {
    /// the check backs bundle b, eCash lists it and x, and SideSnark acks b
    fn backing_b() -> O {
        let w = World::new();
        let mut c = w.checker();
        c.heard = Some(vec![]);
        let mut o = O { t: w.g, w, c };
        o.go(3);
        o.t = o.w.make(o.t, "b");
        o.c.cycle().ok().unwrap();
        o.go(2);
        o.w.e.borrow_mut().props = vec![hex(&m6("b")), hex(&m6("x"))];
        o.go(1);
        assert_eq!(o.acks(), vec![hex(&m6("b"))], "set-up");
        o
    }
    fn go(&mut self, n: usize) {
        for _ in 0..n {
            self.t = self.w.block(self.t);
            self.c.cycle().ok().unwrap();
        }
    }
    fn acks(&self) -> Vec<String> {
        self.w.e.borrow().acks.clone()
    }
    fn status(&self) -> Value {
        parse_v(&std::fs::read_to_string(format!("{}/status.json", self.w.dir)).unwrap())
    }
    fn st(&self, k: &str) -> Value {
        self.status().get(k).cloned().unwrap_or(Value::Null)
    }
}
fn parse_v(t: &str) -> Value {
    super::parse(t)
}

#[test]
fn hold_abstains_and_letting_go_backs_the_check_again() {
    let mut o = O::backing_b();
    put(&o.w, r#"{"130": {"hold": true, "why": "waiting for the community vote"}}"#);
    o.go(1);
    assert!(o.acks().is_empty(), "held: its ack comes off");
    assert_eq!(o.st("backing"), Value::Null);
    assert_eq!(o.st("override"), json::s("hold: waiting for the community vote"));
    assert!(o.st("why").as_str().unwrap().starts_with("held by the operator's override: waiting for the community vote (the check backs "));
    assert_eq!(alarms(&o.c, "the operator's override: hold: waiting for the community vote"), 1);
    o.go(3);
    assert_eq!(alarms(&o.c, "the operator's override"), 1, "said once while it stays the same");
    assert!(o.acks().is_empty());
    gone(&o.w);
    o.go(1);
    assert_eq!(o.acks(), vec![hex(&m6("b"))], "no restart needed");
    assert_eq!(o.st("override"), Value::Null);
    assert_eq!(o.c.heard.as_ref().unwrap().iter().filter(|(k, t)| k == "info" && t.contains("the operator's override is gone")).count(), 1);
    assert!(o.w.e.borrow().policy.ends_with("NONE"));
}

#[test]
fn never_refuses_that_bundle_and_only_that_one() {
    let mut o = O::backing_b();
    put(&o.w, &format!(r#"{{"130": {{"never": ["{}"], "why": "the vote said no"}}}}"#, shown("x")));
    o.go(1);
    assert_eq!(o.acks(), vec![hex(&m6("b"))], "never x leaves b backed");
    assert!(o.st("override").as_str().unwrap().starts_with("never "));
    put(&o.w, &format!(r#"{{"130": {{"never": ["{}", "{}"], "why": "the vote said no"}}}}"#, shown("x"), shown("b")));
    o.go(1);
    assert!(o.acks().is_empty(), "never b: off");
    assert_eq!(o.st("why"), json::s(&format!("the operator's override says never back {}: the vote said no", &shown("b")[..16])));
    assert_eq!(alarms(&o.c, "the operator's override: never"), 2, "said again when the entry changes");
}

#[test]
fn back_acks_the_operators_bundle_instead_once_listed_and_never_proposes_it() {
    let mut o = O::backing_b();
    let proposed = o.w.e.borrow().proposed.len();
    put(&o.w, &format!(r#"{{"130": {{"back": "{}", "why": "the community vote of 5 January"}}}}"#, shown("x")));
    o.go(1);
    assert_eq!(o.acks(), vec![hex(&m6("x"))], "x instead of b");
    assert_eq!(o.st("backing"), json::s(&shown("x")));
    let why = o.st("why").as_str().unwrap().to_string();
    assert!(why.contains(&format!("backing bundle {} by the operator's override", &shown("x")[..16])) && why.contains(&format!("the check backs {}", &shown("b")[..16])), "{}", why);
    // a bundle eCash doesn't list: nothing, and nothing proposed for it
    put(&o.w, &format!(r#"{{"130": {{"back": "{}", "why": "early"}}}}"#, shown("y")));
    o.go(2);
    assert!(o.acks().is_empty());
    assert_eq!(o.w.e.borrow().proposed.len(), proposed, "an overridden bundle is never proposed");
    o.w.e.borrow_mut().props.push(hex(&m6("y")));
    o.go(1);
    assert_eq!(o.acks(), vec![hex(&m6("y"))], "acked once listed");
    gone(&o.w);
    o.go(1);
    assert_eq!(o.acks(), vec![hex(&m6("b"))]);
    assert!(o.c.heard.as_ref().unwrap().iter().any(|(k, t)| k == "info" && t.contains("took its vote off bundle") && t.contains("it no longer backs it")), "its own override vote taken off as its own, not a stranger's");
    assert_eq!(alarms(&o.c, "someone added a vote"), 0);
}

#[test]
fn a_refused_file_holds_every_chain_until_fixed() {
    let mut o = O::backing_b();
    put(&o.w, r#"{"130": {"hodl": true, "why": "typo"}}"#);
    o.go(1);
    assert!(o.acks().is_empty());
    let v = o.st("override").as_str().unwrap().to_string();
    assert!(v.starts_with("the override file can't be used (slot 130: unknown key \"hodl\"") && v.ends_with("every chain abstains until it is fixed or removed"), "{}", v);
    assert_eq!(alarms(&o.c, "the override file can't be used"), 1);
    put(&o.w, r#"{"130": {"hold": true, "why": "fixed"}}"#);
    o.go(1);
    assert!(o.acks().is_empty());
    assert_eq!(o.st("override"), json::s("hold: fixed"));
    put(&o.w, "{}");
    o.go(1);
    assert_eq!(o.acks(), vec![hex(&m6("b"))], "an empty file overrides nothing");
}

#[test]
fn an_entry_for_a_slot_it_doesnt_watch_is_said_once_and_ignored() {
    let mut o = O::backing_b();
    put(&o.w, r#"{"7": {"hold": true, "why": "not ours"}}"#);
    o.go(3);
    assert_eq!(o.acks(), vec![hex(&m6("b"))]);
    assert_eq!(alarms(&o.c, "names slot 7, which this checker doesn't watch: ignored"), 1);
    assert_eq!(o.st("override"), Value::Null);
}

#[test]
fn a_strangers_ack_is_still_removed_the_file_is_the_way() {
    let mut o = O::backing_b();
    o.w.e.borrow_mut().acks.push(hex(&m6("x")));
    o.go(1);
    assert_eq!(o.acks(), vec![hex(&m6("b"))]);
    assert_eq!(alarms(&o.c, "someone added a vote"), 1);
}

#[test]
fn the_override_covers_a_chain_as_doubt_does_for_known_mode() {
    let mut o = O::backing_b();
    let st = overrides_read(&o.w.dir);
    assert_eq!(st, Ovr::Absent);
    put(&o.w, r#"{"130": {"hold": true, "why": "w"}}"#);
    let st = overrides_read(&o.w.dir);
    o.c.in_doubt = None;
    crate::overrides::apply(&mut o.c, &st, Some(m6("b")), None, String::new());
    assert_eq!(o.c.in_doubt.as_deref(), Some("the operator's override covers this chain"));
    // a real doubt keeps its own words
    o.c.in_doubt = Some("a branch".into());
    crate::overrides::apply(&mut o.c, &st, Some(m6("b")), None, String::new());
    assert_eq!(o.c.in_doubt.as_deref(), Some("a branch"));
    gone(&o.w);
    o.c.in_doubt = None;
    crate::overrides::apply(&mut o.c, &Ovr::Absent, Some(m6("b")), None, String::new());
    assert_eq!(o.c.in_doubt, None);
}
fn overrides_read(d: &str) -> Ovr {
    read(d)
}
