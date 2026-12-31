//! JSON with no outside crates. Objects keep their order (the enforcer's event kind is the first key of an object), numbers keep their
//! own text, and dump() always prints the same bytes for the same value (", " and ": ", every character past ASCII as \uXXXX), so the
//! rules program always gets the same bytes for the same job.

use std::fmt::Write;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

const MAX_DEPTH: usize = 200;

pub fn parse(s: &str) -> Result<Value, String> {
    let mut p = P { b: s.as_bytes(), i: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err(format!("extra data at {}", p.i));
    }
    Ok(v)
}
pub fn parse_bytes(b: &[u8]) -> Result<Value, String> {
    parse(std::str::from_utf8(b).map_err(|e| format!("not UTF-8: {}", e))?)
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn err<T>(&self, w: &str) -> Result<T, String> {
        Err(format!("{} at {}", w, self.i))
    }
    fn lit(&mut self, w: &str, v: Value) -> Result<Value, String> {
        if self.b[self.i..].starts_with(w.as_bytes()) {
            self.i += w.len();
            Ok(v)
        } else {
            self.err("bad literal")
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return self.err("nested too deep");
        }
        match self.b.get(self.i) {
            None => self.err("unexpected end"),
            Some(b'n') => self.lit("null", Value::Null),
            Some(b't') => self.lit("true", Value::Bool(true)),
            Some(b'f') => self.lit("false", Value::Bool(false)),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Value::Arr(a));
                }
                loop {
                    self.ws();
                    a.push(self.value(depth + 1)?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Value::Arr(a));
                        }
                        _ => return self.err("expected , or ]"),
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut o: Vec<(String, Value)> = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Value::Obj(o));
                }
                loop {
                    self.ws();
                    if self.b.get(self.i) != Some(&b'"') {
                        return self.err("expected a key");
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return self.err("expected :");
                    }
                    self.i += 1;
                    self.ws();
                    let v = self.value(depth + 1)?;
                    // a repeated key: the last one wins, in the first one's place
                    if let Some(x) = o.iter_mut().find(|x| x.0 == k) {
                        x.1 = v;
                    } else {
                        o.push((k, v));
                    }
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Value::Obj(o));
                        }
                        _ => return self.err("expected , or }"),
                    }
                }
            }
            Some(c) if *c == b'-' || c.is_ascii_digit() => self.number(),
            _ => self.err("unexpected character"),
        }
    }
    fn number(&mut self) -> Result<Value, String> {
        let s = self.i;
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        let digits = |p: &mut Self| {
            let a = p.i;
            while p.i < p.b.len() && p.b[p.i].is_ascii_digit() {
                p.i += 1;
            }
            p.i - a
        };
        let d0 = self.i;
        let n = digits(self);
        if n == 0 || (n > 1 && self.b[d0] == b'0') {
            return self.err("bad number");
        }
        if self.b.get(self.i) == Some(&b'.') {
            self.i += 1;
            if digits(self) == 0 {
                return self.err("bad fraction");
            }
        }
        if matches!(self.b.get(self.i), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if digits(self) == 0 {
                return self.err("bad exponent");
            }
        }
        Ok(Value::Num(String::from_utf8_lossy(&self.b[s..self.i]).into_owned()))
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let h = self.b.get(self.i..self.i + 4).ok_or("short \\u escape")?;
        if !h.iter().all(|c| c.is_ascii_hexdigit()) {
            return Err("bad \\u escape".into()); // four hex digits, no sign: from_str_radix would take "+041"
        }
        let s = std::str::from_utf8(h).map_err(|_| "bad \\u escape")?;
        let v = u32::from_str_radix(s, 16).map_err(|_| "bad \\u escape")?;
        self.i += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while self.i < self.b.len() && self.b[self.i] != b'"' && self.b[self.i] != b'\\' && self.b[self.i] >= 0x20 {
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "bad UTF-8")?);
            match self.b.get(self.i) {
                None => return self.err("unterminated string"),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let c = *self.b.get(self.i).ok_or("unterminated escape")?;
                    self.i += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut u = self.hex4()?;
                            if (0xd800..0xdc00).contains(&u) && self.b.get(self.i..self.i + 2) == Some(b"\\u") {
                                let save = self.i;
                                self.i += 2;
                                let lo = self.hex4()?;
                                if (0xdc00..0xe000).contains(&lo) {
                                    u = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
                                } else {
                                    self.i = save;
                                }
                            }
                            // a lone surrogate: Rust strings can't hold one, so it becomes U+FFFD
                            out.push(char::from_u32(u).unwrap_or('\u{fffd}'));
                        }
                        _ => return self.err("bad escape"),
                    }
                }
                Some(_) => return self.err("control character in string"),
            }
        }
    }
}

// ---------------------------------------------------------------- writing: one fixed layout
pub fn dump(v: &Value) -> String {
    let mut s = String::new();
    put(&mut s, v);
    s
}
fn put(s: &mut String, v: &Value) {
    match v {
        Value::Null => s.push_str("null"),
        Value::Bool(b) => s.push_str(if *b { "true" } else { "false" }),
        Value::Num(n) => s.push_str(n),
        Value::Str(x) => put_str(s, x),
        Value::Arr(a) => {
            s.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    s.push_str(", ");
                }
                put(s, x);
            }
            s.push(']');
        }
        Value::Obj(o) => {
            s.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    s.push_str(", ");
                }
                put_str(s, k);
                s.push_str(": ");
                put(s, x);
            }
            s.push('}');
        }
    }
}
fn put_str(s: &mut String, x: &str) {
    s.push('"');
    for c in x.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            '\u{8}' => s.push_str("\\b"),
            '\u{c}' => s.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut b = [0u16; 2];
                for u in c.encode_utf16(&mut b) {
                    let _ = write!(s, "\\u{:04x}", u);
                }
            }
            c => s.push(c),
        }
    }
    s.push('"');
}

// ---------------------------------------------------------------- reading values
impl Value {
    pub fn get(&self, k: &str) -> Option<&Value> {
        match self {
            Value::Obj(o) => o.iter().find(|x| x.0 == k).map(|x| &x.1),
            _ => None,
        }
    }
    pub fn is_obj(&self) -> bool {
        matches!(self, Value::Obj(_))
    }
    pub fn keys(&self) -> Vec<&str> {
        match self {
            Value::Obj(o) => o.iter().map(|x| x.0.as_str()).collect(),
            _ => vec![],
        }
    }
    pub fn first_key(&self) -> Option<&str> {
        match self {
            Value::Obj(o) => o.first().map(|x| x.0.as_str()),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }
    /// A whole number from what JSON gave: a number, or a string holding one (the enforcer sends 64-bit numbers as strings).
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Num(n) => n.parse::<i64>().ok(),
            Value::Str(s) => s.trim().parse::<i64>().ok(),
            Value::Bool(b) => Some(*b as i64),
            _ => None,
        }
    }
    /// A whole number only (true and false count as 1 and 0).
    pub fn is_int(&self) -> bool {
        matches!(self, Value::Num(n) if n.parse::<i64>().is_ok()) || matches!(self, Value::Bool(_))
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Num(n) => n.parse::<f64>().ok(),
            Value::Bool(b) => Some(*b as i64 as f64),
            _ => None,
        }
    }
}

// building values
pub fn obj(kv: Vec<(&str, Value)>) -> Value {
    Value::Obj(kv.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
pub fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}
pub fn int(x: i64) -> Value {
    Value::Num(x.to_string())
}
/// A float as the shortest text that reads back the same, always with a dot or an exponent.
pub fn float(x: f64) -> Value {
    let mut t = format!("{:?}", x);
    if t == "inf" || t == "-inf" || t == "NaN" {
        t = if x.is_nan() { "NaN".into() } else if x > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    Value::Num(t)
}
pub fn hexv(x: &str) -> Value {
    obj(vec![("hex", s(x))])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_and_writes_like_python() {
        let t = r#"{"b": 1, "a": [true, false, null, -1.5e3, "x\"\\\n\u00e9\ud83d\ude00"], "c": {}}"#;
        let v = parse(t).unwrap();
        assert_eq!(v.first_key(), Some("b"));
        assert_eq!(dump(&v), r#"{"b": 1, "a": [true, false, null, -1.5e3, "x\"\\\n\u00e9\ud83d\ude00"], "c": {}}"#);
        assert_eq!(dump(&parse("[]").unwrap()), "[]");
        assert_eq!(dump(&parse(" [ 1 , 2 ] ").unwrap()), "[1, 2]");
        assert_eq!(parse(r#"{"a":1,"a":2}"#).unwrap(), obj(vec![("a", int(2))]));
    }
    #[test]
    fn refuses_what_isnt_json() {
        for bad in ["", "{", "[1,]", "01", "1.", "-", "\"\\x\"", "\"a", "{\"a\" 1}", "[1] x", "tru", "\"\u{1}\""] {
            assert!(parse(bad).is_err(), "{:?}", bad);
        }
        let deep = "[".repeat(1000) + &"]".repeat(1000);
        assert!(parse(&deep).is_err(), "too deep must be an error, not a crash");
    }
    #[test]
    fn numbers() {
        assert_eq!(parse("\"130\"").unwrap().as_int(), Some(130));
        assert_eq!(parse("130").unwrap().as_int(), Some(130));
        assert_eq!(parse("1.5").unwrap().as_int(), None);
        assert_eq!(parse("0.1").unwrap().as_f64(), Some(0.1));
        assert!(parse("7").unwrap().is_int() && !parse("7.0").unwrap().is_int() && !parse("\"7\"").unwrap().is_int());
        assert_eq!(dump(&float(0.125)), "0.125");
        assert_eq!(dump(&float(3.0)), "3.0");
    }
}
