// Anchor log: a separate hash chain of ledger heads, one JSON line per anchor.
use crate::crypto;
use crate::entry::{self, ZERO};
use crate::json::{self, quote, Json};
use crate::verify::{self, Finding, Report};

const KEYS: [&str; 7] = ["seq", "ts", "ledger", "head_seq", "head_hash", "prev", "hash"];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Anchor {
    pub seq: u64,
    pub ts: String,
    pub ledger: String,
    pub head_seq: u64,
    pub head_hash: String,
    pub prev: String,
    pub hash: String,
    pub mac: Option<String>,
}

impl Anchor {
    // The hashed body: every key before "prev", then a closing brace (the same rule as a ledger entry).
    pub fn body(&self) -> String {
        let (ts, ledger, hh) = (quote(&self.ts), quote(&self.ledger), quote(&self.head_hash));
        format!("{{\"seq\":{},\"ts\":{ts},\"ledger\":{ledger},\"head_seq\":{},\"head_hash\":{hh}}}", self.seq, self.head_seq)
    }

    pub fn to_line(&self) -> String {
        let body = self.body();
        let mut s = format!("{},\"prev\":{},\"hash\":{}", &body[..body.len() - 1], quote(&self.prev), quote(&self.hash));
        if let Some(m) = &self.mac {
            s.push_str(&format!(",\"mac\":{}", quote(m)));
        }
        s.push('}');
        s
    }
}

// Set prev, hash, and (with a key) mac.
pub fn seal(a: &mut Anchor, prev: &str, key: Option<&[u8]>) {
    a.prev = prev.to_string();
    a.hash = entry::hash_of(prev, &a.body());
    a.mac = key.map(|k| entry::mac_of(k, &a.hash));
}

// Parse one line strictly: exact key set and order, correct value types.
pub fn parse_line(line: &str) -> Result<Anchor, String> {
    let Json::Obj(obj) = json::parse(line)? else {
        return Err("not a JSON object".into());
    };
    let want: &[&str] = &KEYS;
    let keys: Vec<&str> = obj.iter().map(|(k, _)| k.as_str()).collect();
    let n = keys.len();
    let with_mac = n == want.len() + 1 && keys[..n - 1] == *want && keys[n - 1] == "mac";
    if keys != want && !with_mac {
        return Err("keys missing, extra, or out of order".into());
    }
    let s = |k: &str| json::get_str(&obj, k);
    let head_hash = s("head_hash")?;
    if head_hash.len() != 64 || !head_hash.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("\"head_hash\" must be 64 hex digits".into());
    }
    Ok(Anchor {
        seq: json::get_num(&obj, "seq")?,
        ts: s("ts")?,
        ledger: s("ledger")?,
        head_seq: json::get_num(&obj, "head_seq")?,
        head_hash,
        prev: s("prev")?,
        hash: s("hash")?,
        mac: if with_mac { Some(s("mac")?) } else { None },
    })
}

fn broken(f: &mut Vec<Finding>, line: usize, msg: &str) {
    f.push(Finding { rule: "LED014", error: true, seq: 0, msg: format!("anchor line {line}: {msg}") });
}

// Check the anchor log chain. Returns one LED014 finding per break and the anchors that parse.
pub fn check(text: &str, key: Option<&[u8]>) -> (Vec<Finding>, Vec<Anchor>) {
    let mut f: Vec<Finding> = Vec::new();
    let mut list: Vec<Anchor> = Vec::new();
    let mut lines: Vec<&str> = text.split('\n').collect();
    let ends_ok = text.is_empty() || text.ends_with('\n');
    if ends_ok {
        lines.pop();
    }
    // (seq, hash) of the line before; None after an unreadable line, so chain checks skip.
    let mut before: Option<(u64, String)> = Some((0, ZERO.to_string()));
    for (i, &line) in lines.iter().enumerate() {
        let n = i + 1;
        let a = match parse_line(line) {
            Ok(a) => a,
            Err(m) => {
                broken(&mut f, n, &m);
                before = None;
                continue;
            }
        };
        if let Some((seq, hash)) = &before {
            if a.seq != seq + 1 {
                broken(&mut f, n, &format!("seq {} found where seq {} was expected", a.seq, seq + 1));
            }
            if a.prev != *hash {
                broken(&mut f, n, "prev does not equal the hash of the line before");
            }
        }
        // The hash covers the raw line text up to ,"prev" plus "}".
        let body = line.find(",\"prev\":").map(|i| format!("{}}}", &line[..i])).unwrap_or_default();
        if entry::hash_of(&a.prev, &body) != a.hash {
            broken(&mut f, n, "hash does not match content");
        }
        match (key, &a.mac) {
            (Some(_), None) => broken(&mut f, n, "mac missing (key required)"),
            (Some(k), Some(m)) if !crypto::ct_eq(entry::mac_of(k, &a.hash).as_bytes(), m.as_bytes()) => {
                broken(&mut f, n, "mac does not match (key required)")
            }
            _ => {}
        }
        before = Some((a.seq, a.hash.clone()));
        list.push(a);
    }
    if !ends_ok {
        broken(&mut f, lines.len(), "file does not end with a newline");
    }
    (f, list)
}

// Add LED014 for a broken anchor log and LED011 for each anchor of this ledger name that does not match.
pub fn apply(rep: &mut Report, text: &str, key: Option<&[u8]>, ledger: &str) {
    let (found, list) = check(text, key);
    rep.findings.extend(found);
    for a in list.iter().filter(|a| a.ledger == ledger) {
        let target = rep.entries.iter().find(|e| e.seq == a.head_seq);
        let finding = verify::anchor_check(target, a.head_seq, &a.head_hash.to_ascii_lowercase());
        rep.findings.extend(finding);
    }
    rep.findings.sort_by_key(|f| f.seq);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(n: u64, key: Option<&[u8]>) -> String {
        let mut prev = ZERO.to_string();
        let mut out = String::new();
        for k in 1..=n {
            let mut a = Anchor { seq: k, ts: "2026-12-01T09:00:00Z".into(), ledger: "l.jsonl".into(), head_seq: k, head_hash: "ab".repeat(32), ..Default::default() };
            seal(&mut a, &prev, key);
            prev = a.hash.clone();
            out.push_str(&(a.to_line() + "\n"));
        }
        out
    }

    #[test]
    fn anchor_line_round_trip_and_chain() {
        let text = chain(3, Some(&b"k"[..]));
        let first = text.lines().next().unwrap();
        assert!(first.starts_with("{\"seq\":1,\"ts\":\"2026-12-01T09:00:00Z\",\"ledger\":\"l.jsonl\",\"head_seq\":1,\"head_hash\":\""), "{first}");
        assert_eq!(parse_line(first).unwrap().to_line(), first);
        let (f, list) = check(&text, Some(&b"k"[..]));
        assert!(f.is_empty());
        assert_eq!(list.len(), 3);
        let (f, _) = check(&text, Some(&b"other"[..]));
        assert_eq!(f.len(), 3);
        let cut: String = text.lines().enumerate().filter(|(i, _)| *i != 1).map(|(_, l)| l.to_string() + "\n").collect();
        let (f, _) = check(&cut, None);
        assert!(f.iter().all(|x| x.rule == "LED014") && f[0].msg.starts_with("anchor line 2: seq 3"), "{}", f[0].msg);
    }
}
