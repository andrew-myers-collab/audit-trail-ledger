// Verify a ledger text against rules LED001-LED012.
use crate::crypto;
use crate::entry::{self, Entry, MEANINGS, ZERO};
use crate::User;
use std::collections::{BTreeMap, HashMap, HashSet};

pub struct Finding {
    pub rule: &'static str,
    pub error: bool,
    pub seq: u64,
    pub msg: String,
}

pub struct Report {
    pub entries: Vec<Entry>,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn errors(&self) -> usize {
        self.findings.iter().filter(|f| f.error).count()
    }

    pub fn signatures(&self) -> usize {
        self.entries.iter().filter(|e| e.kind == "signature").count()
    }

    // "N:HEX" of the last entry, or seq 0 and 64 zeros for an empty ledger.
    pub fn head(&self) -> String {
        match self.entries.last() {
            Some(e) => format!("{}:{}", e.seq, e.hash),
            None => format!("0:{ZERO}"),
        }
    }
}

fn err(f: &mut Vec<Finding>, rule: &'static str, seq: u64, msg: String) {
    f.push(Finding { rule, error: true, seq, msg });
}

fn warn(f: &mut Vec<Finding>, rule: &'static str, seq: u64, msg: String) {
    f.push(Finding { rule, error: false, seq, msg });
}

// LED011 for one anchor N:HEX; `found` is the first entry with seq N, if any.
pub fn anchor_check(found: Option<&Entry>, n: u64, h: &str) -> Option<Finding> {
    let msg = match found {
        None => format!("anchor seq {n} is missing"),
        Some(t) if t.hash != h => format!("hash of seq {n} differs from the anchor"),
        _ => return None,
    };
    Some(Finding { rule: "LED011", error: true, seq: n, msg })
}

pub fn verify(text: &str, key: Option<&[u8]>, users: Option<&[User]>, anchor: Option<(u64, &str)>) -> Report {
    let mut f: Vec<Finding> = Vec::new();
    let mut lines: Vec<&str> = text.split('\n').collect();
    let ends_ok = text.is_empty() || text.ends_with('\n');
    if ends_ok {
        lines.pop();
    }

    // LED001: parse every line; keep the raw text, which the hash covers.
    let mut parsed: Vec<(usize, &str, Entry)> = Vec::new();
    for (i, &line) in lines.iter().enumerate() {
        match entry::parse_line(line) {
            Ok(e) => parsed.push((i + 1, line, e)),
            Err(m) => err(&mut f, "LED001", (i + 1) as u64, format!("line {}: {m}", i + 1)),
        }
    }
    if !ends_ok {
        err(&mut f, "LED001", lines.len() as u64, "file does not end with a newline".into());
    }

    let mut by_seq: HashMap<u64, &Entry> = HashMap::new();
    for (_, _, e) in &parsed {
        by_seq.entry(e.seq).or_insert(e);
    }
    let mut live: HashMap<&str, bool> = HashMap::new();
    let mut last_change: BTreeMap<&str, u64> = BTreeMap::new();
    let mut signed: HashSet<u64> = HashSet::new();
    let mut mac_warned = false;

    for (idx, (line_no, line, e)) in parsed.iter().enumerate() {
        let (line_no, line) = (*line_no, *line);
        // Chain checks need the line just before; skip them after an unreadable line.
        let before = if idx > 0 && parsed[idx - 1].0 + 1 == line_no { Some(&parsed[idx - 1].2) } else { None };
        if line_no == 1 || before.is_some() {
            let (want_seq, want_prev) = before.map_or((1, ZERO), |p| (p.seq + 1, p.hash.as_str()));
            if e.seq != want_seq {
                err(&mut f, "LED002", e.seq, format!("seq {} found where seq {want_seq} was expected", e.seq));
            }
            if e.prev != want_prev {
                err(&mut f, "LED003", e.seq, "prev does not equal the hash of the line before".into());
            }
            let before_ts = before.map(|p| p.ts.as_str()).unwrap_or("");
            if e.ts.as_str() < before_ts {
                err(&mut f, "LED005", e.seq, format!("ts {} is earlier than the previous ts {before_ts}", e.ts));
            }
        }

        // LED004: hash = SHA-256(prev + "\n" + body), body = text before ,"prev" plus "}".
        let body = line.find(",\"prev\":").map(|i| format!("{}}}", &line[..i])).unwrap_or_default();
        if entry::hash_of(&e.prev, &body) != e.hash {
            err(&mut f, "LED004", e.seq, "hash does not match content".into());
        }

        match (key, &e.mac) {
            (Some(_), None) => err(&mut f, "LED006", e.seq, "mac missing (key required)".into()),
            (Some(k), Some(m)) if !crypto::ct_eq(entry::mac_of(k, &e.hash).as_bytes(), m.as_bytes()) => {
                err(&mut f, "LED006", e.seq, "mac does not match (key required)".into())
            }
            (None, Some(_)) if !mac_warned => {
                mac_warned = true;
                warn(&mut f, "LED006", e.seq, "mac present but LEDGER_KEY is not set; seal not checked".into());
            }
            _ => {}
        }

        if e.kind == "signature" {
            let link = match by_seq.get(&e.signs_seq) {
                None => Some(format!("signs_seq {} points to no entry", e.signs_seq)),
                Some(t) if t.kind == "signature" => Some(format!("signs_seq {} points to a signature", e.signs_seq)),
                Some(t) if t.hash != e.signs_hash => Some(format!("signs_hash differs from the hash of seq {}", e.signs_seq)),
                Some(_) if e.signs_seq >= e.seq => Some(format!("signs_seq {} is not before the signature", e.signs_seq)),
                _ => None,
            };
            // Only a correctly linked signature counts for LED012.
            match link {
                Some(m) => err(&mut f, "LED007", e.seq, m),
                None => {
                    signed.insert(e.signs_seq);
                }
            }
            let bad_meaning = !MEANINGS.contains(&e.meaning.as_str());
            let checks = [(e.name.trim().is_empty(), "an empty name"), (e.ts.trim().is_empty(), "an empty ts"), (bad_meaning, "a meaning other than review|approval|responsibility|authorship")];
            for (_, what) in checks.iter().filter(|(bad, _)| *bad) {
                err(&mut f, "LED008", e.seq, format!("signature has {what}"));
            }
            if let Some(us) = users {
                match us.iter().find(|u| u.id == e.signer) {
                    None => err(&mut f, "LED009", e.seq, format!("signer {} is not in the users file", e.signer)),
                    Some(u) if u.name != e.name => {
                        let m = format!("name {:?} differs from the users file name {:?} for {}", e.name, u.name, e.signer);
                        err(&mut f, "LED009", e.seq, m)
                    }
                    _ => {}
                }
            }
        } else {
            let rec = e.record.as_str();
            let exists = live.get(rec) == Some(&true);
            if e.action == "create" {
                if live.contains_key(rec) {
                    err(&mut f, "LED010", e.seq, format!("create of existing record {rec}"));
                }
                live.insert(rec, true);
            } else {
                if e.reason.trim().is_empty() {
                    err(&mut f, "LED010", e.seq, format!("{} of {rec} without a reason", e.action));
                }
                if !exists {
                    err(&mut f, "LED010", e.seq, format!("{} of {rec}, which was never created or is deleted", e.action));
                }
                if e.action == "delete" {
                    live.insert(rec, false);
                }
            }
            last_change.insert(rec, e.seq);
        }
    }

    if let Some((n, h)) = anchor {
        f.extend(anchor_check(by_seq.get(&n).copied(), n, h));
    }
    for (rec, seq) in &last_change {
        if !signed.contains(seq) {
            warn(&mut f, "LED012", *seq, format!("last change of {rec} has no signature after it"));
        }
    }

    f.sort_by_key(|x| x.seq);
    Report { entries: parsed.iter().map(|(_, _, e)| e.clone()).collect(), findings: f }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{change, seal, signature};

    const T1: &str = "2026-12-01T08:00:00Z";
    const T2: &str = "2026-12-01T08:05:00Z";
    const T3: &str = "2026-12-01T08:10:00Z";
    const K: &[u8] = b"k";

    fn sig(ts: &str, signs: u64, meaning: &str) -> Entry {
        Entry { name: "Bea Example".into(), ..signature(ts, signs, "u.b", meaning) }
    }

    fn create(ts: &str, rec: &str) -> Entry {
        change(ts, rec, "create", "u.a", "", vec![("qty".into(), "5".into())])
    }

    // Seal a list into ledger text; fill signs_hash when it is empty.
    fn build(list: Vec<Entry>, key: Option<&[u8]>) -> String {
        let mut done: Vec<Entry> = Vec::new();
        for mut e in list {
            e.seq = done.len() as u64 + 1;
            if e.kind == "signature" && e.signs_hash.is_empty() {
                e.signs_hash = done.iter().find(|t| t.seq == e.signs_seq).map(|t| t.hash.clone()).unwrap_or_default();
            }
            let prev = done.last().map(|t| t.hash.clone()).unwrap_or_else(|| ZERO.to_string());
            seal(&mut e, &prev, key);
            done.push(e);
        }
        done.iter().map(|e| e.to_line() + "\n").collect()
    }

    fn base() -> Vec<Entry> {
        vec![create(T1, "R1"), sig(T2, 1, "approval")]
    }

    fn users() -> Vec<User> {
        vec![User { id: "u.b".into(), name: "Bea Example".into(), salt: String::new(), pw: String::new() }]
    }

    fn rules(text: &str, key: Option<&[u8]>) -> Vec<&'static str> {
        let u = users();
        let mut r: Vec<&str> = verify(text, key, Some(u.as_slice()), None).findings.iter().map(|f| f.rule).collect();
        r.dedup();
        r
    }

    #[test]
    fn clean_file_has_no_findings() {
        let text = build(base(), Some(K));
        let u = users();
        let rep = verify(&text, Some(K), Some(u.as_slice()), None);
        assert!(rep.findings.is_empty());
        assert_eq!((rep.entries.len(), rep.signatures()), (2, 1));
        assert!(verify("", None, None, None).findings.is_empty());
    }

    #[test]
    fn led001_bad_json_keys_or_missing_newline() {
        let text = build(base(), None);
        assert_eq!(rules(&format!("{text}not json\n"), None), ["LED001"]);
        assert_eq!(rules(text.trim_end(), None), ["LED001"]);
        let swapped = text.replacen("{\"seq\":1,\"ts\":\"2026-12-01T08:00:00Z\"", "{\"ts\":\"2026-12-01T08:00:00Z\",\"seq\":1", 1);
        assert!(rules(&swapped, None).contains(&"LED001"));
        let extra = text.replacen("\"reason\":\"\",", "\"reason\":\"\",\"x\":\"1\",", 1);
        assert!(rules(&extra, None).contains(&"LED001"));
    }

    #[test]
    fn led002_deleted_line() {
        let text = build(vec![create(T1, "R1"), create(T2, "R2"), sig(T3, 1, "review")], None);
        let lines: Vec<&str> = text.lines().collect();
        let cut = format!("{}\n{}\n", lines[0], lines[2]);
        assert!(rules(&cut, None).contains(&"LED002"));
    }

    #[test]
    fn led003_prev_does_not_link() {
        // Point line 2 at a wrong prev and rehash it, so only the link is broken.
        let text = build(base(), None);
        let lines: Vec<&str> = text.lines().collect();
        let mut e2 = crate::entry::parse_line(lines[1]).unwrap();
        seal(&mut e2, &"ab".repeat(32), None);
        assert_eq!(rules(&format!("{}\n{}\n", lines[0], e2.to_line()), None), ["LED003"]);
    }

    #[test]
    fn led004_edited_content() {
        let text = build(base(), None).replacen("\"qty\":\"5\"", "\"qty\":\"9\"", 1);
        assert_eq!(rules(&text, None), ["LED004"]);
    }

    #[test]
    fn led005_backdated() {
        let text = build(vec![create(T2, "R1"), sig(T1, 1, "approval")], None);
        assert_eq!(rules(&text, None), ["LED005"]);
    }

    #[test]
    fn led006_mac_missing_wrong_or_unchecked() {
        let sealed = build(base(), Some(K));
        assert_eq!(rules(&sealed, Some(&b"other"[..])), ["LED006"]);
        assert_eq!(rules(&build(base(), None), Some(K)), ["LED006"]);
        let rep = verify(&sealed, None, None, None);
        assert_eq!(rep.findings.len(), 1);
        assert!(rep.findings[0].rule == "LED006" && !rep.findings[0].error);
    }

    #[test]
    fn led007_bad_signature_link() {
        let wrong = Entry { signs_hash: "cd".repeat(32), ..sig(T2, 1, "approval") };
        assert!(rules(&build(vec![create(T1, "R1"), wrong], None), None).contains(&"LED007"));
        let on_sig = build(vec![create(T1, "R1"), sig(T2, 1, "approval"), sig(T3, 2, "review")], None);
        assert_eq!(rules(&on_sig, None), ["LED007"]);
        let missing = build(vec![create(T1, "R1"), sig(T2, 1, "approval"), sig(T3, 9, "review")], None);
        assert_eq!(rules(&missing, None), ["LED007"]);
    }

    #[test]
    fn led008_signature_fields() {
        let bad = Entry { name: String::new(), ..sig(T2, 1, "maybe") };
        let rep = verify(&build(vec![create(T1, "R1"), bad], None), None, None, None);
        let n = rep.findings.iter().filter(|f| f.rule == "LED008").count();
        assert_eq!(n, 2);
    }

    #[test]
    fn led009_signer_must_match_users_file() {
        let other = Entry { name: "Someone Else".into(), ..sig(T2, 1, "approval") };
        assert_eq!(rules(&build(vec![create(T1, "R1"), other], None), None), ["LED009"]);
        let unknown = Entry { signer: "u.zz".into(), ..sig(T2, 1, "approval") };
        assert_eq!(rules(&build(vec![create(T1, "R1"), unknown], None), None), ["LED009"]);
    }

    #[test]
    fn led010_record_lifecycle_and_reason() {
        let no_reason = change(T2, "R1", "modify", "u.a", "", vec![]);
        let text = build(vec![create(T1, "R1"), no_reason, sig(T3, 2, "approval")], None);
        assert_eq!(rules(&text, None), ["LED010"]);
        let twice = build(vec![create(T1, "R1"), create(T2, "R1"), sig(T3, 2, "approval")], None);
        assert_eq!(rules(&twice, None), ["LED010"]);
        let ghost = change(T1, "R9", "delete", "u.a", "gone", vec![]);
        assert_eq!(rules(&build(vec![ghost, sig(T2, 1, "approval")], None), None), ["LED010"]);
    }

    #[test]
    fn led011_anchor_mismatch() {
        let text = build(base(), None);
        let wrong = "ef".repeat(32);
        for anchor in [(2, wrong.as_str()), (5, ZERO)] {
            let rep = verify(&text, None, None, Some(anchor));
            assert_eq!(rep.findings.iter().map(|f| f.rule).collect::<Vec<_>>(), ["LED011"]);
        }
    }

    #[test]
    fn led012_unsigned_last_change() {
        let rep = verify(&build(vec![create(T1, "R1")], None), None, None, None);
        assert_eq!(rep.findings.len(), 1);
        assert!(rep.findings[0].rule == "LED012" && !rep.findings[0].error);
    }

    #[test]
    fn anchor_ok() {
        let text = build(base(), None);
        let head = verify(&text, None, None, None).head();
        let (n, h) = head.split_once(':').unwrap();
        let rep = verify(&text, None, None, Some((n.parse().unwrap(), h)));
        assert!(rep.findings.is_empty());
        assert_eq!(n, "2");
    }
}
