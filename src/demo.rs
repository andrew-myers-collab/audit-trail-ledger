// Scripted demo: build a good ledger, write tampered copies, and verify each one.
use crate::entry::{self, Entry, ZERO};
use crate::verify::Finding;
use crate::{anchor, anchor_write, append_checked, future, load_users, lock, show, sign, user_add, user_add_with, verify};
use std::fs;
use std::path::Path;

const KEY: &[u8] = b"demo-key-not-secret";

fn chg(ts: &str, record: &str, action: &str, reason: &str, fields: &[(&str, &str)]) -> Entry {
    let fields = fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    entry::change(ts, record, action, "u.demo1", reason, fields)
}

// Recompute prev, hash, and (with a key) mac for every entry. Without a key the old mac stays,
// as an attacker without the key would leave it. With relink, signatures follow their target's new hash.
fn reseal(entries: &mut [Entry], key: Option<&[u8]>, relink: bool) {
    let mut prev = ZERO.to_string();
    for i in 0..entries.len() {
        let (done, rest) = entries.split_at_mut(i);
        let e = &mut rest[0];
        if relink && e.kind == "signature" {
            if let Some(t) = done.iter().find(|t| t.seq == e.signs_seq) {
                e.signs_hash = t.hash.clone();
            }
        }
        let old_mac = e.mac.take();
        entry::seal(e, &prev, key);
        if key.is_none() {
            e.mac = old_mac;
        }
        prev = e.hash.clone();
    }
}

fn lines_of(entries: &[Entry]) -> String {
    entries.iter().map(|e| e.to_line() + "\n").collect()
}

pub fn run(dir: &str) -> Result<u8, String> {
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {dir}: {e}"))?;
    let path = |name: &str| Path::new(dir).join(name).to_string_lossy().into_owned();
    let (users_path, good) = (path("users.json"), path("good.jsonl"));
    // Start fresh; a missing file is fine.
    let _ = (fs::remove_file(&users_path), fs::remove_file(&good));

    // Build the good ledger with fixed times through the same checks as `add` and `sign`.
    user_add(&users_path, "u.demo1", "Sam Sample", "demo-only-1")?;
    user_add(&users_path, "u.demo2", "Pat Example", "demo-only-2")?;
    let users = load_users(&users_path)?;
    let key = Some(KEY);
    fs::write(&good, "").map_err(|e| format!("cannot write {good}: {e}"))?;
    let (b1, b2) = ("DEMO-BATCH-1001", "DEMO-BATCH-1002");
    append_checked(&good, key, None, chg("2026-12-01T08:00:00Z", b1, "create", "", &[("qty", "500"), ("status", "open")]))?;
    sign(&good, &users, "demo-only-2", entry::signature("2026-12-01T08:05:00Z", 1, "u.demo2", "approval"), key)?;
    append_checked(&good, key, None, chg("2026-12-01T08:30:00Z", b2, "create", "", &[("qty", "200"), ("status", "open")]))?;
    append_checked(&good, key, None, chg("2026-12-01T09:00:00Z", b1, "modify", "count corrected after scrap", &[("qty", "480")]))?;
    append_checked(&good, key, None, chg("2026-12-01T09:15:00Z", b2, "delete", "duplicate batch entry", &[]))?;
    append_checked(&good, key, None, chg("2026-12-01T09:20:00Z", b1, "modify", "inspection passed", &[("status", "released")]))?;
    sign(&good, &users, "demo-only-2", entry::signature("2026-12-01T10:00:00Z", 6, "u.demo2", "approval"), key)?;
    sign(&good, &users, "demo-only-1", entry::signature("2026-12-01T10:05:00Z", 5, "u.demo1", "authorship"), key)?;

    // Tampered copies.
    let text = fs::read_to_string(&good).map_err(|e| format!("cannot read {good}: {e}"))?;
    let lines: Vec<&str> = text.lines().collect();
    let entries: Vec<Entry> = lines.iter().map(|l| entry::parse_line(l)).collect::<Result<_, _>>()?;
    let edited = text.replacen("\"qty\":\"200\"", "\"qty\":\"900\"", 1);
    let deleted: String = lines.iter().enumerate().filter(|(i, _)| *i != 3).map(|(_, l)| l.to_string() + "\n").collect();
    let mut rechained = entries.clone();
    rechained[0].fields = vec![("qty".into(), "5000".into()), ("status".into(), "open".into())];
    reseal(&mut rechained, None, true);
    let mut moved = entries.clone();
    moved[1].signs_seq = 3;
    reseal(&mut moved, None, true);
    let mut backdated = entries.clone();
    backdated[4].ts = "2026-12-01T08:45:00Z".into();
    reseal(&mut backdated, key, true);
    let mut no_reason = entries.clone();
    no_reason[3].reason = String::new();
    reseal(&mut no_reason, key, true);
    let truncated = text[..text.len() - 20].to_string();

    let cases = [
        ("good.jsonl", text, ""),
        ("edited.jsonl", edited, "LED004"),
        ("deleted_line.jsonl", deleted, "LED002 LED003"),
        ("rechained.jsonl", lines_of(&rechained), "LED006"),
        ("moved_signature.jsonl", lines_of(&moved), "LED006 LED007"),
        ("backdated.jsonl", lines_of(&backdated), "LED005"),
        ("no_reason.jsonl", lines_of(&no_reason), "LED010"),
        ("truncated.jsonl", truncated, "LED001"),
    ];
    let mut out = String::new();
    let mut all_ok = true;
    for (name, body, expected) in cases {
        let p = path(name);
        fs::write(&p, &body).map_err(|e| format!("cannot write {p}: {e}"))?;
        let rep = verify::verify(&body, key, Some(users.as_slice()), None);
        let mut ids: Vec<&str> = rep.findings.iter().filter(|f| f.error).map(|f| f.rule).collect();
        ids.sort();
        ids.dedup();
        let got = ids.join(" ");
        // Expected rule IDs compare on errors; the good file must have no findings at all.
        let ok = got == expected && (!expected.is_empty() || rep.findings.is_empty());
        all_ok &= ok;
        if rep.findings.is_empty() {
            let head = rep.entries.last().map(|e| format!("{}:{}...", e.seq, e.hash.get(..4).unwrap_or(""))).unwrap_or_default();
            let (n, sigs) = (rep.entries.len(), rep.signatures());
            out.push_str(&format!("{name:<22}{:<10}{n} entries, {sigs} signatures, head {head}\n", "OK"));
        }
        // One line per rule ID: the first finding of that rule, errors before warnings.
        let mut seen: Vec<&str> = Vec::new();
        let errors_first = rep.findings.iter().filter(|f| f.error).chain(rep.findings.iter().filter(|f| !f.error));
        for f in errors_first {
            if seen.contains(&f.rule) {
                continue;
            }
            let label = if seen.is_empty() { format!("{name:<22}{:<10}", "TAMPERED") } else { " ".repeat(32) };
            seen.push(f.rule);
            let note = if f.error { "" } else { " (warning)" };
            out.push_str(&format!("{label}{} seq {}: {}{note}\n", f.rule, f.seq, f.msg));
        }
        if !ok {
            out.push_str(&format!("{:32}UNEXPECTED: expected [{expected}], got [{got}]\n", ""));
        }
    }
    out.push('\n');
    out.push_str(&show(&entries, "DEMO-BATCH-1001"));
    let verdict = if all_ok { "every file gave exactly its expected rule IDs" } else { "MISMATCH, see the UNEXPECTED lines" };
    out.push_str(&format!("\ndemo: {verdict}\n"));
    print!("{out}");
    Ok(if all_ok { 0 } else { 1 })
}

fn read_text(p: &str) -> Result<String, String> {
    fs::read_to_string(p).map_err(|e| format!("cannot read {p}: {e}"))
}

fn copy(from: &str, to: &str) -> Result<(), String> {
    fs::copy(from, to).map(|_| ()).map_err(|e| format!("cannot copy {from}: {e}"))
}

// The base demo, then one line for each Round 1 feature: anchor log, future ts, PBKDF2, write lock.
pub fn run_extended(dir: &str) -> Result<u8, String> {
    let base = run(dir)?;
    let path = |name: &str| Path::new(dir).join(name).to_string_lossy().into_owned();
    let (good, anchors, ext, users_ext) = (path("good.jsonl"), path("anchors.jsonl"), path("extended.jsonl"), path("users-ext.json"));
    let ext_lock = lock::lock_path(&ext);
    let _ = (fs::remove_file(&anchors), fs::remove_file(&ext_lock));
    let key = Some(KEY);
    let mut out = String::from("\nextended demo:\n");
    let mut all_ok = true;
    let mut line = |name: &str, status: &str, msg: String, ok: bool| {
        out.push_str(&format!("{name:<22}{status:<10}{msg}\n"));
        if !ok {
            out.push_str(&format!("{:32}UNEXPECTED\n", ""));
        }
        all_ok &= ok;
    };

    // Anchor log: store the head of good.jsonl, then check the fully rewritten copy without the key.
    let x = anchor_write(&good, &anchors, "2026-12-01T10:10:00Z", key)?;
    let head = format!("{}:{}...", x.head_seq, x.head_hash.get(..4).unwrap_or(""));
    line("anchors.jsonl", "ANCHORED", format!("{} head {head} as anchor seq {}", x.ledger, x.seq), x.seq == 1);
    let mut rep = verify::verify(&read_text(&path("rechained.jsonl"))?, None, None, None);
    anchor::apply(&mut rep, &read_text(&anchors)?, None, "good.jsonl");
    let errs: Vec<&Finding> = rep.findings.iter().filter(|f| f.error).collect();
    let ok = errs.len() == 1 && errs[0].rule == "LED011";
    let msg = errs.first().map(|f| format!("{} seq {}: {} (no key, anchor log only)", f.rule, f.seq, f.msg)).unwrap_or_default();
    line("rechained.jsonl", "TAMPERED", msg, ok);

    // Future timestamps: with "now" at 09:30, the entries at 10:00 and 10:05 are later than now plus 300 s.
    let users = load_users(&path("users.json"))?;
    let mut rep = verify::verify(&read_text(&good)?, key, Some(users.as_slice()), None);
    future::check(&mut rep, future::epoch_of("2026-12-01T09:30:00Z").unwrap_or(0), 300);
    let ok = rep.findings.len() == 2 && rep.findings.iter().all(|f| f.rule == "LED015");
    let msg = rep.findings.first().map(|f| format!("{} seq {}: {} (warning)", f.rule, f.seq, f.msg)).unwrap_or_default();
    line("good.jsonl", "WARNING", msg, ok);

    // PBKDF2: add a third user to a copy of the users file and sign a copy of the ledger.
    copy(&path("users.json"), &users_ext)?;
    copy(&good, &ext)?;
    user_add_with(&users_ext, "u.demo3", "Lee Demo", "demo-only-3", Some(1000))?;
    let users = load_users(&users_ext)?;
    let sig = |pw: &str| sign(&ext, &users, pw, entry::signature("2026-12-01T10:15:00Z", 3, "u.demo3", "review"), key);
    let refused = sig("not-the-password").is_err_and(|m| m.contains("wrong password"));
    let e = sig("demo-only-3")?;
    let msg = format!("u.demo3 signed seq 3 as seq {} with a PBKDF2-SHA256 hash (1000 iterations); a wrong password is refused", e.seq);
    line("users-ext.json", "SIGNED", msg, refused && e.seq == 9);

    // Write lock: a lock file from another writer makes the write stop with LED013.
    fs::write(&ext_lock, "demo writer at 2026-12-01T10:20:00Z\n").map_err(|e| format!("cannot write {ext_lock}: {e}"))?;
    let held = lock::take(&ext, 0).err().unwrap_or_default();
    let _ = fs::remove_file(&ext_lock);
    let ok = held.contains("LED013");
    line("extended.jsonl", "LOCKED", held.trim_start_matches("refused: ").to_string(), ok);

    let verdict = if all_ok { "every check gave its expected result" } else { "MISMATCH, see the UNEXPECTED lines" };
    out.push_str(&format!("\nextended: {verdict}\n"));
    print!("{out}");
    Ok(if all_ok && base == 0 { 0 } else { 1 })
}
