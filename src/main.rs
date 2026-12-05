// ledger: append-only, hash-chained audit trail with signature entries.
mod anchor;
mod crypto;
mod demo;
mod entry;
mod future;
mod json;
mod lock;
mod verify;

use anchor::Anchor;
use entry::{Entry, ZERO};
use json::{quote, Json};
use std::collections::HashSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use verify::Report;

const USAGE: &str = "usage:
  ledger init FILE
  ledger user add USERS --id ID --name \"Printed Name\" --password-stdin [--kdf legacy|pbkdf2] [--iter N]
  ledger add FILE --actor ID --action create|modify|delete --record RID [--field k=v]... [--reason TEXT] [--at TS] [--wait-ms N]
  ledger sign FILE --users USERS --user ID --seq N --meaning review|approval|responsibility|authorship --password-stdin [--at TS] [--wait-ms N]
  ledger verify FILE [--users USERS] [--anchor N:HEX] [--anchors ANCHORS.jsonl] [--now TS|system [--skew-s S]] [--format text|json]
  ledger anchor FILE --to ANCHORS.jsonl [--at TS] [--wait-ms N]
  ledger unlock FILE --force
  ledger head FILE
  ledger show FILE --record RID
  ledger export FILE --format csv
  ledger demo DIR [--extended]";

// Options that take no value.
const FLAGS: [&str; 2] = ["force", "extended"];
const PBKDF2: &str = "pbkdf2-sha256";
const PBKDF2_ITER: u32 = 600_000;

pub struct User {
    pub id: String,
    pub name: String,
    pub salt: String,
    pub pw: String,
}

struct Args {
    pos: Vec<String>,
    opts: Vec<(String, String)>,
    password_stdin: bool,
}

impl Args {
    fn parse(raw: &[String]) -> Result<Args, String> {
        let mut a = Args { pos: Vec::new(), opts: Vec::new(), password_stdin: false };
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == "--password-stdin" {
                a.password_stdin = true;
            } else if let Some(name) = raw[i].strip_prefix("--").filter(|n| FLAGS.contains(n)) {
                a.opts.push((name.to_string(), String::new()));
            } else if let Some(name) = raw[i].strip_prefix("--") {
                let v = raw.get(i + 1).ok_or_else(|| format!("--{name} needs a value"))?;
                a.opts.push((name.to_string(), v.clone()));
                i += 1;
            } else {
                a.pos.push(raw[i].clone());
            }
            i += 1;
        }
        Ok(a)
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.opts.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    fn req(&self, name: &str) -> Result<&str, String> {
        self.get(name).ok_or_else(|| format!("missing --{name}\n{USAGE}"))
    }

    // Check the positional count and that every option belongs to the command.
    fn allow(&self, npos: usize, names: &[&str]) -> Result<(), String> {
        if let Some((k, _)) = self.opts.iter().find(|(k, _)| !names.contains(&k.as_str())) {
            return Err(format!("unknown option --{k}\n{USAGE}"));
        }
        if self.pos.len() != npos {
            return Err(USAGE.to_string());
        }
        Ok(())
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = env::args().skip(1).collect();
    match run(&raw) {
        Ok(code) => ExitCode::from(code),
        Err(m) => {
            eprintln!("ledger: {m}");
            ExitCode::from(2)
        }
    }
}

fn run(raw: &[String]) -> Result<u8, String> {
    let a = Args::parse(raw)?;
    let key_text = env::var("LEDGER_KEY").ok().filter(|k| !k.is_empty());
    let key = key_text.as_deref().map(str::as_bytes);
    match a.pos.first().map(String::as_str).unwrap_or("") {
        "init" => {
            a.allow(2, &[])?;
            File::create_new(&a.pos[1]).map_err(|e| format!("cannot create {}: {e}", a.pos[1]))?;
            println!("created {}", a.pos[1]);
            Ok(0)
        }
        "user" if a.pos.get(1).is_some_and(|s| s == "add") => {
            a.allow(3, &["id", "name", "kdf", "iter"])?;
            let iter = kdf_arg(&a)?;
            let pw = read_password(&a)?;
            user_add_with(&a.pos[2], a.req("id")?, a.req("name")?, &pw, iter)?;
            println!("added user {}", a.req("id")?);
            Ok(0)
        }
        "add" => {
            a.allow(2, &["actor", "action", "record", "field", "reason", "at", "wait-ms"])?;
            let action = a.req("action")?;
            if !entry::ACTIONS.contains(&action) {
                return Err(format!("--action must be create, modify, or delete\n{USAGE}"));
            }
            let mut fields = Vec::new();
            for (k, v) in a.opts.iter().filter(|(k, _)| k == "field") {
                let (fk, fv) = v.split_once('=').filter(|(fk, _)| !fk.is_empty()).ok_or_else(|| format!("--{k} must be k=v, got {v}"))?;
                fields.push((fk.to_string(), fv.to_string()));
            }
            let e = entry::change(&ts_arg(&a)?, a.req("record")?, action, a.req("actor")?, a.get("reason").unwrap_or(""), fields);
            if e.fields.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err("a --field key is given twice".into());
            }
            let _lock = lock::take(&a.pos[1], wait_ms(&a)?)?;
            let e = append_checked(&a.pos[1], key, None, e)?;
            println!("appended seq {} hash {}", e.seq, e.hash);
            Ok(0)
        }
        "sign" => {
            a.allow(2, &["users", "user", "seq", "meaning", "at", "wait-ms"])?;
            let seq: u64 = a.req("seq")?.parse().map_err(|_| "--seq must be a whole number".to_string())?;
            let wait = wait_ms(&a)?;
            let users = load_users(a.req("users")?)?;
            let pw = read_password(&a)?;
            let e = entry::signature(&ts_arg(&a)?, seq, a.req("user")?, a.req("meaning")?);
            let _lock = lock::take(&a.pos[1], wait)?;
            let e = sign(&a.pos[1], &users, &pw, e, key)?;
            println!("appended seq {} hash {}", e.seq, e.hash);
            Ok(0)
        }
        "verify" => {
            a.allow(2, &["users", "anchor", "anchors", "now", "skew-s", "format"])?;
            let users = a.get("users").map(load_users).transpose()?;
            let single = a.get("anchor").map(parse_anchor).transpose()?;
            let format = a.get("format").unwrap_or("text");
            if format != "text" && format != "json" {
                return Err("--format must be text or json".into());
            }
            let now = a.get("now").map(parse_now).transpose()?;
            let skew: u64 = match (a.get("skew-s"), now) {
                (None, _) => 300,
                (Some(_), None) => return Err("--skew-s needs --now".into()),
                (Some(s), Some(_)) => s.parse().map_err(|_| "--skew-s must be a whole number of seconds".to_string())?,
            };
            let text = read_ledger(&a.pos[1])?;
            let anchors = a.get("anchors").map(read_ledger).transpose()?;
            let mut rep = verify::verify(&text, key, users.as_deref(), single.as_ref().map(|(n, h)| (*n, h.as_str())));
            if let Some(at) = &anchors {
                anchor::apply(&mut rep, at, key, &ledger_name(&a.pos[1]));
            }
            if let Some(n) = now {
                future::check(&mut rep, n, skew);
            }
            if format == "json" {
                println!("{}", report_json(&a.pos[1], &rep));
            } else {
                print!("{}", report_text(&rep));
            }
            Ok(if rep.errors() > 0 { 1 } else { 0 })
        }
        "anchor" => {
            a.allow(2, &["to", "at", "wait-ms"])?;
            let (to, ts, wait) = (a.req("to")?, ts_arg(&a)?, wait_ms(&a)?);
            // Lock the ledger first, then the anchor log; no other command takes two locks.
            let _lock_ledger = lock::take(&a.pos[1], wait)?;
            let _lock_anchors = lock::take(to, wait)?;
            let x = anchor_write(&a.pos[1], to, &ts, key)?;
            println!("anchored {} head {}:{} as anchor seq {} in {to}", x.ledger, x.head_seq, x.head_hash, x.seq);
            Ok(0)
        }
        "unlock" => {
            a.allow(2, &["force"])?;
            if a.get("force").is_none() {
                return Err("unlock removes a lock that another writer may hold; give --force".into());
            }
            let held = lock::force_unlock(&a.pos[1])?;
            println!("removed {} (it held: {held})", lock::lock_path(&a.pos[1]));
            Ok(0)
        }
        "head" => {
            a.allow(2, &[])?;
            let rep = verify::verify(&read_ledger(&a.pos[1])?, None, None, None);
            if rep.findings.iter().any(|f| f.rule == "LED001") {
                return Err("cannot read every line; run verify".into());
            }
            println!("{}", rep.head());
            Ok(0)
        }
        "show" => {
            a.allow(2, &["record"])?;
            let rep = verify::verify(&read_ledger(&a.pos[1])?, None, None, None);
            print!("{}", show(&rep.entries, a.req("record")?));
            Ok(0)
        }
        "export" => {
            a.allow(2, &["format"])?;
            if a.get("format").unwrap_or("csv") != "csv" {
                return Err("--format must be csv".into());
            }
            let rep = verify::verify(&read_ledger(&a.pos[1])?, None, None, None);
            print!("{}", export_csv(&rep.entries));
            Ok(0)
        }
        "demo" => {
            a.allow(2, &["extended"])?;
            if a.get("extended").is_some() {
                demo::run_extended(&a.pos[1])
            } else {
                demo::run(&a.pos[1])
            }
        }
        _ => Err(USAGE.to_string()),
    }
}

fn ts_arg(a: &Args) -> Result<String, String> {
    let now = || Ok(entry::format_utc(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)));
    a.get("at").map_or_else(now, entry::parse_at)
}

fn wait_ms(a: &Args) -> Result<u64, String> {
    match a.get("wait-ms") {
        None => Ok(0),
        Some(s) => s.parse().map_err(|_| "--wait-ms must be a whole number of milliseconds".to_string()),
    }
}

// None for the legacy hash; Some(iterations) for PBKDF2.
fn kdf_arg(a: &Args) -> Result<Option<u32>, String> {
    let iter = a.get("iter").map(|s| s.parse::<u32>().ok().filter(|n| *n > 0).ok_or("--iter must be 1 to 4294967295"));
    match (a.get("kdf").unwrap_or("legacy"), iter) {
        ("legacy", None) => Ok(None),
        ("legacy", Some(_)) => Err("--iter needs --kdf pbkdf2".into()),
        ("pbkdf2", None) => Ok(Some(PBKDF2_ITER)),
        ("pbkdf2", Some(n)) => Ok(Some(n?)),
        _ => Err("--kdf must be legacy or pbkdf2".into()),
    }
}

// "system" reads the clock; otherwise YYYY-MM-DDTHH:MM:SSZ.
fn parse_now(s: &str) -> Result<u64, String> {
    if s == "system" {
        return Ok(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
    }
    future::epoch_of(s).ok_or_else(|| format!("--now must be system or YYYY-MM-DDTHH:MM:SSZ (1970 or later), got {s}"))
}

// The file name without its folder; anchors name the ledger this way.
fn ledger_name(path: &str) -> String {
    Path::new(path).file_name().map_or_else(|| path.to_string(), |n| n.to_string_lossy().into_owned())
}

// Read the first line of stdin; the password is never printed or stored.
fn read_password(a: &Args) -> Result<String, String> {
    let mut line = String::new();
    if a.password_stdin {
        io::stdin().lock().read_line(&mut line).map_err(|e| format!("cannot read stdin: {e}"))?;
    }
    let pw = line.trim_end_matches(['\r', '\n']).to_string();
    if pw.is_empty() {
        return Err("give --password-stdin and the password on the first line of stdin".into());
    }
    Ok(pw)
}

fn parse_anchor(s: &str) -> Result<(u64, String), String> {
    let bad = || format!("--anchor must be N:HEX (64 hex digits), got {s}");
    let (n, h) = s.split_once(':').ok_or_else(bad)?;
    let n: u64 = n.parse().map_err(|_| bad())?;
    if h.len() != 64 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad());
    }
    Ok((n, h.to_ascii_lowercase()))
}

fn read_ledger(path: &str) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn load_users(path: &str) -> Result<Vec<User>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let bad = |m: String| format!("{path}: not a valid users file ({m})");
    let list = match json::parse(&text).map_err(bad)? {
        Json::Obj(o) => match o.into_iter().find(|(k, _)| k == "users") {
            Some((_, Json::Arr(list))) => list,
            _ => return Err(bad("no \"users\" array".into())),
        },
        _ => return Err(bad("not an object".into())),
    };
    let mut users = Vec::new();
    for u in list {
        let Json::Obj(o) = u else { return Err(bad("a user is not an object".into())) };
        let s = |k: &str| json::get_str(&o, k).map_err(bad);
        let mut pw = s("pw")?;
        // Optional "kdf" and "iter": a PBKDF2 user keeps "pbkdf2-sha256:N:HEX" in pw (see split_pbkdf2).
        match json::get(&o, "kdf") {
            None => {}
            Some(Json::Str(k)) if k == PBKDF2 => {
                let iter = json::get_num(&o, "iter").map_err(bad)?;
                let iter = u32::try_from(iter).ok().filter(|n| *n > 0).ok_or_else(|| bad("\"iter\" must be 1 to 4294967295".into()))?;
                pw = format!("{PBKDF2}:{iter}:{pw}");
            }
            _ => return Err(bad(format!("\"kdf\" must be \"{PBKDF2}\""))),
        }
        users.push(User { id: s("id")?, name: s("name")?, salt: s("salt")?, pw });
    }
    Ok(users)
}

// Iterations and digest of a PBKDF2 user; None for a legacy user (plain hex digest).
fn split_pbkdf2(pw: &str) -> Option<(u32, &str)> {
    let (n, hex) = pw.strip_prefix(PBKDF2)?.strip_prefix(':')?.split_once(':')?;
    Some((n.parse().ok()?, hex))
}

// Hash the password with the user's method and compare in constant time.
fn password_ok(u: &User, password: &str) -> bool {
    let salt = crypto::unhex(&u.salt).unwrap_or_default();
    let (got, want) = match split_pbkdf2(&u.pw) {
        Some((iter, hex)) => (crypto::pbkdf2_sha256(password.as_bytes(), &salt, iter), hex),
        None => (crypto::password_hash(&salt, password), u.pw.as_str()),
    };
    crypto::ct_eq(crypto::hex(&got).as_bytes(), want.as_bytes())
}

pub fn user_add(path: &str, id: &str, name: &str, password: &str) -> Result<(), String> {
    user_add_with(path, id, name, password, None)
}

// iter: None for the legacy hash, Some(N) for PBKDF2-HMAC-SHA256 with N iterations.
pub fn user_add_with(path: &str, id: &str, name: &str, password: &str, iter: Option<u32>) -> Result<(), String> {
    let mut users = if Path::new(path).exists() { load_users(path)? } else { Vec::new() };
    if id.trim().is_empty() || name.trim().is_empty() {
        return Err("--id and --name must not be empty".into());
    }
    if users.iter().any(|u| u.id == id) {
        return Err(format!("refused: user ID {id} already exists (one ID, one person)"));
    }
    let salt = crypto::random_salt();
    let pw = match iter {
        None => crypto::hex(&crypto::password_hash(&salt, password)),
        Some(n) => format!("{PBKDF2}:{n}:{}", crypto::hex(&crypto::pbkdf2_sha256(password.as_bytes(), &salt, n))),
    };
    users.push(User { id: id.into(), name: name.into(), salt: crypto::hex(&salt), pw });
    // A legacy user line stays byte for byte as before; a PBKDF2 user adds "kdf" and "iter" after "pw".
    let items: Vec<String> = users.iter().map(|u| {
        let (i, n, s) = (quote(&u.id), quote(&u.name), quote(&u.salt));
        match split_pbkdf2(&u.pw) {
            None => format!("{{\"id\":{i},\"name\":{n},\"salt\":{s},\"pw\":{}}}", quote(&u.pw)),
            Some((it, p)) => format!("{{\"id\":{i},\"name\":{n},\"salt\":{s},\"pw\":{},\"kdf\":\"{PBKDF2}\",\"iter\":{it}}}", quote(p)),
        }
    }).collect();
    fs::write(path, format!("{{\"users\":[{}]}}\n", items.join(","))).map_err(|e| format!("cannot write {path}: {e}"))
}

// Verify the file, then verify it again with the new entry; append only when both are clean.
pub fn append_checked(path: &str, key: Option<&[u8]>, users: Option<&[User]>, mut e: Entry) -> Result<Entry, String> {
    let text = read_ledger(path)?;
    let rep = verify::verify(&text, key, users, None);
    if rep.errors() > 0 {
        return Err(format!("refused: {path} has errors; run verify ({})", first_errors(&rep)));
    }
    if key.is_none() && rep.entries.iter().any(|x| x.mac.is_some()) {
        return Err("refused: LED006 the ledger is sealed with a key; set LEDGER_KEY".into());
    }
    let (seq, prev) = rep.entries.last().map_or_else(|| (1, ZERO.to_string()), |last| (last.seq + 1, last.hash.clone()));
    e.seq = seq;
    entry::seal(&mut e, &prev, key);
    let line = e.to_line() + "\n";
    let after = verify::verify(&(text + &line), key, users, None);
    if after.errors() > 0 {
        return Err(format!("refused: {}", first_errors(&after)));
    }
    let mut file = OpenOptions::new().append(true).open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
    file.write_all(line.as_bytes()).map_err(|e| format!("cannot write {path}: {e}"))?;
    Ok(e)
}

fn first_errors(rep: &Report) -> String {
    let list: Vec<String> =
        rep.findings.iter().filter(|f| f.error).take(3).map(|f| format!("{} seq {}: {}", f.rule, f.seq, f.msg)).collect();
    list.join("; ")
}

// Check identity and password, then append a signature linked to entry e.signs_seq by hash.
pub fn sign(path: &str, users: &[User], password: &str, mut e: Entry, key: Option<&[u8]>) -> Result<Entry, String> {
    let u = users.iter().find(|u| u.id == e.signer).ok_or_else(|| format!("refused: unknown user {}", e.signer))?;
    if !password_ok(u, password) {
        return Err("refused: wrong password".into());
    }
    let entries = verify::verify(&read_ledger(path)?, None, None, None).entries;
    if entries.iter().any(|x| x.kind == "signature" && x.signer == e.signer && x.signs_seq == e.signs_seq) {
        return Err(format!("refused: {} already signed seq {}", e.signer, e.signs_seq));
    }
    e.name = u.name.clone();
    e.signs_hash = entries.iter().find(|x| x.seq == e.signs_seq).map(|x| x.hash.clone()).unwrap_or_default();
    append_checked(path, key, Some(users), e)
}

// Append the ledger head to the anchor log; refuse when the ledger or the anchor log has errors.
pub fn anchor_write(path: &str, to: &str, ts: &str, key: Option<&[u8]>) -> Result<Anchor, String> {
    let rep = verify::verify(&read_ledger(path)?, key, None, None);
    if rep.errors() > 0 {
        return Err(format!("refused: {path} has errors; run verify ({})", first_errors(&rep)));
    }
    let Some(head) = rep.entries.last() else {
        return Err(format!("refused: {path} has no entries"));
    };
    // A missing anchor log is created by the first anchor.
    let text = if Path::new(to).exists() { read_ledger(to)? } else { String::new() };
    let (found, list) = anchor::check(&text, key);
    if let Some(f) = found.first() {
        return Err(format!("refused: {} {}", f.rule, f.msg));
    }
    if key.is_none() && list.iter().any(|x| x.mac.is_some()) {
        return Err("refused: LED006 the anchor log is sealed with a key; set LEDGER_KEY".into());
    }
    let last = list.last();
    let mut x = Anchor {
        seq: last.map_or(1, |p| p.seq + 1),
        ts: ts.to_string(),
        ledger: ledger_name(path),
        head_seq: head.seq,
        head_hash: head.hash.clone(),
        ..Default::default()
    };
    anchor::seal(&mut x, &last.map_or_else(|| ZERO.to_string(), |p| p.hash.clone()), key);
    let mut file = OpenOptions::new().append(true).create(true).open(to).map_err(|e| format!("cannot open {to}: {e}"))?;
    file.write_all((x.to_line() + "\n").as_bytes()).map_err(|e| format!("cannot write {to}: {e}"))?;
    Ok(x)
}

fn report_text(rep: &Report) -> String {
    let mut s = String::new();
    for f in &rep.findings {
        s.push_str(&format!("{} {} seq {}: {}\n", f.rule, severity(f.error), f.seq, f.msg));
    }
    let status = if rep.errors() > 0 { "FAILED" } else { "OK" };
    let (n, sigs, errs, warns, head) = (rep.entries.len(), rep.signatures(), rep.errors(), rep.findings.len() - rep.errors(), rep.head());
    s.push_str(&format!("{status}: {n} entries, {sigs} signatures, {errs} errors, {warns} warnings, head {head}\n"));
    s
}

fn report_json(path: &str, rep: &Report) -> String {
    let items: Vec<String> = rep.findings.iter().map(|f| {
        let (sev, m) = (severity(f.error), quote(&f.msg));
        format!("{{\"rule\":\"{}\",\"severity\":\"{sev}\",\"seq\":{},\"message\":{m}}}", f.rule, f.seq)
    }).collect();
    let (file, ok, n, sigs) = (quote(path), rep.errors() == 0, rep.entries.len(), rep.signatures());
    let (errs, warns, head, list) = (rep.errors(), rep.findings.len() - rep.errors(), rep.head(), items.join(","));
    format!("{{\"file\":{file},\"ok\":{ok},\"entries\":{n},\"signatures\":{sigs},\"errors\":{errs},\"warnings\":{warns},\"head\":\"{head}\",\"findings\":[{list}]}}")
}

fn severity(error: bool) -> &'static str {
    if error { "error" } else { "warning" }
}

// History of one record: its changes and the signatures that link to them.
pub fn show(entries: &[Entry], record: &str) -> String {
    let mut s = format!("history of {record}:\n");
    let mut seqs: HashSet<u64> = HashSet::new();
    for e in entries {
        if e.kind == "change" && e.record == record {
            seqs.insert(e.seq);
            s.push_str(&format!("  seq {} {} {} by {}", e.seq, e.ts, e.action, e.actor));
            let fields: Vec<String> = e.fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
            if !fields.is_empty() {
                s.push_str(&format!(": {}", fields.join(" ")));
            }
            if !e.reason.is_empty() {
                s.push_str(&format!(" (reason: {})", e.reason));
            }
            s.push('\n');
        } else if e.kind == "signature" && seqs.contains(&e.signs_seq) {
            s.push_str(&format!("  seq {} SIGNED by {} ({}) at {} - meaning: {}\n", e.seq, e.name, e.signer, e.ts, e.meaning));
        }
    }
    s
}

fn export_csv(entries: &[Entry]) -> String {
    let mut s = String::from("seq,ts,kind,record,action,actor,reason,fields,signer,meaning,hash\n");
    for e in entries {
        // A signature row shows the record of the entry it signs.
        let record = match entries.iter().find(|t| e.kind == "signature" && t.seq == e.signs_seq) {
            Some(t) => t.record.clone(),
            None => e.record.clone(),
        };
        let fields: Vec<String> = e.fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let seq = e.seq.to_string();
        let fields = fields.join(";");
        let cols = [&seq, &e.ts, &e.kind, &record, &e.action, &e.actor, &e.reason, &fields, &e.signer, &e.meaning, &e.hash];
        let cols: Vec<String> = cols.iter().map(|c| csv_cell(c.as_str())).collect();
        s.push_str(&cols.join(","));
        s.push('\n');
    }
    s
}

fn csv_cell(v: &str) -> String {
    if v.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v.to_string()
    }
}
