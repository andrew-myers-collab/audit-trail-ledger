// CLI tests for Round 1: write lock, PBKDF2, anchor log, future timestamps, extended demo.
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const T1: &str = "2026-12-01T08:00:00Z";
const T2: &str = "2026-12-01T08:05:00Z";
const T3: &str = "2026-12-01T08:10:00Z";
const KEY: &str = "test-key-not-secret";

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ledger-v2-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn p(d: &Path, name: &str) -> String {
    d.join(name).to_string_lossy().into_owned()
}

// Run the binary; returns (exit code, stdout, stderr).
fn run(args: &[&str], stdin: &str, key: Option<&str>) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ledger"));
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    match key {
        Some(k) => cmd.env("LEDGER_KEY", k),
        None => cmd.env_remove("LEDGER_KEY"),
    };
    let mut child = cmd.spawn().unwrap();
    if let Some(mut si) = child.stdin.take() {
        // The child may exit before it reads stdin; ignore a closed pipe.
        let _ = si.write_all(stdin.as_bytes());
    }
    let out = child.wait_with_output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (out.status.code().unwrap_or(-1), text(&out.stdout), text(&out.stderr))
}

fn ok(args: &[&str]) -> String {
    let (code, out, err) = run(args, "", None);
    assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
    out
}

fn count(path: &str) -> usize {
    fs::read_to_string(path).unwrap().lines().count()
}

// A ledger with one created record and a users file with two legacy users.
fn setup(name: &str) -> (PathBuf, String, String) {
    let d = tmp(name);
    let (l, u) = (p(&d, "l.jsonl"), p(&d, "users.json"));
    ok(&["init", &l]);
    for (id, nm, pw) in [("u.t1", "Test One", "pw-one\n"), ("u.t2", "Test Two", "pw-two\n")] {
        let (code, _, err) = run(&["user", "add", &u, "--id", id, "--name", nm, "--password-stdin"], pw, None);
        assert_eq!(code, 0, "{err}");
    }
    ok(&["add", &l, "--actor", "u.t1", "--action", "create", "--record", "DEMO-1", "--field", "qty=5", "--at", T1]);
    (d, l, u)
}

fn sign(l: &str, u: &str, user: &str, seq: &str, pw: &str) -> (i32, String, String) {
    run(&["sign", l, "--users", u, "--user", user, "--seq", seq, "--meaning", "approval", "--password-stdin", "--at", T2], pw, None)
}

fn add2(l: &str, extra: &[&str]) -> (i32, String, String) {
    let mut args = vec!["add", l, "--actor", "u.t1", "--action", "create", "--record", "DEMO-2", "--at", T2];
    args.extend_from_slice(extra);
    run(&args, "", None)
}

// --- 1.1 Write lock ---

#[test]
fn lock_present_refuses_led013() {
    let (_d, l, u) = setup("lockheld");
    let lk = format!("{l}.lock");
    fs::write(&lk, "pid 1 at 2026-12-01T07:00:00Z\n").unwrap();
    let (code, _, err) = add2(&l, &[]);
    assert_eq!(code, 2);
    assert!(err.contains("LED013 ledger is locked by pid 1 at 2026-12-01T07:00:00Z"), "{err}");
    let (code, _, err) = sign(&l, &u, "u.t1", "1", "pw-one\n");
    assert_eq!(code, 2);
    assert!(err.contains("LED013"), "{err}");
    // The lock of another writer stays; the ledger is unchanged.
    assert!(Path::new(&lk).exists());
    assert_eq!(count(&l), 1);
    // verify does not lock.
    assert_eq!(run(&["verify", &l], "", None).0, 0);
}

#[test]
fn lock_removed_after_good_write() {
    let (_d, l, u) = setup("lockgood");
    assert_eq!(add2(&l, &[]).0, 0);
    assert!(!Path::new(&format!("{l}.lock")).exists());
    assert_eq!(sign(&l, &u, "u.t1", "2", "pw-one\n").0, 0);
    assert!(!Path::new(&format!("{l}.lock")).exists());
    assert_eq!(count(&l), 3);
}

#[test]
fn lock_removed_after_refused_write() {
    let (_d, l, u) = setup("lockrefused");
    let (code, _, err) = run(&["add", &l, "--actor", "u.t1", "--action", "modify", "--record", "DEMO-1", "--at", T2], "", None);
    assert_eq!(code, 2);
    assert!(err.contains("LED010"), "{err}");
    assert!(!Path::new(&format!("{l}.lock")).exists());
    let (code, _, err) = sign(&l, &u, "u.t1", "1", "pw-two\n");
    assert_eq!(code, 2);
    assert!(err.contains("wrong password"), "{err}");
    assert!(!Path::new(&format!("{l}.lock")).exists());
    // An I/O error after the lock (missing ledger) also removes it.
    let missing = l.replace("l.jsonl", "missing.jsonl");
    assert_eq!(add2(&missing, &[]).0, 2);
    assert!(!Path::new(&format!("{missing}.lock")).exists());
}

#[test]
fn unlock_force_removes_stale_lock() {
    let (_d, l, _u) = setup("unlock");
    let lk = format!("{l}.lock");
    fs::write(&lk, "pid 77 at 2026-12-01T07:00:00Z\n").unwrap();
    assert_eq!(run(&["unlock", &l], "", None).0, 2);
    assert!(Path::new(&lk).exists());
    let out = ok(&["unlock", &l, "--force"]);
    assert!(out.contains("pid 77 at 2026-12-01T07:00:00Z"), "{out}");
    assert!(!Path::new(&lk).exists());
    assert_eq!(add2(&l, &[]).0, 0);
    // No lock to remove is an error.
    assert_eq!(run(&["unlock", &l, "--force"], "", None).0, 2);
}

#[test]
fn wait_ms_waits_for_lock_release() {
    let (_d, l, _u) = setup("lockwait");
    let lk = format!("{l}.lock");
    fs::write(&lk, "pid 5 at 2026-12-01T07:00:00Z\n").unwrap();
    let start = Instant::now();
    let lk2 = lk.clone();
    let t = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        fs::remove_file(&lk2).unwrap();
    });
    let (code, _, err) = add2(&l, &["--wait-ms", "5000"]);
    t.join().unwrap();
    assert_eq!(code, 0, "{err}");
    assert!(start.elapsed() >= Duration::from_millis(100));
    assert_eq!(count(&l), 2);
    assert!(!Path::new(&lk).exists());
    assert_eq!(add2(&l, &["--wait-ms", "soon"]).0, 2);
}

// --- 1.2 PBKDF2 ---

#[test]
fn legacy_user_still_signs() {
    let (_d, l, u) = setup("legacy");
    assert!(!fs::read_to_string(&u).unwrap().contains("kdf"));
    let (code, _, err) = sign(&l, &u, "u.t1", "1", "pw-one\n");
    assert_eq!(code, 0, "{err}");
    let (code, out, _) = run(&["verify", &l, "--users", &u], "", None);
    assert_eq!(code, 0);
    assert!(out.starts_with("OK: 2 entries, 1 signatures, 0 errors, 0 warnings"), "{out}");
}

#[test]
fn pbkdf2_user_signs() {
    let (_d, l, u) = setup("pbkdf2");
    let args = ["user", "add", u.as_str(), "--id", "u.t3", "--name", "Test Three", "--kdf", "pbkdf2", "--iter", "1000", "--password-stdin"];
    let (code, _, err) = run(&args, "pw-three\n", None);
    assert_eq!(code, 0, "{err}");
    // A later user add keeps the PBKDF2 keys of u.t3.
    let (code, _, err) = run(&["user", "add", &u, "--id", "u.t4", "--name", "Test Four", "--password-stdin"], "pw-four\n", None);
    assert_eq!(code, 0, "{err}");
    let text = fs::read_to_string(&u).unwrap();
    assert!(text.contains("\"name\":\"Test Three\",\"salt\":\""), "{text}");
    assert!(text.contains("\"kdf\":\"pbkdf2-sha256\",\"iter\":1000}"), "{text}");
    assert!(!text.contains("pw-three"));
    assert_eq!(text.matches("\"kdf\"").count(), 1);
    let (code, _, err) = sign(&l, &u, "u.t3", "1", "pw-one\n");
    assert_eq!(code, 2);
    assert!(err.contains("wrong password"), "{err}");
    assert_eq!(sign(&l, &u, "u.t3", "1", "pw-three\n").0, 0);
    assert_eq!(sign(&l, &u, "u.t1", "1", "pw-one\n").0, 0);
    let (code, out, _) = run(&["verify", &l, "--users", &u], "", None);
    assert_eq!(code, 0);
    assert!(out.starts_with("OK: 3 entries, 2 signatures, 0 errors"), "{out}");
}

#[test]
fn pbkdf2_bad_iter_or_kdf_exits_2() {
    let (_d, _l, u) = setup("iter0");
    let before = fs::read_to_string(&u).unwrap();
    let add = |extra: &[&str]| {
        let mut args = vec!["user", "add", u.as_str(), "--id", "u.t5", "--name", "Test Five", "--password-stdin"];
        args.extend_from_slice(extra);
        run(&args, "pw-five\n", None).0
    };
    assert_eq!(add(&["--kdf", "pbkdf2", "--iter", "0"][..]), 2);
    assert_eq!(add(&["--iter", "1000"][..]), 2);
    assert_eq!(add(&["--kdf", "scrypt"][..]), 2);
    assert_eq!(fs::read_to_string(&u).unwrap(), before);
    // Without --iter, PBKDF2 uses 600000 iterations.
    assert_eq!(add(&["--kdf", "pbkdf2"][..]), 0);
    assert!(fs::read_to_string(&u).unwrap().contains("\"iter\":600000}"));
}

// --- 1.3 Anchor log ---

#[test]
fn anchor_written_and_verified() {
    let (d, l, _u) = setup("anchor");
    let a = p(&d, "anchors.jsonl");
    let out = ok(&["anchor", &l, "--to", &a, "--at", T2]);
    assert!(out.starts_with("anchored l.jsonl head 1:") && out.contains("as anchor seq 1"), "{out}");
    let text = fs::read_to_string(&a).unwrap();
    assert!(text.starts_with("{\"seq\":1,\"ts\":\"2026-12-01T08:05:00Z\",\"ledger\":\"l.jsonl\",\"head_seq\":1,\"head_hash\":\""), "{text}");
    assert!(!text.contains("\"mac\""));
    assert_eq!(add2(&l, &[]).0, 0);
    let out = ok(&["anchor", &l, "--to", &a, "--at", T3]);
    assert!(out.contains("head 2:") && out.contains("as anchor seq 2"), "{out}");
    let (code, out, _) = run(&["verify", &l, "--anchors", &a], "", None);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("LED011") && !out.contains("LED014"), "{out}");
    assert!(!Path::new(&format!("{l}.lock")).exists() && !Path::new(&format!("{a}.lock")).exists());
}

#[test]
fn rewritten_ledger_caught_at_old_anchor() {
    let (d, l, _u) = setup("rewrite");
    let a = p(&d, "anchors.jsonl");
    ok(&["anchor", &l, "--to", &a, "--at", T2]);
    // Full rewrite: a new chain with other content under the same name.
    fs::remove_file(&l).unwrap();
    ok(&["init", &l]);
    ok(&["add", &l, "--actor", "u.t1", "--action", "create", "--record", "DEMO-1", "--field", "qty=6", "--at", T1]);
    assert_eq!(run(&["verify", &l], "", None).0, 0);
    let (code, out, _) = run(&["verify", &l, "--anchors", &a], "", None);
    assert_eq!(code, 1);
    assert!(out.contains("LED011 error seq 1: hash of seq 1 differs from the anchor"), "{out}");
}

#[test]
fn broken_anchor_chain_led014() {
    let (d, l, _u) = setup("anchorbreak");
    let a = p(&d, "anchors.jsonl");
    ok(&["anchor", &l, "--to", &a, "--at", T2]);
    ok(&["anchor", &l, "--to", &a, "--at", T3]);
    let text = fs::read_to_string(&a).unwrap().replacen(T2, "2026-12-01T08:06:00Z", 1);
    fs::write(&a, text).unwrap();
    let (code, out, _) = run(&["verify", &l, "--anchors", &a], "", None);
    assert_eq!(code, 1);
    assert!(out.contains("LED014 error seq 0: anchor line 1: hash does not match content"), "{out}");
    let (code, _, err) = run(&["anchor", &l, "--to", &a], "", None);
    assert_eq!(code, 2);
    assert!(err.contains("LED014"), "{err}");
}

#[test]
fn anchors_for_other_ledger_ignored() {
    let (d, l, _u) = setup("othername");
    let (o, a) = (p(&d, "other.jsonl"), p(&d, "anchors.jsonl"));
    ok(&["init", &o]);
    ok(&["add", &o, "--actor", "u.t1", "--action", "create", "--record", "DEMO-9", "--at", T1]);
    ok(&["anchor", &o, "--to", &a, "--at", T2]);
    assert!(fs::read_to_string(&a).unwrap().contains("\"ledger\":\"other.jsonl\""));
    let (code, out, _) = run(&["verify", &l, "--anchors", &a], "", None);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("LED011"), "{out}");
    assert_eq!(run(&["verify", &o, "--anchors", &a], "", None).0, 0);
}

#[test]
fn anchor_with_key_gets_mac() {
    let d = tmp("anchorkey");
    let (l, a) = (p(&d, "k.jsonl"), p(&d, "anchors.jsonl"));
    ok(&["init", &l]);
    let add = ["add", l.as_str(), "--actor", "u.t1", "--action", "create", "--record", "DEMO-1", "--at", T1];
    assert_eq!(run(&add, "", Some(KEY)).0, 0);
    let (code, _, err) = run(&["anchor", &l, "--to", &a, "--at", T2], "", Some(KEY));
    assert_eq!(code, 0, "{err}");
    let line = fs::read_to_string(&a).unwrap();
    let mac = line.trim_end().strip_suffix("\"}").and_then(|s| s.rsplit_once(",\"mac\":\"")).map(|(_, m)| m.to_string());
    assert!(mac.is_some_and(|m| m.len() == 64 && m.bytes().all(|c| c.is_ascii_hexdigit())), "{line}");
    let (code, out, _) = run(&["verify", &l, "--anchors", &a], "", Some(KEY));
    assert_eq!(code, 0, "{out}");
    let (code, out, _) = run(&["verify", &l, "--anchors", &a], "", Some("wrong-key"));
    assert_eq!(code, 1);
    assert!(out.contains("LED014 error seq 0: anchor line 1: mac does not match (key required)"), "{out}");
    // Without the key, a sealed anchor log refuses the write.
    let (code, _, err) = run(&["anchor", &l, "--to", &a], "", None);
    assert_eq!(code, 2);
    assert!(err.contains("LED006"), "{err}");
}

#[test]
fn single_anchor_option_still_works() {
    let (d, l, _u) = setup("anchoralone");
    let head = ok(&["head", &l]).trim().to_string();
    assert_eq!(run(&["verify", &l, "--anchor", &head], "", None).0, 0);
    let wrong = format!("1:{}", "0".repeat(64));
    let (code, out, _) = run(&["verify", &l, "--anchor", &wrong], "", None);
    assert_eq!(code, 1);
    assert!(out.contains("LED011 error seq 1: hash of seq 1 differs from the anchor"), "{out}");
    let a = p(&d, "anchors.jsonl");
    ok(&["anchor", &l, "--to", &a, "--at", T2]);
    assert_eq!(run(&["verify", &l, "--anchor", &head, "--anchors", &a], "", None).0, 0);
}

// --- 1.4 Future timestamps ---

#[test]
fn future_entry_warns_led015() {
    let (_d, l, _u) = setup("future");
    let (code, out, _) = run(&["verify", &l, "--now", "2026-12-01T07:00:00Z"], "", None);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("LED015 warning seq 1: ts 2026-12-01T08:00:00Z is later than now plus 300 s (2026-12-01T07:05:00Z)"), "{out}");
}

#[test]
fn within_skew_no_finding() {
    let (_d, l, _u) = setup("skew");
    let (_, out, _) = run(&["verify", &l, "--now", "2026-12-01T07:56:00Z"], "", None);
    assert!(!out.contains("LED015"), "{out}");
    let (_, out, _) = run(&["verify", &l, "--now", "2026-12-01T07:59:00Z", "--skew-s", "60"], "", None);
    assert!(!out.contains("LED015"), "{out}");
    let (_, out, _) = run(&["verify", &l, "--now", "2026-12-01T07:59:00Z", "--skew-s", "59"], "", None);
    assert!(out.contains("LED015"), "{out}");
}

#[test]
fn no_now_flag_no_finding() {
    let (_d, l, _u) = setup("nonow");
    ok(&["add", &l, "--actor", "u.t1", "--action", "create", "--record", "DEMO-2", "--at", "2099-01-01T00:00:00Z"]);
    let (code, out, _) = run(&["verify", &l], "", None);
    assert_eq!(code, 0);
    assert!(!out.contains("LED015"), "{out}");
    let (code, out, _) = run(&["verify", &l, "--now", "system"], "", None);
    assert_eq!(code, 0);
    assert!(out.contains("LED015 warning seq 2:") && !out.contains("LED015 warning seq 1:"), "{out}");
    assert_eq!(run(&["verify", &l, "--skew-s", "10"], "", None).0, 2);
    assert_eq!(run(&["verify", &l, "--now", "tomorrow"], "", None).0, 2);
}

// --- Extended demo ---

#[test]
fn extended_demo_shows_round1_features() {
    let d = tmp("demoext");
    let dir = p(&d, "out");
    let (code, out, err) = run(&["demo", &dir, "--extended"], "", None);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("demo: every file gave exactly its expected rule IDs"), "{out}");
    assert!(out.contains("ANCHORED  good.jsonl head 8:"), "{out}");
    assert!(out.contains("TAMPERED  LED011 seq 8: hash of seq 8 differs from the anchor (no key, anchor log only)"), "{out}");
    assert!(out.contains("WARNING   LED015 seq 7: ts 2026-12-01T10:00:00Z is later than now plus 300 s"), "{out}");
    assert!(out.contains("SIGNED    u.demo3 signed seq 3 as seq 9"), "{out}");
    assert!(out.contains("LOCKED    LED013 ledger is locked by demo writer at 2026-12-01T10:20:00Z"), "{out}");
    assert!(out.contains("extended: every check gave its expected result"), "{out}");
    assert!(!out.contains("UNEXPECTED"));
    // Running again in the same folder works.
    assert_eq!(run(&["demo", &dir, "--extended"], "", None).0, 0);
}
