// CLI tests: run the built `ledger` binary.
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const T1: &str = "2026-12-01T08:00:00Z";
const T2: &str = "2026-12-01T08:05:00Z";
const T3: &str = "2026-12-01T08:10:00Z";

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ledger-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn p(d: &Path, name: &str) -> String {
    d.join(name).to_string_lossy().into_owned()
}

fn sample(name: &str) -> String {
    format!("{}/samples/{name}", env!("CARGO_MANIFEST_DIR"))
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

// A ledger with one created record and a users file with two users.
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

// --- Writes ---

#[test]
fn init_refuses_existing_file() {
    let d = tmp("init");
    let l = p(&d, "l.jsonl");
    assert_eq!(run(&["init", &l], "", None).0, 0);
    assert_eq!(run(&["init", &l], "", None).0, 2);
}

#[test]
fn add_create_modify_delete() {
    let (_d, l, _u) = setup("add");
    ok(&["add", &l, "--actor", "u.t1", "--action", "modify", "--record", "DEMO-1", "--field", "qty=4", "--reason", "recount", "--at", T2]);
    ok(&["add", &l, "--actor", "u.t1", "--action", "delete", "--record", "DEMO-1", "--reason", "entered twice", "--at", T3]);
    let text = fs::read_to_string(&l).unwrap();
    assert_eq!(text.lines().count(), 3);
    assert!(text.contains("\"action\":\"delete\""));
    let (code, out, _) = run(&["verify", &l], "", None);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("LED012"));
}

#[test]
fn add_without_reason_is_refused_led010() {
    let (_d, l, _u) = setup("noreason");
    let (code, _, err) = run(&["add", &l, "--actor", "u.t1", "--action", "modify", "--record", "DEMO-1", "--field", "qty=4", "--at", T2], "", None);
    assert_eq!(code, 2);
    assert!(err.contains("LED010"), "{err}");
    let (code, _, err) = run(&["add", &l, "--actor", "u.t1", "--action", "create", "--record", "DEMO-1", "--at", T2], "", None);
    assert_eq!(code, 2);
    assert!(err.contains("LED010"), "{err}");
    assert_eq!(fs::read_to_string(&l).unwrap().lines().count(), 1);
}

#[test]
fn sign_ok() {
    let (_d, l, u) = setup("sign");
    let (code, _, err) = sign(&l, &u, "u.t1", "1", "pw-one\n");
    assert_eq!(code, 0, "{err}");
    let (code, out, _) = run(&["verify", &l, "--users", &u], "", None);
    assert_eq!(code, 0);
    assert!(out.starts_with("OK: 2 entries, 1 signatures, 0 errors, 0 warnings"), "{out}");
}

#[test]
fn sign_wrong_password_is_refused() {
    let (_d, l, u) = setup("wrongpw");
    let (code, _, err) = sign(&l, &u, "u.t1", "1", "pw-two\n");
    assert_eq!(code, 2);
    assert!(err.contains("wrong password"), "{err}");
    let (code, _, err) = sign(&l, &u, "u.nobody", "1", "pw-one\n");
    assert_eq!(code, 2);
    assert!(err.contains("unknown user"), "{err}");
    assert_eq!(fs::read_to_string(&l).unwrap().lines().count(), 1);
}

#[test]
fn sign_same_seq_twice_is_refused() {
    let (_d, l, u) = setup("double");
    assert_eq!(sign(&l, &u, "u.t1", "1", "pw-one\n").0, 0);
    let (code, _, err) = sign(&l, &u, "u.t1", "1", "pw-one\n");
    assert_eq!(code, 2);
    assert!(err.contains("already signed"), "{err}");
    // A second person may still sign the same entry.
    assert_eq!(sign(&l, &u, "u.t2", "1", "pw-two\n").0, 0);
}

#[test]
fn append_to_broken_ledger_is_refused() {
    let (_d, l, _u) = setup("broken");
    let text = fs::read_to_string(&l).unwrap().replace("\"qty\":\"5\"", "\"qty\":\"50\"");
    fs::write(&l, &text).unwrap();
    let (code, _, err) = run(&["add", &l, "--actor", "u.t1", "--action", "create", "--record", "DEMO-2", "--at", T2], "", None);
    assert_eq!(code, 2);
    assert!(err.contains("LED004"), "{err}");
    assert_eq!(fs::read_to_string(&l).unwrap(), text);
}

#[test]
fn user_add_refuses_reused_id() {
    let (_d, _l, u) = setup("reuse");
    let (code, _, err) = run(&["user", "add", &u, "--id", "u.t1", "--name", "Other Person", "--password-stdin"], "x\n", None);
    assert_eq!(code, 2);
    assert!(err.contains("already exists"), "{err}");
    assert!(!fs::read_to_string(&u).unwrap().contains("x\""));
}

// --- CLI ---

#[test]
fn exit_codes_0_1_2() {
    let (_d, l, u) = setup("exit");
    sign(&l, &u, "u.t1", "1", "pw-one\n");
    assert_eq!(run(&["verify", &l], "", None).0, 0);
    let text = fs::read_to_string(&l).unwrap().replace("Test One", "Test 0ne");
    fs::write(&l, text).unwrap();
    assert_eq!(run(&["verify", &l], "", None).0, 1);
    assert_eq!(run(&["frobnicate"], "", None).0, 2);
    assert_eq!(run(&["verify"], "", None).0, 2);
    assert_eq!(run(&["verify", &l, "--format", "xml"], "", None).0, 2);
    assert_eq!(run(&["add", &l, "--actor", "u.t1", "--action", "create", "--record", "X", "--at", "yesterday"], "", None).0, 2);
}

#[test]
fn verify_json_shape() {
    let d = tmp("json");
    let l = p(&d, "edited.jsonl");
    fs::write(&l, fs::read_to_string(sample("good.jsonl")).unwrap().replace("\"qty\":\"200\"", "\"qty\":\"900\"")).unwrap();
    let (code, out, _) = run(&["verify", "--format", "json", &l], "", Some("demo-key-not-secret"));
    assert_eq!(code, 1);
    let out = out.trim();
    assert!(out.starts_with("{\"file\":"), "{out}");
    assert!(out.contains("\"ok\":false,\"entries\":8,\"signatures\":3,\"errors\":1,\"warnings\":0,\"head\":\"8:"), "{out}");
    assert!(out.ends_with("\"findings\":[{\"rule\":\"LED004\",\"severity\":\"error\",\"seq\":3,\"message\":\"hash does not match content\"}]}"), "{out}");
}

#[test]
fn show_prints_signature_manifestation() {
    let (_d, l, u) = setup("show");
    sign(&l, &u, "u.t1", "1", "pw-one\n");
    let out = ok(&["show", &l, "--record", "DEMO-1"]);
    assert_eq!(
        out,
        "history of DEMO-1:\n  seq 1 2026-12-01T08:00:00Z create by u.t1: qty=5\n  seq 2 SIGNED by Test One (u.t1) at 2026-12-01T08:05:00Z - meaning: approval\n"
    );
}

#[test]
fn export_csv_header_and_rows() {
    let out = ok(&["export", &sample("good.jsonl"), "--format", "csv"]);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "seq,ts,kind,record,action,actor,reason,fields,signer,meaning,hash");
    assert_eq!(lines.len(), 9);
    assert!(lines[1].starts_with("1,2026-12-01T08:00:00Z,change,DEMO-BATCH-1001,create,u.demo1,,qty=500;status=open,,,"));
    assert!(lines[2].starts_with("2,2026-12-01T08:05:00Z,signature,DEMO-BATCH-1001,,,,,u.demo2,approval,"));
}

#[test]
fn head_format_and_anchor() {
    let (_d, l, _u) = setup("head");
    let head = ok(&["head", &l]).trim().to_string();
    let (n, h) = head.split_once(':').unwrap();
    assert_eq!(n, "1");
    assert!(h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert_eq!(run(&["verify", &l, "--anchor", &head], "", None).0, 0);
    let wrong = format!("1:{}", "0".repeat(64));
    let (code, out, _) = run(&["verify", &l, "--anchor", &wrong], "", None);
    assert_eq!(code, 1);
    assert!(out.contains("LED011"));
    assert_eq!(run(&["verify", &l, "--anchor", "1:xyz"], "", None).0, 2);
}

#[test]
fn sample_verifies_clean_with_key_and_users() {
    let (g, u) = (sample("good.jsonl"), sample("users.json"));
    let (code, out, _) = run(&["verify", &g, "--users", &u], "", Some("demo-key-not-secret"));
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("OK: 8 entries, 3 signatures, 0 errors, 0 warnings, head 8:"), "{out}");
    let (code, out, _) = run(&["verify", &g], "", None);
    assert_eq!(code, 0);
    assert!(out.contains("LED006 warning"), "{out}");
    assert_eq!(run(&["verify", &g], "", Some("wrong-key")).0, 1);
}

#[test]
fn sample_users_accept_documented_password() {
    let d = tmp("samplepw");
    let l = p(&d, "good.jsonl");
    fs::copy(sample("good.jsonl"), &l).unwrap();
    let users = sample("users.json");
    let sign_as = |user: &str, at: &str, pw: &str, key: Option<&str>| {
        run(&["sign", &l, "--users", &users, "--user", user, "--seq", "3", "--meaning", "review", "--password-stdin", "--at", at], pw, key)
    };
    let (code, _, err) = sign_as("u.demo2", "2026-12-01T11:00:00Z", "demo-only-2\n", Some("demo-key-not-secret"));
    assert_eq!(code, 0, "{err}");
    // Without the key, a sealed ledger refuses the write.
    let (code, _, err) = sign_as("u.demo1", "2026-12-01T11:05:00Z", "demo-only-1\n", None);
    assert_eq!(code, 2);
    assert!(err.contains("LED006"), "{err}");
}

#[test]
fn demo_catches_every_tampered_file() {
    let d = tmp("demo");
    let dir = p(&d, "out");
    let (code, out, err) = run(&["demo", &dir], "", None);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("good.jsonl            OK        8 entries, 3 signatures, head 8:"), "{out}");
    assert!(out.contains("edited.jsonl          TAMPERED  LED004 seq 3: hash does not match content"), "{out}");
    assert!(out.contains("rechained.jsonl       TAMPERED  LED006 seq 1: mac does not match (key required)"), "{out}");
    assert!(out.contains("  seq 2 SIGNED by Pat Example (u.demo2) at 2026-12-01T08:05:00Z - meaning: approval"), "{out}");
    assert!(!out.contains("UNEXPECTED"));
    // The demo builds the same bytes as the committed sample.
    assert_eq!(fs::read(p(Path::new(&dir), "good.jsonl")).unwrap(), fs::read(sample("good.jsonl")).unwrap());
    // Running again in the same folder works.
    assert_eq!(run(&["demo", &dir], "", None).0, 0);
}
