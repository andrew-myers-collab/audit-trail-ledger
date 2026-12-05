# audit-trail-ledger

[![ci](https://github.com/andrew-myers-collab/audit-trail-ledger/actions/workflows/ci.yml/badge.svg)](https://github.com/andrew-myers-collab/audit-trail-ledger/actions/workflows/ci.yml)

[![ci](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

## Problem

Quality and production records need an audit trail that shows who changed what, when, and why. A change to the trail itself must be easy to find. `ledger` is a small Rust command-line tool (standard library only). It writes an append-only, hash-chained JSON Lines log of record changes and electronic signature entries, in the style of 21 CFR Part 11. Its `verify` command finds entries that someone edited, deleted, reordered, backdated, or relinked.

This tool does not make any system compliant with 21 CFR Part 11. It is a teaching and test aid that shows how a tamper-evident trail works.

## Quick start

You need a Rust toolchain (stable). Run the scripted demo:

```
cargo run --quiet -- demo demo-out
```

The demo builds a good ledger, writes seven tampered copies, verifies each one, and prints one line per finding. The exit code is 0 when every file gives exactly its expected rule IDs.

`cargo run --quiet -- demo demo-ext --extended` runs the same demo and then adds one line for each newer feature: the anchor log, the future-timestamp check, a PBKDF2 user, and the write lock.

A manual session:

```
cargo build --release
B=target/release/ledger
$B init my.jsonl
echo "demo-secret-9" | $B user add users.json --id u.demo9 --name "Demo Person" --password-stdin
$B add my.jsonl --actor u.demo9 --action create --record DEMO-1001 --field qty=10 --field status=open
echo "demo-secret-9" | $B sign my.jsonl --users users.json --user u.demo9 --seq 1 --meaning approval --password-stdin
$B verify my.jsonl --users users.json
$B head my.jsonl                # store this N:HEX somewhere else
$B verify my.jsonl --anchor 2:<hex from head>
$B show my.jsonl --record DEMO-1001
$B export my.jsonl --format csv
```

Set `LEDGER_KEY` to seal each entry with an HMAC. Use the same key for `add`, `sign`, and `verify`.

Exit codes: 0 = OK or verified (warnings allowed), 1 = `verify` found an error, 2 = usage or I/O error, or a write that a rule refuses. A refusal message names the rule ID.

## Commands

```
ledger init FILE
ledger user add USERS --id ID --name "Printed Name" --password-stdin [--kdf legacy|pbkdf2] [--iter N]
ledger add FILE --actor ID --action create|modify|delete --record RID [--field k=v]... [--reason TEXT] [--at TS] [--wait-ms N]
ledger sign FILE --users USERS --user ID --seq N --meaning review|approval|responsibility|authorship --password-stdin [--at TS] [--wait-ms N]
ledger verify FILE [--users USERS] [--anchor N:HEX] [--anchors ANCHORS.jsonl] [--now TS|system [--skew-s S]] [--format text|json]
ledger anchor FILE --to ANCHORS.jsonl [--at TS] [--wait-ms N]
ledger unlock FILE --force
ledger head FILE
ledger show FILE --record RID
ledger export FILE --format csv
ledger demo DIR [--extended]
```

### Write lock

`add`, `sign`, and `anchor` create `FILE.lock` before they write. The lock file holds the process ID and the UTC time, for example `pid 4242 at 2026-12-01T08:00:00Z`. The tool creates it with `create_new`, so only one writer can hold it.

- When the lock exists, the write retries every 50 ms until `--wait-ms N` ends (default 0), then stops with `LED013 ledger is locked by <content>` and exit code 2.
- The tool removes its own lock on every exit path: success, refusal, and I/O error. It never removes the lock of another writer.
- `ledger unlock FILE --force` removes a stale lock (for example after a crash) and prints what it held.
- `anchor` locks the ledger first and then the anchor log.
- `verify`, `head`, `show`, and `export` do not lock.

```
$B add my.jsonl --actor u.demo9 --action create --record DEMO-1002 --wait-ms 2000
$B unlock my.jsonl --force
```

### PBKDF2 password hash

`user add ... --kdf pbkdf2` stores a PBKDF2-HMAC-SHA256 hash (RFC 8018 section 5.2, 32-byte output, the same 16-byte random salt). The default is 600,000 iterations. This is the value for PBKDF2-HMAC-SHA256 in the OWASP Password Storage Cheat Sheet, checked on 2026-12-05. `--iter N` sets another count (1 or more). The default stays `--kdf legacy`, the iterated SHA-256 hash.

```
{"id":"u.demo3","name":"Lee Demo","salt":"<32 hex>","pw":"<64 hex>","kdf":"pbkdf2-sha256","iter":600000}
```

`sign` reads `kdf` and `iter` from the user entry and picks the method. An entry without `kdf` uses the legacy hash, so an old users file works unchanged. The compare is constant time.

```
echo "demo-secret-3" | $B user add users.json --id u.demo3 --name "Lee Demo" --kdf pbkdf2 --password-stdin
```

### Anchor log

`ledger anchor FILE --to ANCHORS.jsonl [--at TS]` appends the head of FILE to a separate anchor log. Each anchor line has its own hash chain with the same body, hash, and optional `mac` rules as a ledger entry:

```
{"seq":1,"ts":"2026-12-01T10:10:00Z","ledger":"good.jsonl","head_seq":8,"head_hash":"<64 hex>","prev":"000...000","hash":"<64 hex>","mac":"<64 hex>"}
```

- `ledger` is the file name of the ledger without its folder. One anchor log can hold anchors for many ledgers.
- `anchor` refuses when the ledger has errors, the ledger is empty, the anchor log is broken (LED014), or the anchor log has a `mac` and `LEDGER_KEY` is not set (LED006).
- `verify FILE --anchors ANCHORS.jsonl` checks the anchor log chain first (one LED014 for each break, with the anchor line number). Then it checks every anchor for this ledger name in the same way as `--anchor N:HEX` (one LED011 for each mismatch). Anchors for other ledger names are ignored.
- Keep the anchor log on other storage or with another owner. Then a person who rewrites the whole ledger must also rewrite the anchor log.

```
$B anchor my.jsonl --to anchors.jsonl
$B verify my.jsonl --anchors anchors.jsonl
```

### Future timestamps

`verify --now TS|system [--skew-s S]` gives a LED015 warning for each entry with a `ts` later than now plus the skew (default 300 seconds). `system` uses the local clock. Without `--now`, there is no check.

```
$B verify my.jsonl --now system
$B verify my.jsonl --now 2026-12-01T09:30:00Z --skew-s 60
```

### Compatibility with the earlier version

The ledger line format, hash and mac rules, rule IDs LED001 to LED012, message text, exit codes, and the demo output are the same. A ledger written by the earlier version verifies with the same findings.

- The new features write no new entry kinds or keys in the ledger. Anchors go to their own file.
- A users file with a PBKDF2 user has the new keys `kdf` and `iter`. The earlier version ignores these keys, so it refuses the correct password of a PBKDF2 user. Its `user add` also rewrites the file without these keys, which makes that user unable to sign. Do not use the earlier version on such a file.
- The earlier version has no `anchor` command and does not read an anchor log.

## Sample output

Real output of the demo from the GitHub Actions workflow (Linux job, artifact `samples`, file `ci-out/demo-output.txt`). In that run, 44 tests passed (28 unit, 16 command line) on Linux and Windows, and clippy was clean. That run was before the Round 1 features (write lock, PBKDF2, anchor log, future timestamps). Their tests and the `--extended` demo output (`ci-out/demo-extended-output.txt`) come from the next workflow run; this README does not show that output yet.

```
good.jsonl            OK        8 entries, 3 signatures, head 8:fbb5...
edited.jsonl          TAMPERED  LED004 seq 3: hash does not match content
deleted_line.jsonl    TAMPERED  LED002 seq 5: seq 5 found where seq 4 was expected
                                LED003 seq 5: prev does not equal the hash of the line before
rechained.jsonl       TAMPERED  LED006 seq 1: mac does not match (key required)
moved_signature.jsonl TAMPERED  LED006 seq 2: mac does not match (key required)
                                LED007 seq 2: signs_hash differs from the hash of seq 3
backdated.jsonl       TAMPERED  LED005 seq 5: ts 2026-12-01T08:45:00Z is earlier than the previous ts 2026-12-01T09:00:00Z
no_reason.jsonl       TAMPERED  LED010 seq 4: modify of DEMO-BATCH-1001 without a reason
truncated.jsonl       TAMPERED  LED001 seq 8: line 8: unterminated string
                                LED012 seq 5: last change of DEMO-BATCH-1002 has no signature after it (warning)

history of DEMO-BATCH-1001:
  seq 1 2026-12-01T08:00:00Z create by u.demo1: qty=500 status=open
  seq 2 SIGNED by Pat Example (u.demo2) at 2026-12-01T08:05:00Z - meaning: approval
  seq 4 2026-12-01T09:00:00Z modify by u.demo1: qty=480 (reason: count corrected after scrap)
  seq 6 2026-12-01T09:20:00Z modify by u.demo1: status=released (reason: inspection passed)
  seq 7 SIGNED by Pat Example (u.demo2) at 2026-12-01T10:00:00Z - meaning: approval

demo: every file gave exactly its expected rule IDs
```

## Entry format

One entry per line. Keys come in this exact order with no spaces. Strings are JSON-escaped and the keys in `fields` are sorted.

```
{"seq":1,"ts":"2026-12-01T08:00:00Z","kind":"change","record":"DEMO-BATCH-1001","action":"create","actor":"u.demo1","reason":"","fields":{"qty":"500","status":"open"},"prev":"000...000","hash":"<64 hex>","mac":"<64 hex>"}
{"seq":2,"ts":"2026-12-01T08:05:00Z","kind":"signature","signs_seq":1,"signs_hash":"<hash of seq 1>","signer":"u.demo2","name":"Pat Example","meaning":"approval","prev":"<hash of seq 1>","hash":"<64 hex>","mac":"<64 hex>"}
```

- `mac` is present only when `LEDGER_KEY` was set at write time.
- `prev` of seq 1 is 64 zeros.
- `meaning` is one of `review`, `approval`, `responsibility`, `authorship`.
- `--at` accepts only `YYYY-MM-DDTHH:MM:SSZ`. Without it, the tool uses the system clock (UTC).

The users file holds salted password hashes, never passwords:

```
{"users":[{"id":"u.demo2","name":"Pat Example","salt":"<32 hex>","pw":"<64 hex>"}]}
```

## Hash chain and seal

```
prev (hash of the line before, or 64 zeros)
  |
  v
body = line text up to ,"prev"  plus  "}"
  |
  v
hash = SHA-256( prev + "\n" + body )   -->  becomes "prev" of the next line
  |
  v
mac  = HMAC-SHA256( LEDGER_KEY, hash )   (optional seal)
```

An edit to any byte of a body changes its hash. The next line then does not link, and every later hash changes too. Without the key, a person can recompute the whole chain, but cannot recompute the macs. With an anchor (`head` output stored somewhere else), a full rewrite also shows.

## Rules

| ID | Severity | Fires when (verify) / refused when (write) |
|---|---|---|
| LED001 | error | A line is not valid JSON, has a missing or extra key, keys out of order, or the file ends without `\n`. |
| LED002 | error | `seq` is not the previous seq + 1 (first must be 1). Catches a deleted or inserted line. |
| LED003 | error | `prev` does not equal the `hash` of the line before. |
| LED004 | error | `hash` does not match the recomputed hash (content edited). |
| LED005 | error | `ts` is earlier than the previous entry's `ts`. |
| LED006 | error | `LEDGER_KEY` is set and `mac` is missing or wrong. Warning when `mac` is present but no key is set. |
| LED007 | error | A signature's `signs_seq` points to no entry, points to a signature, or `signs_hash` differs from that entry's hash. |
| LED008 | error | A signature has an empty `name`, empty `ts`, or a `meaning` outside the four allowed words. |
| LED009 | error | With `--users`: signer unknown, or `name` differs from the users file (one ID, one person). |
| LED010 | error | `modify`/`delete` without a reason; `modify`/`delete` of a record never created or already deleted; `create` of an existing record. |
| LED011 | error | `--anchor N:HEX` given and entry N is missing or its hash differs. |
| LED012 | warning | A record's last change has no signature after it. |
| LED013 | refusal | `add`, `sign`, or `anchor`: `FILE.lock` exists and `--wait-ms` ended. |
| LED014 | error | With `--anchors`: an anchor line is not valid, its `seq` or `prev` does not link, its `hash` does not match, or (with `LEDGER_KEY`) its `mac` is missing or wrong. `anchor` refuses to write to such a log. |
| LED015 | warning | With `--now`: an entry `ts` is later than now plus `--skew-s` (default 300). |

`add` and `sign` read the whole file and run `verify` first. They refuse to append to a file with errors, and they refuse an entry that would add an error. `sign` also refuses a wrong password, an unknown user, and a signer who signs the same seq twice. Without `LEDGER_KEY`, a write to a sealed ledger is refused (LED006).

The demo writes these tampered copies:

| File | Change | Expected |
|---|---|---|
| `edited.jsonl` | qty of seq 3 changed, hash not updated | LED004 |
| `deleted_line.jsonl` | line 4 removed | LED002 + LED003 |
| `rechained.jsonl` | seq 1 changed, whole chain recomputed without the key | LED006 only |
| `moved_signature.jsonl` | signature re-pointed to another entry, chain recomputed | LED007 + LED006 |
| `backdated.jsonl` | ts of seq 5 set before seq 4, resealed with the key | LED005 |
| `no_reason.jsonl` | reason of a modify removed, resealed with the key | LED010 |
| `truncated.jsonl` | last 20 bytes cut | LED001 (plus a LED012 warning, because the lost line was a signature) |

`backdated` and `no_reason` model an insider who has the key, or a faulty writer. The demo compares error rule IDs; the good file must have no findings at all.

## What the tool checks vs Part 11 sections

Section text is from the eCFR, current as of 2026-11-25 (Part 11 last amended 2023-03-02). Checked again on ecfr.gov on 2026-12-05: the last amendment is still 2023-03-02.

| Part 11 section | Topic | What `ledger` checks |
|---|---|---|
| 11.10(e) | Secure, time-stamped audit trail; changes do not obscure earlier entries | LED001-LED005, LED006 (seal), LED010 (reason for change), LED011 (anchor), LED014 (anchor log chain), LED015 (ts later than a given time). Append-only writes. |
| 11.50 | Signature shows printed name, date and time, and meaning | LED008; `show` prints each manifestation. |
| 11.70 | Signature linked to its record so it cannot be copied or moved | LED007 (`signs_seq` + `signs_hash`), LED006. |
| 11.100(a) | Each signature unique to one person; no reuse of IDs | LED009; `user add` refuses a reused ID. |
| 11.200(a) | Two distinct identification components (ID and password) | `sign` requires ID and password. Not checked by `verify`. |
| 11.10(a), (c), (d), (g) | System validation, record retention, access limits, authority checks | Not covered. |
| 11.100(b), (c) | Identity verification and certification to FDA | Not covered. |
| 11.200(b), 11.300 | Biometrics, password controls (aging, loss, misuse) | Not covered. |
| 11.30 | Controls for open systems | Not covered. |

## Design notes

- Standard library only. `Cargo.toml` has an empty `[dependencies]` section.
- SHA-256 and HMAC-SHA256 are written by hand from NIST FIPS 180-4 and FIPS 198-1. Unit tests use the FIPS vectors and RFC 4231 test cases 1 and 2.
- The hash covers the raw line text, so the strict key order and the escaping rules are part of the format.
- One `Entry` struct holds both kinds. A small JSON reader keeps keys in file order, so `verify` can check the order.
- Writes open the file in append mode only. No line is ever rewritten in place.
- Password hash (default `legacy`): SHA-256 iterated 100,000 times over `salt || password`, then over each digest. The compare is constant time. A real system should use a modern KDF; `--kdf pbkdf2` gives PBKDF2-HMAC-SHA256. Unit tests use the PBKDF2-HMAC-SHA-256 vectors with `c = 1` and `c = 80000` from RFC 7914 section 11 (first 32 bytes). Memory-hard KDFs such as Argon2id are not included.
- In memory, a PBKDF2 user keeps `pbkdf2-sha256:N:HEX` in the password field, so the `User` struct did not change. The users file keeps `kdf` and `iter` as separate keys.
- Salt: 16 bytes from `/dev/urandom`. On Windows, the tool hashes the time and process ID. This is demo quality only.
- Passwords come from stdin only. The tool never prints or stores a password or the key.
- UTC formatting uses Howard Hinnant's `civil_from_days` algorithm.

## Limits

- No compliance claim. The tool checks some technical controls in the style of Part 11. It does not make a system compliant, and no part of it has had computer system validation.
- A hash chain alone does not stop a full rewrite. Use `LEDGER_KEY`, or anchor the head with `ledger anchor` (or `head` output) in a separate place and verify with `--anchors` or `--anchor`. The anchor log helps only when the person who rewrites the ledger cannot also rewrite the anchor log.
- Key storage and key management are out of scope. An environment variable is visible to the process and its children.
- No real identity checks, no PKI or X.509 signatures, no trusted timestamps (RFC 3161 as updated by RFC 5816), no record retention.
- The write lock is advisory. It stops two `ledger` writers, but another program can still write to the file without it; `verify` then reports the damage. A lock left by a crash stays until `unlock --force`. On a network share, `create_new` may not be atomic.
- Each write reads and verifies the whole file, so writes slow down as the file grows.
- Timestamps come from the local clock or `--at`. The tool cannot prove when an entry was really written, and a local clock proves nothing. `--now` only finds entries with a `ts` later than a time you give.

## References

- 21 CFR Part 11, eCFR text current as of 2026-11-25 (last amended 2023-03-02).
- FDA guidance "Part 11, Electronic Records; Electronic Signatures - Scope and Application", September 2003 (background only).
- NIST FIPS 180-4, Secure Hash Standard, August 2015.
- NIST FIPS 198-1, The Keyed-Hash Message Authentication Code (HMAC), July 2008.
- RFC 4231, HMAC-SHA-256 test vectors.
- RFC 8018, PKCS #5: Password-Based Cryptography Specification Version 2.1, January 2017 (PBKDF2, section 5.2).
- RFC 7914, The scrypt Password-Based Key Derivation Function, August 2016 (section 11, PBKDF2-HMAC-SHA-256 test vectors).
- OWASP Password Storage Cheat Sheet (PBKDF2-HMAC-SHA256: 600,000 iterations), checked on 2026-12-05.
- RFC 3161, Time-Stamp Protocol, August 2001, as updated by RFC 5816, March 2010 (cited in Limits only).

## Data

All data in this repository is synthetic. Names (`u.demo1` "Sam Sample", `u.demo2` "Pat Example", `u.demo3` "Lee Demo"), records (`DEMO-BATCH-1001`), and keys are fake. The sample passwords are `demo-only-1` (u.demo1), `demo-only-2` (u.demo2), and `demo-only-3` (u.demo3, extended demo only, PBKDF2 with 1,000 iterations to keep the demo fast). The sample key is `demo-key-not-secret`.

## License

MIT. See [LICENSE](LICENSE).
