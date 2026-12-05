// Write lock: FILE.lock holds the process id and UTC time while one writer works.
use crate::entry;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// The lock file is removed when this value drops: on success, refusal, or I/O error.
pub struct Lock {
    path: String,
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

// On Windows, a lock file that is being deleted gives PermissionDenied for a short time.
const PENDING_DELETE: Option<ErrorKind> = if cfg!(windows) { Some(ErrorKind::PermissionDenied) } else { None };

pub fn lock_path(file: &str) -> String {
    format!("{file}.lock")
}

// Create FILE.lock; while another writer holds it, retry every 50 ms until wait_ms ends.
pub fn take(file: &str, wait_ms: u64) -> Result<Lock, String> {
    let path = lock_path(file);
    let start = Instant::now();
    loop {
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                let lock = Lock { path };
                let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                let body = format!("pid {} at {}\n", std::process::id(), entry::format_utc(secs));
                let written = f.write_all(body.as_bytes());
                drop(f);
                written.map_err(|e| format!("cannot write {}: {e}", lock.path))?;
                return Ok(lock);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists || Some(e.kind()) == PENDING_DELETE => {
                if start.elapsed() >= Duration::from_millis(wait_ms) {
                    let held = fs::read_to_string(&path).unwrap_or_default();
                    return Err(format!("refused: LED013 ledger is locked by {}", held.trim()));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("cannot create {path}: {e}")),
        }
    }
}

// Remove a stale lock and return what it held.
pub fn force_unlock(file: &str) -> Result<String, String> {
    let path = lock_path(file);
    let held = fs::read_to_string(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
    fs::remove_file(&path).map_err(|e| format!("cannot remove {path}: {e}"))?;
    Ok(held.trim().to_string())
}
