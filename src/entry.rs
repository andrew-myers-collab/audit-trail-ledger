// Ledger entry: canonical JSON line, parser, hash seal, and UTC time helpers.
use crate::crypto;
use crate::json::{self, quote, Json};

pub const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const ACTIONS: [&str; 3] = ["create", "modify", "delete"];
pub const MEANINGS: [&str; 4] = ["review", "approval", "responsibility", "authorship"];
const CHANGE_KEYS: [&str; 10] = ["seq", "ts", "kind", "record", "action", "actor", "reason", "fields", "prev", "hash"];
const SIG_KEYS: [&str; 10] =
    ["seq", "ts", "kind", "signs_seq", "signs_hash", "signer", "name", "meaning", "prev", "hash"];

// One struct for both kinds; fields that do not apply to a kind stay empty.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Entry {
    pub seq: u64,
    pub ts: String,
    pub kind: String,
    pub record: String,
    pub action: String,
    pub actor: String,
    pub reason: String,
    pub fields: Vec<(String, String)>,
    pub signs_seq: u64,
    pub signs_hash: String,
    pub signer: String,
    pub name: String,
    pub meaning: String,
    pub prev: String,
    pub hash: String,
    pub mac: Option<String>,
}

pub fn change(ts: &str, record: &str, action: &str, actor: &str, reason: &str, mut fields: Vec<(String, String)>) -> Entry {
    fields.sort();
    Entry {
        ts: ts.into(),
        kind: "change".into(),
        record: record.into(),
        action: action.into(),
        actor: actor.into(),
        reason: reason.into(),
        fields,
        ..Default::default()
    }
}

pub fn signature(ts: &str, signs_seq: u64, signer: &str, meaning: &str) -> Entry {
    Entry {
        ts: ts.into(),
        kind: "signature".into(),
        signs_seq,
        signer: signer.into(),
        meaning: meaning.into(),
        ..Default::default()
    }
}

impl Entry {
    // The hashed body: every key before "prev", then a closing brace.
    pub fn body(&self) -> String {
        let head = format!("{{\"seq\":{},\"ts\":{},\"kind\":{}", self.seq, quote(&self.ts), quote(&self.kind));
        if self.kind == "signature" {
            let (sh, signer, name, meaning) = (quote(&self.signs_hash), quote(&self.signer), quote(&self.name), quote(&self.meaning));
            let ss = self.signs_seq;
            format!("{head},\"signs_seq\":{ss},\"signs_hash\":{sh},\"signer\":{signer},\"name\":{name},\"meaning\":{meaning}}}")
        } else {
            let fields: Vec<String> = self.fields.iter().map(|(k, v)| format!("{}:{}", quote(k), quote(v))).collect();
            let (rec, act, actor, reason) = (quote(&self.record), quote(&self.action), quote(&self.actor), quote(&self.reason));
            let fields = fields.join(",");
            format!("{head},\"record\":{rec},\"action\":{act},\"actor\":{actor},\"reason\":{reason},\"fields\":{{{fields}}}}}")
        }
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

pub fn hash_of(prev: &str, body: &str) -> String {
    crypto::hex(&crypto::sha256(format!("{prev}\n{body}").as_bytes()))
}

pub fn mac_of(key: &[u8], hash: &str) -> String {
    crypto::hex(&crypto::hmac_sha256(key, hash.as_bytes()))
}

// Set prev, hash, and (with a key) mac.
pub fn seal(e: &mut Entry, prev: &str, key: Option<&[u8]>) {
    e.prev = prev.to_string();
    e.hash = hash_of(prev, &e.body());
    e.mac = key.map(|k| mac_of(k, &e.hash));
}

// Parse one line strictly: exact key set and order, correct value types.
pub fn parse_line(line: &str) -> Result<Entry, String> {
    let obj = match json::parse(line)? {
        Json::Obj(o) => o,
        _ => return Err("not a JSON object".into()),
    };
    let kind = json::get_str(&obj, "kind")?;
    let want: &[&str] = match kind.as_str() {
        "change" => &CHANGE_KEYS,
        "signature" => &SIG_KEYS,
        _ => return Err(format!("unknown kind {}", quote(&kind))),
    };
    let keys: Vec<&str> = obj.iter().map(|(k, _)| k.as_str()).collect();
    let n = keys.len();
    let exact = keys == want;
    let with_mac = n == want.len() + 1 && keys[..n - 1] == *want && keys[n - 1] == "mac";
    if !exact && !with_mac {
        return Err("keys missing, extra, or out of order".into());
    }
    let s = |k: &str| json::get_str(&obj, k);
    let mut e = Entry {
        seq: json::get_num(&obj, "seq")?,
        ts: s("ts")?,
        kind,
        prev: s("prev")?,
        hash: s("hash")?,
        mac: if with_mac { Some(s("mac")?) } else { None },
        ..Default::default()
    };
    if e.kind == "signature" {
        e.signs_seq = json::get_num(&obj, "signs_seq")?;
        e.signs_hash = s("signs_hash")?;
        e.signer = s("signer")?;
        e.name = s("name")?;
        e.meaning = s("meaning")?;
        return Ok(e);
    }
    e.record = s("record")?;
    e.action = s("action")?;
    e.actor = s("actor")?;
    e.reason = s("reason")?;
    if !ACTIONS.contains(&e.action.as_str()) {
        return Err(format!("unknown action {}", quote(&e.action)));
    }
    let Some(Json::Obj(fields)) = json::get(&obj, "fields") else {
        return Err("\"fields\" must be an object".into());
    };
    for (k, v) in fields {
        match v {
            Json::Str(v) => e.fields.push((k.clone(), v.clone())),
            _ => return Err(format!("field {} must be a string", quote(k))),
        }
    }
    Ok(e)
}

// Howard Hinnant's civil_from_days: days since 1970-01-01 to (year, month, day).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = yoe + era * 400;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn format_utc(epoch_secs: u64) -> String {
    let (y, m, d) = civil_from_days((epoch_secs / 86_400) as i64);
    let r = epoch_secs % 86_400;
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", r / 3600, r % 3600 / 60, r % 60)
}

// Accept only YYYY-MM-DDTHH:MM:SSZ with a real calendar date.
pub fn parse_at(s: &str) -> Result<String, String> {
    let bad = || format!("--at must be YYYY-MM-DDTHH:MM:SSZ with a real date and time, got {}", quote(s));
    let b = s.as_bytes();
    let shape = b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !shape {
        return Err(bad());
    }
    let num = |a: usize, z: usize| s[a..z].parse::<u64>().unwrap_or(0);
    let (y, mo, d) = (num(0, 4), num(5, 7), num(8, 10));
    if !(1..=12).contains(&mo) {
        return Err(bad());
    }
    let leap = y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    let days_in_month = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=days_in_month[(mo - 1) as usize]).contains(&d) || num(11, 13) > 23 || num(14, 16) > 59 || num(17, 19) > 59 {
        return Err(bad());
    }
    Ok(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(k: &str, v: &str) -> (String, String) {
        (k.to_string(), v.to_string())
    }

    #[test]
    fn key_order_is_fixed() {
        let mut e = change("2026-12-01T08:00:00Z", "DEMO-1", "create", "u.a", "", vec![kv("qty", "1")]);
        e.seq = 1;
        seal(&mut e, ZERO, Some(&b"k"[..]));
        let line = e.to_line();
        let keys = ["\"seq\"", "\"ts\"", "\"kind\"", "\"record\"", "\"action\"", "\"actor\"", "\"reason\"", "\"fields\"", "\"prev\"", "\"hash\"", "\"mac\""];
        let pos: Vec<usize> = keys.iter().map(|k| line.find(k).unwrap()).collect();
        assert!(pos.windows(2).all(|w| w[0] < w[1]), "{line}");
        assert!(line.starts_with("{\"seq\":1,\"ts\":\"2026-12-01T08:00:00Z\",\"kind\":\"change\","));
        let mut s = signature("2026-12-01T08:05:00Z", 1, "u.b", "approval");
        s.seq = 2;
        seal(&mut s, &e.hash, None);
        assert!(s.to_line().contains(",\"signs_seq\":1,\"signs_hash\":\"\",\"signer\":\"u.b\",\"name\":\"\",\"meaning\":\"approval\",\"prev\":"));
    }

    #[test]
    fn escapes_quote_backslash_and_control_characters() {
        assert_eq!(quote("a\"b\\c\nd\te\u{1}f"), "\"a\\\"b\\\\c\\nd\\te\\u0001f\"");
        assert_eq!(quote("Größe"), "\"Größe\"");
    }

    #[test]
    fn fields_are_sorted() {
        let e = change("2026-12-01T08:00:00Z", "DEMO-1", "create", "u.a", "", vec![kv("z", "2"), kv("a", "1"), kv("m", "3")]);
        assert!(e.body().contains("\"fields\":{\"a\":\"1\",\"m\":\"3\",\"z\":\"2\"}"));
    }

    #[test]
    fn round_trip_parse() {
        let mut e = change("2026-12-01T08:00:00Z", "DEMO \"1\"", "modify", "u.a", "fix\\typo\n", vec![kv("note", "tab\there \u{7f} é")]);
        e.seq = 4;
        seal(&mut e, ZERO, Some(&b"key"[..]));
        let back = parse_line(&e.to_line()).unwrap();
        assert_eq!(back, e);
        assert_eq!(back.to_line(), e.to_line());
        let mut s = signature("2026-12-01T08:05:00Z", 4, "u.b", "review");
        s.name = "Pat Example".into();
        seal(&mut s, &e.hash, None);
        assert_eq!(parse_line(&s.to_line()).unwrap(), s);
    }

    #[test]
    fn utc_formatting_handles_leap_day() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_835_395_200), "2028-02-29T00:00:00Z");
        assert_eq!(format_utc(1_835_440_496), "2028-02-29T12:34:56Z");
        assert_eq!(format_utc(1_835_395_200 + 86_400), "2028-03-01T00:00:00Z");
    }

    #[test]
    fn at_parse_errors() {
        assert!(parse_at("2028-02-29T23:59:59Z").is_ok());
        let bad_values = ["2027-02-29T00:00:00Z", "2026-02-30T00:00:00Z", "2026-13-01T00:00:00Z", "2026-12-01 08:00:00Z"];
        let more = ["2026-12-01T08:00:00", "2026-12-01T24:00:00Z", "2026-12-01T08:60:00Z", "2026-12-01T08:00:00+01:00", ""];
        for bad in bad_values.into_iter().chain(more) {
            assert!(parse_at(bad).is_err(), "{bad}");
        }
    }
}
