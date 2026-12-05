// LED015: warn when an entry ts is later than a given "now" plus a clock skew.
use crate::entry;
use crate::verify::{Finding, Report};

// Howard Hinnant's days_from_civil: (year, month, day) to days since 1970-01-01.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// Seconds since 1970-01-01 for a YYYY-MM-DDTHH:MM:SSZ text; None for any other text.
pub fn epoch_of(ts: &str) -> Option<u64> {
    let ts = entry::parse_at(ts).ok()?;
    // parse_at checked that these positions hold digits.
    let num = |a: usize, z: usize| ts[a..z].parse::<i64>().unwrap_or(0);
    let days = days_from_civil(num(0, 4), num(5, 7), num(8, 10));
    u64::try_from(days * 86_400 + num(11, 13) * 3600 + num(14, 16) * 60 + num(17, 19)).ok()
}

// Add one LED015 warning for each entry with a ts later than now + skew seconds.
pub fn check(rep: &mut Report, now: u64, skew: u64) {
    let limit = now.saturating_add(skew);
    let late: Vec<Finding> = rep
        .entries
        .iter()
        .filter(|e| epoch_of(&e.ts).is_some_and(|t| t > limit))
        .map(|e| Finding {
            rule: "LED015",
            error: false,
            seq: e.seq,
            msg: format!("ts {} is later than now plus {skew} s ({})", e.ts, entry::format_utc(limit)),
        })
        .collect();
    rep.findings.extend(late);
    rep.findings.sort_by_key(|f| f.seq);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_round_trip() {
        assert_eq!(epoch_of("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(epoch_of("2028-02-29T12:34:56Z"), Some(1_835_440_496));
        assert_eq!(epoch_of("2028-03-01T00:00:00Z"), Some(1_835_395_200 + 86_400));
        assert_eq!(epoch_of("1969-12-31T23:59:59Z"), None);
        assert_eq!(epoch_of("not a time"), None);
    }
}
