//! Internally, times are Windows FILETIMEs: 100 ns ticks since 1601-01-01
//! UTC, as found in ETW headers and process creation times. Rows shown to
//! the user carry Unix milliseconds, UTC. `0` means unknown. Saved files have
//! text such as `2026-12-23T04:21:49.287Z`.

use serde::de::{Deserialize, Deserializer, Error};

pub const TICKS_PER_SEC: u64 = 10_000_000;
const TICKS_PER_MS: u64 = 10_000;
const EPOCH_DIFF_MS: u64 = 11_644_473_600_000;

pub fn to_unix_ms(filetime: u64) -> u64 {
    (filetime / TICKS_PER_MS).saturating_sub(EPOCH_DIFF_MS)
}

pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

const DAY: u64 = 86_400_000;
/// The end of the year 9999.
const LAST: u64 = 253_402_300_799_999;

pub fn to_iso(unix_ms: u64) -> String {
    let t = unix_ms.min(LAST);
    let (h, min, s, ms) = (t / 3_600_000 % 24, t / 60_000 % 60, t / 1000 % 60, t % 1000);
    // Howard Hinnant's civil_from_days: years start in March, eras have 400.
    let days = t / DAY + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let d = day - (153 * month + 2) / 5 + 1;
    let m = if month < 10 { month + 3 } else { month - 9 };
    let y = year + era * 400 + u64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.{ms:03}Z")
}

/// Only what `to_iso` gives.
pub fn from_iso(text: &str) -> Option<u64> {
    let number = |at: std::ops::Range<usize>| text.get(at)?.parse::<u64>().ok();
    let (y, m, d) = (number(0..4)?, number(5..7)?, number(8..10)?);
    if y < 1970 || !(1..=12).contains(&m) || !(1..=31).contains(&d) { return None; }
    let (year, month) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = 365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 + d - 1;
    let ms = (days - 719_468) * DAY + number(11..13)? * 3_600_000 + number(14..16)? * 60_000
        + number(17..19)? * 1000 + number(20..23)?;
    // Refuses the 30th of February and anything else out of place.
    (to_iso(ms) == text).then_some(ms)
}

/// For reading saved files with serde.
pub fn parse<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    from_iso(&String::deserialize(d)?).ok_or_else(|| D::Error::custom("not a time in UTC"))
}

pub fn parse_optional<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let text = Option::<String>::deserialize(d)?;
    text.map(|t| from_iso(&t).ok_or_else(|| D::Error::custom("not a time in UTC"))).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_to_unix_milliseconds() {
        let ft = (1_777_198_414_123 + EPOCH_DIFF_MS) * TICKS_PER_MS + 4567;
        assert_eq!(to_unix_ms(ft), 1_777_198_414_123);
        assert_eq!(to_unix_ms(0), 0);
    }

    #[test]
    fn iso_times_go_both_ways() {
        assert_eq!(to_iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(to_iso(1_797_999_709_287), "2026-12-23T04:21:49.287Z");
        assert_eq!(to_iso(u64::MAX), "9999-12-31T23:59:59.999Z");
        for day in 0..200_000 {
            let t = day * DAY + 12_345_678;
            assert_eq!(from_iso(&to_iso(t)), Some(t));
        }
        for bad in ["", "2026-02-30T00:00:00.000Z", "2026-12-23T24:00:00.000Z", "1969-12-31T00:00:00.000Z",
            "2026-12-23 04:21:49.287Z", "2026-12-23T04:21:49.287", "+026-12-23T04:21:49.287Z", "2026-00-00T00:00:00.000Z",
            "2026-12-23T04:21:49.2\u{e9}Z"] {
            assert_eq!(from_iso(bad), None, "{bad}");
        }
    }
}
