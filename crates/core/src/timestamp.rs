//! RFC 3339 UTC timestamps for audit and metadata records.
//!
//! Replaces `chrono::Utc::now().to_rfc3339()` (chrono 0.4 is unmaintained,
//! RUSTSEC-2026-0543). The output keeps the exact shape chrono produced, so
//! existing logs and metadata stay comparable: a `+00:00` offset and 0, 3, 6
//! or 9 fractional digits, the fewest that represent the nanoseconds exactly.

use time::OffsetDateTime;

/// Current UTC time, for example `2026-11-29T15:04:05.123+00:00`.
pub fn now_rfc3339() -> String {
    format_rfc3339(OffsetDateTime::now_utc())
}

/// Format a timestamp as UTC RFC 3339 in the shape described above.
pub fn format_rfc3339(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    let nanos = t.nanosecond();
    let fraction = if nanos == 0 {
        String::new()
    } else if nanos.is_multiple_of(1_000_000) {
        format!(".{:03}", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1_000) {
        format!(".{:06}", nanos / 1_000)
    } else {
        format!(".{nanos:09}")
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}+00:00",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        fraction
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::{Date, Month, Time, UtcOffset};

    fn at(nanos: u32) -> OffsetDateTime {
        let date = Date::from_calendar_date(2026, Month::November, 29).unwrap();
        let time = Time::from_hms_nano(15, 4, 5, nanos).unwrap();
        date.with_time(time).assume_utc()
    }

    #[test]
    fn matches_previous_chrono_shape() {
        assert_eq!(format_rfc3339(at(0)), "2026-11-29T15:04:05+00:00");
        assert_eq!(
            format_rfc3339(at(120_000_000)),
            "2026-11-29T15:04:05.120+00:00"
        );
        assert_eq!(
            format_rfc3339(at(123_456_000)),
            "2026-11-29T15:04:05.123456+00:00"
        );
        assert_eq!(
            format_rfc3339(at(123_456_789)),
            "2026-11-29T15:04:05.123456789+00:00"
        );
        assert_eq!(format_rfc3339(at(1)), "2026-11-29T15:04:05.000000001+00:00");
    }

    #[test]
    fn converts_other_offsets_to_utc() {
        let east = at(0).to_offset(UtcOffset::from_hms(5, 30, 0).unwrap());
        assert_eq!(format_rfc3339(east), "2026-11-29T15:04:05+00:00");
    }

    #[test]
    fn now_is_utc_rfc3339() {
        let s = now_rfc3339();
        assert!(s.ends_with("+00:00"), "{s}");
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[10..11], "T");
        assert!(s.len() >= 25 && s.len() <= 35, "{s}");
    }
}
