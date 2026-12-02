//! Date and time helpers over [`jiff`].
//!
//! The crate stores instants as [`jiff::Timestamp`] and calendar dates as
//! [`jiff::civil::Date`]. These helpers cover the few operations the rest of
//! the crate needs on top of that: RFC 3339 text in the exact shapes the
//! reports and emitted SBOMs have always used, and whole-day arithmetic.

use jiff::civil::Date;
use jiff::tz::{Offset, TimeZone};
use jiff::{SignedDuration, Span, Timestamp};

/// Hours in a fixed 24-hour day.
const HOURS_PER_DAY: i64 = 24;

/// Parse an RFC 3339 timestamp, with any UTC offset, into an instant.
///
/// # Errors
///
/// Returns an error when `s` is not a timestamp with an offset.
pub fn parse_rfc3339(s: &str) -> Result<Timestamp, jiff::Error> {
    s.parse()
}

/// Parse a `YYYY-MM-DD` calendar date.
///
/// # Errors
///
/// Returns an error when `s` is not exactly a `YYYY-MM-DD` date.
pub fn parse_date(s: &str) -> Result<Date, jiff::Error> {
    Date::strptime("%Y-%m-%d", s)
}

/// A duration of `n` fixed 24-hour days.
#[must_use]
pub const fn days(n: i64) -> SignedDuration {
    SignedDuration::from_hours(n * HOURS_PER_DAY)
}

/// Midnight UTC at the start of `date`.
#[must_use]
pub fn midnight_utc(date: Date) -> Timestamp {
    date.at(0, 0, 0, 0)
        .to_zoned_datetime(TimeZone::UTC)
        .expect("UTC has no gaps, so every civil datetime maps to an instant")
        .timestamp()
}

/// The instant for a UTC calendar date and wall-clock time.
///
/// # Panics
///
/// Panics when the fields do not form a valid date and time. Intended for
/// literals in tests and fixed regulatory dates.
#[must_use]
pub fn utc(year: i16, month: i8, day: i8, hour: i8, minute: i8, second: i8) -> Timestamp {
    jiff::civil::datetime(year, month, day, hour, minute, second, 0)
        .to_zoned_datetime(TimeZone::UTC)
        .expect("UTC has no gaps, so every civil datetime maps to an instant")
        .timestamp()
}

/// Fractional-second digits for `ts`: 0, 3, 6 or 9, the fewest that lose
/// nothing. This is the precision rule timestamps in this crate's output have
/// always followed.
fn subsecond_digits(ts: Timestamp) -> usize {
    let nanos = ts.subsec_nanosecond();
    if nanos == 0 {
        0
    } else if nanos % 1_000_000 == 0 {
        3
    } else if nanos % 1_000 == 0 {
        6
    } else {
        9
    }
}

/// RFC 3339 text and UTC calendar access for [`Timestamp`].
pub trait TimestampExt {
    /// RFC 3339 in UTC with a numeric offset, e.g.
    /// `2024-01-15T10:30:00+00:00`. Fractional seconds use 0, 3, 6 or 9
    /// digits.
    fn to_rfc3339(&self) -> String;

    /// RFC 3339 in UTC with a `Z` suffix, e.g. `2024-01-15T10:30:00Z`.
    /// Fractional seconds use 0, 3, 6 or 9 digits.
    fn to_rfc3339_z(&self) -> String;

    /// RFC 3339 in UTC with a `Z` suffix and no fractional seconds; any
    /// sub-second part is truncated.
    fn to_rfc3339_secs(&self) -> String;

    /// The UTC calendar date this instant falls on.
    fn date_utc(&self) -> Date;

    /// This instant with any sub-second part dropped.
    fn trunc_subsecs(&self) -> Timestamp;
}

impl TimestampExt for Timestamp {
    fn to_rfc3339(&self) -> String {
        let digits = subsecond_digits(*self);
        format!("{:.digits$}", self.display_with_offset(Offset::UTC))
    }

    fn to_rfc3339_z(&self) -> String {
        let digits = subsecond_digits(*self);
        format!("{self:.digits$}")
    }

    fn to_rfc3339_secs(&self) -> String {
        format!("{self:.0}")
    }

    fn date_utc(&self) -> Date {
        self.to_zoned_datetime(TimeZone::UTC).date()
    }

    fn trunc_subsecs(&self) -> Timestamp {
        Timestamp::from_second(self.as_second())
            .expect("the whole seconds of a valid timestamp are a valid timestamp")
    }
}

/// Whole-day counts for elapsed time.
pub trait WholeDays {
    /// The number of whole days, truncated toward zero.
    fn whole_days(&self) -> i64;
}

impl WholeDays for SignedDuration {
    /// Whole fixed 24-hour days in this duration.
    fn whole_days(&self) -> i64 {
        self.as_hours() / HOURS_PER_DAY
    }
}

impl WholeDays for Span {
    /// The days field of a span between two calendar dates.
    ///
    /// Subtracting one [`Date`] from another yields a span whose largest unit
    /// is days, so this is the full distance between them.
    fn whole_days(&self) -> i64 {
        i64::from(self.get_days())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> Timestamp {
        parse_rfc3339(s).expect("valid test timestamp")
    }

    #[test]
    fn rfc3339_with_offset_keeps_the_numeric_utc_offset() {
        assert_eq!(
            ts("2024-01-15T10:30:00Z").to_rfc3339(),
            "2024-01-15T10:30:00+00:00"
        );
        assert_eq!(
            ts("2024-01-15T12:30:00+02:00").to_rfc3339(),
            "2024-01-15T10:30:00+00:00"
        );
    }

    #[test]
    fn fractional_seconds_use_three_six_or_nine_digits() {
        assert_eq!(
            ts("2024-01-15T10:30:00.5Z").to_rfc3339(),
            "2024-01-15T10:30:00.500+00:00"
        );
        assert_eq!(
            ts("2024-01-15T10:30:00.5Z").to_rfc3339_z(),
            "2024-01-15T10:30:00.500Z"
        );
        assert_eq!(
            ts("2024-01-15T10:30:00.00012Z").to_rfc3339_z(),
            "2024-01-15T10:30:00.000120Z"
        );
        assert_eq!(
            ts("2024-01-15T10:30:00.000000001Z").to_rfc3339_z(),
            "2024-01-15T10:30:00.000000001Z"
        );
        assert_eq!(
            ts("2024-01-15T10:30:00Z").to_rfc3339_z(),
            "2024-01-15T10:30:00Z"
        );
    }

    #[test]
    fn secs_form_truncates_the_fraction() {
        assert_eq!(
            ts("2024-01-15T10:30:00.999Z").to_rfc3339_secs(),
            "2024-01-15T10:30:00Z"
        );
        assert_eq!(
            ts("2024-01-15T10:30:00.999Z").trunc_subsecs(),
            ts("2024-01-15T10:30:00Z")
        );
    }

    #[test]
    fn date_utc_uses_the_utc_calendar_day() {
        assert_eq!(
            ts("2024-01-15T23:30:00-02:00").date_utc(),
            jiff::civil::date(2024, 1, 16)
        );
    }

    #[test]
    fn whole_days_truncate_toward_zero() {
        let a = ts("2024-01-15T00:00:00Z");
        let b = ts("2024-01-17T23:59:59Z");
        assert_eq!((b - a).whole_days(), 2);
        assert_eq!((a - b).whole_days(), -2);
        assert_eq!(days(3).whole_days(), 3);
        assert_eq!(a + days(2), ts("2024-01-17T00:00:00Z"));
    }

    #[test]
    fn date_difference_counts_calendar_days() {
        let a = jiff::civil::date(2020, 1, 1);
        let b = jiff::civil::date(2030, 1, 1);
        assert_eq!((b - a).whole_days(), 3653);
        assert_eq!((a - b).whole_days(), -3653);
    }

    #[test]
    fn parse_date_accepts_only_iso_dates() {
        assert_eq!(
            parse_date("2024-01-15").unwrap(),
            jiff::civil::date(2024, 1, 15)
        );
        assert!(parse_date("2024-01-15T00:00:00Z").is_err());
        assert!(parse_date("15/01/2024").is_err());
        assert!(parse_date("2024-02-30").is_err());
    }

    #[test]
    fn utc_and_midnight_build_expected_instants() {
        assert_eq!(utc(2024, 1, 15, 10, 30, 0), ts("2024-01-15T10:30:00Z"));
        assert_eq!(
            midnight_utc(jiff::civil::date(2024, 1, 15)),
            ts("2024-01-15T00:00:00Z")
        );
    }

    #[test]
    fn serde_writes_utc_with_z_and_reads_any_offset() {
        let json = |s: &str| serde_json::to_string(&ts(s)).expect("serializes");
        assert_eq!(json("2024-01-15T10:30:00Z"), "\"2024-01-15T10:30:00Z\"");
        assert_eq!(
            json("2024-01-15T10:30:00.123Z"),
            "\"2024-01-15T10:30:00.123Z\""
        );
        // Serde uses the shortest exact fraction, unlike `to_rfc3339_z`.
        assert_eq!(json("2024-01-15T10:30:00.5Z"), "\"2024-01-15T10:30:00.5Z\"");
        let back: Timestamp =
            serde_json::from_str("\"2024-01-15T12:30:00+02:00\"").expect("deserializes");
        assert_eq!(back, ts("2024-01-15T10:30:00Z"));
    }

    #[test]
    fn strftime_formats_timestamps_in_utc() {
        let t = ts("2024-01-15T23:30:05-02:00");
        assert_eq!(
            t.strftime("%Y-%m-%d %H:%M:%S UTC").to_string(),
            "2024-01-16 01:30:05 UTC"
        );
        assert_eq!(t.strftime("%Y%m%d%H%M%S").to_string(), "20240116013005");
    }
}
