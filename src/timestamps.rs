/*!
 *   Timestamps: the instants this library takes and returns are [`SystemTime`]s, and the
 *   ones a credential carries are [`Rfc3339Timestamp`]s, which keep their text.
 */

use affinidi_time::{Rfc3339Timestamp, format_rfc3339, from_unix_seconds, unix_seconds};
use std::time::SystemTime;

/// `0000-01-01T00:00:00Z`, the earliest instant RFC 3339 can write.
const MIN_UNIX_SECONDS: i64 = -62_167_219_200;
/// `9999-12-31T23:59:59Z`, the latest whole second RFC 3339 can write.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// The text a new credential carries for `time`: RFC 3339 in UTC to whole seconds, such as
/// `2025-12-11T00:00:00Z` — the form this library has always written. A fraction of a
/// second is dropped, not rounded.
///
/// An instant outside the years 0000–9999, which RFC 3339 cannot write, is clamped to the
/// nearest one it can. Only a caller's own argument gets here, never a received value.
pub(crate) fn stamp(time: SystemTime) -> Rfc3339Timestamp {
    let secs = unix_seconds(time).clamp(MIN_UNIX_SECONDS, MAX_UNIX_SECONDS);
    // `time` is a `SystemTime`, and the clamped instant lies between it and the epoch, so
    // the platform can hold it; and its year is within 0000–9999, so it formats.
    from_unix_seconds(secs)
        .and_then(|t| Rfc3339Timestamp::from_system_time_secs(t).ok())
        .expect("a whole second in the years 0000-9999 is representable and formats")
}

/// Seconds since the Unix epoch, a fraction dropped toward the earlier second: the
/// precision the wire form carries, and the one validity windows are compared at.
pub(crate) fn whole_secs(time: SystemTime) -> i64 {
    unix_seconds(time)
}

/// `time` as RFC 3339, for an error message. Never fails: an instant RFC 3339 cannot
/// write is shown in its debug form.
pub(crate) fn display(time: &SystemTime) -> String {
    format_rfc3339(*time).unwrap_or_else(|_| format!("{time:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn stamps_whole_seconds_in_utc() {
        let t = UNIX_EPOCH + Duration::from_secs(1_765_411_200) + Duration::from_millis(999);
        assert_eq!(stamp(t).as_str(), "2025-12-11T00:00:00Z");
        let before = UNIX_EPOCH - Duration::from_millis(500);
        assert_eq!(stamp(before).as_str(), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn clamps_what_rfc_3339_cannot_write() {
        let far = UNIX_EPOCH + Duration::from_secs(400 * 365 * 86_400 * 25);
        assert_eq!(stamp(far).as_str(), "9999-12-31T23:59:59Z");
        let ancient = UNIX_EPOCH - Duration::from_secs(2100 * 366 * 86_400);
        assert_eq!(stamp(ancient).as_str(), "0000-01-01T00:00:00Z");
        assert!(!display(&far).is_empty());
    }
}
