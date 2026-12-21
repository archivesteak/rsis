//! Windows `FILETIME` conversion and reproducible-build `SOURCE_DATE_EPOCH` helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use super::ui_const::FileTimestamp;

/// Seconds between Windows `FILETIME` epoch (1601-01-01) and Unix epoch (1970-01-01).
const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
/// 100ns ticks between 1601-01-01 and 1970-01-01.
const EPOCH_DIFF_TICKS: u64 = 116_444_736_000_000_000;
/// 2-second FAT timestamp granularity in 100ns ticks.
const FAT_TWO_SECONDS_TICKS: u64 = 20_000_000;

/// Convert a [`SystemTime`] into a Windows 64-bit `FILETIME` (`100ns` ticks since 1601-01-01),
/// accurately handling pre-1970 timestamps (`1601..1969`).
///
/// When `fat_round` is `true`, rounds down to the nearest 2-second FAT boundary.
pub fn system_time_to_filetime(time: SystemTime, fat_round: bool) -> FileTimestamp {
    let mut ticks_100ns = match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => dur
            .as_secs()
            .saturating_add(EPOCH_DIFF_SECS)
            .saturating_mul(10_000_000)
            .saturating_add((dur.subsec_nanos() / 100) as u64),
        Err(err) => {
            let before = err.duration();
            let before_ticks = before
                .as_secs()
                .saturating_mul(10_000_000)
                .saturating_add((before.subsec_nanos() / 100) as u64);
            EPOCH_DIFF_TICKS.saturating_sub(before_ticks)
        }
    };
    if fat_round {
        ticks_100ns -= ticks_100ns % FAT_TWO_SECONDS_TICKS;
    }
    FileTimestamp::from_u64(ticks_100ns)
}

/// Convert a Unix epoch timestamp (seconds since 1970-01-01 UTC) into a Windows `FILETIME`.
pub fn unix_secs_to_filetime(epoch_secs: i64, fat_round: bool) -> FileTimestamp {
    let mut ticks_100ns = if epoch_secs >= 0 {
        (epoch_secs as u64)
            .saturating_add(EPOCH_DIFF_SECS)
            .saturating_mul(10_000_000)
    } else {
        EPOCH_DIFF_SECS
            .saturating_sub(epoch_secs.unsigned_abs())
            .saturating_mul(10_000_000)
    };
    if fat_round {
        ticks_100ns -= ticks_100ns % FAT_TWO_SECONDS_TICKS;
    }
    FileTimestamp::from_u64(ticks_100ns)
}

/// Parse a valid integer Unix timestamp from the `SOURCE_DATE_EPOCH` environment variable.
pub fn parse_source_date_epoch_env() -> Option<i64> {
    std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
}

/// Resolve effective `SOURCE_DATE_EPOCH` from an explicit override, an optional define value,
/// or the `SOURCE_DATE_EPOCH` environment variable.
pub fn resolve_source_date_epoch(
    explicit: Option<i64>,
    define_val: Option<&str>,
) -> Option<i64> {
    if explicit.is_some() {
        return explicit;
    }
    if let Some(val) = define_val {
        if let Ok(epoch) = val.trim().parse::<i64>() {
            return Some(epoch);
        }
    }
    parse_source_date_epoch_env()
}
