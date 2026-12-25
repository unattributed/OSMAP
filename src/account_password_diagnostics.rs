//! Only the rc service opts into operator events. Preserve strict standalone
//! stderr contracts and never send observer frames to the application logger.
use crate::config::{LogFormat, LogLevel};
use crate::logging::{EventCategory, LogEvent, Logger};
use std::io::Write;
use std::sync::OnceLock;
use std::time::Instant;

static START: OnceLock<Instant> = OnceLock::new();

pub fn start() {
    let _ = START.set(Instant::now());
    record(event(
        LogLevel::Info,
        "starting",
        "Starting password service",
    ));
}

pub(crate) fn enabled() -> bool {
    START.get().is_some()
}

pub(crate) fn event(level: LogLevel, action: &'static str, message: &'static str) -> LogEvent {
    LogEvent::new(level, EventCategory::Auth, action, message)
        .with_field("service", "osmap_account_password")
}

pub(crate) fn record(event: LogEvent) {
    if let Some(start) = START.get() {
        let event = event.with_field("uptime_ms", start.elapsed().as_millis().to_string());
        let line = Logger::new(LogFormat::Text, LogLevel::Info).render(&event);
        // An unavailable log must never turn a diagnostic into a panic.
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    }
}

pub(crate) fn failure(stage: &'static str, check: &'static str) -> LogEvent {
    event(
        LogLevel::Error,
        "check_failed",
        "Password service check failed",
    )
    .with_field("stage", stage)
    .with_field("check", check)
}
