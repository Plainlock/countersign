//! The `countersign` command, as a library so the whole run can be tested
//! end to end against a fake cloud.

pub mod app;
pub mod config;
pub mod demo;
pub mod text;
pub mod trust;

// The test-util feature (TEST keys, ownership checks skipped) must never be
// in a binary that gets installed. Building tests turns it on through the
// dev-dependency, so run tests without --release.
#[cfg(all(feature = "test-util", not(debug_assertions)))]
compile_error!("test-util is for test builds only: run `cargo test` without --release");
