//! Portable core for `argus-launcher`.
//!
//! The Windows-specific process/job-object code lives in `src/windows.rs`
//! behind `cfg(windows)`. Everything in this library is portable and tested on
//! Linux: job JSON parsing/validation, sample path confinement, SHA-256
//! verification, timestamp formatting and the started/result file contract.

pub mod json;
pub mod protocol;
pub mod sha256;

pub use protocol::{
    Job, RunOutcome, RunReport, format_utc, parse_job, render_error_details,
    render_error_result_file, render_result_details, render_result_file, render_started,
    validate_job_id, validate_sample_path,
};
