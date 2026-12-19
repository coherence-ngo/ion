#![forbid(unsafe_code)]
//! Opaque-process adapter for Gate 1's base single-input request slice.
//!
//! This crate deliberately accepts only the 54-case single-input, no-reference,
//! no-observation, no-authority request slice that `ion-core` currently
//! implements. A valid request outside that slice is reported as skipped; it is
//! never patched into a misleading semantic result.
//!
//! On supported Unix targets, the development custody layer requires absolute
//! canonical paths, rejects a symlink at every visible component, opens leaves
//! with `O_NOFOLLOW`, and rechecks device, inode, modification time, and length.
//! It fails closed outside Unix. Without descriptor-relative `openat` or an OS
//! sandbox, a hostile process that can concurrently replace a parent directory
//! still leaves a residual check/open race. Conformance runs therefore require
//! an externally isolated, read-only opaque run root.

mod custody;
mod error;
mod execute;
mod request;
mod strict_json;

pub use error::AdapterError;
pub use execute::execute_role;
pub use strict_json::canonical_json_bytes;
