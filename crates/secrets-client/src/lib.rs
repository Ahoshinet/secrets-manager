//! Secrets Manager client library.
//!
//! The library surface is intentionally small: construct a [`Config`], create
//! an [`Api`], and fetch or set project secrets in-process.

#![forbid(unsafe_code)]

pub mod api;
pub mod config;
pub mod error;

mod cache;

#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "cli")]
pub mod commands;
#[cfg(feature = "cli")]
pub mod tui;

pub use api::{Api, ProjectInfo, SecretMap};
pub use config::Config;
pub use error::{Error, Result};
