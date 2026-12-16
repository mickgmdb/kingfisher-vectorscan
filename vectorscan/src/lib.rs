#![doc = include_str!("../README.md")]
mod error;
mod rust;
mod types;

pub use error::{AsResult, Error, HyperscanErrorCode};
pub use rust::*;
pub use types::{Flag, Pattern, Scan, ScanMode};

#[cfg(feature = "chimera")]
pub mod chimera;
