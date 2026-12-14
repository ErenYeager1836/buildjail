//! buildjail: run package build scripts with no network and no access to your
//! secrets.
//!
//! See `docs/DESIGN.md` for the design and `docs/THREAT_MODEL.md` for what it
//! protects against.

#![cfg(target_os = "linux")]

pub mod audit;
pub mod env;
pub mod modes;
pub mod policy;
pub mod probe;
pub mod sandbox;
