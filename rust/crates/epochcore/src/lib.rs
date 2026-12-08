//! EPOCH chain core library — Rust port of the Python reference
//! implementation (~/workspace/epoch/src/epochcore/).
//!
//! Modules mirror the Python package one-to-one. Consensus behavior
//! must be BIT-IDENTICAL to the Python code on the same inputs; see
//! ~/workspace/epoch/rust/vectors.json and rust/README.md.

pub mod chain;
pub mod crypto;
pub mod miner;
pub mod model;
pub mod net;
pub mod params;
pub mod rpc;
pub mod types;
pub mod wallet;
