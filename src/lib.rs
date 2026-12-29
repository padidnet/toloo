//! Toloo — a blazing-fast, text-first chat client.
//!
//! The library surface is shared by the desktop binary and the headless GPUI
//! tests. The current milestone runs entirely on a deterministic in-memory mock
//! corpus.

pub mod bidi;
pub mod data;
pub mod store;
pub mod theme;
pub mod ui;
