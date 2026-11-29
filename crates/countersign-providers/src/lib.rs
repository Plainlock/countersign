//! Issuers, consumers, a store and smoke checks for Countersign.
//!
//! Everything here talks to the network through [`http::Transport`], so
//! every provider can be tested against scripted responses and pinned to
//! the one host it needs.

pub mod check;
pub mod file;
pub mod github;
pub mod http;
pub mod infisical;
pub mod openrouter;
pub mod railway;
pub mod supabase;
pub mod time;
pub mod trigger;
