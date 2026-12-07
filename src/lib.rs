//! SymVeil command-line crate.
//!
//! The free build masks secrets, and company, product, project, and person names
//! when `[redact.names]` lists them. Personal-data rules are off unless
//! `.symveil.toml` enables them. `--features identifiers` links the proprietary
//! identifier index.

#![forbid(unsafe_code)]

mod plugins;

pub mod check;

pub use symveil_core::{
    audit, bypass, category, config, masker, proxy, redact, scan, secrets, stream, vault, watch,
    Category, Config, Engine, Hit, Masker, Vault,
};

#[cfg(feature = "identifiers")]
pub use symveil_identifiers::{index_repo, IndexOptions, IndexReport};

use symveil_core::config::RedactSection;

pub fn build_engine(vault: Vault, redact: &RedactSection) -> anyhow::Result<Engine> {
    let mut vault = vault;
    let extra = plugins::extra_maskers(&mut vault, redact)?;
    Engine::with_maskers(vault, redact, extra)
}
