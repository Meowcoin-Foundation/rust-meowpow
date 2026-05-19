// Rust implementation of Meowpow — the Meowcoin Proof-of-Work algorithm.
// Based on the C++ reference implementation by Paweł Bylica.
// Licensed under the Apache License, Version 2.0.

mod tests;

pub mod bit_manipulation;
pub mod epoch;
pub mod hash_types;
pub mod keccak;
pub mod kiss99;
pub mod meowpow;
pub mod progpow;
pub mod primes;

// Re-export the most commonly used types and functions.
pub use epoch::{
    create_epoch_context, create_epoch_context_full, EpochContext, EpochContextFull,
    EPOCH_LENGTH,
};
pub use hash_types::{Hash1024, Hash2048, Hash256, Hash512};
pub use meowpow::{
    find_epoch_number, get_epoch_number, light_verify, meowpow_hash, meowpow_verify,
    meowpow_verify_final_hash, search_light, HashResult, SearchResult,
};
