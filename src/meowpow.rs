// Core Meowpow hashing and verification.
// Port of meowpow.cpp's hash/verify logic.

use crate::bit_manipulation::fnv1;
use crate::epoch::{
    calculate_dataset_item_1024, EpochContext, EpochContextFull, NUM_DATASET_ACCESSES,
};
use crate::hash_types::{Hash1024, Hash256, Hash512};
use crate::keccak::{keccak256, keccak512, keccakf800};

// "MEOWCOINMEOWPOW" as u32 words (one ASCII char per word, LE).
const MEOWCOIN_MEOWPOW: [u32; 15] = [
    0x4D, 0x45, 0x4F, 0x57, 0x43, 0x4F, 0x49, 0x4E, // MEOWCOIN
    0x4D, 0x45, 0x4F, 0x57, 0x50, 0x4F, 0x57, // MEOWPOW
];

pub struct HashResult {
    pub final_hash: Hash256,
    pub mix_hash: Hash256,
}

pub struct SearchResult {
    pub result: HashResult,
    pub nonce: u64,
}

// keccak512(header_hash_bytes ++ nonce_le_bytes)
fn hash_seed(header_hash: &Hash256, nonce: u64) -> Hash512 {
    let mut data = [0u8; 40];
    data[..32].copy_from_slice(&header_hash.to_bytes());
    data[32..].copy_from_slice(&nonce.to_le_bytes());
    keccak512(&data)
}

// keccak256(seed_bytes ++ mix_hash_bytes)
fn hash_final(seed: &Hash512, mix_hash: &Hash256) -> Hash256 {
    let mut data = [0u8; 96];
    data[..64].copy_from_slice(&seed.to_bytes());
    data[64..].copy_from_slice(&mix_hash.to_bytes());
    keccak256(&data)
}

// Core 64-access mix kernel.
fn hash_kernel(context: &EpochContext, seed: &Hash512, lookup: impl Fn(&EpochContext, u32) -> Hash1024) -> Hash256 {
    const NUM_WORDS: usize = 32; // sizeof(Hash1024) / sizeof(u32)
    let index_limit = context.full_dataset_num_items as u32;
    let seed_init = seed.word32(0);

    let mut mix = [0u32; NUM_WORDS];
    for i in 0..16 {
        mix[i] = seed.word32(i);
        mix[i + 16] = seed.word32(i);
    }

    for i in 0..NUM_DATASET_ACCESSES {
        let p = fnv1(i ^ seed_init, mix[i as usize % NUM_WORDS]) % index_limit;
        let new_data = lookup(context, p);
        for (m, d) in mix.iter_mut().zip((0..NUM_WORDS).map(|j| new_data.word32(j))) {
            *m = fnv1(*m, d);
        }
    }

    // Compress mix into 256 bits (8 words).
    let mut mix_hash = [0u32; 8];
    for i in 0..8 {
        let h1 = fnv1(mix[4 * i], mix[4 * i + 1]);
        let h2 = fnv1(h1, mix[4 * i + 2]);
        mix_hash[i] = fnv1(h2, mix[4 * i + 3]);
    }
    Hash256(mix_hash)
}

/// Light hash — computes dataset items on-the-fly (no full dataset needed).
pub fn meowpow_hash(context: &EpochContext, header_hash: &Hash256, nonce: u64) -> HashResult {
    let seed = hash_seed(header_hash, nonce);
    let mix_hash = hash_kernel(context, &seed, calculate_dataset_item_1024);
    HashResult {
        final_hash: hash_final(&seed, &mix_hash),
        mix_hash,
    }
}

/// Full hash — uses the pre-allocated (lazily filled) full dataset.
pub fn hash_full(context: &mut EpochContextFull, header_hash: &Hash256, nonce: u64) -> HashResult {
    let seed = hash_seed(header_hash, nonce);
    let mix_hash = {
        let index_limit = context.ctx.full_dataset_num_items as u32;
        let seed_init = seed.word32(0);
        const NUM_WORDS: usize = 32;

        let mut mix = [0u32; NUM_WORDS];
        for i in 0..16 {
            mix[i] = seed.word32(i);
            mix[i + 16] = seed.word32(i);
        }

        for i in 0..NUM_DATASET_ACCESSES {
            let p = fnv1(i ^ seed_init, mix[i as usize % NUM_WORDS]) % index_limit;
            let new_data = context.get_dataset_item(p);
            for (m, d) in mix.iter_mut().zip((0..NUM_WORDS).map(|j| new_data.word32(j))) {
                *m = fnv1(*m, d);
            }
        }

        let mut mix_hash = [0u32; 8];
        for i in 0..8 {
            let h1 = fnv1(mix[4 * i], mix[4 * i + 1]);
            let h2 = fnv1(h1, mix[4 * i + 2]);
            mix_hash[i] = fnv1(h2, mix[4 * i + 3]);
        }
        Hash256(mix_hash)
    };

    HashResult {
        final_hash: hash_final(&seed, &mix_hash),
        mix_hash,
    }
}

/// Verify only the final hash against the boundary (fast path, no DAG needed).
pub fn meowpow_verify_final_hash(
    header_hash: &Hash256,
    mix_hash: &Hash256,
    nonce: u64,
    boundary: &Hash256,
) -> bool {
    let seed = hash_seed(header_hash, nonce);
    hash_final(&seed, mix_hash).is_less_or_equal(boundary)
}

/// Full verification: check boundary AND recompute expected mix_hash.
pub fn meowpow_verify(
    context: &EpochContext,
    header_hash: &Hash256,
    mix_hash: &Hash256,
    nonce: u64,
    boundary: &Hash256,
) -> bool {
    let seed = hash_seed(header_hash, nonce);
    if !hash_final(&seed, mix_hash).is_less_or_equal(boundary) {
        return false;
    }
    let expected_mix = hash_kernel(context, &seed, calculate_dataset_item_1024);
    expected_mix == *mix_hash
}

/// Meowcoin-specific two-stage Keccak-f[800] verification (no DAG).
/// Equivalent to C's `light_verify()`.
pub fn light_verify(header_hash: &Hash256, mix_hash: &Hash256, nonce: u64) -> Hash256 {
    // Stage 1
    let mut state = [0u32; 25];
    state[..8].copy_from_slice(&header_hash.0);
    state[8] = nonce as u32;
    state[9] = (nonce >> 32) as u32;
    state[10..25].copy_from_slice(&MEOWCOIN_MEOWPOW);
    keccakf800(&mut state);

    let state2: [u32; 8] = state[..8].try_into().unwrap();

    // Stage 2
    let mut state = [0u32; 25];
    state[..8].copy_from_slice(&state2);
    state[8..16].copy_from_slice(&mix_hash.0);
    state[16..25].copy_from_slice(&MEOWCOIN_MEOWPOW[..9]);
    keccakf800(&mut state);

    // le::uint32(state[i]) is a no-op on LE
    Hash256(state[..8].try_into().unwrap())
}

/// Light search: iterate nonces from start_nonce, return first that meets boundary.
pub fn search_light(
    context: &EpochContext,
    header_hash: &Hash256,
    boundary: &Hash256,
    start_nonce: u64,
    iterations: usize,
) -> Option<SearchResult> {
    for nonce in start_nonce..start_nonce + iterations as u64 {
        let r = meowpow_hash(context, header_hash, nonce);
        if r.final_hash.is_less_or_equal(boundary) {
            return Some(SearchResult { result: r, nonce });
        }
    }
    None
}

/// Full search: uses the lazily-populated full dataset.
pub fn search_full(
    context: &mut EpochContextFull,
    header_hash: &Hash256,
    boundary: &Hash256,
    start_nonce: u64,
    iterations: usize,
) -> Option<SearchResult> {
    for nonce in start_nonce..start_nonce + iterations as u64 {
        let r = hash_full(context, header_hash, nonce);
        if r.final_hash.is_less_or_equal(boundary) {
            return Some(SearchResult { result: r, nonce });
        }
    }
    None
}

/// Returns the epoch number corresponding to a given block number.
pub fn get_epoch_number(block_number: u64) -> i32 {
    (block_number / crate::epoch::EPOCH_LENGTH as u64) as i32
}

/// Recover epoch number from a seed hash (searches up to 30000 epochs).
pub fn find_epoch_number(seed: &Hash256) -> Option<i32> {
    const NUM_TRIES: i32 = 30000;
    let seed_part = seed.word32(0);
    let mut s = Hash256::default();
    for i in 0..NUM_TRIES {
        if s.word32(0) == seed_part {
            return Some(i);
        }
        s = keccak256(&s.to_bytes());
    }
    None
}
