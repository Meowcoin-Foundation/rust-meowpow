// ProgPoW algorithm — ASIC-resistant proof of work used by Meowcoin.
// Port of progpow.cpp.

use crate::bit_manipulation::{clz32, fnv1a, mul_hi32, popcount32, rotl32, rotr32, FNV_OFFSET_BASIS};
use crate::epoch::{calculate_dataset_item_2048, EpochContext, EpochContextFull, L1_CACHE_NUM_ITEMS};
use crate::hash_types::{Hash2048, Hash256};
use crate::keccak::keccakf800;
use crate::kiss99::Kiss99;

// ProgPoW constants
pub const PERIOD_LENGTH: u64 = 6;
pub const NUM_REGS: usize = 16;
pub const NUM_LANES: usize = 16;
pub const NUM_CACHE_ACCESSES: usize = 6;
pub const NUM_MATH_OPERATIONS: usize = 9;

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

// Keccak-f[800] wrapper (identical to keccak_progpow_256/64 in the C++ code).
fn keccak_progpow(state: &mut [u32; 25]) {
    keccakf800(state);
}

/// 11-way random arithmetic operation.
fn random_math(a: u32, b: u32, selector: u32) -> u32 {
    match selector % 11 {
        0 => a.wrapping_add(b),
        1 => a.wrapping_mul(b),
        2 => mul_hi32(a, b),
        3 => a.min(b),
        4 => rotl32(a, b),
        5 => rotr32(a, b),
        6 => a & b,
        7 => a | b,
        8 => a ^ b,
        9 => clz32(a).wrapping_add(clz32(b)),
        _ => popcount32(a).wrapping_add(popcount32(b)),
    }
}

/// 4-way random merge operation.
fn random_merge(a: &mut u32, b: u32, selector: u32) {
    let x = (selector >> 16) % 31 + 1;
    match selector % 4 {
        0 => *a = a.wrapping_mul(33).wrapping_add(b),
        1 => *a = (*a ^ b).wrapping_mul(33),
        2 => *a = rotl32(*a, x) ^ b,
        _ => *a = rotr32(*a, x) ^ b,
    }
}

/// State for generating random destination/source register sequences and random numbers.
#[derive(Clone)]
struct MixRngState {
    rng: Kiss99,
    dst_seq: [u32; NUM_REGS],
    src_seq: [u32; NUM_REGS],
    dst_counter: usize,
    src_counter: usize,
}

impl MixRngState {
    fn new(seed: &[u32; 2]) -> Self {
        let seed_lo = seed[0];
        let seed_hi = seed[1];
        let z = fnv1a(FNV_OFFSET_BASIS, seed_lo);
        let w = fnv1a(z, seed_hi);
        let jsr = fnv1a(w, seed_lo);
        let jcong = fnv1a(jsr, seed_hi);
        let mut rng = Kiss99::new(z, w, jsr, jcong);

        let mut dst_seq = [0u32; NUM_REGS];
        let mut src_seq = [0u32; NUM_REGS];
        for i in 0..NUM_REGS {
            dst_seq[i] = i as u32;
            src_seq[i] = i as u32;
        }
        // Fisher-Yates shuffle
        for i in (1..NUM_REGS).rev() {
            let j = (rng.next() % (i as u32 + 1)) as usize;
            dst_seq.swap(i, j);
            let j = (rng.next() % (i as u32 + 1)) as usize;
            src_seq.swap(i, j);
        }

        MixRngState { rng, dst_seq, src_seq, dst_counter: 0, src_counter: 0 }
    }

    fn next_dst(&mut self) -> usize {
        let v = self.dst_seq[self.dst_counter % NUM_REGS] as usize;
        self.dst_counter += 1;
        v
    }

    fn next_src(&mut self) -> usize {
        let v = self.src_seq[self.src_counter % NUM_REGS] as usize;
        self.src_counter += 1;
        v
    }
}

type MixArray = [[u32; NUM_REGS]; NUM_LANES];

fn init_mix(hash_seed: &[u32; 2]) -> MixArray {
    let z = fnv1a(FNV_OFFSET_BASIS, hash_seed[0]);
    let w = fnv1a(z, hash_seed[1]);
    let mut mix = [[0u32; NUM_REGS]; NUM_LANES];
    for (l, lane) in mix.iter_mut().enumerate() {
        let jsr = fnv1a(w, l as u32);
        let jcong = fnv1a(jsr, l as u32);
        let mut rng = Kiss99::new(z, w, jsr, jcong);
        for reg in lane.iter_mut() {
            *reg = rng.next();
        }
    }
    mix
}

fn progpow_round(
    context: &EpochContext,
    r: u32,
    mix: &mut MixArray,
    mut state: MixRngState,
    lookup: impl Fn(&EpochContext, u32) -> Hash2048,
) {
    // Number of Hash2048 items = full_dataset_num_items / 2
    let num_items = context.full_dataset_num_items as u32 / 2;
    let item_index = mix[(r as usize) % NUM_LANES][0] % num_items;
    let item = lookup(context, item_index);

    // Words per lane in a Hash2048 (256 bytes / 4 / 16 lanes = 4 words/lane)
    const NUM_WORDS_PER_LANE: usize = 256 / 4 / NUM_LANES; // = 4

    let max_ops = NUM_CACHE_ACCESSES.max(NUM_MATH_OPERATIONS);

    for i in 0..max_ops {
        if i < NUM_CACHE_ACCESSES {
            let src = state.next_src();
            let dst = state.next_dst();
            let sel = state.rng.next();
            for lane in mix.iter_mut() {
                let offset = (lane[src] as usize) % L1_CACHE_NUM_ITEMS;
                let cache_word = context.l1_cache[offset];
                random_merge(&mut lane[dst], cache_word, sel);
            }
        }
        if i < NUM_MATH_OPERATIONS {
            let src_rnd = state.rng.next() % (NUM_REGS as u32 * (NUM_REGS as u32 - 1));
            let src1 = (src_rnd % NUM_REGS as u32) as usize;
            let mut src2 = (src_rnd / NUM_REGS as u32) as usize;
            if src2 >= src1 {
                src2 += 1;
            }
            let sel1 = state.rng.next();
            let dst = state.next_dst();
            let sel2 = state.rng.next();
            for lane in mix.iter_mut() {
                let data = random_math(lane[src1], lane[src2], sel1);
                random_merge(&mut lane[dst], data, sel2);
            }
        }
    }

    // Collect DAG access destinations and selectors
    let mut dsts = [0usize; NUM_WORDS_PER_LANE];
    let mut sels = [0u32; NUM_WORDS_PER_LANE];
    for i in 0..NUM_WORDS_PER_LANE {
        dsts[i] = if i == 0 { 0 } else { state.next_dst() };
        sels[i] = state.rng.next();
    }

    // Apply DAG data to mix
    for (l, lane) in mix.iter_mut().enumerate() {
        let offset = ((l ^ r as usize) % NUM_LANES) * NUM_WORDS_PER_LANE;
        for i in 0..NUM_WORDS_PER_LANE {
            let word = item.word32(offset + i);
            random_merge(&mut lane[dsts[i]], word, sels[i]);
        }
    }
}

fn hash_mix(
    context: &EpochContext,
    block_number: u64,
    seed: &[u32; 2],
    lookup: impl Fn(&EpochContext, u32) -> Hash2048,
) -> Hash256 {
    let mut mix = init_mix(seed);

    let period_seed = block_number / PERIOD_LENGTH;
    let period_seed_words = [period_seed as u32, (period_seed >> 32) as u32];
    let state = MixRngState::new(&period_seed_words);

    for i in 0..64u32 {
        progpow_round(context, i, &mut mix, state.clone(), &lookup);
    }

    // Reduce each lane to a single u32 using FNV-1a
    let mut lane_hash = [0u32; NUM_LANES];
    for (lane, h) in mix.iter().zip(lane_hash.iter_mut()) {
        *h = FNV_OFFSET_BASIS;
        for reg in lane {
            *h = fnv1a(*h, *reg);
        }
    }

    // Reduce all lanes to a single 256-bit hash
    let mut mix_hash = [FNV_OFFSET_BASIS; 8];
    for (l, lh) in lane_hash.iter().enumerate() {
        mix_hash[l % 8] = fnv1a(mix_hash[l % 8], *lh);
    }
    Hash256(mix_hash)
}

/// Two-stage Keccak-f[800] + ProgPoW mix. Port of progpow::hash().
pub fn hash(context: &EpochContext, block_number: u64, header_hash: &Hash256, nonce: u64) -> HashResult {
    // Stage 1: header + nonce + MEOWCOINMEOWPOW
    let mut state = [0u32; 25];
    state[..8].copy_from_slice(&header_hash.0);
    state[8] = nonce as u32;
    state[9] = (nonce >> 32) as u32;
    state[10..25].copy_from_slice(&MEOWCOIN_MEOWPOW);
    keccak_progpow(&mut state);
    let state2: [u32; 8] = state[..8].try_into().unwrap();

    let hash_seed: [u32; 2] = [state2[0], state2[1]];
    let mix_hash = hash_mix(context, block_number, &hash_seed, calculate_dataset_item_2048);

    // Stage 2: state2 + mix_hash + MEOWCOINMEOWPOW
    let mut state = [0u32; 25];
    state[..8].copy_from_slice(&state2);
    state[8..16].copy_from_slice(&mix_hash.0);
    state[16..25].copy_from_slice(&MEOWCOIN_MEOWPOW[..9]);
    keccak_progpow(&mut state);

    let final_hash = Hash256(state[..8].try_into().unwrap());
    HashResult { final_hash, mix_hash }
}

/// Full hash using pre-allocated (lazily filled) dataset.
pub fn hash_full(
    context: &mut EpochContextFull,
    block_number: u64,
    header_hash: &Hash256,
    nonce: u64,
) -> HashResult {
    // Stage 1
    let mut state = [0u32; 25];
    state[..8].copy_from_slice(&header_hash.0);
    state[8] = nonce as u32;
    state[9] = (nonce >> 32) as u32;
    state[10..25].copy_from_slice(&MEOWCOIN_MEOWPOW);
    keccak_progpow(&mut state);
    let state2: [u32; 8] = state[..8].try_into().unwrap();

    let hash_seed: [u32; 2] = [state2[0], state2[1]];

    // Lazy lookup closure uses mutable EpochContextFull
    let mix_hash = {
        // Need to do the mix inline since we can't easily pass a closure that borrows mut
        let mut mix = init_mix(&hash_seed);
        let period_seed = block_number / PERIOD_LENGTH;
        let period_seed_words = [period_seed as u32, (period_seed >> 32) as u32];
        let initial_rng_state = MixRngState::new(&period_seed_words);

        for i in 0..64u32 {
            let mut rng_state = initial_rng_state.clone();
            let num_items = context.ctx.full_dataset_num_items as u32 / 2;
            let item_index = mix[(i as usize) % NUM_LANES][0] % num_items;

            // Lazy lookup from full dataset (as Hash2048)
            // Each Hash2048 = 2 consecutive Hash1024 items
            let h0 = context.get_dataset_item(item_index * 2);
            let h1 = context.get_dataset_item(item_index * 2 + 1);
            let mut words = [0u32; 64];
            for j in 0..32 {
                words[j] = h0.word32(j);
                words[j + 32] = h1.word32(j);
            }
            let item = Hash2048(words);

            const NUM_WORDS_PER_LANE: usize = 4;
            let max_ops = NUM_CACHE_ACCESSES.max(NUM_MATH_OPERATIONS);

            for op in 0..max_ops {
                if op < NUM_CACHE_ACCESSES {
                    let src = rng_state.next_src();
                    let dst = rng_state.next_dst();
                    let sel = rng_state.rng.next();
                    for lane in mix.iter_mut() {
                        let offset = (lane[src] as usize) % L1_CACHE_NUM_ITEMS;
                        let cache_word = context.ctx.l1_cache[offset];
                        random_merge(&mut lane[dst], cache_word, sel);
                    }
                }
                if op < NUM_MATH_OPERATIONS {
                    let src_rnd =
                        rng_state.rng.next() % (NUM_REGS as u32 * (NUM_REGS as u32 - 1));
                    let src1 = (src_rnd % NUM_REGS as u32) as usize;
                    let mut src2 = (src_rnd / NUM_REGS as u32) as usize;
                    if src2 >= src1 {
                        src2 += 1;
                    }
                    let sel1 = rng_state.rng.next();
                    let dst = rng_state.next_dst();
                    let sel2 = rng_state.rng.next();
                    for lane in mix.iter_mut() {
                        let data = random_math(lane[src1], lane[src2], sel1);
                        random_merge(&mut lane[dst], data, sel2);
                    }
                }
            }

            let mut dsts = [0usize; NUM_WORDS_PER_LANE];
            let mut sels = [0u32; NUM_WORDS_PER_LANE];
            for idx in 0..NUM_WORDS_PER_LANE {
                dsts[idx] = if idx == 0 { 0 } else { rng_state.next_dst() };
                sels[idx] = rng_state.rng.next();
            }
            for (l, lane) in mix.iter_mut().enumerate() {
                let offset = ((l ^ i as usize) % NUM_LANES) * NUM_WORDS_PER_LANE;
                for idx in 0..NUM_WORDS_PER_LANE {
                    let word = item.word32(offset + idx);
                    random_merge(&mut lane[dsts[idx]], word, sels[idx]);
                }
            }
        }

        let mut lane_hash = [0u32; NUM_LANES];
        for (lane, h) in mix.iter().zip(lane_hash.iter_mut()) {
            *h = FNV_OFFSET_BASIS;
            for reg in lane {
                *h = fnv1a(*h, *reg);
            }
        }
        let mut mix_words = [FNV_OFFSET_BASIS; 8];
        for (l, lh) in lane_hash.iter().enumerate() {
            mix_words[l % 8] = fnv1a(mix_words[l % 8], *lh);
        }
        Hash256(mix_words)
    };

    // Stage 2
    let mut state = [0u32; 25];
    state[..8].copy_from_slice(&state2);
    state[8..16].copy_from_slice(&mix_hash.0);
    state[16..25].copy_from_slice(&MEOWCOIN_MEOWPOW[..9]);
    keccak_progpow(&mut state);

    let final_hash = Hash256(state[..8].try_into().unwrap());
    HashResult { final_hash, mix_hash }
}

/// Verify a ProgPoW hash against a boundary and expected mix_hash.
pub fn verify(
    context: &EpochContext,
    block_number: u64,
    header_hash: &Hash256,
    mix_hash: &Hash256,
    nonce: u64,
    boundary: &Hash256,
) -> bool {
    // Stage 1
    let mut state = [0u32; 25];
    state[..8].copy_from_slice(&header_hash.0);
    state[8] = nonce as u32;
    state[9] = (nonce >> 32) as u32;
    state[10..25].copy_from_slice(&MEOWCOIN_MEOWPOW);
    keccak_progpow(&mut state);
    let state2: [u32; 8] = state[..8].try_into().unwrap();

    // Stage 2 with the provided mix_hash
    let mut state = [0u32; 25];
    state[..8].copy_from_slice(&state2);
    state[8..16].copy_from_slice(&mix_hash.0);
    state[16..25].copy_from_slice(&MEOWCOIN_MEOWPOW[..9]);
    keccak_progpow(&mut state);
    let output = Hash256(state[..8].try_into().unwrap());

    if !output.is_less_or_equal(boundary) {
        return false;
    }

    let hash_seed = [state2[0], state2[1]];
    let expected_mix = hash_mix(context, block_number, &hash_seed, calculate_dataset_item_2048);
    expected_mix == *mix_hash
}

/// Light search over ProgPoW.
pub fn search_light(
    context: &EpochContext,
    block_number: u64,
    header_hash: &Hash256,
    boundary: &Hash256,
    start_nonce: u64,
    iterations: usize,
) -> Option<SearchResult> {
    for nonce in start_nonce..start_nonce + iterations as u64 {
        let r = hash(context, block_number, header_hash, nonce);
        if r.final_hash.is_less_or_equal(boundary) {
            return Some(SearchResult { result: r, nonce });
        }
    }
    None
}

/// Full search over ProgPoW using a pre-built full dataset.
pub fn search_full(
    context: &mut EpochContextFull,
    block_number: u64,
    header_hash: &Hash256,
    boundary: &Hash256,
    start_nonce: u64,
    iterations: usize,
) -> Option<SearchResult> {
    for nonce in start_nonce..start_nonce + iterations as u64 {
        let r = hash_full(context, block_number, header_hash, nonce);
        if r.final_hash.is_less_or_equal(boundary) {
            return Some(SearchResult { result: r, nonce });
        }
    }
    None
}
