// Epoch context management, DAG building, and dataset item computation.
// Port of meowpow.cpp's context/cache/dataset logic.

use crate::bit_manipulation::fnv1;
use crate::hash_types::{Hash1024, Hash2048, Hash256, Hash512};
use crate::keccak::{keccak256, keccak512};
use crate::primes::find_largest_prime;

// --- Internal constants ---
const LIGHT_CACHE_INIT_SIZE: i32 = 1 << 24;
const LIGHT_CACHE_GROWTH: i32 = 1 << 17;
const LIGHT_CACHE_ROUNDS: usize = 3;
const FULL_DATASET_INIT_SIZE: i32 = 1 << 30;
const FULL_DATASET_GROWTH: i32 = 1 << 23;
pub const FULL_DATASET_ITEM_PARENTS: u32 = 512;
pub const DAGCHANGE_EPOCH: i32 = 110;
pub const NUM_DATASET_ACCESSES: u32 = 64;
pub const EPOCH_LENGTH: i32 = 7500;

/// L1 cache size in bytes (used by ProgPoW).
pub const L1_CACHE_SIZE: usize = 16 * 1024;
/// Number of u32 items in the L1 cache.
pub const L1_CACHE_NUM_ITEMS: usize = L1_CACHE_SIZE / 4;

pub struct EpochContext {
    pub epoch_number: i32,
    pub light_cache_num_items: i32,
    pub light_cache: Vec<Hash512>,
    /// L1 cache for ProgPoW (16 KB as u32 words).
    pub l1_cache: Vec<u32>,
    pub full_dataset_num_items: i32,
}

pub struct EpochContextFull {
    pub ctx: EpochContext,
    /// Full dataset, indexed by hash1024 item index.
    /// Zero word64s[0] means the item has not been computed yet (lazy init).
    pub full_dataset: Vec<Hash1024>,
}

pub fn calculate_epoch_seed(epoch_number: i32) -> Hash256 {
    let mut seed = Hash256::default();
    for _ in 0..epoch_number {
        seed = keccak256(&seed.to_bytes());
    }
    seed
}

pub fn calculate_light_cache_num_items(epoch_number: i32) -> i32 {
    const ITEM_SIZE: i32 = 64; // sizeof(Hash512)
    const NUM_ITEMS_INIT: i32 = LIGHT_CACHE_INIT_SIZE / ITEM_SIZE;
    const NUM_ITEMS_GROWTH: i32 = LIGHT_CACHE_GROWTH / ITEM_SIZE;
    let upper_bound = NUM_ITEMS_INIT + epoch_number * NUM_ITEMS_GROWTH;
    find_largest_prime(upper_bound)
}

pub fn calculate_full_dataset_num_items(epoch_number: i32) -> i32 {
    const ITEM_SIZE: i32 = 128; // sizeof(Hash1024)
    const NUM_ITEMS_INIT: i32 = FULL_DATASET_INIT_SIZE / ITEM_SIZE;
    const NUM_ITEMS_GROWTH: i32 = FULL_DATASET_GROWTH / ITEM_SIZE;
    let upper_bound = NUM_ITEMS_INIT + epoch_number * NUM_ITEMS_GROWTH;
    find_largest_prime(upper_bound)
}

pub fn build_light_cache(num_items: i32, seed: &Hash256) -> Vec<Hash512> {
    let n = num_items as usize;
    let mut cache = vec![Hash512::default(); n];

    let mut item = keccak512(&seed.to_bytes());
    cache[0] = item;
    for slot in cache.iter_mut().skip(1) {
        item = keccak512(&item.to_bytes());
        *slot = item;
    }

    for _ in 0..LIGHT_CACHE_ROUNDS {
        for i in 0..n {
            let index_limit = n as u32;
            let t = cache[i].word32(0);
            let v = (t % index_limit) as usize;
            let w = ((n as u32 + i as u32 - 1) % index_limit) as usize;
            let x = cache[v].bitwise_xor(&cache[w]);
            cache[i] = keccak512(&x.to_bytes());
        }
    }

    cache
}

struct ItemState<'a> {
    cache: &'a [Hash512],
    num_cache_items: i64,
    seed: u32,
    mix: Hash512,
}

impl<'a> ItemState<'a> {
    fn new(cache: &'a [Hash512], num_cache_items: i64, index: i64) -> Self {
        let seed = index as u32;
        let mut mix = cache[(index % num_cache_items) as usize];
        mix.0[0] ^= seed; // le::uint32(seed) is a no-op on LE
        mix = keccak512(&mix.to_bytes());
        ItemState { cache, num_cache_items, seed, mix }
    }

    fn update(&mut self, round: u32) {
        let t = fnv1(self.seed ^ round, self.mix.0[round as usize % 16]);
        let parent_index = (t as i64 % self.num_cache_items).unsigned_abs() as usize;
        self.mix = fnv1_hash512(&self.mix, &self.cache[parent_index]);
    }

    fn final_hash(&self) -> Hash512 {
        keccak512(&self.mix.to_bytes())
    }
}

fn fnv1_hash512(u: &Hash512, v: &Hash512) -> Hash512 {
    let mut r = Hash512::default();
    for i in 0..16 {
        r.0[i] = fnv1(u.0[i], v.0[i]);
    }
    r
}

pub fn calculate_dataset_item_512(context: &EpochContext, index: i64) -> Hash512 {
    let mut item = ItemState::new(
        &context.light_cache,
        context.light_cache_num_items as i64,
        index,
    );
    for j in 0..FULL_DATASET_ITEM_PARENTS {
        item.update(j);
    }
    item.final_hash()
}

pub fn calculate_dataset_item_1024(context: &EpochContext, index: u32) -> Hash1024 {
    let num = context.light_cache_num_items as i64;
    let cache = &context.light_cache;
    let mut item0 = ItemState::new(cache, num, index as i64 * 2);
    let mut item1 = ItemState::new(cache, num, index as i64 * 2 + 1);
    for j in 0..FULL_DATASET_ITEM_PARENTS {
        item0.update(j);
        item1.update(j);
    }
    Hash1024([item0.final_hash(), item1.final_hash()])
}

pub fn calculate_dataset_item_2048(context: &EpochContext, index: u32) -> Hash2048 {
    let num = context.light_cache_num_items as i64;
    let cache = &context.light_cache;
    let mut item0 = ItemState::new(cache, num, index as i64 * 4);
    let mut item1 = ItemState::new(cache, num, index as i64 * 4 + 1);
    let mut item2 = ItemState::new(cache, num, index as i64 * 4 + 2);
    let mut item3 = ItemState::new(cache, num, index as i64 * 4 + 3);
    for j in 0..FULL_DATASET_ITEM_PARENTS {
        item0.update(j);
        item1.update(j);
        item2.update(j);
        item3.update(j);
    }
    let h0 = item0.final_hash();
    let h1 = item1.final_hash();
    let h2 = item2.final_hash();
    let h3 = item3.final_hash();
    let mut words = [0u32; 64];
    words[0..16].copy_from_slice(&h0.0);
    words[16..32].copy_from_slice(&h1.0);
    words[32..48].copy_from_slice(&h2.0);
    words[48..64].copy_from_slice(&h3.0);
    Hash2048(words)
}

/// Create a light epoch context (no full dataset).
pub fn create_epoch_context(epoch_number: i32) -> EpochContext {
    let meow_epoch = if epoch_number >= DAGCHANGE_EPOCH {
        epoch_number * 4
    } else {
        epoch_number
    };

    let light_cache_num_items = calculate_light_cache_num_items(meow_epoch);
    let full_dataset_num_items = calculate_full_dataset_num_items(meow_epoch);
    let epoch_seed = calculate_epoch_seed(epoch_number);
    let light_cache = build_light_cache(light_cache_num_items, &epoch_seed);

    // Build the L1 cache (16 KB) from the first 64 Hash2048 items.
    let mut l1_cache = vec![0u32; L1_CACHE_NUM_ITEMS];

    let temp_ctx = EpochContext {
        epoch_number,
        light_cache_num_items,
        light_cache,
        l1_cache: vec![],
        full_dataset_num_items,
    };

    const HASH2048_WORDS: usize = 64; // sizeof(Hash2048) / 4
    let num_l1_items = L1_CACHE_SIZE / (HASH2048_WORDS * 4); // 64
    for i in 0..num_l1_items {
        let item = calculate_dataset_item_2048(&temp_ctx, i as u32);
        l1_cache[i * HASH2048_WORDS..(i + 1) * HASH2048_WORDS]
            .copy_from_slice(&item.0);
    }

    EpochContext {
        epoch_number,
        light_cache_num_items,
        light_cache: temp_ctx.light_cache,
        l1_cache,
        full_dataset_num_items,
    }
}

/// Create a full epoch context. The full dataset is lazily initialized on first access.
pub fn create_epoch_context_full(epoch_number: i32) -> EpochContextFull {
    let ctx = create_epoch_context(epoch_number);
    let n = ctx.full_dataset_num_items as usize;
    EpochContextFull {
        full_dataset: vec![Hash1024::default(); n],
        ctx,
    }
}

impl EpochContextFull {
    /// Lazy lookup: compute and cache a dataset item on first access.
    pub fn get_dataset_item(&mut self, index: u32) -> Hash1024 {
        let item = &mut self.full_dataset[index as usize];
        if item.word64(0) == 0 {
            *item = calculate_dataset_item_1024(&self.ctx, index);
        }
        *item
    }
}
