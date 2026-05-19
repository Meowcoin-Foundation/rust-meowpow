# rust-meowpow

A pure-Rust implementation of the Meowcoin Proof-of-Work algorithm (MeowPoW), ported from the [cpp-meowpow](https://github.com/cdonnachie/cpp-meowpow) C++ reference implementation.

## What it implements

MeowPoW is an ASIC-resistant proof-of-work used by [Meowcoin](https://meowcoin.org). It is a variant of ProgPoW built on Keccak-f[800] with a "MEOWCOINMEOWPOW" domain constant. There are two verification paths:

- **Light verify** — two-stage Keccak-f[800] only; validates a block given the stored `mix_hash`. No DAG required. This is the fast path used by most validators.
- **Full hash** — builds an epoch-sized light cache, computes DAG items on-the-fly (or from a pre-built dataset), and runs 64 rounds of the ProgPoW mix loop. Used for mining.

Both paths are verified against real Meowcoin mainnet blocks, including a post-`DAGCHANGE_EPOCH` (epoch ≥ 110) block where the cache scales 4×.

## Modules

| Module | Description |
|---|---|
| `hash_types` | `Hash256`, `Hash512`, `Hash1024`, `Hash2048` — backed by `[u32; N]` in LE word order |
| `keccak` | `keccak256`, `keccak512` sponge; `keccakf800` and `keccakf1600` permutations |
| `bit_manipulation` | `fnv1`, `fnv1a`, `rotl32`, `rotr32`, `mul_hi32`, `clz32`, `popcount32` |
| `kiss99` | KISS99 PRNG |
| `primes` | Largest-prime-below-N finder (used for cache/dataset sizing) |
| `epoch` | Epoch context, light cache, DAG item computation |
| `meowpow` | Core MeowPoW hash, verify, search, and `light_verify` |
| `progpow` | Full ProgPoW hash, verify, and search |

## Usage

```rust
use meowpow::{create_epoch_context, get_epoch_number, light_verify, meowpow_verify, Hash256};

// Fast light verification (no DAG)
let final_hash = light_verify(&header_hash, &mix_hash, nonce);

// Full verification with DAG
let epoch = get_epoch_number(block_number);
let context = create_epoch_context(epoch);
let valid = meowpow_verify(&context, &header_hash, &mix_hash, nonce, &boundary);
```

## Running tests

```sh
# Unit tests + fast chain tests (~1s)
cargo test

# Full DAG-based chain tests (epoch 106, ~7s; epoch 110, ~15s)
cargo test -- --ignored
```

The `--ignored` tests build the full light cache for epochs 106 and 110 and verify both `mix_hash` and `final_hash` against real mainnet blocks.

## Key constants

| Constant | Value |
|---|---|
| `EPOCH_LENGTH` | 7500 blocks |
| `DAGCHANGE_EPOCH` | 110 (cache/dataset scales 4× above this) |
| `FULL_DATASET_ITEM_PARENTS` | 512 |
| `NUM_DATASET_ACCESSES` | 64 |
| `L1_CACHE_SIZE` | 16 KB |

## License

Apache License 2.0. See [LICENSE](LICENSE).

This is a derivative work of [cpp-meowpow](https://github.com/cdonnachie/cpp-meowpow) by Paweł Bylica and contributors.
