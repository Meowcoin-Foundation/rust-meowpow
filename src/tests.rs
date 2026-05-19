#[cfg(test)]
mod keccak_tests {
    use crate::keccak::{keccak256, keccak512, keccakf800};

    fn to_hex_256(h: &crate::Hash256) -> String {
        h.to_bytes().iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn to_hex_512(h: &crate::Hash512) -> String {
        h.to_bytes().iter().map(|b| format!("{:02x}", b)).collect()
    }

    // Test text from the C++ unit tests
    const TEST_TEXT: &[u8] = b"As Estha stirred the thick jam he thought Two Thoughts and the Two Thoughts he thought were these: a) Anything can happen to anyone. and b) It is best to be prepared.";

    #[test]
    fn keccak256_empty() {
        let h = keccak256(&[]);
        assert_eq!(
            to_hex_256(&h),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn keccak512_empty() {
        let h = keccak512(&[]);
        assert_eq!(
            to_hex_512(&h),
            "0eab42de4c3ceb9235fc91acffe746b29c29a8c366b7c60e4e67c466f36a4304c00fa9caf9d87976ba469bcbe06713b435f091ef2769fb160cdab33d3670680e"
        );
    }

    #[test]
    fn keccak256_1byte() {
        let h = keccak256(&TEST_TEXT[..1]);
        assert_eq!(
            to_hex_256(&h),
            "03783fac2efed8fbc9ad443e592ee30e61d65f471140c10ca155e937b435b760"
        );
    }

    #[test]
    fn keccak512_1byte() {
        let h = keccak512(&TEST_TEXT[..1]);
        assert_eq!(
            to_hex_512(&h),
            "421a35a60054e5f383b6137e43d44e998f496748cc77258240ccfaa8730b51f40cf47c1bc09c728a8cd4f096731298d51463f15af89543fed478053346260c38"
        );
    }

    #[test]
    fn keccakf800_zero_state() {
        let mut state = [0u32; 25];
        keccakf800(&mut state);
        let expected = [
            0xE531D45D, 0xF404C6FB, 0x23A0BF99, 0xF1F8452F, 0x51FFD042, 0xE539F578, 0xF00B80A7,
            0xAF973664, 0xBF5AF34C, 0x227A2424, 0x88172715, 0x9F685884, 0xB15CD054, 0x1BF4FC0E,
            0x6166FA91, 0x1A9E599A, 0xA3970A1F, 0xAB659687, 0xAFAB8D68, 0xE74B1015, 0x34001A98,
            0x4119EFF3, 0x930A0E76, 0x87B28070, 0x11EFE996,
        ];
        assert_eq!(state, expected);
    }

    #[test]
    fn keccakf800_second_round() {
        let mut state = [0u32; 25];
        keccakf800(&mut state);
        keccakf800(&mut state);
        let expected = [
            0x75BF2D0D, 0x9B610E89, 0xC826AF40, 0x64CD84AB, 0xF905BDD6, 0xBC832835, 0x5F8001B9,
            0x15662CCE, 0x8E38C95E, 0x701FE543, 0x1B544380, 0x89ACDEFF, 0x51EDB5DE, 0x0E9702D9,
            0x6C19AA16, 0xA2913EEE, 0x60754E9A, 0x9819063C, 0xF4709254, 0xD09F9084, 0x772DA259,
            0x1DB35DF7, 0x5AA60162, 0x358825D5, 0xB3783BAB,
        ];
        assert_eq!(state, expected);
    }
}

#[cfg(test)]
mod epoch_tests {
    use crate::epoch::{
        calculate_epoch_seed, calculate_full_dataset_num_items, calculate_light_cache_num_items,
    };

    fn to_hex_256(h: &crate::Hash256) -> String {
        h.to_bytes().iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn epoch_seed_0() {
        let seed = calculate_epoch_seed(0);
        assert_eq!(
            to_hex_256(&seed),
            "0000000000000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn light_cache_size_epoch0() {
        // From C++ test: epoch 0 → light_cache_size = 16776896 bytes
        // num_items = 16776896 / 64 = 262138 (largest prime ≤ 262144)
        let num = calculate_light_cache_num_items(0);
        assert_eq!(num as u64 * 64, 16776896);
    }

    #[test]
    fn full_dataset_size_epoch0() {
        // From C++ test: epoch 0 → full_dataset_size = 1073739904 bytes
        // num_items = 1073739904 / 128 = 8388593 (largest prime ≤ 8388608)
        let num = calculate_full_dataset_num_items(0);
        assert_eq!(num as u64 * 128, 1073739904);
    }

    #[test]
    fn light_cache_size_epoch14() {
        // 18611392 / 64 = 290803
        let num = calculate_light_cache_num_items(14);
        assert_eq!(num as u64 * 64, 18611392);
    }
}

#[cfg(test)]
mod bit_manipulation_tests {
    use crate::bit_manipulation::*;

    #[test]
    fn fnv1_basic() {
        assert_eq!(fnv1(0, 0), 0);
        assert_eq!(fnv1(1, 0), FNV_PRIME);
        assert_eq!(fnv1(0, 1), 1);
        // (FNV_PRIME * FNV_PRIME) ^ FNV_PRIME
        assert_eq!(
            fnv1(FNV_PRIME, FNV_PRIME),
            FNV_PRIME.wrapping_mul(FNV_PRIME) ^ FNV_PRIME
        );
    }

    #[test]
    fn fnv1a_basic() {
        assert_eq!(fnv1a(0, 0), 0);
        assert_eq!(fnv1a(FNV_OFFSET_BASIS, 0), FNV_OFFSET_BASIS.wrapping_mul(FNV_PRIME));
    }

    #[test]
    fn rotl32_basic() {
        assert_eq!(rotl32(1, 1), 2);
        assert_eq!(rotl32(0x80000000, 1), 1);
        assert_eq!(rotl32(0x12345678, 0), 0x12345678);
    }

    #[test]
    fn mul_hi32_basic() {
        assert_eq!(mul_hi32(0xFFFFFFFF, 0xFFFFFFFF), 0xFFFFFFFE);
        assert_eq!(mul_hi32(1, 1), 0);
    }
}

#[cfg(test)]
mod kiss99_tests {
    use crate::kiss99::Kiss99;

    #[test]
    fn default_sequence() {
        let mut rng = Kiss99::default_state();
        // First values from the specification
        let first = rng.next();
        // Just verify it produces non-zero values and doesn't panic
        assert_ne!(first, 0);
    }

    #[test]
    fn custom_seed() {
        let mut rng = Kiss99::new(1, 2, 3, 4);
        let v = rng.next();
        assert_ne!(v, 0);
    }
}

#[cfg(test)]
mod hash_type_tests {
    use crate::Hash256;

    #[test]
    fn hash256_bytes_roundtrip() {
        let bytes: [u8; 32] = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
            23, 24, 25, 26, 27, 28, 29, 30, 31,
        ];
        let h = Hash256::from_bytes(&bytes);
        assert_eq!(h.to_bytes(), bytes);
    }

    #[test]
    fn hash256_is_less_or_equal() {
        let a = Hash256::from_bytes(&[0u8; 32]);
        let b = Hash256::from_bytes(&[0xFF; 32]);
        assert!(a.is_less_or_equal(&b));
        assert!(!b.is_less_or_equal(&a));
        assert!(a.is_less_or_equal(&a));
    }

    #[test]
    fn hash256_word32_access() {
        let bytes: [u8; 32] = [
            0x01, 0x02, 0x03, 0x04, // word32[0] = 0x04030201 (LE)
            0x05, 0x06, 0x07, 0x08, // word32[1] = 0x08070605
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let h = Hash256::from_bytes(&bytes);
        assert_eq!(h.word32(0), 0x04030201u32);
        assert_eq!(h.word32(1), 0x08070605u32);
    }
}

/// Integration tests against real Meowcoin chain blocks.
///
/// Block structure (120 bytes):
///   nVersion(4) + hashPrevBlock(32) + hashMerkleRoot(32) + nTime(4) + nBits(4)
///   + nHeight(4) + nNonce64(8) + mix_hash(32)
///
/// header_hash = SHA256d(first 80 bytes), then reversed via Bitcoin's GetHex/to_hash256 convention.
/// mix_hash passed to the algorithm = GetHex() of the stored uint256 (reversed from raw block bytes).
/// final_hash.to_bytes() hex == block chain hash display string.
#[cfg(test)]
mod chain_tests {
    use crate::hash_types::Hash256;
    use crate::meowpow::light_verify;

    fn to_hex_256(h: &Hash256) -> String {
        h.to_bytes().iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn hash256_from_hex(hex: &str) -> Hash256 {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        Hash256::from_bytes(bytes.as_slice().try_into().unwrap())
    }

    // Block 801212 — first MEOWPOW block (nTime=1710799584 >= activation 1710799200)
    // Raw block hex first 240 chars (120 bytes):
    //   00000030...e0baf865ffff0020bc390c00b91ec8cb3167a9910da07cfb8e0dfe83cadc896de3734421fcb72e57b9842d42c5e22448463a5cd8
    //
    // header_hash = SHA256d(bytes[0..80]) then GetHex():
    //   SHA256d raw = abf935d4ff25f32f2755311dc047a9d2adcc69f2cb76371f1f72e387f3482f15
    //   GetHex()    = 152f48f387e3721f1f3776cbf269ccadd2a947c01d3155272ff325ffd435f9ab
    //
    // mix_hash for algorithm = GetHex() of stored uint256 (raw block bytes reversed):
    //   raw bytes = 0da07cfb8e0dfe83cadc896de3734421fcb72e57b9842d42c5e22448463a5cd8
    //   GetHex()  = d85c3a464824e2c5422d84b9572eb7fc214473e36d89dcca83fe0d8efb7ca00d

    const HEADER_HASH_HEX: &str =
        "152f48f387e3721f1f3776cbf269ccadd2a947c01d3155272ff325ffd435f9ab";
    const MIX_HASH_HEX: &str =
        "d85c3a464824e2c5422d84b9572eb7fc214473e36d89dcca83fe0d8efb7ca00d";
    const NONCE: u64 = 0x91a96731cbc81eb9;
    const EXPECTED_FINAL_HASH: &str =
        "00d8831507383053c60392b83110ad7ad702090e153597bbad49d78bf395830c";

    /// Fast path: two-stage keccakf800 only, no DAG.
    /// Corresponds to MEOWPOWHash_OnlyMix() in the Meowcoin daemon.
    #[test]
    fn light_verify_block_801212() {
        let header_hash = hash256_from_hex(HEADER_HASH_HEX);
        let mix_hash = hash256_from_hex(MIX_HASH_HEX);
        let result = light_verify(&header_hash, &mix_hash, NONCE);
        assert_eq!(to_hex_256(&result), EXPECTED_FINAL_HASH);
    }

    /// Full ProgPoW hash with light-cache DAG computation.
    /// Block 801212, epoch 106 (801212 / 7500 = 106).
    /// Builds epoch context (may take ~30–60s) and verifies both mix_hash and final_hash.
    #[test]
    #[ignore]
    fn progpow_hash_block_801212() {
        use crate::epoch::create_epoch_context;
        use crate::progpow;

        let context = create_epoch_context(106);
        let header_hash = hash256_from_hex(HEADER_HASH_HEX);
        let result = progpow::hash(&context, 801212, &header_hash, NONCE);
        assert_eq!(to_hex_256(&result.mix_hash), MIX_HASH_HEX);
        assert_eq!(to_hex_256(&result.final_hash), EXPECTED_FINAL_HASH);
    }

    // Block 830000 — epoch 110 (= DAGCHANGE_EPOCH), exercises the meow_epoch * 4 path.
    // header_hash = SHA256d(bytes[0..80]) reversed
    // mix_hash = raw block mix_hash bytes reversed (GetHex convention)
    // nonce from raw block bytes[80..88] little-endian
    const B830_HEADER_HASH_HEX: &str =
        "cdb5df936168181306eaf41bca661f5b13d2b805c89f66be91bf14409df956c2";
    const B830_MIX_HASH_HEX: &str =
        "6a81ab658556e0f4436968326c6c128a911ba20e5913b0e14ab8f2b3113f2aad";
    const B830_NONCE: u64 = 0x815404061effffb7;
    const B830_EXPECTED_FINAL_HASH: &str =
        "00000000001a87e36d7bc8401cbd1264f87692b383a136c92f88b0dcb34b03dd";

    #[test]
    fn light_verify_block_830000() {
        let header_hash = hash256_from_hex(B830_HEADER_HASH_HEX);
        let mix_hash = hash256_from_hex(B830_MIX_HASH_HEX);
        let result = light_verify(&header_hash, &mix_hash, B830_NONCE);
        assert_eq!(to_hex_256(&result), B830_EXPECTED_FINAL_HASH);
    }

    /// Full ProgPoW hash for block 830000, epoch 110 (DAGCHANGE_EPOCH).
    /// meow_epoch = 110 * 4 = 440 → large cache (~74 MB), may take several minutes.
    #[test]
    #[ignore]
    fn progpow_hash_block_830000() {
        use crate::epoch::create_epoch_context;
        use crate::progpow;

        let context = create_epoch_context(110);
        let header_hash = hash256_from_hex(B830_HEADER_HASH_HEX);
        let result = progpow::hash(&context, 830000, &header_hash, B830_NONCE);
        assert_eq!(to_hex_256(&result.mix_hash), B830_MIX_HASH_HEX);
        assert_eq!(to_hex_256(&result.final_hash), B830_EXPECTED_FINAL_HASH);
    }
}
