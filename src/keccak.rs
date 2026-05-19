// Keccak-f[1600] and Keccak-f[800] permutations, plus sponge construction.
// Direct port of keccakf1600.c, keccakf800.c, and keccak.c.

use crate::hash_types::{Hash256, Hash512};

#[inline(always)]
fn rol64(x: u64, s: u32) -> u64 {
    x.rotate_left(s)
}

#[inline(always)]
fn rol32(x: u32, s: u32) -> u32 {
    x.rotate_left(s)
}

const ROUND_CONSTANTS_1600: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const ROUND_CONSTANTS_800: [u32; 22] = [
    0x00000001, 0x00008082, 0x0000808A, 0x80008000, 0x0000808B, 0x80000001, 0x80008081,
    0x00008009, 0x0000008A, 0x00000088, 0x80008009, 0x8000000A, 0x8000808B, 0x0000008B,
    0x00008089, 0x00008003, 0x00008002, 0x00000080, 0x0000800A, 0x8000000A, 0x80008081,
    0x00008080,
];

pub fn keccakf1600(state: &mut [u64; 25]) {
    let mut aba = state[0];
    let mut abe = state[1];
    let mut abi = state[2];
    let mut abo = state[3];
    let mut abu = state[4];
    let mut aga = state[5];
    let mut age = state[6];
    let mut agi = state[7];
    let mut ago = state[8];
    let mut agu = state[9];
    let mut aka = state[10];
    let mut ake = state[11];
    let mut aki = state[12];
    let mut ako = state[13];
    let mut aku = state[14];
    let mut ama = state[15];
    let mut ame = state[16];
    let mut ami = state[17];
    let mut amo = state[18];
    let mut amu = state[19];
    let mut asa = state[20];
    let mut ase = state[21];
    let mut asi = state[22];
    let mut aso = state[23];
    let mut asu = state[24];

    let mut round = 0usize;
    while round < 24 {
        // Round (round + 0): A -> E
        let ba = aba ^ aga ^ aka ^ ama ^ asa;
        let be = abe ^ age ^ ake ^ ame ^ ase;
        let bi = abi ^ agi ^ aki ^ ami ^ asi;
        let bo = abo ^ ago ^ ako ^ amo ^ aso;
        let bu = abu ^ agu ^ aku ^ amu ^ asu;

        let da = bu ^ rol64(be, 1);
        let de = ba ^ rol64(bi, 1);
        let di = be ^ rol64(bo, 1);
        let doo = bi ^ rol64(bu, 1);
        let du = bo ^ rol64(ba, 1);

        let ba = aba ^ da;
        let be = rol64(age ^ de, 44);
        let bi = rol64(aki ^ di, 43);
        let bo = rol64(amo ^ doo, 21);
        let bu = rol64(asu ^ du, 14);
        let eba = ba ^ (!be & bi) ^ ROUND_CONSTANTS_1600[round];
        let ebe = be ^ (!bi & bo);
        let ebi = bi ^ (!bo & bu);
        let ebo = bo ^ (!bu & ba);
        let ebu = bu ^ (!ba & be);

        let ba = rol64(abo ^ doo, 28);
        let be = rol64(agu ^ du, 20);
        let bi = rol64(aka ^ da, 3);
        let bo = rol64(ame ^ de, 45);
        let bu = rol64(asi ^ di, 61);
        let ega = ba ^ (!be & bi);
        let ege = be ^ (!bi & bo);
        let egi = bi ^ (!bo & bu);
        let ego = bo ^ (!bu & ba);
        let egu = bu ^ (!ba & be);

        let ba = rol64(abe ^ de, 1);
        let be = rol64(agi ^ di, 6);
        let bi = rol64(ako ^ doo, 25);
        let bo = rol64(amu ^ du, 8);
        let bu = rol64(asa ^ da, 18);
        let eka = ba ^ (!be & bi);
        let eke = be ^ (!bi & bo);
        let eki = bi ^ (!bo & bu);
        let eko = bo ^ (!bu & ba);
        let eku = bu ^ (!ba & be);

        let ba = rol64(abu ^ du, 27);
        let be = rol64(aga ^ da, 36);
        let bi = rol64(ake ^ de, 10);
        let bo = rol64(ami ^ di, 15);
        let bu = rol64(aso ^ doo, 56);
        let ema = ba ^ (!be & bi);
        let eme = be ^ (!bi & bo);
        let emi = bi ^ (!bo & bu);
        let emo = bo ^ (!bu & ba);
        let emu = bu ^ (!ba & be);

        let ba = rol64(abi ^ di, 62);
        let be = rol64(ago ^ doo, 55);
        let bi = rol64(aku ^ du, 39);
        let bo = rol64(ama ^ da, 41);
        let bu = rol64(ase ^ de, 2);
        let esa = ba ^ (!be & bi);
        let ese = be ^ (!bi & bo);
        let esi = bi ^ (!bo & bu);
        let eso = bo ^ (!bu & ba);
        let esu = bu ^ (!ba & be);

        // Round (round + 1): E -> A
        let ba = eba ^ ega ^ eka ^ ema ^ esa;
        let be = ebe ^ ege ^ eke ^ eme ^ ese;
        let bi = ebi ^ egi ^ eki ^ emi ^ esi;
        let bo = ebo ^ ego ^ eko ^ emo ^ eso;
        let bu = ebu ^ egu ^ eku ^ emu ^ esu;

        let da = bu ^ rol64(be, 1);
        let de = ba ^ rol64(bi, 1);
        let di = be ^ rol64(bo, 1);
        let doo = bi ^ rol64(bu, 1);
        let du = bo ^ rol64(ba, 1);

        let ba = eba ^ da;
        let be = rol64(ege ^ de, 44);
        let bi = rol64(eki ^ di, 43);
        let bo = rol64(emo ^ doo, 21);
        let bu = rol64(esu ^ du, 14);
        aba = ba ^ (!be & bi) ^ ROUND_CONSTANTS_1600[round + 1];
        abe = be ^ (!bi & bo);
        abi = bi ^ (!bo & bu);
        abo = bo ^ (!bu & ba);
        abu = bu ^ (!ba & be);

        let ba = rol64(ebo ^ doo, 28);
        let be = rol64(egu ^ du, 20);
        let bi = rol64(eka ^ da, 3);
        let bo = rol64(eme ^ de, 45);
        let bu = rol64(esi ^ di, 61);
        aga = ba ^ (!be & bi);
        age = be ^ (!bi & bo);
        agi = bi ^ (!bo & bu);
        ago = bo ^ (!bu & ba);
        agu = bu ^ (!ba & be);

        let ba = rol64(ebe ^ de, 1);
        let be = rol64(egi ^ di, 6);
        let bi = rol64(eko ^ doo, 25);
        let bo = rol64(emu ^ du, 8);
        let bu = rol64(esa ^ da, 18);
        aka = ba ^ (!be & bi);
        ake = be ^ (!bi & bo);
        aki = bi ^ (!bo & bu);
        ako = bo ^ (!bu & ba);
        aku = bu ^ (!ba & be);

        let ba = rol64(ebu ^ du, 27);
        let be = rol64(ega ^ da, 36);
        let bi = rol64(eke ^ de, 10);
        let bo = rol64(emi ^ di, 15);
        let bu = rol64(eso ^ doo, 56);
        ama = ba ^ (!be & bi);
        ame = be ^ (!bi & bo);
        ami = bi ^ (!bo & bu);
        amo = bo ^ (!bu & ba);
        amu = bu ^ (!ba & be);

        let ba = rol64(ebi ^ di, 62);
        let be = rol64(ego ^ doo, 55);
        let bi = rol64(eku ^ du, 39);
        let bo = rol64(ema ^ da, 41);
        let bu = rol64(ese ^ de, 2);
        asa = ba ^ (!be & bi);
        ase = be ^ (!bi & bo);
        asi = bi ^ (!bo & bu);
        aso = bo ^ (!bu & ba);
        asu = bu ^ (!ba & be);

        round += 2;
    }

    state[0] = aba;
    state[1] = abe;
    state[2] = abi;
    state[3] = abo;
    state[4] = abu;
    state[5] = aga;
    state[6] = age;
    state[7] = agi;
    state[8] = ago;
    state[9] = agu;
    state[10] = aka;
    state[11] = ake;
    state[12] = aki;
    state[13] = ako;
    state[14] = aku;
    state[15] = ama;
    state[16] = ame;
    state[17] = ami;
    state[18] = amo;
    state[19] = amu;
    state[20] = asa;
    state[21] = ase;
    state[22] = asi;
    state[23] = aso;
    state[24] = asu;
}

pub fn keccakf800(state: &mut [u32; 25]) {
    let mut aba = state[0];
    let mut abe = state[1];
    let mut abi = state[2];
    let mut abo = state[3];
    let mut abu = state[4];
    let mut aga = state[5];
    let mut age = state[6];
    let mut agi = state[7];
    let mut ago = state[8];
    let mut agu = state[9];
    let mut aka = state[10];
    let mut ake = state[11];
    let mut aki = state[12];
    let mut ako = state[13];
    let mut aku = state[14];
    let mut ama = state[15];
    let mut ame = state[16];
    let mut ami = state[17];
    let mut amo = state[18];
    let mut amu = state[19];
    let mut asa = state[20];
    let mut ase = state[21];
    let mut asi = state[22];
    let mut aso = state[23];
    let mut asu = state[24];

    let mut round = 0usize;
    while round < 22 {
        // Round (round + 0): A -> E
        let ba = aba ^ aga ^ aka ^ ama ^ asa;
        let be = abe ^ age ^ ake ^ ame ^ ase;
        let bi = abi ^ agi ^ aki ^ ami ^ asi;
        let bo = abo ^ ago ^ ako ^ amo ^ aso;
        let bu = abu ^ agu ^ aku ^ amu ^ asu;

        let da = bu ^ rol32(be, 1);
        let de = ba ^ rol32(bi, 1);
        let di = be ^ rol32(bo, 1);
        let doo = bi ^ rol32(bu, 1);
        let du = bo ^ rol32(ba, 1);

        let ba = aba ^ da;
        let be = rol32(age ^ de, 12);
        let bi = rol32(aki ^ di, 11);
        let bo = rol32(amo ^ doo, 21);
        let bu = rol32(asu ^ du, 14);
        let eba = ba ^ (!be & bi) ^ ROUND_CONSTANTS_800[round];
        let ebe = be ^ (!bi & bo);
        let ebi = bi ^ (!bo & bu);
        let ebo = bo ^ (!bu & ba);
        let ebu = bu ^ (!ba & be);

        let ba = rol32(abo ^ doo, 28);
        let be = rol32(agu ^ du, 20);
        let bi = rol32(aka ^ da, 3);
        let bo = rol32(ame ^ de, 13);
        let bu = rol32(asi ^ di, 29);
        let ega = ba ^ (!be & bi);
        let ege = be ^ (!bi & bo);
        let egi = bi ^ (!bo & bu);
        let ego = bo ^ (!bu & ba);
        let egu = bu ^ (!ba & be);

        let ba = rol32(abe ^ de, 1);
        let be = rol32(agi ^ di, 6);
        let bi = rol32(ako ^ doo, 25);
        let bo = rol32(amu ^ du, 8);
        let bu = rol32(asa ^ da, 18);
        let eka = ba ^ (!be & bi);
        let eke = be ^ (!bi & bo);
        let eki = bi ^ (!bo & bu);
        let eko = bo ^ (!bu & ba);
        let eku = bu ^ (!ba & be);

        let ba = rol32(abu ^ du, 27);
        let be = rol32(aga ^ da, 4);
        let bi = rol32(ake ^ de, 10);
        let bo = rol32(ami ^ di, 15);
        let bu = rol32(aso ^ doo, 24);
        let ema = ba ^ (!be & bi);
        let eme = be ^ (!bi & bo);
        let emi = bi ^ (!bo & bu);
        let emo = bo ^ (!bu & ba);
        let emu = bu ^ (!ba & be);

        let ba = rol32(abi ^ di, 30);
        let be = rol32(ago ^ doo, 23);
        let bi = rol32(aku ^ du, 7);
        let bo = rol32(ama ^ da, 9);
        let bu = rol32(ase ^ de, 2);
        let esa = ba ^ (!be & bi);
        let ese = be ^ (!bi & bo);
        let esi = bi ^ (!bo & bu);
        let eso = bo ^ (!bu & ba);
        let esu = bu ^ (!ba & be);

        // Round (round + 1): E -> A
        let ba = eba ^ ega ^ eka ^ ema ^ esa;
        let be = ebe ^ ege ^ eke ^ eme ^ ese;
        let bi = ebi ^ egi ^ eki ^ emi ^ esi;
        let bo = ebo ^ ego ^ eko ^ emo ^ eso;
        let bu = ebu ^ egu ^ eku ^ emu ^ esu;

        let da = bu ^ rol32(be, 1);
        let de = ba ^ rol32(bi, 1);
        let di = be ^ rol32(bo, 1);
        let doo = bi ^ rol32(bu, 1);
        let du = bo ^ rol32(ba, 1);

        let ba = eba ^ da;
        let be = rol32(ege ^ de, 12);
        let bi = rol32(eki ^ di, 11);
        let bo = rol32(emo ^ doo, 21);
        let bu = rol32(esu ^ du, 14);
        aba = ba ^ (!be & bi) ^ ROUND_CONSTANTS_800[round + 1];
        abe = be ^ (!bi & bo);
        abi = bi ^ (!bo & bu);
        abo = bo ^ (!bu & ba);
        abu = bu ^ (!ba & be);

        let ba = rol32(ebo ^ doo, 28);
        let be = rol32(egu ^ du, 20);
        let bi = rol32(eka ^ da, 3);
        let bo = rol32(eme ^ de, 13);
        let bu = rol32(esi ^ di, 29);
        aga = ba ^ (!be & bi);
        age = be ^ (!bi & bo);
        agi = bi ^ (!bo & bu);
        ago = bo ^ (!bu & ba);
        agu = bu ^ (!ba & be);

        let ba = rol32(ebe ^ de, 1);
        let be = rol32(egi ^ di, 6);
        let bi = rol32(eko ^ doo, 25);
        let bo = rol32(emu ^ du, 8);
        let bu = rol32(esa ^ da, 18);
        aka = ba ^ (!be & bi);
        ake = be ^ (!bi & bo);
        aki = bi ^ (!bo & bu);
        ako = bo ^ (!bu & ba);
        aku = bu ^ (!ba & be);

        let ba = rol32(ebu ^ du, 27);
        let be = rol32(ega ^ da, 4);
        let bi = rol32(eke ^ de, 10);
        let bo = rol32(emi ^ di, 15);
        let bu = rol32(eso ^ doo, 24);
        ama = ba ^ (!be & bi);
        ame = be ^ (!bi & bo);
        ami = bi ^ (!bo & bu);
        amo = bo ^ (!bu & ba);
        amu = bu ^ (!ba & be);

        let ba = rol32(ebi ^ di, 30);
        let be = rol32(ego ^ doo, 23);
        let bi = rol32(eku ^ du, 7);
        let bo = rol32(ema ^ da, 9);
        let bu = rol32(ese ^ de, 2);
        asa = ba ^ (!be & bi);
        ase = be ^ (!bi & bo);
        asi = bi ^ (!bo & bu);
        aso = bo ^ (!bu & ba);
        asu = bu ^ (!ba & be);

        round += 2;
    }

    state[0] = aba;
    state[1] = abe;
    state[2] = abi;
    state[3] = abo;
    state[4] = abu;
    state[5] = aga;
    state[6] = age;
    state[7] = agi;
    state[8] = ago;
    state[9] = agu;
    state[10] = aka;
    state[11] = ake;
    state[12] = aki;
    state[13] = ako;
    state[14] = aku;
    state[15] = ama;
    state[16] = ame;
    state[17] = ami;
    state[18] = amo;
    state[19] = amu;
    state[20] = asa;
    state[21] = ase;
    state[22] = asi;
    state[23] = aso;
    state[24] = asu;
}

/// Keccak sponge construction. Port of keccak.c's keccak() function.
fn keccak_sponge(bits: usize, data: &[u8]) -> Vec<u8> {
    let hash_size = bits / 8;
    let block_size = (1600 - bits * 2) / 8;

    let mut state = [0u64; 25];
    let mut pos = 0usize;
    let mut remaining = data.len();

    // Absorb full blocks
    while remaining >= block_size {
        for i in 0..(block_size / 8) {
            let word =
                u64::from_le_bytes(data[pos + 8 * i..pos + 8 * i + 8].try_into().unwrap());
            state[i] ^= word;
        }
        keccakf1600(&mut state);
        pos += block_size;
        remaining -= block_size;
    }

    // Absorb remaining full words
    let mut state_idx = 0usize;
    while remaining >= 8 {
        let word = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
        state[state_idx] ^= word;
        state_idx += 1;
        pos += 8;
        remaining -= 8;
    }

    // Remaining bytes + 0x01 padding into a single word
    let mut last_word = [0u8; 8];
    last_word[..remaining].copy_from_slice(&data[pos..pos + remaining]);
    last_word[remaining] = 0x01;
    state[state_idx] ^= u64::from_le_bytes(last_word);

    // Final padding bit
    state[block_size / 8 - 1] ^= 0x8000000000000000u64;

    keccakf1600(&mut state);

    // Squeeze
    let mut out = vec![0u8; hash_size];
    for i in 0..(hash_size / 8) {
        out[8 * i..8 * i + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

pub fn keccak256(data: &[u8]) -> Hash256 {
    let bytes = keccak_sponge(256, data);
    Hash256::from_bytes(&bytes)
}

pub fn keccak512(data: &[u8]) -> Hash512 {
    let bytes = keccak_sponge(512, data);
    Hash512::from_bytes(&bytes)
}
