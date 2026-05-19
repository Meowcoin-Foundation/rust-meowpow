// Port of bit_manipulation.h

pub const FNV_PRIME: u32 = 0x01000193;
pub const FNV_OFFSET_BASIS: u32 = 0x811c9dc5;

#[inline(always)]
pub fn rotl32(n: u32, c: u32) -> u32 {
    n.rotate_left(c & 31)
}

#[inline(always)]
pub fn rotr32(n: u32, c: u32) -> u32 {
    n.rotate_right(c & 31)
}

#[inline(always)]
pub fn clz32(x: u32) -> u32 {
    x.leading_zeros()
}

#[inline(always)]
pub fn popcount32(x: u32) -> u32 {
    x.count_ones()
}

#[inline(always)]
pub fn mul_hi32(x: u32, y: u32) -> u32 {
    ((x as u64 * y as u64) >> 32) as u32
}

/// FNV-1: (u * FNV_PRIME) ^ v
#[inline(always)]
pub fn fnv1(u: u32, v: u32) -> u32 {
    u.wrapping_mul(FNV_PRIME) ^ v
}

/// FNV-1a: (u ^ v) * FNV_PRIME
#[inline(always)]
pub fn fnv1a(u: u32, v: u32) -> u32 {
    (u ^ v).wrapping_mul(FNV_PRIME)
}
