// Hash types matching the C++ meowpow_hash256/512/1024/2048 unions.
// Internally stored as [u32; N] in little-endian word order.

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Hash256(pub [u32; 8]);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Hash512(pub [u32; 16]);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Hash1024(pub [Hash512; 2]);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hash2048(pub [u32; 64]);

impl Default for Hash2048 {
    fn default() -> Self {
        Hash2048([0u32; 64])
    }
}

impl Hash256 {
    pub fn word32(&self, i: usize) -> u32 {
        self.0[i]
    }

    pub fn word64(&self, i: usize) -> u64 {
        self.0[2 * i] as u64 | ((self.0[2 * i + 1] as u64) << 32)
    }

    pub fn to_bytes(self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for i in 0..8 {
            bytes[4 * i..4 * i + 4].copy_from_slice(&self.0[i].to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut words = [0u32; 8];
        for i in 0..8 {
            words[i] = u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap());
        }
        Hash256(words)
    }

    /// Compare hashes as 256-bit big-endian numbers (first byte = most significant).
    pub fn is_less_or_equal(&self, other: &Self) -> bool {
        for i in 0..4 {
            let a = self.word64(i).swap_bytes();
            let b = other.word64(i).swap_bytes();
            if a > b {
                return false;
            }
            if a < b {
                return true;
            }
        }
        true
    }
}

impl Hash512 {
    pub fn word32(&self, i: usize) -> u32 {
        self.0[i]
    }

    pub fn word64(&self, i: usize) -> u64 {
        self.0[2 * i] as u64 | ((self.0[2 * i + 1] as u64) << 32)
    }

    pub fn to_bytes(self) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        for i in 0..16 {
            bytes[4 * i..4 * i + 4].copy_from_slice(&self.0[i].to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut words = [0u32; 16];
        for i in 0..16 {
            words[i] = u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap());
        }
        Hash512(words)
    }

    pub fn bitwise_xor(&self, other: &Self) -> Self {
        let mut r = Self::default();
        for i in 0..16 {
            r.0[i] = self.0[i] ^ other.0[i];
        }
        r
    }
}

impl Hash1024 {
    pub fn word32(&self, i: usize) -> u32 {
        if i < 16 {
            self.0[0].word32(i)
        } else {
            self.0[1].word32(i - 16)
        }
    }

    pub fn word64(&self, i: usize) -> u64 {
        if i < 8 {
            self.0[0].word64(i)
        } else {
            self.0[1].word64(i - 8)
        }
    }
}

impl Hash2048 {
    pub fn word32(&self, i: usize) -> u32 {
        self.0[i]
    }
}
