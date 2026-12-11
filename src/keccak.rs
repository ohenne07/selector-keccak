//! Keccak-256 as used by Ethereum.
//!
//! The permutation follows the Keccak reference specification. Padding uses
//! the original `0x01` domain byte rather than the `0x06` byte adopted by
//! NIST SHA3-256, so digests match the ones produced by the EVM.

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offsets for the rho step, indexed by `x + 5 * y`.
const ROTATION: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

/// Rate of the Keccak-256 sponge in bytes.
pub const RATE: usize = 136;

/// Apply the 24-round Keccak-f[1600] permutation in place.
fn keccak_f1600(state: &mut [u64; 25]) {
    for round in 0..24 {
        let mut column = [0u64; 5];
        for x in 0..5 {
            column[x] =
                state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let delta = column[(x + 4) % 5] ^ column[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= delta;
            }
        }

        let mut permuted = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let source = x + 5 * y;
                let target = y + 5 * ((2 * x + 3 * y) % 5);
                permuted[target] = state[source].rotate_left(ROTATION[source]);
            }
        }

        for y in 0..5 {
            for x in 0..5 {
                let index = x + 5 * y;
                let next = (x + 1) % 5 + 5 * y;
                let after = (x + 2) % 5 + 5 * y;
                state[index] = permuted[index] ^ (!permuted[next] & permuted[after]);
            }
        }

        state[0] ^= ROUND_CONSTANTS[round];
    }
}

/// Absorb `input` with the original Keccak padding and squeeze 32 bytes.
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];

    let mut padded = Vec::with_capacity(input.len() + RATE);
    padded.extend_from_slice(input);
    padded.push(0x01);
    while padded.len() % RATE != 0 {
        padded.push(0x00);
    }
    let last = padded.len() - 1;
    padded[last] ^= 0x80;

    for block in padded.chunks(RATE) {
        for (lane, bytes) in block.chunks_exact(8).enumerate() {
            let mut word = [0u8; 8];
            word.copy_from_slice(bytes);
            state[lane] ^= u64::from_le_bytes(word);
        }
        keccak_f1600(&mut state);
    }

    let mut digest = [0u8; 32];
    for (lane, slot) in digest.chunks_exact_mut(8).enumerate() {
        slot.copy_from_slice(&state[lane].to_le_bytes());
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::keccak256;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    #[test]
    fn empty_input_vector() {
        assert_eq!(
            hex(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn short_input_vector() {
        assert_eq!(
            hex(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn spans_multiple_blocks() {
        let digest = keccak256(&[0x61u8; 200]);
        assert_eq!(digest.len(), 32);
        assert_ne!(digest, [0u8; 32]);
    }
}
