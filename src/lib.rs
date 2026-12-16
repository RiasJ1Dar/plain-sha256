//! SHA-256 (FIPS 180-4) with no dependencies, no `unsafe`, and no allocation.
//!
//! One file, one algorithm. The core works on `no_std` without `alloc`: the
//! digest is `[u8; 32]`, and the hex form is `[u8; 64]`, so a bootloader, a
//! build script or an embedded target can hash and print without a heap.
//! `String`-returning helpers live behind the `alloc` feature and file
//! hashing behind `std`, both on by default.
//!
//! # Examples
//!
//! ```
//! use plain_sha256::{hex_of, Sha256};
//!
//! assert_eq!(
//!     hex_of(b"abc"),
//!     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
//! );
//!
//! // Streaming: feed any number of chunks of any size.
//! let mut h = Sha256::new();
//! h.update(b"ab");
//! h.update(b"c");
//! assert_eq!(h.finish(), plain_sha256::digest_of(b"abc"));
//! ```
//!
//! Without a heap:
//!
//! ```
//! use plain_sha256::Sha256;
//!
//! let mut h = Sha256::new();
//! h.update(b"abc");
//! let hex = h.finish_hex();                 // [u8; 64], no allocation
//! assert_eq!(&hex[..8], b"ba7816bf");
//! assert_eq!(core::str::from_utf8(&hex).unwrap().len(), 64);
//! ```
//!
//! # Scope
//!
//! This is a plain, portable implementation: no SIMD, no SHA-NI, no
//! constant-time claims beyond what the algorithm itself gives (SHA-256 has no
//! secret-dependent branches or indices here). It is meant for checksums,
//! content addressing and integrity checks where pulling in a dependency tree
//! is the thing you are trying to avoid. For maximum throughput, or for the
//! wider `Digest` trait ecosystem, use [`sha2`](https://crates.io/crates/sha2).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "alloc")]
use alloc::string::String;

#[cfg(feature = "std")]
extern crate std;

/// Round constants: the first 32 bits of the fractional parts of the cube
/// roots of the first 64 primes (FIPS 180-4, §4.2.2).
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Initial hash value: the first 32 bits of the fractional parts of the square
/// roots of the first eight primes (FIPS 180-4, §5.3.3).
const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// The block size of SHA-256, in bytes.
pub const BLOCK_LEN: usize = 64;

/// The digest length of SHA-256, in bytes.
pub const DIGEST_LEN: usize = 32;

/// A streaming SHA-256 hasher.
///
/// Feed it with [`update`](Sha256::update) as many times as you like, in
/// chunks of any size, then take the digest with [`finish`](Sha256::finish)
/// or [`finish_hex`](Sha256::finish_hex).
///
/// ```
/// use plain_sha256::Sha256;
///
/// let mut h = Sha256::new();
/// h.update(b"ab");
/// h.update(b"c");
/// assert_eq!(h.finish(), plain_sha256::digest_of(b"abc"));
/// ```
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; BLOCK_LEN],
    buffered: usize,
    total: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Sha256 {
    /// Prints how much has been fed, never the internal state: a partial
    /// state is still information about the input.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha256")
            .field("bytes_fed", &self.total)
            .finish_non_exhaustive()
    }
}

impl Sha256 {
    /// Starts a new hasher.
    pub const fn new() -> Self {
        Sha256 {
            state: H0,
            buffer: [0; BLOCK_LEN],
            buffered: 0,
            total: 0,
        }
    }

    /// Compresses one 64-byte block into the state (FIPS 180-4, §6.2.2).
    fn compress(&mut self, block: &[u8; BLOCK_LEN]) {
        let mut w = [0u32; 64];

        for (i, word) in w.iter_mut().take(16).enumerate() {
            let b = 4 * i;
            *word = u32::from_be_bytes([block[b], block[b + 1], block[b + 2], block[b + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        for (x, y) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *x = x.wrapping_add(y);
        }
    }

    /// Feeds more data. Chunk boundaries do not affect the digest.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);

        if self.buffered > 0 {
            let n = (BLOCK_LEN - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + n].copy_from_slice(&data[..n]);
            self.buffered += n;
            data = &data[n..];

            if self.buffered == BLOCK_LEN {
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }

        while data.len() >= BLOCK_LEN {
            let (block, rest) = data.split_at(BLOCK_LEN);
            let block: &[u8; BLOCK_LEN] = block.try_into().expect("split_at gives BLOCK_LEN");
            self.compress(block);
            data = rest;
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    /// Finishes and returns the 32-byte digest.
    pub fn finish(mut self) -> [u8; DIGEST_LEN] {
        // The length is in bits and counts the message only, so it is taken
        // before the padding is fed in.
        let bits = self.total.wrapping_mul(8);

        self.update(&[0x80]);
        while self.buffered != BLOCK_LEN - 8 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());

        let mut out = [0u8; DIGEST_LEN];
        for (i, word) in self.state.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Finishes and returns the digest as 64 lowercase hex bytes.
    ///
    /// No allocation: the result is an array, and
    /// [`core::str::from_utf8`] on it never fails.
    pub fn finish_hex(self) -> [u8; 2 * DIGEST_LEN] {
        hex_bytes(&self.finish())
    }

    /// Finishes and returns the digest as a lowercase hex `String`.
    #[cfg(feature = "alloc")]
    pub fn finish_hex_string(self) -> String {
        let hex = self.finish_hex();
        core::str::from_utf8(&hex)
            .expect("hex digits are ASCII")
            .into()
    }
}

/// Writes a digest as 64 lowercase hex bytes.
///
/// ```
/// use plain_sha256::{digest_of, hex_bytes};
///
/// let hex = hex_bytes(&digest_of(b"abc"));
/// assert_eq!(&hex[..8], b"ba7816bf");
/// ```
pub const fn hex_bytes(digest: &[u8; DIGEST_LEN]) -> [u8; 2 * DIGEST_LEN] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 2 * DIGEST_LEN];
    let mut i = 0;
    while i < DIGEST_LEN {
        out[2 * i] = DIGITS[(digest[i] >> 4) as usize];
        out[2 * i + 1] = DIGITS[(digest[i] & 0x0f) as usize];
        i += 1;
    }
    out
}

/// Hashes one slice and returns the 32-byte digest.
///
/// ```
/// use plain_sha256::digest_of;
///
/// assert_eq!(digest_of(b"")[..4], [0xe3, 0xb0, 0xc4, 0x42]);
/// ```
pub fn digest_of(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Sha256::new();
    h.update(data);
    h.finish()
}

/// Hashes one slice and returns the digest as a lowercase hex `String`.
///
/// ```
/// use plain_sha256::hex_of;
///
/// assert_eq!(
///     hex_of(b"abc"),
///     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
/// );
/// ```
#[cfg(feature = "alloc")]
pub fn hex_of(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finish_hex_string()
}

/// Hashes a file by streaming it, and returns the digest as lowercase hex.
///
/// The file is read in 1 MiB chunks, so the memory used does not grow with
/// the file.
#[cfg(feature = "std")]
pub fn hex_of_file(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = std::vec![0u8; 1 << 20];

    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }

    Ok(hasher.finish_hex_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn fips_180_4_vectors() {
        assert_eq!(
            hex_of(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_of(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_of(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex_of(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    #[test]
    fn one_million_a_in_uneven_chunks() {
        let mut h = Sha256::new();
        let chunk = vec![b'a'; 997];
        let mut left = 1_000_000usize;
        while left > 0 {
            let n = left.min(chunk.len());
            h.update(&chunk[..n]);
            left -= n;
        }
        assert_eq!(
            h.finish_hex_string(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn chunking_never_changes_the_digest() {
        let data: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let whole = digest_of(&data);

        for step in [1usize, 7, 55, 63, 64, 65, 128, 299] {
            let mut h = Sha256::new();
            for piece in data.chunks(step) {
                h.update(piece);
            }
            assert_eq!(h.finish(), whole, "chunk size {step} changed the digest");
        }
    }

    /// The padding has to roll over into a second block when the message ends
    /// between 56 and 64 bytes of a block — the case implementations get wrong.
    #[test]
    fn padding_crosses_the_block_boundary() {
        for len in 54..=66 {
            let data = vec![b'x'; len];
            let mut h = Sha256::new();
            h.update(&data);
            let streamed = h.finish();
            assert_eq!(streamed, digest_of(&data), "length {len}");
        }
        // Checked against Python's hashlib, not against this crate.
        let expected = [
            (
                55,
                "d5e285683cd4efc02d021a5c62014694958901005d6f71e89e0989fac77e4072",
            ),
            (
                56,
                "04c26261370ee7541549d16dee320c723e3fd14671e66a099afe0a377c16888e",
            ),
            (
                63,
                "75220b47218278e656f2013bb8f0c455a25eaf01e86c64924e9d48d89776d6f2",
            ),
            (
                64,
                "7ce100971f64e7001e8fe5a51973ecdfe1ced42befe7ee8d5fd6219506b5393c",
            ),
            (
                65,
                "9537c5fdf120482f7d58d25e9ed583f52c02b4e304ea814db1633ad565aed7e9",
            ),
        ];
        for (len, want) in expected {
            assert_eq!(hex_of(&vec![b'x'; len]), want, "length {len}");
        }
    }

    #[test]
    fn hex_is_ascii_and_lowercase() {
        let hex = Sha256::new().finish_hex();
        assert_eq!(hex.len(), 64);
        assert!(hex
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(core::str::from_utf8(&hex).unwrap(), hex_of(b""));
    }

    #[test]
    fn debug_does_not_leak_state() {
        use alloc::format;
        let mut h = Sha256::new();
        h.update(b"secret");
        let shown = format!("{h:?}");
        assert!(shown.contains("bytes_fed"));
        assert!(!shown.contains("state"));
    }

    #[cfg(feature = "std")]
    #[test]
    fn file_and_slice_agree() {
        use std::io::Write;
        let dir = std::env::temp_dir().join("plain-sha256-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("payload.bin");
        let data = vec![b'q'; 3 * (1 << 20) + 17];
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&data)
            .unwrap();

        assert_eq!(hex_of_file(&path).unwrap(), hex_of(&data));
        std::fs::remove_file(&path).ok();
    }
}
