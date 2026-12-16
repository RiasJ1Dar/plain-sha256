# plain-sha256

[![crates.io](https://img.shields.io/crates/v/plain-sha256.svg)](https://crates.io/crates/plain-sha256)
[![docs.rs](https://docs.rs/plain-sha256/badge.svg)](https://docs.rs/plain-sha256)

SHA-256 (FIPS 180-4) in safe Rust. No dependencies, no `unsafe`, no `std`,
and no allocation unless you ask for it.

```toml
[dependencies]
plain-sha256 = "0.1"
```

```rust
use plain_sha256::{digest_of, hex_of, Sha256};

assert_eq!(
    hex_of(b"abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
);

// Streaming: chunk boundaries never change the digest.
let mut h = Sha256::new();
h.update(b"ab");
h.update(b"c");
assert_eq!(h.finish(), digest_of(b"abc"));
```

Without a heap — the hex digest is an array, not a `String`:

```rust
use plain_sha256::Sha256;

let mut h = Sha256::new();
h.update(b"abc");
let hex: [u8; 64] = h.finish_hex();
assert_eq!(&hex[..8], b"ba7816bf");
```

## Features

| Feature | Default | Adds |
|---|---|---|
| — | | `Sha256`, `digest_of`, `hex_bytes`, `finish_hex` — `no_std`, no `alloc` |
| `alloc` | ✔ (via `std`) | `hex_of`, `finish_hex_string` |
| `std` | ✔ | `hex_of_file`, streaming a file in 1 MiB chunks |

`default-features = false` gives the bare core, suitable for embedded targets
and build scripts.

## Why another SHA-256

Because sometimes the dependency is the problem. A checksum in a build
script, an installer, a bootloader or a small CLI does not need a trait
ecosystem and a tree of crates behind it — it needs 250 lines that compile
anywhere and never need a lockfile update.

## Scope and honesty

* Tested against the FIPS 180-4 vectors, the one-million-`a` vector fed in
  997-byte chunks, every chunking of a 300-byte message, and the 54..=66-byte
  lengths where padding crosses a block boundary — the case implementations
  get wrong. The boundary vectors were taken from Python's `hashlib`, not
  from this crate.
* No SIMD, no SHA-NI. For throughput on large inputs,
  [`sha2`](https://crates.io/crates/sha2) will be several times faster.
* No constant-time claim beyond what SHA-256 gives on its own: there are no
  secret-dependent branches or table indices here, but this crate has had no
  audit. For anything where a side channel is part of your threat model, use
  an audited crate.
* `Debug` prints only how many bytes were fed, never the internal state.

## License

MIT OR Apache-2.0, at your option.
