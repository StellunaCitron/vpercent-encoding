# vpercent-encoding

Dual-mode Rust/Verus implementation of `percent-encoding` 2.3.2. The unchanged
`upstream/` snapshot is the comparison baseline. Cargo exposes the upstream
`percent_encoding` library, with `std` enabled by default and optional `alloc`.

Inline `verus! {}` specification blocks in `src/ascii_set.rs` and `src/lib.rs`
prove that encoding any finite byte sequence produces ASCII and that decoding
recovers the input when the set contains `%`. Without that condition, a literal
`%41` can decode to `A`. Invalid escapes remain literal.

The public proof `lemma_encoding` also establishes that the encoded
sequence is valid UTF-8. Given `n` input bytes, its length is between
`n` and `3n`. It has length `n` exactly when every input byte is ASCII
and outside the escape set. In that case the output equals the input.
These bounds describe byte length. Iterator chunk counts are separate.

The same lemma describes the byte-level steps used by `PercentEncode::next`.
A first byte that needs escaping contributes its three-byte triplet before
the encoded tail. Any nonempty prefix of unescaped bytes is valid ASCII
and UTF-8 and appears unchanged before the encoded suffix. This includes
a prefix that consumes the whole input. The proof concerns the byte model.
The iterator's exact `&str` return contract remains open.

Executable items are annotated with `#[verus_verify]` and `#[verus_spec]` to
keep the executable code close to upstream.
Verus verifies `AsciiSet` (all set operations, trait impls, and `CONTROLS` /
`NON_ALPHANUMERIC` constants) as well as the iterator constructors
(`percent_encode`, `utf8_percent_encode`, `percent_decode`, and
`percent_decode_str`). The proof of `percent_encode_byte` connects each table
entry to its three-byte escape and establishes UTF-8 validity. The proof of
`after_percent_sign` shows that parsing consumes two bytes on success and
leaves the iterator unchanged on failure. The `PercentDecode` iterator
returns the first byte of the remaining decoded sequence and advances to
its tail, or returns `None` when empty. For `n` remaining input bytes,
`size_hint` bounds the decoded length between `ceil(n / 3)` and `n`.

The decoder length lemma also proves that decoding removes an even number
of bytes. The length stays the same exactly when no valid escape begins at
any input position. In that case all bytes stay unchanged. An invalid
percent sign still allows a valid escape to begin at the next byte.

The proof of `PercentDecode::if_any` distinguishes a literal input from one
containing a valid escape. A returned vector contains the complete decoded
sequence and is strictly shorter than the unread input. The proof at
the `Some` return also establishes that the vector is nonempty and the
input contains at least three bytes. If the method returns `None`,
decoding leaves the input unchanged.

The decoder marks executable adaptations with `Origin Rust:`. An early
return replaces the closure that mutably captured the iterator, which
Verus cannot verify. The lower bound uses quotient and remainder because
the slice iterator contract gives no guarantee that adding two fits in
`usize`. The conditional decoder scans one byte at a time so the proof
can track the skipped prefix. It uses a specified slice copy and consumes
the verified decoder to append the tail. Encoder stepping, formatting,
and `Cow` / UTF-8 conversion remain outside these proofs.

The crate pins vstd to upstream Verus `7c69201` (2026-12-20).
`src/external.rs` supplies contracts for the free `core::str::from_utf8_unchecked`
function, byte-to-character conversion, `char::to_digit`, slice iterator
cloning and `Iter::as_slice`. `verikit.toml` records these five trusted
declarations and all four upstream `unsafe` UTF-8 conversion sites (one in `percent_encode_byte`,
two in `PercentEncode::next`, and one in `decode_utf8_lossy`). See
`reports/bugs.md` for the upstream non-ASCII set mutation panic.

With a Rust/Verus toolchain on `PATH` (or configured via `VERIKIT_VERUS_BIN` and
`VERIKIT_RUSTC_TOOLCHAIN`), run `cargo vk check-all` (powered by
[verikit](https://github.com/StellunaCitron/verikit) via `xtask/`, no sibling
checkout or Python required). The gate runs native tests, full verification,
audit, coverage, and bug reporting.
