# vpercent-encoding

Dual-mode Rust/Verus implementation of `percent-encoding` 2.3.2. The unchanged
`upstream/` snapshot is the comparison baseline. Cargo exposes the upstream
`percent_encoding` library, with `std` enabled by default and optional `alloc`.

Inline `verus! {}` specification blocks in `src/ascii_set.rs` and `src/lib.rs`
prove that encoding any finite byte sequence produces ASCII and that decoding
recovers the input when the set contains `%`. Without that condition, a literal
`%41` can decode to `A`. Invalid escapes remain literal.

Executable items are annotated with `#[verus_verify]` and `#[verus_spec]` to
minimize upstream diff while preserving unmodified upstream executable code.
Verus verifies `AsciiSet` (all set operations, trait impls, and `CONTROLS` /
`NON_ALPHANUMERIC` constants) as well as the iterator constructors
(`percent_encode`, `utf8_percent_encode`, `percent_decode`, and
`percent_decode_str`). The `percent_encode_byte` lookup, iterator stepping,
formatting, and `Cow` / UTF-8 decoding implementations remain unmodified
upstream code and are not yet proved end to end. `verikit.toml` documents all
four upstream `unsafe` UTF-8 conversion sites (one in `percent_encode_byte`,
two in `PercentEncode::next`, and one in `decode_utf8_lossy`). See
`reports/bugs.md` for the upstream non-ASCII set mutation panic.

With a Rust/Verus toolchain on `PATH` (or configured via `VERIKIT_VERUS_BIN` and
`VERIKIT_RUSTC_TOOLCHAIN`), run `cargo vk check-all` (powered by
[verikit](https://github.com/StellunaCitron/verikit) via `xtask/`, no sibling
checkout or Python required). The gate runs native tests, full verification,
audit, coverage, and bug reporting.
