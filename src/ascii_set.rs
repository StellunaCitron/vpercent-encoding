// Copyright 2013-2016 The rust-url developers.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::ops::{AddSpec, NotSpec};

use core::{mem, ops};

/// Represents a set of characters or bytes in the ASCII range.
///
/// This is used in [`percent_encode`] and [`utf8_percent_encode`].
/// This is similar to [percent-encode sets](https://url.spec.whatwg.org/#percent-encoded-bytes).
///
/// Use the `add` method of an existing set to define a new set. For example:
///
/// [`percent_encode`]: crate::percent_encode
/// [`utf8_percent_encode`]: crate::utf8_percent_encode
///
/// ```
/// use percent_encoding::{AsciiSet, CONTROLS};
///
/// /// https://url.spec.whatwg.org/#fragment-percent-encode-set
/// const FRAGMENT: &AsciiSet = &CONTROLS.add(b' ').add(b'"').add(b'<').add(b'>').add(b'`');
/// ```
#[verus_verify]
#[derive(Debug, PartialEq, Eq)]
pub struct AsciiSet {
    mask: [Chunk; ASCII_RANGE_LEN / BITS_PER_CHUNK],
}

type Chunk = u32;

#[verus_verify]
const ASCII_RANGE_LEN: usize = 0x80;

/* Verus cannot call `core::mem::size_of` in exec mode.
 * Origin Rust:
 * const BITS_PER_CHUNK: usize = 8 * mem::size_of::<Chunk>();
 */
#[verus_verify]
const BITS_PER_CHUNK: usize = 32;

verus! {

pub(crate) open spec fn bit(word: u32, key: u8) -> bool {
    (word & (1u32 << (key % 32))) != 0
}

impl AsciiSet {
    pub closed spec fn has(&self, byte: u8) -> bool {
        byte < 128 && bit(self.mask[byte as int / 32], byte)
    }
}

#[cfg(verus_keep_ghost)]
impl vstd::std_specs::ops::AddSpecImpl for AsciiSet {
    open spec fn obeys_add_spec() -> bool {
        true
    }

    open spec fn add_req(self, other: Self) -> bool {
        true
    }

    closed spec fn add_spec(self, other: Self) -> Self {
        Self {
            mask: [
                self.mask[0] | other.mask[0],
                self.mask[1] | other.mask[1],
                self.mask[2] | other.mask[2],
                self.mask[3] | other.mask[3],
            ],
        }
    }
}

#[cfg(verus_keep_ghost)]
impl vstd::std_specs::ops::NotSpecImpl for AsciiSet {
    open spec fn obeys_not_spec() -> bool {
        true
    }

    open spec fn not_req(self) -> bool {
        true
    }

    closed spec fn not_spec(self) -> Self {
        Self {
            mask: [!self.mask[0], !self.mask[1], !self.mask[2], !self.mask[3]],
        }
    }
}

} // verus!

#[verus_verify]
impl AsciiSet {
    /// An empty set.
    #[verus_spec(
        ensures
            forall|key: u8| !#[trigger] Self::EMPTY.has(key),
    )]
    pub const EMPTY: Self = {
        proof! {
            assert forall|key: u8| !#[trigger] bit(0, key) by {
                assert(0u32 & (1u32 << (key % 32)) == 0) by (bit_vector);
            }
        }
        Self {
            mask: [0; ASCII_RANGE_LEN / BITS_PER_CHUNK],
        }
    };

    /// Called with UTF-8 bytes rather than code points.
    /// Not used for non-ASCII bytes.
    #[verus_spec(
        requires
            byte < 128,
        returns
            self.has(byte),
    )]
    pub(crate) const fn contains(&self, byte: u8) -> bool {
        let chunk = self.mask[byte as usize / BITS_PER_CHUNK];
        let mask = 1 << (byte as usize % BITS_PER_CHUNK);
        (chunk & mask) != 0
    }

    #[verus_spec(returns byte >= 128 || self.has(byte))]
    pub(crate) fn should_percent_encode(&self, byte: u8) -> bool {
        /* Verus vstd lacks a specification for `u8::is_ascii`.
         * Origin Rust:
         * !byte.is_ascii() || self.contains(byte)
         */
        byte >= 128 || self.contains(byte)
    }

    #[verus_spec(result =>
        requires
            byte < 128,
        ensures
            forall|key: u8| #[trigger] result.has(key) == (key == byte || self.has(key)),
    )]
    pub const fn add(&self, byte: u8) -> Self {
        let mut mask = self.mask;
        mask[byte as usize / BITS_PER_CHUNK] |= 1 << (byte as usize % BITS_PER_CHUNK);
        proof! {
            let index = byte as int / 32;
            assert forall|key: u8| key < 128 implies #[trigger] bit(mask[key as int / 32], key)
                == (self.has(key) || key == byte) by {
                if key as int / 32 == index {
                    lemma_update(self.mask[index], byte, key);
                }
            }
        }
        Self { mask }
    }

    #[verus_spec(result =>
        requires
            byte < 128,
        ensures
            forall|key: u8| #[trigger] result.has(key) == (key != byte && self.has(key)),
    )]
    pub const fn remove(&self, byte: u8) -> Self {
        let mut mask = self.mask;
        mask[byte as usize / BITS_PER_CHUNK] &= !(1 << (byte as usize % BITS_PER_CHUNK));
        proof! {
            let index = byte as int / 32;
            assert forall|key: u8| key < 128 implies #[trigger] bit(mask[key as int / 32], key)
                == (self.has(key) && key != byte) by {
                if key as int / 32 == index {
                    lemma_update(self.mask[index], byte, key);
                }
            }
        }
        Self { mask }
    }

    /// Return the union of two sets.
    #[verus_spec(result =>
        ensures
            result == (*self).add_spec(other),
            forall|key: u8| #[trigger] result.has(key) == (self.has(key) || other.has(key)),
    )]
    pub const fn union(&self, other: Self) -> Self {
        let mask = [
            self.mask[0] | other.mask[0],
            self.mask[1] | other.mask[1],
            self.mask[2] | other.mask[2],
            self.mask[3] | other.mask[3],
        ];
        proof! {
            assert forall|key: u8| key < 128 implies #[trigger] bit(mask[key as int / 32], key)
                == (self.has(key) || other.has(key)) by {
                let index = key as int / 32;
                lemma_bits(self.mask[index], other.mask[index], key);
            }
        }
        Self { mask }
    }

    /// Return the negation of the set.
    #[verus_spec(result =>
        ensures
            result == (*self).not_spec(),
            forall|key: u8| #[trigger] result.has(key) == (key < 128 && !self.has(key)),
    )]
    pub const fn complement(&self) -> Self {
        let mask = [!self.mask[0], !self.mask[1], !self.mask[2], !self.mask[3]];
        proof! {
            assert forall|key: u8| key < 128 implies #[trigger] bit(mask[key as int / 32], key)
                == !self.has(key) by {
                lemma_bits(self.mask[key as int / 32], 0, key);
            }
        }
        Self { mask }
    }
}

#[verus_verify]
impl ops::Add for AsciiSet {
    type Output = Self;

    #[verus_spec(result =>
        ensures
            forall|key: u8| #[trigger] result.has(key) == (self.has(key) || other.has(key)),
    )]
    fn add(self, other: Self) -> Self {
        self.union(other)
    }
}

#[verus_verify]
impl ops::Not for AsciiSet {
    type Output = Self;

    #[verus_spec(result =>
        ensures
            forall|key: u8| #[trigger] result.has(key) == (key < 128 && !self.has(key)),
    )]
    fn not(self) -> Self {
        self.complement()
    }
}

/// The set of 0x00 to 0x1F (C0 controls), and 0x7F (DEL).
///
/// Note that this includes the newline and tab characters, but not the space 0x20.
///
/// <https://url.spec.whatwg.org/#c0-control-percent-encode-set>
#[verus_spec(
    ensures
        forall|key: u8| #[trigger] CONTROLS.has(key) == (key < 32 || key == 127),
)]
pub const CONTROLS: &AsciiSet = {
    proof! {
        assert forall|key: u8| #[trigger] bit(!0_u32, key) by {
            assert(!0u32 & (1u32 << (key % 32)) != 0) by (bit_vector);
        }
        assert forall|key: u8| !#[trigger] bit(0, key) by {
            assert(0u32 & (1u32 << (key % 32)) == 0) by (bit_vector);
        }
        assert forall|key: u8|
            #[trigger] bit(1u32 << (0x7F_u32 % 32), key) == (key % 32 == 31) by {
            assert(((1u32 << (0x7F_u32 % 32)) & (1u32 << (key % 32)) != 0) == (key % 32 == 31))
                by (bit_vector);
        }
    }
    &AsciiSet {
        mask: [
            !0_u32, // C0: 0x00 to 0x1F (32 bits set)
            0,
            0,
            1 << (0x7F_u32 % 32), // DEL: 0x7F (one bit set)
        ],
    }
};

macro_rules! static_assert {
    ($( $bool: expr, )+) => {
        fn _static_assert() {
            $(
                let _ = mem::transmute::<[u8; $bool as usize], u8>;
            )+
        }
    }
}

static_assert! {
    CONTROLS.contains(0x00),
    CONTROLS.contains(0x1F),
    !CONTROLS.contains(0x20),
    !CONTROLS.contains(0x7E),
    CONTROLS.contains(0x7F),
}

/// Everything that is not an ASCII letter or digit.
///
/// This is probably more eager than necessary in any context.
#[verus_spec(
    ensures
        forall|key: u8| #[trigger] NON_ALPHANUMERIC.has(key) == (
            key < 128 && !(b'0' <= key <= b'9' || b'A' <= key <= b'Z' || b'a' <= key <= b'z')
        ),
)]
pub const NON_ALPHANUMERIC: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'-')
    .add(b'.')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'_')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}')
    .add(b'~');

// Auxiliary proofs
verus! {

proof fn lemma_update(word: u32, byte: u8, key: u8)
    requires
        key as int / 32 == byte as int / 32,
    ensures
        bit(word | (1u32 << (byte % 32)), key) == (bit(word, key) || key == byte),
        bit(word & !(1u32 << (byte % 32)), key) == (bit(word, key) && key != byte),
{
    let flag = 1u32 << (byte % 32);
    let probe = 1u32 << (key % 32);
    assert(
        ((word | flag) & probe != 0) == (word & probe != 0 || flag == probe)
            && ((word & !flag) & probe != 0) == (word & probe != 0 && flag != probe)
    ) by (bit_vector)
        requires
            flag == 1u32 << (byte % 32),
            probe == 1u32 << (key % 32),
    ;
    assert((1u32 << (byte % 32) == 1u32 << (key % 32)) == (byte % 32 == key % 32)) by (bit_vector);
}

proof fn lemma_bits(left: u32, right: u32, key: u8)
    ensures
        bit(left | right, key) == (bit(left, key) || bit(right, key)),
        bit(!left, key) == !bit(left, key),
{
    let probe = 1u32 << (key % 32);
    assert(((left | right) & probe != 0) == (left & probe != 0 || right & probe != 0))
        by (bit_vector);
    assert((!left & probe != 0) == (left & probe == 0)) by (bit_vector)
        requires
            probe == 1u32 << (key % 32),
    ;
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_op() {
        let left = AsciiSet::EMPTY.add(b'A');
        let right = AsciiSet::EMPTY.add(b'B');
        let expected = AsciiSet::EMPTY.add(b'A').add(b'B');
        assert_eq!(left + right, expected);
    }

    #[test]
    fn not_op() {
        let set = AsciiSet::EMPTY.add(b'A').add(b'B');
        let not_set = !set;
        assert!(!not_set.contains(b'A'));
        assert!(not_set.contains(b'C'));
    }

    /// This test ensures that we can get the union of two sets as a constant value, which is
    /// useful for defining sets in a modular way.
    #[test]
    fn union() {
        const A: AsciiSet = AsciiSet::EMPTY.add(b'A');
        const B: AsciiSet = AsciiSet::EMPTY.add(b'B');
        const UNION: AsciiSet = A.union(B);
        const EXPECTED: AsciiSet = AsciiSet::EMPTY.add(b'A').add(b'B');
        assert_eq!(UNION, EXPECTED);
    }

    /// This test ensures that we can get the complement of a set as a constant value, which is
    /// useful for defining sets in a modular way.
    #[test]
    fn complement() {
        const BOTH: AsciiSet = AsciiSet::EMPTY.add(b'A').add(b'B');
        const COMPLEMENT: AsciiSet = BOTH.complement();
        assert!(!COMPLEMENT.contains(b'A'));
        assert!(!COMPLEMENT.contains(b'B'));
        assert!(COMPLEMENT.contains(b'C'));
    }
}
