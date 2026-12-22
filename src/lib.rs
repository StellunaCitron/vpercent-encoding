// Copyright 2013-2016 The rust-url developers.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! URLs use special characters to indicate the parts of the request.
//! For example, a `?` question mark marks the end of a path and the start of a query string.
//! In order for that character to exist inside a path, it needs to be encoded differently.
//!
//! Percent encoding replaces reserved characters with the `%` escape character
//! followed by a byte value as two hexadecimal digits.
//! For example, an ASCII space is replaced with `%20`.
//!
//! When encoding, the set of characters that can (and should, for readability) be left alone
//! depends on the context.
//! The `?` question mark mentioned above is not a separator when used literally
//! inside of a query string, and therefore does not need to be encoded.
//! The [`AsciiSet`] parameter of [`percent_encode`] and [`utf8_percent_encode`]
//! lets callers configure this.
//!
//! This crate deliberately does not provide many different sets.
//! Users should consider in what context the encoded string will be used,
//! read relevant specifications, and define their own set.
//! This is done by using the `add` method of an existing set.
//!
//! # Examples
//!
//! ```
//! use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
//!
//! /// https://url.spec.whatwg.org/#fragment-percent-encode-set
//! const FRAGMENT: &AsciiSet = &CONTROLS.add(b' ').add(b'"').add(b'<').add(b'>').add(b'`');
//!
//! assert_eq!(utf8_percent_encode("foo <bar>", FRAGMENT).to_string(), "foo%20%3Cbar%3E");
//! ```
#![no_std]

use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

// For forwards compatibility
#[cfg(feature = "std")]
extern crate std as _;

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::{
    borrow::{Cow, ToOwned},
    string::String,
    vec::Vec,
};
use core::{fmt, slice, str};

pub use self::ascii_set::{AsciiSet, CONTROLS, NON_ALPHANUMERIC};

mod ascii_set;
#[cfg(verus_keep_ghost)]
mod external;

/// Return the percent-encoding of the given byte.
///
/// This is unconditional, unlike `percent_encode()` which has an `AsciiSet` parameter.
///
/// # Examples
///
/// ```
/// use percent_encoding::percent_encode_byte;
///
/// assert_eq!("foo bar".bytes().map(percent_encode_byte).collect::<String>(),
///            "%66%6F%6F%20%62%61%72");
/// ```
#[inline]
#[cfg_attr(verus_keep_ghost, verifier::spinoff_prover)]
#[verus_spec(out => ensures out.spec_bytes() == triplet(byte))]
pub fn percent_encode_byte(byte: u8) -> &'static str {
    #[cfg(verus_keep_ghost)]
    macro_rules! table_bytes {
        () => { b"\
      %00%01%02%03%04%05%06%07%08%09%0A%0B%0C%0D%0E%0F\
      %10%11%12%13%14%15%16%17%18%19%1A%1B%1C%1D%1E%1F\
      %20%21%22%23%24%25%26%27%28%29%2A%2B%2C%2D%2E%2F\
      %30%31%32%33%34%35%36%37%38%39%3A%3B%3C%3D%3E%3F\
      %40%41%42%43%44%45%46%47%48%49%4A%4B%4C%4D%4E%4F\
      %50%51%52%53%54%55%56%57%58%59%5A%5B%5C%5D%5E%5F\
      %60%61%62%63%64%65%66%67%68%69%6A%6B%6C%6D%6E%6F\
      %70%71%72%73%74%75%76%77%78%79%7A%7B%7C%7D%7E%7F\
      %80%81%82%83%84%85%86%87%88%89%8A%8B%8C%8D%8E%8F\
      %90%91%92%93%94%95%96%97%98%99%9A%9B%9C%9D%9E%9F\
      %A0%A1%A2%A3%A4%A5%A6%A7%A8%A9%AA%AB%AC%AD%AE%AF\
      %B0%B1%B2%B3%B4%B5%B6%B7%B8%B9%BA%BB%BC%BD%BE%BF\
      %C0%C1%C2%C3%C4%C5%C6%C7%C8%C9%CA%CB%CC%CD%CE%CF\
      %D0%D1%D2%D3%D4%D5%D6%D7%D8%D9%DA%DB%DC%DD%DE%DF\
      %E0%E1%E2%E3%E4%E5%E6%E7%E8%E9%EA%EB%EC%ED%EE%EF\
      %F0%F1%F2%F3%F4%F5%F6%F7%F8%F9%FA%FB%FC%FD%FE%FF\
      " };
    }
    #[verus_spec(ensures ENC_TABLE@ == table_bytes!()@)]
    static ENC_TABLE: &[u8; 768] = b"\
      %00%01%02%03%04%05%06%07%08%09%0A%0B%0C%0D%0E%0F\
      %10%11%12%13%14%15%16%17%18%19%1A%1B%1C%1D%1E%1F\
      %20%21%22%23%24%25%26%27%28%29%2A%2B%2C%2D%2E%2F\
      %30%31%32%33%34%35%36%37%38%39%3A%3B%3C%3D%3E%3F\
      %40%41%42%43%44%45%46%47%48%49%4A%4B%4C%4D%4E%4F\
      %50%51%52%53%54%55%56%57%58%59%5A%5B%5C%5D%5E%5F\
      %60%61%62%63%64%65%66%67%68%69%6A%6B%6C%6D%6E%6F\
      %70%71%72%73%74%75%76%77%78%79%7A%7B%7C%7D%7E%7F\
      %80%81%82%83%84%85%86%87%88%89%8A%8B%8C%8D%8E%8F\
      %90%91%92%93%94%95%96%97%98%99%9A%9B%9C%9D%9E%9F\
      %A0%A1%A2%A3%A4%A5%A6%A7%A8%A9%AA%AB%AC%AD%AE%AF\
      %B0%B1%B2%B3%B4%B5%B6%B7%B8%B9%BA%BB%BC%BD%BE%BF\
      %C0%C1%C2%C3%C4%C5%C6%C7%C8%C9%CA%CB%CC%CD%CE%CF\
      %D0%D1%D2%D3%D4%D5%D6%D7%D8%D9%DA%DB%DC%DD%DE%DF\
      %E0%E1%E2%E3%E4%E5%E6%E7%E8%E9%EA%EB%EC%ED%EE%EF\
      %F0%F1%F2%F3%F4%F5%F6%F7%F8%F9%FA%FB%FC%FD%FE%FF\
      ";

    let index = usize::from(byte) * 3;
    proof! {
        let table = table_bytes!()@;
        let triple = triplet(byte);
        let k = 3 * (byte as int);
        assert(index as int == k);
        assert(0 <= k && k + 3 <= 768);
        assert(triple =~= table.subrange(k, k + 3)) by {
            let lo: u8 = byte % 16;
            assert(0 <= (lo as int) < 16);
            let col = 3 * (lo as int);
            // Each high nibble selects one 48-byte row of sixteen triplets.
            reveal_byteslit(table_bytes!());
            if byte < 16 {
                assert(byte / 16 == 0 && k == col);
                assert(table[k] == b'%' && table[k + 1] == digit(0) && table[k + 2] == digit(lo));
            } else if byte < 32 {
                assert(byte / 16 == 1 && k == 48 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(1) && table[k + 2] == digit(lo));
            } else if byte < 48 {
                assert(byte / 16 == 2 && k == 96 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(2) && table[k + 2] == digit(lo));
            } else if byte < 64 {
                assert(byte / 16 == 3 && k == 144 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(3) && table[k + 2] == digit(lo));
            } else if byte < 80 {
                assert(byte / 16 == 4 && k == 192 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(4) && table[k + 2] == digit(lo));
            } else if byte < 96 {
                assert(byte / 16 == 5 && k == 240 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(5) && table[k + 2] == digit(lo));
            } else if byte < 112 {
                assert(byte / 16 == 6 && k == 288 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(6) && table[k + 2] == digit(lo));
            } else if byte < 128 {
                assert(byte / 16 == 7 && k == 336 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(7) && table[k + 2] == digit(lo));
            } else if byte < 144 {
                assert(byte / 16 == 8 && k == 384 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(8) && table[k + 2] == digit(lo));
            } else if byte < 160 {
                assert(byte / 16 == 9 && k == 432 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(9) && table[k + 2] == digit(lo));
            } else if byte < 176 {
                assert(byte / 16 == 10 && k == 480 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(10) && table[k + 2] == digit(lo));
            } else if byte < 192 {
                assert(byte / 16 == 11 && k == 528 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(11) && table[k + 2] == digit(lo));
            } else if byte < 208 {
                assert(byte / 16 == 12 && k == 576 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(12) && table[k + 2] == digit(lo));
            } else if byte < 224 {
                assert(byte / 16 == 13 && k == 624 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(13) && table[k + 2] == digit(lo));
            } else if byte < 240 {
                assert(byte / 16 == 14 && k == 672 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(14) && table[k + 2] == digit(lo));
            } else {
                assert(byte / 16 == 15 && k == 720 + col);
                assert(table[k] == b'%' && table[k + 1] == digit(15) && table[k + 2] == digit(lo));
            }
        }
        lemma_triplet(byte);
        assert(vstd::utf8::valid_utf8(table.subrange(k, k + 3)));
    }
    // SAFETY: ENC_TABLE is ascii-only, so any subset of it should be
    // ascii-only too, which is valid utf8.
    unsafe { str::from_utf8_unchecked(&ENC_TABLE[index..index + 3]) }
}

verus! {

pub open spec fn digit(value: u8) -> u8 {
    if value < 10 { (b'0' + value) as u8 } else { (b'A' + value - 10) as u8 }
}

pub open spec fn hex(byte: u8) -> Option<u8> {
    if b'0' <= byte <= b'9' {
        Some((byte - b'0') as u8)
    } else if b'A' <= byte <= b'F' {
        Some((byte - b'A' + 10) as u8)
    } else if b'a' <= byte <= b'f' {
        Some((byte - b'a' + 10) as u8)
    } else {
        None
    }
}

pub open spec fn triplet(byte: u8) -> Seq<u8> {
    seq![b'%', digit(byte / 16), digit(byte % 16)]
}

pub open spec fn pair(high: u8, low: u8) -> Option<u8> {
    match (hex(high), hex(low)) {
        (Some(upper), Some(lower)) => Some((upper * 16 + lower) as u8),
        _ => None,
    }
}

pub open spec fn escape(input: Seq<u8>) -> Option<u8> {
    if input.len() >= 3 && input[0] == b'%' { pair(input[1], input[2]) } else { None }
}

pub open spec fn encode(input: Seq<u8>, set: &AsciiSet) -> Seq<u8>
    decreases input.len(),
{
    if input.len() == 0 {
        Seq::empty()
    } else {
        let byte = input[0];
        let head = if byte >= 128 || set.has(byte) { triplet(byte) } else { seq![byte] };
        head + encode(input[1..], set)
    }
}

pub open spec fn decode(input: Seq<u8>) -> Seq<u8>
    decreases input.len(),
{
    if input.len() == 0 {
        Seq::empty()
    } else {
        match escape(input) {
            Some(byte) => seq![byte] + decode(input[3..]),
            None => seq![input[0]] + decode(input[1..]),
        }
    }
}

pub open spec fn ascii(bytes: Seq<u8>) -> bool {
    forall|index: int| 0 <= index < bytes.len() ==> #[trigger] bytes[index] < 128
}

} // verus!

/// Percent-encode the given bytes with the given set.
///
/// Non-ASCII bytes and bytes in `ascii_set` are encoded.
///
/// The return type:
///
/// * Implements `Iterator<Item = &str>` and therefore has a `.collect::<String>()` method,
/// * Implements `Display` and therefore has a `.to_string()` method,
/// * Implements `Into<Cow<str>>` borrowing `input` when none of its bytes are encoded.
///
/// # Examples
///
/// ```
/// use percent_encoding::{percent_encode, NON_ALPHANUMERIC};
///
/// assert_eq!(percent_encode(b"foo bar?", NON_ALPHANUMERIC).to_string(), "foo%20bar%3F");
/// ```
#[inline]
#[verus_spec(result =>
    ensures
        result.remaining() == encode(input@, ascii_set),
)]
pub fn percent_encode<'a>(input: &'a [u8], ascii_set: &'static AsciiSet) -> PercentEncode<'a> {
    PercentEncode {
        bytes: input,
        ascii_set,
    }
}

/// Percent-encode the UTF-8 encoding of the given string.
///
/// See [`percent_encode`] regarding the return type.
///
/// # Examples
///
/// ```
/// use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
///
/// assert_eq!(utf8_percent_encode("foo bar?", NON_ALPHANUMERIC).to_string(), "foo%20bar%3F");
/// ```
#[inline]
#[verus_spec(result =>
    ensures
        result.remaining() == encode(input.spec_bytes(), ascii_set),
)]
pub fn utf8_percent_encode<'a>(input: &'a str, ascii_set: &'static AsciiSet) -> PercentEncode<'a> {
    percent_encode(input.as_bytes(), ascii_set)
}

/// The return type of [`percent_encode`] and [`utf8_percent_encode`].
#[verus_verify]
#[cfg_attr(verus_keep_ghost, verifier::allow(autoderive_clone_without_spec))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PercentEncode<'a> {
    bytes: &'a [u8],
    ascii_set: &'static AsciiSet,
}

verus! {

impl PercentEncode<'_> {
    pub closed spec fn remaining(&self) -> Seq<u8> {
        encode(self.bytes@, self.ascii_set)
    }
}

} // verus!

impl<'a> Iterator for PercentEncode<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        if let Some((&first_byte, remaining)) = self.bytes.split_first() {
            if self.ascii_set.should_percent_encode(first_byte) {
                self.bytes = remaining;
                Some(percent_encode_byte(first_byte))
            } else {
                // The unsafe blocks here are appropriate because the bytes are
                // confirmed as a subset of UTF-8 in should_percent_encode.
                for (i, &byte) in remaining.iter().enumerate() {
                    if self.ascii_set.should_percent_encode(byte) {
                        // 1 for first_byte + i for previous iterations of this loop
                        let (unchanged_slice, remaining) = self.bytes.split_at(1 + i);
                        self.bytes = remaining;
                        return Some(unsafe { str::from_utf8_unchecked(unchanged_slice) });
                    }
                }
                let unchanged_slice = self.bytes;
                self.bytes = &[][..];
                Some(unsafe { str::from_utf8_unchecked(unchanged_slice) })
            }
        } else {
            None
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.bytes.is_empty() {
            (0, Some(0))
        } else {
            (1, Some(self.bytes.len()))
        }
    }
}

impl fmt::Display for PercentEncode<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in (*self).clone() {
            formatter.write_str(c)?
        }
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl<'a> From<PercentEncode<'a>> for Cow<'a, str> {
    fn from(mut iter: PercentEncode<'a>) -> Self {
        match iter.next() {
            None => "".into(),
            Some(first) => match iter.next() {
                None => first.into(),
                Some(second) => {
                    let mut string = first.to_owned();
                    string.push_str(second);
                    string.extend(iter);
                    string.into()
                }
            },
        }
    }
}

/// Percent-decode the given string.
///
/// <https://url.spec.whatwg.org/#string-percent-decode>
///
/// See [`percent_decode`] regarding the return type.
#[inline]
#[verus_spec(result =>
    ensures
        result.remaining() == decode(input.spec_bytes()),
)]
pub fn percent_decode_str(input: &str) -> PercentDecode<'_> {
    percent_decode(input.as_bytes())
}

/// Percent-decode the given bytes.
///
/// <https://url.spec.whatwg.org/#percent-decode>
///
/// Any sequence of `%` followed by two hexadecimal digits is decoded.
/// The return type:
///
/// * Implements `Into<Cow<u8>>` borrowing `input` when it contains no percent-encoded sequence,
/// * Implements `Iterator<Item = u8>` and therefore has a `.collect::<Vec<u8>>()` method,
/// * Has `decode_utf8()` and `decode_utf8_lossy()` methods.
///
/// # Examples
///
/// ```
/// use percent_encoding::percent_decode;
///
/// assert_eq!(percent_decode(b"foo%20bar%3f").decode_utf8().unwrap(), "foo bar?");
/// ```
#[inline]
#[verus_spec(result =>
    ensures
        result.remaining() == decode(input@),
)]
pub fn percent_decode(input: &[u8]) -> PercentDecode<'_> {
    proof! {
        assert(input@.as_ref().unref() =~= input@);
    }
    PercentDecode {
        bytes: input.iter(),
    }
}

/// The return type of [`percent_decode`].
#[verus_verify]
#[derive(Clone, Debug)]
pub struct PercentDecode<'a> {
    bytes: slice::Iter<'a, u8>,
}

verus! {

impl PercentDecode<'_> {
    pub closed spec fn remaining(&self) -> Seq<u8> {
        decode(vstd::std_specs::iter::IteratorSpec::remaining(&self.bytes).unref())
    }
}

} // verus!

#[verus_spec(result =>
    ensures
        result == {
            let before = vstd::std_specs::iter::IteratorSpec::remaining(old(iter));
            if before.len() < 2 { None } else { pair(*before[0], *before[1]) }
        },
        result.is_some() ==> vstd::std_specs::iter::IteratorSpec::remaining(final(iter))
            == vstd::std_specs::iter::IteratorSpec::remaining(old(iter)).skip(2),
        result.is_none() ==> *final(iter) == *old(iter),
)]
fn after_percent_sign(iter: &mut slice::Iter<'_, u8>) -> Option<u8> {
    let mut cloned_iter = iter.clone();
    let h = char::from(*cloned_iter.next()?).to_digit(16)?;
    proof! {
        let before = vstd::std_specs::iter::IteratorSpec::remaining(&*iter);
        let rest = vstd::std_specs::iter::IteratorSpec::remaining(&cloned_iter);
        assert(before.len() >= 1);
        assert(h < 16);
        assert(hex(*before[0]) == Some(h as u8));
        assert(rest =~= before.skip(1));
        if before.len() >= 2 {
            assert(rest[0] == before[1]);
        }
    }
    let l = char::from(*cloned_iter.next()?).to_digit(16)?;
    proof! {
        let before = vstd::std_specs::iter::IteratorSpec::remaining(&*iter);
        let rest = vstd::std_specs::iter::IteratorSpec::remaining(&cloned_iter);
        assert(before.len() >= 2);
        assert(l < 16);
        assert(hex(*before[1]) == Some(l as u8));
        assert(rest =~= before.skip(2)) by {
            assert(before.skip(1).skip(1) =~= before.skip(2));
        }
    }
    *iter = cloned_iter;
    Some(h as u8 * 0x10 + l as u8)
}

verus! {

#[cfg(verus_keep_ghost)]
impl vstd::std_specs::iter::IteratorSpecImpl for PercentDecode<'_> {
    open spec fn obeys_prophetic_iter_laws(&self) -> bool {
        true
    }

    #[verifier::prophetic]
    open spec fn remaining(&self) -> Seq<u8> {
        PercentDecode::remaining(self)
    }

    #[verifier::prophetic]
    open spec fn produces(&self) -> Seq<bool> {
        Seq::new(PercentDecode::remaining(self).len(), |_: int| true)
    }

    open spec fn decrease(&self) -> Option<nat> {
        None
    }

    #[verifier::prophetic]
    open spec fn peek(&self, index: int) -> Option<u8> {
        let remaining = PercentDecode::remaining(self);
        if 0 <= index < remaining.len() {
            Some(remaining[index])
        } else {
            None
        }
    }
}

} // verus!

#[verus_verify]
impl Iterator for PercentDecode<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        /* Origin Rust: Verus cannot verify the closure's mutable capture of self.
        self.bytes.next().map(|&byte| {
            if byte == b'%' {
                after_percent_sign(&mut self.bytes).unwrap_or(byte)
            } else {
                byte
            }
        })
        */
        proof_decl! {
            let ghost before = vstd::std_specs::iter::IteratorSpec::remaining(&self.bytes);
        }
        proof! {
            if before.len() == 0 {
                assert(decode(before.unref()) == Seq::<u8>::empty());
            }
        }
        let &byte = self.bytes.next()?;
        proof! {
            let input = before.unref();
            let rest = vstd::std_specs::iter::IteratorSpec::remaining(&self.bytes);
            assert(input.len() > 0 && input[0] == byte);
            assert(rest =~= before.skip(1));
            if byte == b'%' {
                if rest.len() < 2 {
                    assert(escape(input) == None);
                } else {
                    assert(*rest[0] == input[1] && *rest[1] == input[2]);
                    assert(escape(input) == pair(*rest[0], *rest[1]));
                }
            } else {
                assert(escape(input) == None);
            }
            let (head, tail) = match escape(input) {
                Some(value) => {
                    assert(rest.len() >= 2);
                    assert(rest.skip(2).unref() =~= input[3..]);
                    (value, decode(rest.skip(2).unref()))
                },
                None => {
                    assert(rest.unref() =~= input[1..]);
                    (byte, decode(rest.unref()))
                },
            };
            assert(decode(input) == seq![head] + tail);
            assert(decode(input)[0] == head);
            assert(decode(input).skip(1) =~= tail);
            assert(Seq::new(decode(input).len(), |_: int| true).skip(1)
                =~= Seq::new(tail.len(), |_: int| true));
        }
        Some(if byte == b'%' {
            after_percent_sign(&mut self.bytes).unwrap_or(byte)
        } else {
            byte
        })
    }

    #[verus_spec(result =>
        ensures
            result.0 <= self.remaining().len(),
            match result.1 {
                Some(n) => self.remaining().len() <= n && result.0 == (n as int + 2) / 3,
                None => false,
            },
    )]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let bytes = self.bytes.len();
        /* Origin Rust: The iterator contract cannot prove that bytes + 2 fits in usize.
        ((bytes + 2) / 3, Some(bytes))
        */
        let lower = bytes / 3 + if bytes % 3 == 0 { 0 } else { 1 };
        proof! {
            let input = vstd::std_specs::iter::IteratorSpec::remaining(&self.bytes).unref();
            assert(input.len() == bytes);
            lemma_decode_length_bounds(input);
            assert(self.remaining() == decode(input));
            assert(lower == (bytes as int + 2) / 3);
            assert(lower <= self.remaining().len() <= bytes);
        }
        (lower, Some(bytes))
    }
}

#[cfg(feature = "alloc")]
impl<'a> From<PercentDecode<'a>> for Cow<'a, [u8]> {
    fn from(iter: PercentDecode<'a>) -> Self {
        match iter.if_any() {
            Some(vec) => Cow::Owned(vec),
            None => Cow::Borrowed(iter.bytes.as_slice()),
        }
    }
}

impl<'a> PercentDecode<'a> {
    /// If the percent-decoding is different from the input, return it as a new bytes vector.
    #[cfg(feature = "alloc")]
    fn if_any(&self) -> Option<Vec<u8>> {
        let mut bytes_iter = self.bytes.clone();
        while bytes_iter.any(|&b| b == b'%') {
            if let Some(decoded_byte) = after_percent_sign(&mut bytes_iter) {
                let initial_bytes = self.bytes.as_slice();
                let unchanged_bytes_len = initial_bytes.len() - bytes_iter.len() - 3;
                let mut decoded = initial_bytes[..unchanged_bytes_len].to_owned();
                decoded.push(decoded_byte);
                decoded.extend(PercentDecode { bytes: bytes_iter });
                return Some(decoded);
            }
        }
        // Nothing to decode
        None
    }

    /// Decode the result of percent-decoding as UTF-8.
    ///
    /// This is return `Err` when the percent-decoded bytes are not well-formed in UTF-8.
    #[cfg(feature = "alloc")]
    pub fn decode_utf8(self) -> Result<Cow<'a, str>, str::Utf8Error> {
        match self.clone().into() {
            Cow::Borrowed(bytes) => match str::from_utf8(bytes) {
                Ok(s) => Ok(s.into()),
                Err(e) => Err(e),
            },
            Cow::Owned(bytes) => match String::from_utf8(bytes) {
                Ok(s) => Ok(s.into()),
                Err(e) => Err(e.utf8_error()),
            },
        }
    }

    /// Decode the result of percent-decoding as UTF-8, lossily.
    ///
    /// Invalid UTF-8 percent-encoded byte sequences will be replaced � U+FFFD,
    /// the replacement character.
    #[cfg(feature = "alloc")]
    pub fn decode_utf8_lossy(self) -> Cow<'a, str> {
        decode_utf8_lossy(self.clone().into())
    }
}

// std::ptr::addr_eq was stabilized in rust 1.76. Once we upgrade
// the MSRV we can remove this lint override.
#[cfg(feature = "alloc")]
#[allow(ambiguous_wide_pointer_comparisons)]
fn decode_utf8_lossy(input: Cow<'_, [u8]>) -> Cow<'_, str> {
    // Note: This function is duplicated in `form_urlencoded/src/query_encoding.rs`.
    match input {
        Cow::Borrowed(bytes) => String::from_utf8_lossy(bytes),
        Cow::Owned(bytes) => {
            match String::from_utf8_lossy(&bytes) {
                Cow::Borrowed(utf8) => {
                    // If from_utf8_lossy returns a Cow::Borrowed, then we can
                    // be sure our original bytes were valid UTF-8. This is because
                    // if the bytes were invalid UTF-8 from_utf8_lossy would have
                    // to allocate a new owned string to back the Cow so it could
                    // replace invalid bytes with a placeholder.

                    // First we do a debug_assert to confirm our description above.
                    let raw_utf8: *const [u8] = utf8.as_bytes();
                    debug_assert!(core::ptr::eq(raw_utf8, &*bytes));

                    // Given we know the original input bytes are valid UTF-8,
                    // and we have ownership of those bytes, we re-use them and
                    // return a Cow::Owned here.
                    Cow::Owned(unsafe { String::from_utf8_unchecked(bytes) })
                }
                Cow::Owned(s) => Cow::Owned(s),
            }
        }
    }
}

// Auxiliary proofs
verus! {

pub proof fn lemma_triplet(byte: u8)
    ensures
        ascii(triplet(byte)),
        escape(triplet(byte)) == Some(byte),
        vstd::utf8::valid_utf8(triplet(byte)),
{
    let triple = triplet(byte);
    assert(triple.take(0) =~= Seq::<u8>::empty());
    assert(vstd::utf8::partial_valid_utf8(triple, 0));
    assert forall|i: int| 0 <= i < 3 implies #[trigger] vstd::utf8::is_leading_byte_width_1(triple[i]) by {
        assert(triple[i] < 128);
    }
    vstd::utf8::partial_valid_utf8_extend_ascii_block(triple, 0, 3);
    assert(triple.take(3) =~= triple);
}

proof fn lemma_decode_length_bounds(input: Seq<u8>)
    ensures
        decode(input).len() <= input.len(),
        input.len() <= 3 * decode(input).len(),
    decreases input.len(),
{
    if input.len() == 0 {
        assert(decode(input) == Seq::<u8>::empty());
    } else {
        match escape(input) {
            Some(byte) => {
                assert(input.len() >= 3);
                let tail = input[3..];
                assert(tail.len() + 3 == input.len());
                lemma_decode_length_bounds(tail);
                assert(decode(input) == seq![byte] + decode(tail));
                assert(decode(input).len() == 1 + decode(tail).len());
            },
            None => {
                let tail = input[1..];
                assert(tail.len() + 1 == input.len());
                lemma_decode_length_bounds(tail);
                assert(decode(input) == seq![input[0]] + decode(tail));
                assert(decode(input).len() == 1 + decode(tail).len());
            },
        }
    }
}

pub proof fn lemma_encoding(input: Seq<u8>, set: &AsciiSet)
    ensures
        ascii(encode(input, set)),
        set.has(b'%') ==> decode(encode(input, set)) == input,
    decreases input.len(),
{
    if input.len() == 0 {
        assert(input =~= Seq::<u8>::empty());
        return;
    }
    let byte = input[0];
    let rest = encode(input[1..], set);
    let encoded = encode(input, set);
    lemma_encoding(input[1..], set);
    if byte >= 128 || set.has(byte) {
        lemma_triplet(byte);
        assert(escape(encoded) == Some(byte));
        assert(encoded[3..] =~= rest);
    } else {
        assert(encoded[1..] =~= rest);
    }
    assert(seq![byte] + input[1..] =~= input);
}

} // verus!

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn percent_encode_byte() {
        for i in 0..=0xFF {
            let encoded = super::percent_encode_byte(i);
            assert_eq!(encoded, alloc::format!("%{:02X}", i));
        }
    }

    #[test]
    fn percent_encode_accepts_ascii_set_ref() {
        let encoded = percent_encode(b"foo bar?", &AsciiSet::EMPTY);
        assert_eq!(encoded.collect::<String>(), "foo bar?");
    }

    #[test]
    fn percent_encode_collect() {
        let encoded = percent_encode(b"foo bar?", NON_ALPHANUMERIC);
        assert_eq!(encoded.collect::<String>(), String::from("foo%20bar%3F"));

        let encoded = percent_encode(b"\x00\x01\x02\x03", CONTROLS);
        assert_eq!(encoded.collect::<String>(), String::from("%00%01%02%03"));
    }

    #[test]
    fn percent_encode_display() {
        let encoded = percent_encode(b"foo bar?", NON_ALPHANUMERIC);
        assert_eq!(alloc::format!("{}", encoded), "foo%20bar%3F");
    }

    #[test]
    fn percent_encode_cow() {
        let encoded = percent_encode(b"foo bar?", NON_ALPHANUMERIC);
        assert_eq!(Cow::from(encoded), "foo%20bar%3F");
    }

    #[test]
    fn utf8_percent_encode_accepts_ascii_set_ref() {
        let encoded = super::utf8_percent_encode("foo bar?", &AsciiSet::EMPTY);
        assert_eq!(encoded.collect::<String>(), "foo bar?");
    }

    #[test]
    fn utf8_percent_encode() {
        assert_eq!(
            super::utf8_percent_encode("foo bar?", NON_ALPHANUMERIC),
            percent_encode(b"foo bar?", NON_ALPHANUMERIC)
        );
    }

    #[test]
    fn percent_decode() {
        assert_eq!(
            super::percent_decode(b"foo%20bar%3f")
                .decode_utf8()
                .unwrap(),
            "foo bar?"
        );
    }

    #[test]
    fn percent_decode_str() {
        assert_eq!(
            super::percent_decode_str("foo%20bar%3f")
                .decode_utf8()
                .unwrap(),
            "foo bar?"
        );
    }

    #[test]
    fn percent_decode_size_hint() {
        let mut iter = super::percent_decode(b"%41x%4");
        for (remaining, next) in [(6, b'A'), (3, b'x'), (2, b'%'), (1, b'4')] {
            assert_eq!(iter.size_hint(), ((remaining + 2) / 3, Some(remaining)));
            assert_eq!(iter.next(), Some(next));
        }
        assert_eq!(iter.size_hint(), (0, Some(0)));
    }

    #[test]
    fn percent_decode_collect() {
        let decoded = super::percent_decode(b"foo%20bar%3f");
        assert_eq!(decoded.collect::<Vec<u8>>(), b"foo bar?");
    }

    #[test]
    fn percent_decode_cow() {
        let decoded = super::percent_decode(b"foo%20bar%3f");
        assert_eq!(Cow::from(decoded), Cow::Owned::<[u8]>(b"foo bar?".to_vec()));

        let decoded = super::percent_decode(b"foo bar?");
        assert_eq!(Cow::from(decoded), Cow::Borrowed(b"foo bar?"));
    }

    #[test]
    fn percent_decode_invalid_utf8() {
        // Invalid UTF-8 sequence
        let decoded = super::percent_decode(b"%00%9F%92%96")
            .decode_utf8()
            .unwrap_err();
        assert_eq!(decoded.valid_up_to(), 1);
        assert_eq!(decoded.error_len(), Some(1));
    }

    #[test]
    fn percent_decode_utf8_lossy() {
        assert_eq!(
            super::percent_decode(b"%F0%9F%92%96").decode_utf8_lossy(),
            "💖"
        );
    }

    #[test]
    fn percent_decode_utf8_lossy_invalid_utf8() {
        assert_eq!(
            super::percent_decode(b"%00%9F%92%96").decode_utf8_lossy(),
            "\u{0}���"
        );
    }
}
