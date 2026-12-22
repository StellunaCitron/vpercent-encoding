//! Contracts for core APIs missing from the pinned vstd.

use core::slice::Iter;
use vstd::prelude::*;
use vstd::std_specs::iter::IteratorSpec;
use vstd::string::StringSliceAdditionalSpecFns;

verus! {

#[cfg(feature = "alloc")]
pub assume_specification<'a, T>[ Iter::<'a, T>::as_slice ](iter: &Iter<'a, T>) -> (s: &'a [T])
    ensures s@ == IteratorSpec::remaining(iter).unref(),
;

pub assume_specification[ core::str::from_utf8_unchecked ](bytes: &[u8]) -> (s: &str)
    requires vstd::utf8::valid_utf8(bytes@),
    ensures s.spec_bytes() == bytes@,
;

pub assume_specification[ <char as From<u8>>::from ](byte: u8) -> (c: char)
    ensures c == byte as char,
;

pub assume_specification[ char::to_digit ](c: char, radix: u32) -> (result: Option<u32>)
    requires 2 <= radix <= 36,
    ensures result == {
        let value = if '0' <= c <= '9' {
            c as int - '0' as int
        } else if 'a' <= c <= 'z' {
            c as int - 'a' as int + 10
        } else if 'A' <= c <= 'Z' {
            c as int - 'A' as int + 10
        } else {
            36
        };
        if value < radix { Some(value as u32) } else { None }
    },
;

pub assume_specification<'a, T>[ <Iter<'a, T> as Clone>::clone ](it: &Iter<'a, T>) -> (copy: Iter<'a, T>)
    ensures IteratorSpec::remaining(&copy) == IteratorSpec::remaining(it),
;

} // verus!
