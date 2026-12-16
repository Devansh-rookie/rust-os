//! Ferrite shell syntax: the tokenizer and parser behind the user-mode shell (`ush`).
//! Pure safe Rust, no_std, unit-tested on the host.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod parse;
