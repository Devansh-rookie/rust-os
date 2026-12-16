//! Wire protocol of the Ferrite file service: allocation-free, shared by clients and the server
//! (the request handler itself is in the `fsserver` crate).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod sysfs;
pub mod wire;
