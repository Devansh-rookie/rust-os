//! The tests of this crate again, with the files of the tree on an ffs volume (see
//! `common/disk.rs`): the same paths, permissions, confinement and quotas over the other backend.
#[path = "beneath.rs"]
mod beneath;
#[path = "handles.rs"]
mod handles;
#[path = "owners.rs"]
mod owners;
#[path = "perms.rs"]
mod perms;
#[path = "protect.rs"]
mod protect;
#[path = "quota.rs"]
mod quota;
