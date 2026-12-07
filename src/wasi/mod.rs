//! What fuser needs on `wasm32-wasip1-threads` (LayerFS #895, the remote
//! route in a browser tab), where neither `libc`'s Linux constants nor `nix`
//! exist. Only [`Session::from_transport`](crate::Session::from_transport)
//! serves there: no mount, no `/dev/fuse` and no passthrough.
//!
//! The FUSE peer is always a Linux kernel (an unkernel guest behind a relay),
//! so every errno, flag and mode bit on the wire is Linux's: [`libc`] holds
//! the Linux values of the constants fuser uses, never WASI's. [`nix`] is the
//! small part of `nix`'s API the portable code names, over those values.

pub mod libc;
pub mod nix;
