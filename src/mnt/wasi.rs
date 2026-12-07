//! No mount on wasm32-wasip1-threads (LayerFS #895): the far side of a
//! [`Transport`](crate::Transport) owns the device and the mount. The mount
//! options stay, for a transport session's [`Config`](crate::Config).
// The option checks only a mount runs are unused here.
#[allow(dead_code)]
#[path = "mount_options.rs"]
pub(crate) mod mount_options;

use std::io;

/// A mount: none exists on this target.
#[derive(Debug)]
pub(crate) enum Mount {}

impl Mount {
    pub(crate) fn umount(self) -> io::Result<()> {
        match self {}
    }
}
