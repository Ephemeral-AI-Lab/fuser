#[cfg(not(target_os = "wasi"))]
use std::fs::File;
#[cfg(not(target_os = "wasi"))]
use std::fs::OpenOptions;
#[cfg(not(target_os = "wasi"))]
use std::io;
use std::os::fd::AsFd;
#[cfg(not(target_os = "wasi"))]
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;

/// A newtype for `File` that represents the `/dev/fuse` device.
#[cfg(not(target_os = "wasi"))]
#[derive(Debug)]
pub(crate) struct DevFuse(pub(crate) File);

/// No `/dev/fuse` on wasm32-wasip1-threads: a device channel never exists.
#[cfg(target_os = "wasi")]
#[derive(Debug)]
pub(crate) enum DevFuse {}

#[cfg(target_os = "wasi")]
impl AsFd for DevFuse {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match *self {}
    }
}

#[cfg(not(target_os = "wasi"))]
impl AsRawFd for DevFuse {
    fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        self.0.as_raw_fd()
    }
}

#[cfg(not(target_os = "wasi"))]
impl AsFd for DevFuse {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(not(target_os = "wasi"))]
impl DevFuse {
    pub(crate) const PATH: &'static str = "/dev/fuse";

    #[allow(dead_code)] // Not used with every feature.
    pub(crate) fn open() -> io::Result<Self> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(Self::PATH)
            .map(Self)
    }
}
