//! The part of `nix`'s API fuser's portable code and its users name, for a
//! wasm build: an [`errno::Errno`] in Linux's numbering and the request
//! header's ids ([`unistd`]).

/// `nix::Result`: a result whose error is an [`errno::Errno`].
pub type Result<T> = std::result::Result<T, errno::Errno>;

/// `nix::errno`.
pub mod errno {
    use super::super::libc;
    use std::fmt;
    use std::io;

    /// A Linux errno, as `nix::errno::Errno` names it.
    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    pub struct Errno(i32);

    #[allow(missing_docs)]
    impl Errno {
        pub const EPERM: Errno = Errno(libc::EPERM);
        pub const ENOENT: Errno = Errno(libc::ENOENT);
        pub const EINTR: Errno = Errno(libc::EINTR);
        pub const EIO: Errno = Errno(libc::EIO);
        pub const EAGAIN: Errno = Errno(libc::EAGAIN);
        pub const EWOULDBLOCK: Errno = Errno(libc::EWOULDBLOCK);
        pub const EBUSY: Errno = Errno(libc::EBUSY);
        pub const ENODEV: Errno = Errno(libc::ENODEV);
        pub const EINVAL: Errno = Errno(libc::EINVAL);
        pub const ENOSYS: Errno = Errno(libc::ENOSYS);
        pub const EPROTO: Errno = Errno(libc::EPROTO);
        pub const ENOTCONN: Errno = Errno(libc::ENOTCONN);
        pub const ETIMEDOUT: Errno = Errno(libc::ETIMEDOUT);

        /// The errno of this Linux number, as `nix`'s `from_raw` (which
        /// keeps no unknown value; this keeps every one).
        pub const fn from_raw(raw: i32) -> Errno {
            Errno(raw)
        }

        /// The Linux number.
        pub const fn raw(self) -> i32 {
            self.0
        }
    }

    impl fmt::Display for Errno {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "Linux errno {}", self.0)
        }
    }

    impl std::error::Error for Errno {}

    /// The `io::Error` of a Linux errno: its raw code is the Linux number
    /// (wasm's `io::Error` would describe it in WASI's numbering).
    impl From<Errno> for io::Error {
        fn from(errno: Errno) -> io::Error {
            io::Error::from_raw_os_error(errno.0)
        }
    }

    /// `errno as i32`, as on `nix`'s `#[repr(i32)]` enum.
    impl From<Errno> for i32 {
        fn from(errno: Errno) -> i32 {
            errno.0
        }
    }
}

/// `nix::unistd`: the request header's ids.
pub mod unistd {
    macro_rules! id {
        ($name:ident, $raw:ty) => {
            /// The id of this name in a FUSE request header.
            #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
            pub struct $name($raw);
            impl $name {
                /// The id of this raw value.
                pub const fn from_raw(raw: $raw) -> Self {
                    Self(raw)
                }
                /// The raw value.
                pub const fn as_raw(self) -> $raw {
                    self.0
                }
            }
            impl From<$name> for $raw {
                fn from(id: $name) -> $raw {
                    id.0
                }
            }
            impl std::fmt::Display for $name {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    std::fmt::Display::fmt(&self.0, f)
                }
            }
        };
    }
    id!(Uid, u32);
    id!(Gid, u32);
    id!(Pid, i32);

    impl Uid {
        /// Root's id.
        pub const fn is_root(self) -> bool {
            self.0 == 0
        }
    }

    /// The session owner's id: a wasm instance has no user, and serves as
    /// a Sandbox daemon does, as root.
    pub const fn geteuid() -> Uid {
        Uid(0)
    }
}
