//! The Linux values (the generic ABI of aarch64 and x86_64) of the `libc`
//! constants fuser and its users name, for a wasm build: the FUSE peer is a
//! Linux kernel, whatever the target this code runs on. Names and types
//! follow `libc`'s Linux definitions.
#![allow(missing_docs, non_camel_case_types)]

pub type c_int = i32;
pub type c_short = i16;
pub type mode_t = u32;

/// The guest kernel's page size: 4 KiB on the Linux guests LayerFS serves
/// (the wasm host's own page is 64 KiB and says nothing about the guest).
pub const PAGE_SIZE: usize = 4096;

pub const EPERM: c_int = 1;
pub const ENOENT: c_int = 2;
pub const ESRCH: c_int = 3;
pub const EINTR: c_int = 4;
pub const EIO: c_int = 5;
pub const ENXIO: c_int = 6;
pub const E2BIG: c_int = 7;
pub const ENOEXEC: c_int = 8;
pub const EBADF: c_int = 9;
pub const ECHILD: c_int = 10;
pub const EAGAIN: c_int = 11;
pub const ENOMEM: c_int = 12;
pub const EACCES: c_int = 13;
pub const EFAULT: c_int = 14;
pub const ENOTBLK: c_int = 15;
pub const EBUSY: c_int = 16;
pub const EEXIST: c_int = 17;
pub const EXDEV: c_int = 18;
pub const ENODEV: c_int = 19;
pub const ENOTDIR: c_int = 20;
pub const EISDIR: c_int = 21;
pub const EINVAL: c_int = 22;
pub const ENFILE: c_int = 23;
pub const EMFILE: c_int = 24;
pub const ENOTTY: c_int = 25;
pub const ETXTBSY: c_int = 26;
pub const EFBIG: c_int = 27;
pub const ENOSPC: c_int = 28;
pub const ESPIPE: c_int = 29;
pub const EROFS: c_int = 30;
pub const EMLINK: c_int = 31;
pub const EPIPE: c_int = 32;
pub const EDOM: c_int = 33;
pub const ERANGE: c_int = 34;
pub const EDEADLK: c_int = 35;
pub const ENAMETOOLONG: c_int = 36;
pub const ENOLCK: c_int = 37;
pub const ENOSYS: c_int = 38;
pub const ENOTEMPTY: c_int = 39;
pub const ELOOP: c_int = 40;
pub const EWOULDBLOCK: c_int = EAGAIN;
pub const ENOMSG: c_int = 42;
pub const EIDRM: c_int = 43;
pub const ENODATA: c_int = 61;
pub const EREMOTE: c_int = 66;
pub const ENOLINK: c_int = 67;
pub const EPROTO: c_int = 71;
pub const EMULTIHOP: c_int = 72;
pub const EBADMSG: c_int = 74;
pub const EOVERFLOW: c_int = 75;
pub const EILSEQ: c_int = 84;
pub const EUSERS: c_int = 87;
pub const ENOTSOCK: c_int = 88;
pub const EDESTADDRREQ: c_int = 89;
pub const EMSGSIZE: c_int = 90;
pub const EPROTOTYPE: c_int = 91;
pub const ENOPROTOOPT: c_int = 92;
pub const EPROTONOSUPPORT: c_int = 93;
pub const ESOCKTNOSUPPORT: c_int = 94;
pub const EOPNOTSUPP: c_int = 95;
pub const ENOTSUP: c_int = EOPNOTSUPP;
pub const EPFNOSUPPORT: c_int = 96;
pub const EAFNOSUPPORT: c_int = 97;
pub const EADDRINUSE: c_int = 98;
pub const EADDRNOTAVAIL: c_int = 99;
pub const ENETDOWN: c_int = 100;
pub const ENETUNREACH: c_int = 101;
pub const ENETRESET: c_int = 102;
pub const ECONNABORTED: c_int = 103;
pub const ECONNRESET: c_int = 104;
pub const ENOBUFS: c_int = 105;
pub const EISCONN: c_int = 106;
pub const ENOTCONN: c_int = 107;
pub const ESHUTDOWN: c_int = 108;
pub const ETOOMANYREFS: c_int = 109;
pub const ETIMEDOUT: c_int = 110;
pub const ECONNREFUSED: c_int = 111;
pub const EHOSTDOWN: c_int = 112;
pub const EHOSTUNREACH: c_int = 113;
pub const EALREADY: c_int = 114;
pub const EINPROGRESS: c_int = 115;
pub const ESTALE: c_int = 116;
pub const EDQUOT: c_int = 122;
pub const ECANCELED: c_int = 125;
pub const EOWNERDEAD: c_int = 130;
pub const ENOTRECOVERABLE: c_int = 131;

pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_RDWR: c_int = 2;
pub const O_ACCMODE: c_int = 3;
pub const O_APPEND: c_int = 0o2000;

pub const RENAME_NOREPLACE: u32 = 1;
pub const RENAME_EXCHANGE: u32 = 2;
pub const RENAME_WHITEOUT: u32 = 4;

pub const S_IFIFO: mode_t = 0o010000;
pub const S_IFCHR: mode_t = 0o020000;
pub const S_IFDIR: mode_t = 0o040000;
pub const S_IFBLK: mode_t = 0o060000;
pub const S_IFREG: mode_t = 0o100000;
pub const S_IFLNK: mode_t = 0o120000;
pub const S_IFSOCK: mode_t = 0o140000;

pub const POLLIN: c_short = 0x1;
pub const POLLPRI: c_short = 0x2;
pub const POLLOUT: c_short = 0x4;
pub const POLLERR: c_short = 0x8;
pub const POLLHUP: c_short = 0x10;
pub const POLLNVAL: c_short = 0x20;
pub const POLLRDNORM: c_short = 0x40;
pub const POLLRDBAND: c_short = 0x80;
pub const POLLWRNORM: c_short = 0x100;
pub const POLLWRBAND: c_short = 0x200;

pub const F_OK: c_int = 0;
pub const X_OK: c_int = 1;
pub const W_OK: c_int = 2;
pub const R_OK: c_int = 4;

/// The Linux errno for a raw WASI errno (`io::Error::raw_os_error` on a
/// wasm target): the shim's file and stream errors arrive in WASI's
/// numbering, the FUSE peer needs Linux's. An unknown value is `EIO`.
pub fn from_wasi(raw: c_int) -> c_int {
    match raw {
        1 => E2BIG,
        2 => EACCES,
        3 => EADDRINUSE,
        4 => EADDRNOTAVAIL,
        5 => EAFNOSUPPORT,
        6 => EAGAIN,
        7 => EALREADY,
        8 => EBADF,
        9 => EBADMSG,
        10 => EBUSY,
        11 => ECANCELED,
        12 => ECHILD,
        13 => ECONNABORTED,
        14 => ECONNREFUSED,
        15 => ECONNRESET,
        16 => EDEADLK,
        17 => EDESTADDRREQ,
        18 => EDOM,
        19 => EDQUOT,
        20 => EEXIST,
        21 => EFAULT,
        22 => EFBIG,
        23 => EHOSTUNREACH,
        24 => EIDRM,
        25 => EILSEQ,
        26 => EINPROGRESS,
        27 => EINTR,
        28 => EINVAL,
        29 => EIO,
        30 => EISCONN,
        31 => EISDIR,
        32 => ELOOP,
        33 => EMFILE,
        34 => EMLINK,
        35 => EMSGSIZE,
        36 => EMULTIHOP,
        37 => ENAMETOOLONG,
        38 => ENETDOWN,
        39 => ENETRESET,
        40 => ENETUNREACH,
        41 => ENFILE,
        42 => ENOBUFS,
        43 => ENODEV,
        44 => ENOENT,
        45 => ENOEXEC,
        46 => ENOLCK,
        47 => ENOLINK,
        48 => ENOMEM,
        49 => ENOMSG,
        50 => ENOPROTOOPT,
        51 => ENOSPC,
        52 => ENOSYS,
        53 => ENOTCONN,
        54 => ENOTDIR,
        55 => ENOTEMPTY,
        56 => ENOTRECOVERABLE,
        57 => ENOTSOCK,
        58 => ENOTSUP,
        59 => ENOTTY,
        60 => ENXIO,
        61 => EOVERFLOW,
        62 => EOWNERDEAD,
        63 => EPERM,
        64 => EPIPE,
        65 => EPROTO,
        66 => EPROTONOSUPPORT,
        67 => EPROTOTYPE,
        68 => ERANGE,
        69 => EROFS,
        70 => ESPIPE,
        71 => ESRCH,
        72 => ESTALE,
        73 => ETIMEDOUT,
        74 => ETXTBSY,
        75 => EXDEV,
        _ => EIO,
    }
}
