//! Filesystem session
//!
//! A session runs a filesystem implementation while it is being mounted to a specific mount
//! point. A session begins by mounting the filesystem and ends by unmounting it. While the
//! filesystem is mounted, the session loop receives, dispatches and replies to kernel requests
//! for filesystem operations under its mount point.

pub(crate) mod lifecycle;

use std::borrow::Cow;
#[cfg(not(target_os = "wasi"))]
use std::fs::File;
use std::io;
#[cfg(not(target_os = "wasi"))]
use std::os::fd::AsFd;
#[cfg(not(target_os = "wasi"))]
use std::os::fd::BorrowedFd;
#[cfg(not(target_os = "wasi"))]
use std::os::fd::OwnedFd;
#[cfg(not(target_os = "wasi"))]
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::thread::{self};

#[cfg(target_os = "wasi")]
use crate::wasi::nix;
#[cfg(target_os = "wasi")]
use crate::wasi::nix::unistd::{Uid, geteuid};
use log::debug;
use log::error;
#[cfg(not(target_os = "wasi"))]
use log::info;
use log::warn;
#[cfg(not(target_os = "wasi"))]
use nix::unistd::Uid;
#[cfg(not(target_os = "wasi"))]
use nix::unistd::geteuid;
#[cfg(not(target_os = "wasi"))]
use parking_lot::{Mutex, MutexGuard};
#[cfg(target_os = "wasi")]
use std::sync::{Mutex, MutexGuard};

use crate::Errno;
use crate::Filesystem;
use crate::KernelConfig;
#[cfg(not(target_os = "wasi"))]
use crate::MountOption;
use crate::ReplyEmpty;
use crate::Request;
use crate::channel::Channel;
use crate::channel::ChannelSender;
use crate::channel::Transport;
#[cfg(not(target_os = "wasi"))]
use crate::dev_fuse::DevFuse;
use crate::ll;
use crate::ll::Operation;
use crate::ll::ResponseErrno;
use crate::ll::Version;
use crate::ll::flags::init_flags::InitFlags;
use crate::ll::fuse_abi as abi;
use crate::mnt::Mount;
use crate::mnt::mount_options::Config;
#[cfg(not(target_os = "wasi"))]
use crate::mnt::mount_options::check_option_conflicts;
use crate::notify::Notifier;
use crate::read_buf::FuseReadBuf;
use crate::reply::Reply;
use crate::reply::ReplyRaw;
use crate::reply::ReplySender;
use crate::request::RequestWithSender;

/// The WASI parking_lot backend on stable Rust cannot park a thread.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    #[cfg(target_os = "wasi")]
    return mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(not(target_os = "wasi"))]
    mutex.lock()
}

/// The max size of write requests from the kernel. The absolute minimum is 4k,
/// FUSE recommends at least 128k, max 16M. The FUSE default is 16M on macOS
/// and 128k on other systems.
pub(crate) const MAX_WRITE_SIZE: usize = 16 * 1024 * 1024;

#[derive(Default, Debug, Eq, PartialEq, Clone, Copy)]
/// How requests should be filtered based on the calling UID.
pub enum SessionACL {
    /// Allow requests from any user. Corresponds to the `allow_other` mount option.
    All,
    /// Allow requests from root. Corresponds to the `allow_root` mount option.
    RootAndOwner,
    /// Allow requests from the owning UID. This is FUSE's default mode of operation.
    #[default]
    Owner,
}

impl SessionACL {
    /// Returns the mount option string for kernel/fusermount/libfuse paths.
    /// Both `All` and `RootAndOwner` map to `allow_other` - the kernel only
    /// understands `allow_other`, and fuser enforces the root-only restriction internally.
    #[allow(dead_code)]
    pub(crate) fn to_mount_option(self) -> Option<&'static str> {
        match self {
            SessionACL::All | SessionACL::RootAndOwner => Some("allow_other"),
            SessionACL::Owner => None,
        }
    }
}

/// Calls `destroy` on drop.
#[derive(Debug)]
pub(crate) struct FilesystemHolder<FS: Filesystem> {
    pub(crate) fs: Option<FS>,
}

impl<FS: Filesystem> FilesystemHolder<FS> {
    fn destroy(&mut self) {
        if let Some(mut fs) = self.fs.take() {
            fs.destroy();
        }
    }
}

impl<FS: Filesystem> Drop for FilesystemHolder<FS> {
    fn drop(&mut self) {
        self.destroy();
    }
}

#[derive(Debug)]
struct UmountOnDrop {
    mount: Arc<Mutex<Option<Mount>>>,
}

impl UmountOnDrop {
    fn umount(&self) -> io::Result<()> {
        if let Some(mount) = lock(&self.mount).take() {
            mount.umount()?;
        }
        Ok(())
    }
}

impl Drop for UmountOnDrop {
    fn drop(&mut self) {
        if let Err(e) = self.umount() {
            warn!("Failed to umount filesystem: {}", e);
        }
    }
}

/// The session data structure
#[derive(Debug)]
pub struct Session<FS: Filesystem> {
    /// Filesystem operation implementations. None after `destroy` called.
    pub(crate) filesystem: FilesystemHolder<FS>,
    /// Communication channel to the kernel driver
    pub(crate) ch: Channel,
    /// Handle to the mount.  Dropping this unmounts.
    mount: UmountOnDrop,
    /// Whether to restrict access to owner, root + owner, or unrestricted
    /// Used to implement `allow_root` and `auto_unmount`
    pub(crate) allowed: SessionACL,
    /// User that launched the fuser process
    pub(crate) session_owner: Uid,
    /// FUSE protocol version, as reported by the kernel.
    /// The field is set to `Some` when the init message is received.
    pub(crate) proto_version: Option<Version>,
    /// Bytes each receive loop reads into: fuser's maximum until INIT negotiates
    /// `max_write`.
    pub(crate) receive_buffer: usize,
    pub(crate) config: Config,
}

#[cfg(not(target_os = "wasi"))]
impl<FS: Filesystem> AsFd for Session<FS> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self.ch.device() {
            Some(device) => device.as_fd(),
            // Only `RemoteSession` holds a transport, and it never exposes its Session.
            None => unreachable!("a Session always holds a device channel"),
        }
    }
}

impl<FS: Filesystem> Session<FS> {
    /// Prepare an observable receiver lifecycle without starting its threads.
    ///
    /// The runner retains all receiver joins, including after partial startup
    /// or a receiver panic. Its monitor establishes all-loop serving without
    /// filesystem probes. Mount ownership remains the Session's original policy;
    /// use `from_fd` for externally owned mount and detach control.
    pub fn into_runner(self) -> lifecycle::SessionRunner<FS> {
        lifecycle::SessionRunner::new(self)
    }

    /// Create a new session by mounting the given filesystem to the given mountpoint
    /// # Errors
    /// Returns an error if the options are incorrect, or if the fuse device can't be mounted.
    #[cfg(not(target_os = "wasi"))]
    pub fn new<P: AsRef<Path>>(
        filesystem: FS,
        mountpoint: P,
        options: &Config,
    ) -> io::Result<Session<FS>> {
        check_option_conflicts(options)?;

        let mountpoint = mountpoint.as_ref();
        info!("Mounting {}", mountpoint.display());
        // If AutoUnmount is requested, but not AllowRoot or AllowOther, return an error
        // because fusermount needs allow_root or allow_other to handle the auto_unmount option
        if options.mount_options.contains(&MountOption::AutoUnmount)
            && options.acl == SessionACL::Owner
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("auto_unmount requires acl != Owner, got: {:?}", options.acl),
            ));
        }
        let (file, mount) = Mount::new(mountpoint, &options.mount_options, options.acl)?;

        let ch = Channel::new(file);

        let mut session = Session {
            filesystem: FilesystemHolder {
                fs: Some(filesystem),
            },
            ch,
            mount: UmountOnDrop {
                mount: Arc::new(Mutex::new(Some(mount))),
            },
            allowed: options.acl,
            session_owner: geteuid(),
            proto_version: None,
            receive_buffer: crate::read_buf::BUFFER_SIZE,
            config: options.clone(),
        };

        session.handshake()?;

        Ok(session)
    }

    /// Wrap an existing /dev/fuse file descriptor. This doesn't mount the
    /// filesystem anywhere; that must be done separately.
    #[cfg(not(target_os = "wasi"))]
    pub fn from_fd(
        filesystem: FS,
        fd: OwnedFd,
        acl: SessionACL,
        config: Config,
    ) -> io::Result<Self> {
        let ch = Channel::new(Arc::new(DevFuse(File::from(fd))));
        let mut session = Session {
            filesystem: FilesystemHolder {
                fs: Some(filesystem),
            },
            ch,
            mount: UmountOnDrop {
                mount: Arc::new(Mutex::new(None)),
            },
            allowed: acl,
            session_owner: geteuid(),
            proto_version: None,
            receive_buffer: crate::read_buf::BUFFER_SIZE,
            config,
        };

        session.handshake()?;

        Ok(session)
    }

    /// Serve over a [`Transport`] instead of a local `/dev/fuse` descriptor.
    ///
    /// The far side owns the device and the mount, so this mounts nothing
    /// and dropping the session unmounts nothing; the result is a
    /// [`RemoteSession`], which has no descriptor. The INIT handshake is
    /// read from the transport before this returns.
    ///
    /// # Errors
    /// `InvalidInput` if `config.clone_fd` is set: every receive loop shares
    /// the one transport. Any handshake error, including an INIT that does
    /// not parse (`InvalidData`) or the transport's own receive error.
    pub fn from_transport(
        filesystem: FS,
        transport: Arc<dyn Transport>,
        acl: SessionACL,
        config: Config,
    ) -> io::Result<RemoteSession<FS>> {
        if config.clone_fd {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "clone_fd needs a device channel",
            ));
        }
        let mut session = Session {
            filesystem: FilesystemHolder {
                fs: Some(filesystem),
            },
            ch: Channel::Remote(transport),
            mount: UmountOnDrop {
                mount: Arc::new(Mutex::new(None)),
            },
            allowed: acl,
            session_owner: geteuid(),
            proto_version: None,
            receive_buffer: crate::read_buf::BUFFER_SIZE,
            config,
        };

        session.handshake()?;

        Ok(RemoteSession { session })
    }

    /// Run the session loop in a background thread. If the returned handle is dropped,
    /// the filesystem is unmounted and the given session ends.
    pub fn spawn(self) -> io::Result<BackgroundSession> {
        let sender = self.ch.sender();
        // Take the fuse_session, so that we can unmount it
        let mount = lock(&self.mount.mount).take();
        let guard = thread::Builder::new()
            .name("fuser-bg".to_string())
            .spawn(move || self.run())?;
        Ok(BackgroundSession {
            guard,
            sender,
            mount,
        })
    }

    /// Run the session loop that receives kernel requests and dispatches them to method
    /// calls into the filesystem. This read-dispatch-loop is non-concurrent to prevent
    /// having multiple buffers (which take up much memory), but the filesystem methods
    /// may run concurrent by spawning threads.
    /// # Errors
    /// Returns any final error when the session comes to an end.
    pub fn run(self) -> io::Result<()> {
        let Session {
            filesystem,
            ch,
            mount: _do_not_umount_yet,
            allowed,
            session_owner,
            proto_version: _,
            receive_buffer,
            config,
        } = self;

        let n_threads = config.n_threads.unwrap_or(1);

        if !cfg!(any(target_os = "linux", target_os = "wasi")) && n_threads != 1 {
            // TODO: check whether it works on macOS/FreeBSD and enable if it works.
            return Err(io::Error::other(
                "n_threads != 1 is only supported on Linux",
            ));
        }

        let Some(n_threads_minus_one) = n_threads.checked_sub(1) else {
            return Err(io::Error::other("n_threads"));
        };

        let mut filesystem = Arc::new(filesystem);

        let mut channels = Vec::with_capacity(n_threads);

        for _ in 0..n_threads_minus_one {
            if config.clone_fd {
                #[cfg(target_os = "linux")]
                {
                    channels.push(ch.clone_fd()?);
                    continue;
                }
                #[cfg(not(target_os = "linux"))]
                {
                    return Err(io::Error::other("clone_fd is only supported on Linux"));
                }
            } else {
                channels.push(ch.clone());
            }
        }
        channels.push(ch);

        let mut threads = Vec::with_capacity(n_threads);

        for (i, ch) in channels.into_iter().enumerate() {
            let thread_name = format!("fuser-{i}");
            let event_loop = SessionEventLoop {
                thread_name: thread_name.clone(),
                filesystem: filesystem.clone(),
                ch,
                allowed,
                session_owner,
                receive_buffer,
            };
            threads.push(
                thread::Builder::new()
                    .name(thread_name)
                    .spawn(move || event_loop.event_loop())?,
            );
        }

        let mut reply: io::Result<()> = Ok(());
        for thread in threads {
            let res = match thread.join() {
                Ok(res) => res,
                Err(_) => {
                    return Err(io::Error::other("event loop thread panicked"));
                }
            };
            if let Err(e) = res {
                if reply.is_ok() {
                    reply = Err(e);
                }
            }
        }

        let Some(filesystem) = Arc::get_mut(&mut filesystem) else {
            return Err(io::Error::other(
                "BUG: must have one refcount for filesystem",
            ));
        };

        filesystem.destroy();

        reply
    }

    fn handshake(&mut self) -> io::Result<()> {
        let mut buf = FuseReadBuf::new();
        let buf = buf.as_mut();

        loop {
            // Read the init request from the kernel
            let size = match self.ch.receive_retrying(buf) {
                Ok(size) => size,
                Err(nix::errno::Errno::ENODEV) => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "FUSE device disconnected during handshake",
                    ));
                }
                Err(err) => return Err(err.into()),
            };

            // Parse the request
            let request = match ll::AnyRequest::try_from(&buf[..size]) {
                Ok(request) => request,
                Err(err) => {
                    error!("{err}");
                    return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string()));
                }
            };

            // Extract the init operation
            let op = match request.operation() {
                Ok(op) => op,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Failed to parse FUSE operation",
                    ));
                }
            };

            let init = match op {
                ll::Operation::Init(init) => init,
                _ => {
                    error!("Received non-init FUSE operation before init: {}", request);
                    // Send error response and return error - non-init during handshake is invalid
                    <ReplyRaw as Reply>::new(
                        request.unique(),
                        ReplySender::Channel(self.ch.sender()),
                    )
                    .send_ll(&ResponseErrno(ll::Errno::EIO));
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Received non-init FUSE operation during handshake",
                    ));
                }
            };

            let v = init.version();
            if v.0 > abi::FUSE_KERNEL_VERSION {
                // Kernel has a newer major version than we support.
                // Send our version and wait for a second INIT request with a compatible version.
                debug!(
                    "INIT: Kernel version {} > our version {}, sending our version and waiting for next init",
                    v.0,
                    abi::FUSE_KERNEL_VERSION
                );
                let response = init.reply_version_only();
                <ReplyRaw as Reply>::new(request.unique(), ReplySender::Channel(self.ch.sender()))
                    .send_ll(&response);
                continue;
            }

            // We don't support ABI versions before 7.6
            if v < Version(7, 6) {
                error!("Unsupported FUSE ABI version {v}");
                <ReplyRaw as Reply>::new(request.unique(), ReplySender::Channel(self.ch.sender()))
                    .send_ll(&ResponseErrno(ll::Errno::EPROTO));
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("Unsupported FUSE ABI version {v}"),
                ));
            }

            let mut config = KernelConfig::new(init.capabilities(), init.max_readahead(), v);

            // Call filesystem init method and give it a chance to return an error
            let Some(filesystem) = &mut self.filesystem.fs else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Bug: filesystem must be initialized during handshake",
                ));
            };
            let res = filesystem.init(Request::ref_cast(request.header()), &mut config);
            if let Err(error) = res {
                let errno = Errno::from_i32(error.raw_os_error().unwrap_or(0));
                <ReplyRaw as Reply>::new(request.unique(), ReplySender::Channel(self.ch.sender()))
                    .send_ll(&ResponseErrno(errno));
                return Err(error);
            }

            // Remember the ABI version supported by kernel and mark the session initialized.
            self.proto_version = Some(v);
            self.receive_buffer = crate::read_buf::negotiated_size(config.max_write);

            // Log capability status for debugging
            for bit in 0..64 {
                let bitflags = InitFlags::from_bits_retain(1 << bit);
                if bitflags == InitFlags::FUSE_INIT_EXT {
                    continue;
                }
                let bitflag_is_known = InitFlags::all().contains(bitflags);
                let kernel_supports = init.capabilities().contains(bitflags);
                let we_requested = config.requested.contains(bitflags);
                // On macOS, there's a clash between linux and macOS constants,
                // so we pick macOS ones (last).
                let name = if let Some((name, _)) = bitflags.iter_names().last() {
                    Cow::Borrowed(name)
                } else {
                    Cow::Owned(format!("(1 << {bit})"))
                };
                if we_requested && kernel_supports {
                    debug!("capability {name} enabled")
                } else if we_requested {
                    debug!("capability {name} not supported by kernel")
                } else if kernel_supports {
                    debug!("capability {name} not requested by client")
                } else if bitflag_is_known {
                    debug!("capability {name} not supported nor requested")
                }
            }

            // Reply with our desired version and settings.
            debug!(
                "INIT response: ABI {}.{}, flags {:#x}, max readahead {}, max write {}",
                abi::FUSE_KERNEL_VERSION,
                abi::FUSE_KERNEL_MINOR_VERSION,
                init.capabilities() & config.requested,
                config.max_readahead,
                config.max_write
            );

            let response = init.reply(&config);
            <ReplyRaw as Reply>::new(request.unique(), ReplySender::Channel(self.ch.sender()))
                .send_ll(&response);

            return Ok(());
        }
    }

    /// Unmount the filesystem
    pub fn unmount(&mut self) -> io::Result<()> {
        self.mount.umount()
    }

    /// Returns a thread-safe object that can be used to unmount the Filesystem
    pub fn unmount_callable(&mut self) -> SessionUnmounter {
        SessionUnmounter {
            mount: self.mount.mount.clone(),
        }
    }

    /// Returns an object that can be used to send notifications to the kernel
    pub fn notifier(&self) -> Notifier {
        Notifier::new(self.ch.sender())
    }
}

/// A session served over a [`Transport`], made by [`Session::from_transport`].
///
/// It mounted nothing and owns no `/dev/fuse` descriptor, so unlike
/// [`Session`] it has no `AsFd` and no unmount: the far side owns the mount.
/// Passthrough is refused with `Unsupported`.
///
/// ```compile_fail
/// fn device<T: std::os::fd::AsFd>(_: &T) {}
/// fn remote<FS: fuser::Filesystem>(session: &fuser::RemoteSession<FS>) {
///     device(session);
/// }
/// ```
#[derive(Debug)]
pub struct RemoteSession<FS: Filesystem> {
    session: Session<FS>,
}

impl<FS: Filesystem> RemoteSession<FS> {
    /// Prepare an observable receiver lifecycle without starting its threads.
    /// See [`Session::into_runner`].
    pub fn into_runner(self) -> lifecycle::SessionRunner<FS> {
        self.session.into_runner()
    }

    /// Run the receive loops until they end. `ENODEV` from the transport
    /// ends a loop cleanly; any other error ends the session with it.
    /// See [`Session::run`].
    /// # Errors
    /// Returns any final error when the session comes to an end.
    pub fn run(self) -> io::Result<()> {
        self.session.run()
    }

    /// Run the session loop in a background thread. Dropping the returned
    /// handle unmounts nothing. See [`Session::spawn`].
    pub fn spawn(self) -> io::Result<BackgroundSession> {
        self.session.spawn()
    }

    /// Returns an object that sends notifications through the transport.
    pub fn notifier(&self) -> Notifier {
        self.session.notifier()
    }
}

#[derive(Debug)]
/// A thread-safe object that can be used to unmount a Filesystem
pub struct SessionUnmounter {
    mount: Arc<Mutex<Option<Mount>>>,
}

impl SessionUnmounter {
    /// Unmount the filesystem
    pub fn unmount(&mut self) -> io::Result<()> {
        if let Some(mount) = lock(&self.mount).take() {
            mount.umount()?;
        }
        Ok(())
    }
}

pub(crate) struct SessionEventLoop<FS: Filesystem> {
    /// Cache thread name for faster `debug!`.
    pub(crate) thread_name: String,
    pub(crate) ch: Channel,
    pub(crate) filesystem: Arc<FilesystemHolder<FS>>,
    pub(crate) allowed: SessionACL,
    pub(crate) session_owner: Uid,
    pub(crate) receive_buffer: usize,
}

impl<FS: Filesystem> SessionEventLoop<FS> {
    fn event_loop(&self) -> io::Result<()> {
        self.event_loop_started(|| Ok(()))
    }

    fn event_loop_started(&self, started: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        // Buffer for receiving requests from the kernel. Only one is allocated and
        // it is reused immediately after dispatching to conserve memory and allocations.
        let mut buf = FuseReadBuf::with_size(self.receive_buffer);
        let buf = buf.as_mut();
        started()?;
        loop {
            // Read the next request from the given channel to kernel driver
            // The kernel driver makes sure that we get exactly one request per read
            match self.ch.receive_retrying(buf) {
                Ok(size) => match RequestWithSender::new(self.ch.sender(), &buf[..size]) {
                    // Dispatch request
                    Some(req) => {
                        if let Ok(Operation::Destroy(_)) = req.request.operation() {
                            req.reply::<ReplyEmpty>().ok();
                            return Ok(());
                        } else {
                            req.dispatch(self)
                        }
                    }
                    // Quit loop on illegal request
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Invalid request",
                        ));
                    }
                },
                Err(nix::errno::Errno::ENODEV) => return Ok(()),
                Err(err) => return Err(err.into()),
            }
        }
    }
}

/// The background session data structure
#[derive(Debug)]
pub struct BackgroundSession {
    /// Thread guard of the background session
    pub guard: JoinHandle<io::Result<()>>,
    /// Object for creating Notifiers for client use
    sender: ChannelSender,
    /// Ensures the filesystem is unmounted when the session ends
    mount: Option<Mount>,
}

impl BackgroundSession {
    /// Unmount the filesystem and join the background thread.
    pub fn umount_and_join(mut self) -> io::Result<()> {
        if let Some(mount) = self.mount.take() {
            mount.umount()?;
        }
        self.join()
    }

    /// Returns an object that can be used to send notifications to the kernel
    pub fn notifier(&self) -> Notifier {
        Notifier::new(self.sender.clone())
    }

    /// Join the filesystem thread.
    pub fn join(self) -> io::Result<()> {
        self.guard
            .join()
            .map_err(|_panic: Box<dyn std::any::Any + Send>| {
                io::Error::new(
                    io::ErrorKind::Other,
                    "filesystem background thread panicked",
                )
            })?
    }
}

#[cfg(test)]
mod transport_tests {
    use std::io;
    use std::sync::Arc;

    use nix::errno::Errno;

    use super::Session;
    use super::SessionACL;
    use crate::Config;
    use crate::FileHandle;
    use crate::Filesystem;
    use crate::INodeNo;
    use crate::KernelConfig;
    use crate::LockOwner;
    use crate::OpenFlags;
    use crate::ReplyWrite;
    use crate::Request;
    use crate::WriteFlags;
    use crate::channel::tests::Scripted;

    /// Answers a well-formed WRITE with `EROFS`, so a parse failure's
    /// `ENOSYS` is told apart; negotiates a small `max_write`.
    #[derive(Debug)]
    struct Fs;
    impl Filesystem for Fs {
        fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
            config
                .set_max_write(4096)
                .map_err(|_| io::Error::other("max_write"))?;
            Ok(())
        }
        fn write(
            &self,
            _req: &Request,
            _ino: INodeNo,
            _fh: FileHandle,
            _offset: u64,
            _data: &[u8],
            _write_flags: WriteFlags,
            _flags: OpenFlags,
            _lock_owner: Option<LockOwner>,
            reply: ReplyWrite,
        ) {
            reply.error(crate::Errno::EROFS);
        }
    }

    const INIT: u32 = 26;

    /// A request whose header claims `len` bytes (little-endian layout).
    fn message(len: u32, opcode: u32, unique: u64, body: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(40 + body.len());
        message.extend_from_slice(&len.to_le_bytes());
        message.extend_from_slice(&opcode.to_le_bytes());
        message.extend_from_slice(&unique.to_le_bytes());
        message.extend_from_slice(&[0; 24]); // nodeid, uid, gid, pid, padding
        message.extend_from_slice(body);
        message
    }

    fn request(opcode: u32, unique: u64, body: &[u8]) -> Vec<u8> {
        message(40 + body.len() as u32, opcode, unique, body)
    }

    /// An INIT body: version, max_readahead, then zeros up to `size` bytes.
    fn init_body(major: u32, minor: u32, max_readahead: u32, size: usize) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&major.to_le_bytes());
        body.extend_from_slice(&minor.to_le_bytes());
        body.extend_from_slice(&max_readahead.to_le_bytes());
        body.resize(size, 0);
        body
    }

    /// FUSE_INIT, ABI 7.8, unique 0xdeadbeefbaadd00d.
    fn init_request() -> Vec<u8> {
        request(INIT, 0xdead_beef_baad_d00d, &init_body(7, 8, 4096, 64))
    }

    /// (unique, error) of a sent reply.
    fn answer(reply: &[u8]) -> (u64, i32) {
        (
            u64::from_le_bytes(reply[8..16].try_into().unwrap()),
            i32::from_le_bytes(reply[4..8].try_into().unwrap()),
        )
    }

    fn handshake(script: Vec<nix::Result<Vec<u8>>>) -> (io::Result<()>, Arc<Scripted>) {
        let transport = Scripted::new(script);
        let made =
            Session::from_transport(Fs, transport.clone(), SessionACL::All, Config::default());
        (made.map(drop), transport)
    }

    /// Serves `script` after a good INIT on `loops` receive loops; returns
    /// every loop's result (a panic fails the test) and the replies sent
    /// after the INIT reply.
    fn serve(
        loops: usize,
        script: Vec<nix::Result<Vec<u8>>>,
    ) -> (Vec<io::Result<()>>, Vec<Vec<u8>>) {
        let mut steps = vec![Ok(init_request())];
        steps.extend(script);
        let transport = Scripted::new(steps);
        let config = Config {
            n_threads: Some(loops),
            ..Config::default()
        };
        let session =
            Session::from_transport(Fs, transport.clone(), SessionACL::All, config).unwrap();
        let outcome = session.into_runner().run();
        assert!(outcome.startup_error.is_none(), "{outcome:?}");
        assert_eq!(outcome.receivers.len(), loops);
        let results = outcome
            .receivers
            .into_iter()
            .map(|receiver| match receiver.result {
                Ok(result) => result,
                Err(_) => panic!("receive loop {} panicked", receiver.index),
            })
            .collect();
        let sent = transport.sent.lock().unwrap()[1..].to_vec();
        (results, sent)
    }

    #[test]
    fn from_transport_handshakes_over_the_transport() {
        let (made, transport) = handshake(vec![Ok(init_request())]);
        made.unwrap();
        let sent = transport.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "one INIT reply");
        assert_eq!(
            answer(&sent[0]),
            (0xdead_beef_baad_d00d, 0),
            "INIT accepted"
        );
    }

    #[test]
    fn from_transport_refuses_clone_fd() {
        let config = Config {
            clone_fd: true,
            ..Config::default()
        };
        let transport = Scripted::new(vec![Ok(init_request())]);
        let refused =
            Session::from_transport(Fs, transport.clone(), SessionACL::All, config).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            transport.receives.lock().unwrap().len(),
            1,
            "nothing received"
        );
    }

    #[test]
    fn from_transport_does_not_retry_a_receive() {
        let (made, transport) = handshake(vec![Err(Errno::EINTR), Ok(init_request())]);
        assert_eq!(made.unwrap_err().raw_os_error(), Some(Errno::EINTR as i32));
        assert!(transport.sent.lock().unwrap().is_empty());
    }

    #[test]
    fn from_transport_device_end_during_handshake() {
        let (made, _) = handshake(Vec::new());
        assert_eq!(made.unwrap_err().kind(), io::ErrorKind::NotConnected);
    }

    #[test]
    fn malformed_init_fails_the_handshake() {
        let cases = [
            ("empty", Vec::new()),
            ("truncated header", init_request()[..20].to_vec()),
            (
                "length shorter than the header",
                message(0, INIT, 1, &init_body(7, 8, 0, 64)),
            ),
            (
                "length beyond the data",
                message(400, INIT, 1, &init_body(7, 8, 0, 64)),
            ),
            (
                "body shorter than ABI 7.6",
                request(INIT, 1, &init_body(7, 8, 0, 15)),
            ),
        ];
        for (case, init) in cases {
            let (made, _) = handshake(vec![Ok(init)]);
            assert_eq!(
                made.unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{case}"
            );
        }
    }

    #[test]
    fn odd_init_sizes_handshake() {
        let cases = [
            ("ABI 7.6 minimum", init_body(7, 6, 4096, 16)),
            ("longer than fuse_init_in", init_body(7, 31, 4096, 200)),
            ("odd length", init_body(7, 8, 4096, 37)),
            ("max_readahead u32::MAX", init_body(7, 31, u32::MAX, 64)),
        ];
        for (case, body) in cases {
            let (made, transport) = handshake(vec![Ok(request(INIT, 3, &body))]);
            made.unwrap_or_else(|error| panic!("{case}: {error}"));
            assert_eq!(answer(&transport.sent.lock().unwrap()[0]), (3, 0), "{case}");
        }
    }

    #[test]
    fn unsupported_or_missing_init_is_refused() {
        let (made, transport) = handshake(vec![Ok(request(INIT, 4, &init_body(6, 0, 0, 64)))]);
        assert_eq!(made.unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            answer(&transport.sent.lock().unwrap()[0]),
            (4, -libc::EPROTO)
        );
        let getattr = request(3, 5, &[0; 16]);
        let (made, transport) = handshake(vec![Ok(getattr)]);
        assert_eq!(made.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(answer(&transport.sent.lock().unwrap()[0]), (5, -libc::EIO));
    }

    #[test]
    fn malformed_request_ends_the_session_with_an_error() {
        let cases = [
            ("empty", Vec::new()),
            ("truncated header", request(3, 7, &[0; 16])[..30].to_vec()),
            (
                "length shorter than the header",
                message(16, 3, 7, &[0; 16]),
            ),
            ("length beyond the data", message(4000, 3, 7, &[0; 16])),
        ];
        for (case, malformed) in cases {
            let (results, sent) = serve(1, vec![Ok(malformed), Ok(request(3, 8, &[0; 16]))]);
            let error = results[0].as_ref().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{case}");
            assert!(sent.is_empty(), "{case}: nothing after it is served");
        }
        let (results, _) = serve(1, vec![Ok(vec![0; 9000])]);
        let error = results[0].as_ref().unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(libc::EPROTO),
            "beyond the buffer"
        );
    }

    #[test]
    fn malformed_arguments_fail_only_their_request() {
        let mut write = vec![0; 40];
        write[16..20].copy_from_slice(&8u32.to_le_bytes());
        let mut short_write = write.clone();
        short_write.extend_from_slice(&[1; 4]);
        write.extend_from_slice(&[1; 8]);
        let mut ioctl = vec![0; 32];
        ioctl[24..28].copy_from_slice(&16u32.to_le_bytes());
        let mut forget = vec![0; 8];
        forget[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let script = vec![
            Ok(request(9999, 1, &[])),                     // unknown opcode
            Ok(request(16, 2, &short_write)),              // WRITE: size 8, 4 bytes
            Ok(request(39, 3, &ioctl)),                    // IOCTL: in_size 16, no data
            Ok(request(42, 4, &forget)),                   // BATCH_FORGET: u32::MAX entries
            Ok(request(INIT, 5, &init_body(7, 8, 0, 64))), // a second INIT
            Ok(request(16, 6, &write)),                    // a good WRITE reaches the filesystem
        ];
        let (results, sent) = serve(1, script);
        results[0].as_ref().unwrap();
        let answers: Vec<_> = sent.iter().map(|reply| answer(reply)).collect();
        assert_eq!(
            answers,
            vec![
                (1, -libc::ENOSYS),
                (2, -libc::ENOSYS),
                (3, -libc::ENOSYS),
                (4, -libc::ENOSYS),
                (5, -libc::EIO),
                (6, -libc::EROFS),
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn malformed_setxattr_fails_only_its_request() {
        let mut setxattr = vec![0; 8];
        setxattr[..4].copy_from_slice(&8u32.to_le_bytes());
        setxattr.extend_from_slice(b"user.a\0abc"); // 3 bytes of value, not 8
        let (results, sent) = serve(1, vec![Ok(request(21, 1, &setxattr))]);
        results[0].as_ref().unwrap();
        assert_eq!(answer(&sent[0]), (1, -libc::ENOSYS));
    }

    /// Runs `script` after a good INIT on `loops` receive loops with
    /// [`RemoteSession::run`](super::RemoteSession::run), which joins every loop
    /// and returns the first error (a receiver panic would be `Other`).
    #[cfg(target_os = "linux")]
    fn run(loops: usize, script: Vec<nix::Result<Vec<u8>>>) -> (io::Result<()>, Vec<Vec<u8>>) {
        let mut steps = vec![Ok(init_request())];
        steps.extend(script);
        let transport = Scripted::new(steps);
        let config = Config {
            n_threads: Some(loops),
            ..Config::default()
        };
        let session =
            Session::from_transport(Fs, transport.clone(), SessionACL::All, config).unwrap();
        let result = session.run();
        let sent = transport.sent.lock().unwrap()[1..].to_vec();
        (result, sent)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn device_end_ends_every_loop_cleanly() {
        let (result, sent) = run(2, vec![Ok(request(16, 1, &[0; 40]))]);
        result.unwrap();
        assert_eq!(answer(&sent[0]), (1, -libc::EROFS));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn another_error_ends_a_loop_with_that_error() {
        let (result, _) = run(2, vec![Err(Errno::ENOTCONN)]);
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ENOTCONN));
        let (results, _) = serve(1, vec![Err(Errno::EIO)]);
        let error = results[0].as_ref().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
    }

    #[test]
    fn remote_session_runs_and_notifies_without_a_descriptor() {
        let transport = Scripted::new(vec![Ok(init_request()), Err(Errno::ENOTCONN)]);
        let session =
            Session::from_transport(Fs, transport.clone(), SessionACL::All, Config::default())
                .unwrap();
        session.notifier().inval_inode(INodeNo(9), 0, 0).unwrap();
        let notification = transport.sent.lock().unwrap()[1].clone();
        assert_eq!(answer(&notification), (0, 2), "FUSE_NOTIFY_INVAL_INODE");
        let ended = session.run().unwrap_err();
        assert_eq!(ended.raw_os_error(), Some(libc::ENOTCONN));

        let transport = Scripted::new(vec![Ok(init_request())]);
        let session =
            Session::from_transport(Fs, transport, SessionACL::All, Config::default()).unwrap();
        session.spawn().unwrap().join().unwrap();
    }
}
