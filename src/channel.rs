use std::fmt;
use std::io;
use std::os::fd::BorrowedFd;
use std::sync::Arc;

#[cfg(not(target_os = "wasi"))]
use nix::errno::Errno;

#[cfg(target_os = "wasi")]
use crate::wasi::nix;
#[cfg(target_os = "wasi")]
use crate::wasi::nix::errno::Errno;

use crate::dev_fuse::DevFuse;
use crate::passthrough::BackingId;

/// A FUSE message transport other than a local `/dev/fuse` descriptor, such
/// as a stream to a relay that owns the device on another kernel.
///
/// A session made by [`Session::from_transport`](crate::Session::from_transport)
/// mounts nothing and owns no descriptor; every receive loop shares the one
/// transport.
///
/// The far side is not trusted: a request that does not parse ends the
/// session with an error, never a panic.
pub trait Transport: Send + Sync + 'static {
    /// Blocks until one whole FUSE request is in `buffer`; returns its length,
    /// at most `buffer.len()`. A larger length ends the receive loop with
    /// `EPROTO`.
    ///
    /// It is called once per request: no error is retried. `ENODEV` ends a
    /// receive loop cleanly; any other error ends it with that error.
    fn receive(&self, buffer: &mut [u8]) -> nix::Result<usize>;
    /// Sends one whole reply or notification. Atomic per call, like `writev`
    /// on `/dev/fuse`. A notification's kernel error is returned as that
    /// errno.
    fn send(&self, bufs: &[io::IoSlice<'_>]) -> io::Result<()>;
}

/// A raw communication channel to the FUSE kernel driver
#[derive(Clone)]
pub(crate) enum Channel {
    /// A local `/dev/fuse` descriptor (never on wasm32-wasip1-threads).
    #[cfg_attr(target_os = "wasi", allow(dead_code))]
    Device(Arc<DevFuse>),
    /// A [`Transport`]: no descriptor, no `clone_fd`, no passthrough.
    Remote(Arc<dyn Transport>),
}

impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Channel::Device(device) => f.debug_tuple("Device").field(device).finish(),
            Channel::Remote(_) => f.write_str("Remote"),
        }
    }
}

#[cfg_attr(target_os = "wasi", allow(dead_code))]
impl Channel {
    /// Create a new communication channel to the kernel driver by mounting the
    /// given path. The kernel driver will delegate filesystem operations of
    /// the given path to the channel.
    pub(crate) fn new(device: Arc<DevFuse>) -> Self {
        Self::Device(device)
    }

    /// The local `/dev/fuse` descriptor; a remote channel has none.
    pub(crate) fn device(&self) -> Option<&Arc<DevFuse>> {
        match self {
            Channel::Device(device) => Some(device),
            Channel::Remote(_) => None,
        }
    }

    /// Receives data up to the capacity of the given buffer (can block),
    /// retrying on errors that are safe to retry (ENOENT, EINTR, EAGAIN).
    ///
    /// - ENOENT: Operation interrupted. According to FUSE, this is safe to retry.
    /// - EINTR: Interrupted system call, retry.
    /// - EAGAIN: Explicitly instructed to try again.
    ///
    /// A remote transport is called once: the far side owns the device and
    /// already applied this rule to its reads. A length beyond the buffer
    /// is refused with `EPROTO`.
    pub(crate) fn receive_retrying(&self, buffer: &mut [u8]) -> nix::Result<usize> {
        let device = match self {
            Channel::Device(device) => device,
            Channel::Remote(transport) => {
                let size = transport.receive(buffer)?;
                return if size > buffer.len() {
                    Err(Errno::EPROTO)
                } else {
                    Ok(size)
                };
            }
        };
        #[cfg(target_os = "wasi")]
        match **device {}
        #[cfg(not(target_os = "wasi"))]
        loop {
            match nix::unistd::read(device, buffer) {
                Ok(size) => return Ok(size),
                Err(Errno::ENOENT | Errno::EINTR | Errno::EAGAIN) => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// Returns a sender object for this channel. The sender object can be
    /// used to send to the channel. Multiple sender objects can be used
    /// and they can safely be sent to other threads.
    pub(crate) fn sender(&self) -> ChannelSender {
        // Since write/writev syscalls are threadsafe, we can simply create
        // a sender by using the same file and use it in other threads.
        match self {
            Channel::Device(device) => ChannelSender::Device(device.clone()),
            Channel::Remote(transport) => ChannelSender::Remote(transport.clone()),
        }
    }

    /// Clone the FUSE device fd using FUSE_DEV_IOC_CLONE ioctl.
    ///
    /// This creates a new fd that can read FUSE requests independently,
    /// enabling true parallel request processing. The kernel distributes
    /// requests across all cloned fds.
    ///
    /// Requires Linux 4.5+. Returns an error on older kernels or non-Linux.
    /// A remote channel has no descriptor to clone.
    #[cfg(target_os = "linux")]
    pub(crate) fn clone_fd(&self) -> io::Result<Channel> {
        use std::os::fd::AsRawFd;

        let Channel::Device(device) = self else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "clone_fd needs a device channel",
            ));
        };
        let new_dev = DevFuse::open()?;

        let mut source_fd = device.as_raw_fd() as u32;
        // SAFETY: fuse_dev_ioc_clone is a valid ioctl for /dev/fuse
        unsafe {
            crate::ll::ioctl::fuse_dev_ioc_clone(new_dev.as_raw_fd(), &mut source_fd)?;
        }

        Ok(Channel::new(Arc::new(new_dev)))
    }
}

#[derive(Clone)]
pub(crate) enum ChannelSender {
    Device(Arc<DevFuse>),
    Remote(Arc<dyn Transport>),
}

impl fmt::Debug for ChannelSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChannelSender::Device(device) => f.debug_tuple("Device").field(device).finish(),
            ChannelSender::Remote(_) => f.write_str("Remote"),
        }
    }
}

impl ChannelSender {
    pub(crate) fn send(&self, bufs: &[io::IoSlice<'_>]) -> io::Result<()> {
        let device = match self {
            ChannelSender::Device(device) => device,
            ChannelSender::Remote(transport) => return transport.send(bufs),
        };
        #[cfg(target_os = "wasi")]
        match **device {}
        #[cfg(not(target_os = "wasi"))]
        {
            let rc = nix::sys::uio::writev(device, bufs)?;
            // writev is atomic, so do not need to check how many bytes are written.
            // libfuse does not do it either
            // https://github.com/libfuse/libfuse/blob/6278995cca991978abd25ebb2c20ebd3fc9e8a13/lib/fuse_lowlevel.c#L267
            debug_assert_eq!(bufs.iter().map(|b| b.len()).sum::<usize>(), rc);
            Ok(())
        }
    }

    /// Passthrough needs a local device: a remote channel refuses it.
    pub(crate) fn open_backing(&self, fd: BorrowedFd<'_>) -> std::io::Result<BackingId> {
        match self {
            ChannelSender::Device(device) => BackingId::create(device, fd),
            ChannelSender::Remote(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "passthrough needs a device channel",
            )),
        }
    }

    /// A backing id belongs to a local device: a remote channel refuses it.
    pub(crate) unsafe fn wrap_backing(&self, id: u32) -> io::Result<BackingId> {
        match self {
            ChannelSender::Device(device) => Ok(unsafe { BackingId::wrap_raw(device, id) }),
            ChannelSender::Remote(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "passthrough needs a device channel",
            )),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io;
    use std::os::fd::AsFd;
    use std::sync::Arc;
    use std::sync::Mutex;

    use nix::errno::Errno;

    use super::Channel;
    use super::Transport;

    /// Answers each receive from a script, then `ENODEV`, and records every
    /// send. A scripted message longer than the buffer is reported at its
    /// full length with only the prefix copied, as a faulty transport would.
    pub(crate) struct Scripted {
        pub(crate) receives: Mutex<Vec<nix::Result<Vec<u8>>>>,
        pub(crate) sent: Mutex<Vec<Vec<u8>>>,
    }

    impl Scripted {
        pub(crate) fn new(mut receives: Vec<nix::Result<Vec<u8>>>) -> Arc<Self> {
            receives.reverse();
            Arc::new(Self {
                receives: Mutex::new(receives),
                sent: Mutex::new(Vec::new()),
            })
        }
    }

    impl Transport for Scripted {
        fn receive(&self, buffer: &mut [u8]) -> nix::Result<usize> {
            let next = self
                .receives
                .lock()
                .unwrap()
                .pop()
                .unwrap_or(Err(Errno::ENODEV));
            let message = next?;
            let copied = message.len().min(buffer.len());
            buffer[..copied].copy_from_slice(&message[..copied]);
            Ok(message.len())
        }
        fn send(&self, bufs: &[io::IoSlice<'_>]) -> io::Result<()> {
            self.sent
                .lock()
                .unwrap()
                .push(bufs.iter().flat_map(|b| b.iter().copied()).collect());
            Ok(())
        }
    }

    #[test]
    fn remote_receive_is_called_once() {
        let transport = Scripted::new(vec![Err(Errno::EINTR), Ok(vec![1, 2, 3])]);
        let channel = Channel::Remote(transport.clone());
        let mut buffer = [0u8; 8];
        assert_eq!(channel.receive_retrying(&mut buffer), Err(Errno::EINTR));
        assert_eq!(channel.receive_retrying(&mut buffer), Ok(3));
        assert_eq!(&buffer[..3], &[1, 2, 3]);
    }

    #[test]
    fn remote_sender_sends_through_the_transport() {
        let transport = Scripted::new(Vec::new());
        let channel = Channel::Remote(transport.clone());
        let sender = channel.sender();
        sender
            .send(&[io::IoSlice::new(&[1, 2]), io::IoSlice::new(&[3])])
            .unwrap();
        assert_eq!(*transport.sent.lock().unwrap(), vec![vec![1, 2, 3]]);
    }

    #[test]
    fn remote_sender_refuses_passthrough() {
        let sender = Channel::Remote(Scripted::new(Vec::new())).sender();
        let refused = sender.open_backing(std::io::stdin().as_fd()).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
        let refused = unsafe { sender.wrap_backing(7) }.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn remote_channel_has_no_device() {
        assert!(
            Channel::Remote(Scripted::new(Vec::new()))
                .device()
                .is_none()
        );
    }

    #[test]
    fn remote_length_beyond_the_buffer_is_refused() {
        let transport = Scripted::new(vec![Ok(vec![7; 9]), Ok(vec![7; 8])]);
        let channel = Channel::Remote(transport);
        let mut buffer = [0u8; 8];
        assert_eq!(channel.receive_retrying(&mut buffer), Err(Errno::EPROTO));
        assert_eq!(channel.receive_retrying(&mut buffer), Ok(8));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn remote_channel_refuses_clone_fd() {
        let channel = Channel::Remote(Scripted::new(Vec::new()));
        let refused = channel.clone_fd().unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
    }
}
