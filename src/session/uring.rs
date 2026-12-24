//! Linux FUSE-over-io_uring transport.
//!
//! Ring threads only register entries and receive CQEs. A per-session worker
//! runs the ordinary Filesystem callback, so a callback waiting for its own
//! service never parks the CPU queue's ring thread. Replies commit on the
//! entry's original queue.

use std::alloc::{self, Layout};
use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use parking_lot::{Condvar, Mutex};
use smallvec::SmallVec;
use zerocopy::IntoBytes;

use crate::Filesystem;
use crate::channel::{Channel, ChannelSender};
use crate::ll::fuse_abi as abi;
use crate::passthrough::BackingId;
use crate::request::RequestWithSender;
use crate::session::SessionEventLoop;

const QUEUE_DEPTH: usize = 4;
const IN_OUT_SIZE: usize = 128;
const OP_IN_SIZE: usize = 128;
const REQ_HEADER_SIZE: usize = IN_OUT_SIZE + OP_IN_SIZE + 32;
const ENT_COMMIT_ID: usize = IN_OUT_SIZE + OP_IN_SIZE + 8;
const ENT_PAYLOAD_SIZE: usize = IN_OUT_SIZE + OP_IN_SIZE + 16;
type RequestParts<'a> = (&'a [u8], &'a [u8], &'a [u8], u64);

const IORING_SETUP_CQSIZE: u32 = 1 << 3;
const IORING_SETUP_SQE128: u32 = 1 << 10;
const IORING_FEAT_SINGLE_MMAP: u32 = 1;
const IORING_OFF_SQ_RING: u32 = 0;
const IORING_OFF_CQ_RING: u32 = 0x0800_0000;
const IORING_OFF_SQES: u32 = 0x1000_0000;
const IORING_ENTER_GETEVENTS: u32 = 1;
const IORING_REGISTER_FILES: u32 = 2;
const IORING_OP_URING_CMD: u8 = 46;
const IOSQE_FIXED_FILE: u8 = 1;
const FUSE_IO_URING_CMD_REGISTER: u32 = 1;
const FUSE_IO_URING_CMD_COMMIT_AND_FETCH: u32 = 2;

#[repr(C)]
#[derive(Default)]
struct SqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    flags: u32,
    dropped: u32,
    array: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Default)]
struct CqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    overflow: u32,
    cqes: u32,
    flags: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Default)]
struct UringParams {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: SqringOffsets,
    cq_off: CqringOffsets,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Cqe {
    user_data: u64,
    res: i32,
    flags: u32,
}

/// The 128-byte SQE used by FUSE_URING_CMD. The 80-byte command starts at
/// byte 48, inside the standard SQE's final union.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Sqe([u8; 128]);

impl Sqe {
    fn command(entry: &UringEntry, command: u32, commit_id: u64) -> Self {
        Self::encode(
            entry.queue.qid,
            entry.index,
            entry.iov.as_ptr(),
            command,
            commit_id,
        )
    }

    fn encode(
        qid: u16,
        index: usize,
        iov: *const libc::iovec,
        command: u32,
        commit_id: u64,
    ) -> Self {
        let mut sqe = Self([0; 128]);
        sqe.put_u8(0, IORING_OP_URING_CMD);
        sqe.put_u8(1, IOSQE_FIXED_FILE);
        sqe.put_i32(4, 0); // fixed file slot 0: this connection's /dev/fuse
        sqe.put_u32(8, command);
        sqe.put_u64(16, iov as u64);
        sqe.put_u32(24, 2);
        sqe.put_u64(32, index as u64 + 1);
        sqe.put_u64(48, 0); // fuse_uring_cmd_req.flags
        sqe.put_u64(56, commit_id);
        sqe.put_u16(64, qid);
        sqe
    }

    fn put_u8(&mut self, offset: usize, value: u8) {
        self.0[offset] = value;
    }

    fn put_u16(&mut self, offset: usize, value: u16) {
        self.0[offset..offset + 2].copy_from_slice(&value.to_ne_bytes());
    }

    fn put_u32(&mut self, offset: usize, value: u32) {
        self.0[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn put_i32(&mut self, offset: usize, value: i32) {
        self.0[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn put_u64(&mut self, offset: usize, value: u64) {
        self.0[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
    }
}

struct Mapping {
    ptr: *mut u8,
    len: usize,
}

impl Mapping {
    fn new(fd: &OwnedFd, len: usize, offset: u32) -> io::Result<Self> {
        // SAFETY: the kernel validates the io_uring mmap offset and length;
        // the returned region is owned by this Mapping until munmap.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                offset as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self {
                ptr: ptr.cast::<u8>(),
                len,
            })
        }
    }
}

// SAFETY: the mapping remains valid until Drop and io_uring defines concurrent
// kernel/userspace access to its ring fields. All userspace mutation is under
// the owning queue's mutex.
unsafe impl Send for Mapping {}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: this is the exact pointer/length returned by mmap.
        unsafe {
            libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
        }
    }
}

fn atomic_load(base: *mut u8, offset: u32, ordering: Ordering) -> u32 {
    // SAFETY: offsets come from the kernel's io_uring_params and point into
    // the mapped ring, whose u32 fields have atomic kernel/userspace semantics.
    unsafe {
        let field = base.add(offset as usize).cast::<AtomicU32>();
        (*field).load(ordering)
    }
}

fn atomic_store(base: *mut u8, offset: u32, value: u32, ordering: Ordering) {
    // SAFETY: see atomic_load. Only the designated head/tail field is written.
    unsafe {
        let field = base.add(offset as usize).cast::<AtomicU32>();
        (*field).store(value, ordering);
    }
}

struct Ring {
    _fd: OwnedFd,
    sq: Mapping,
    cq: Option<Mapping>,
    sqes: Mapping,
    params: UringParams,
}

impl Ring {
    fn new(fuse: &Channel) -> io::Result<Self> {
        let mut params = UringParams {
            flags: IORING_SETUP_SQE128 | IORING_SETUP_CQSIZE,
            cq_entries: (QUEUE_DEPTH * 2) as u32,
            ..Default::default()
        };
        // SAFETY: params is writable and has the kernel UAPI layout.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_io_uring_setup,
                QUEUE_DEPTH as u32,
                &mut params as *mut UringParams,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: io_uring_setup returned a new owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let sq_len = params.sq_off.array as usize + params.sq_entries as usize * 4;
        let cq_len = params.cq_off.cqes as usize + params.cq_entries as usize * 16;
        let single_mapping = params.features & IORING_FEAT_SINGLE_MMAP != 0;
        let sq = Mapping::new(
            &fd,
            if single_mapping {
                sq_len.max(cq_len)
            } else {
                sq_len
            },
            IORING_OFF_SQ_RING,
        )?;
        let cq = if single_mapping {
            None
        } else {
            Some(Mapping::new(&fd, cq_len, IORING_OFF_CQ_RING)?)
        };
        let sqes = Mapping::new(
            &fd,
            params.sq_entries as usize * size_of::<Sqe>(),
            IORING_OFF_SQES,
        )?;
        let files = [fuse.as_fd().as_raw_fd()];
        // SAFETY: files points to one live fd for the duration of registration;
        // the ring retains its own fixed-file reference after success.
        let registered = unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                fd.as_raw_fd(),
                IORING_REGISTER_FILES,
                files.as_ptr(),
                files.len(),
            )
        };
        if registered < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            _fd: fd,
            sq,
            cq,
            sqes,
            params,
        })
    }

    fn cq_ptr(&self) -> *mut u8 {
        self.cq.as_ref().map_or(self.sq.ptr, |cq| cq.ptr)
    }

    fn prepare(&mut self, entry: &UringEntry, command: u32, commit_id: u64) -> io::Result<()> {
        let sq = &self.params.sq_off;
        let head = atomic_load(self.sq.ptr, sq.head, Ordering::Acquire);
        let tail = atomic_load(self.sq.ptr, sq.tail, Ordering::Relaxed);
        if tail.wrapping_sub(head) >= self.params.sq_entries {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "io_uring submission queue has no free entry",
            ));
        }
        let index = tail & atomic_load(self.sq.ptr, sq.ring_mask, Ordering::Relaxed);
        // SAFETY: index is below sq_entries and this queue holds the only SQ
        // producer lock. The kernel consumes the slot only after tail release.
        unsafe {
            ptr::write(
                self.sqes
                    .ptr
                    .add(index as usize * size_of::<Sqe>())
                    .cast::<Sqe>(),
                Sqe::command(entry, command, commit_id),
            );
            ptr::write(
                self.sq
                    .ptr
                    .add(sq.array as usize + index as usize * 4)
                    .cast::<u32>(),
                index,
            );
        }
        atomic_store(
            self.sq.ptr,
            sq.tail,
            tail.wrapping_add(1),
            Ordering::Release,
        );
        Ok(())
    }

    fn submit(&self) -> io::Result<()> {
        let sq = &self.params.sq_off;
        loop {
            let head = atomic_load(self.sq.ptr, sq.head, Ordering::Acquire);
            let tail = atomic_load(self.sq.ptr, sq.tail, Ordering::Relaxed);
            let pending = tail.wrapping_sub(head);
            if pending == 0 {
                return Ok(());
            }
            // SAFETY: this is the live ring fd; no sigset is passed.
            let submitted = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_enter,
                    self._fd.as_raw_fd(),
                    pending,
                    0,
                    0,
                    ptr::null::<libc::sigset_t>(),
                    0,
                )
            };
            if submitted < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if submitted == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "io_uring_enter made no submission progress",
                ));
            }
            if submitted > libc::c_long::from(pending) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "io_uring_enter submitted more than the pending SQEs",
                ));
            }
            // A short submission is not completion: reload the kernel's head
            // and submit the remainder before releasing the queue lock.
        }
    }

    fn drain(&mut self) -> SmallVec<[(usize, Cqe); QUEUE_DEPTH]> {
        let cq = &self.params.cq_off;
        let base = self.cq_ptr();
        let head = atomic_load(base, cq.head, Ordering::Relaxed);
        let tail = atomic_load(base, cq.tail, Ordering::Acquire);
        let mask = atomic_load(base, cq.ring_mask, Ordering::Relaxed);
        let mut ready = SmallVec::new();
        let mut current = head;
        while current != tail {
            // SAFETY: current & mask addresses a CQE between the published
            // head and acquire-loaded tail. Copy it before advancing head.
            let cqe = unsafe {
                ptr::read(
                    base.add(cq.cqes as usize + (current & mask) as usize * size_of::<Cqe>())
                        .cast::<Cqe>(),
                )
            };
            let index = (cqe.user_data as usize).saturating_sub(1);
            if cqe.user_data != 0 && index < QUEUE_DEPTH {
                ready.push((index, cqe));
            }
            current = current.wrapping_add(1);
        }
        atomic_store(base, cq.head, tail, Ordering::Release);
        ready
    }
}

struct UringQueue {
    qid: u16,
    fd: RawFd,
    ring: Mutex<Ring>,
}

impl UringQueue {
    fn new(channel: &Channel, qid: u16) -> io::Result<Arc<Self>> {
        let ring = Ring::new(channel)?;
        let fd = ring._fd.as_raw_fd();
        Ok(Arc::new(Self {
            qid,
            fd,
            ring: Mutex::new(ring),
        }))
    }

    fn register(&self, entries: &[Arc<UringEntry>]) -> io::Result<()> {
        let mut ring = self.ring.lock();
        for entry in entries {
            ring.prepare(entry, FUSE_IO_URING_CMD_REGISTER, 0)?;
        }
        ring.submit()
    }

    fn commit(&self, entry: &UringEntry, commit_id: u64) -> io::Result<()> {
        let mut ring = self.ring.lock();
        ring.prepare(entry, FUSE_IO_URING_CMD_COMMIT_AND_FETCH, commit_id)?;
        ring.submit()
    }

    fn wait(&self) -> io::Result<()> {
        // Do not hold the SQ/CQ mutex here. A service thread can submit a
        // commit, whose completion wakes this wait, while we sleep. Queue
        // ownership keeps fd alive until every reply has dropped its entry.
        loop {
            // SAFETY: fd is the live ring descriptor; no sigset is passed.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_enter,
                    self.fd,
                    0,
                    1,
                    IORING_ENTER_GETEVENTS,
                    ptr::null::<libc::sigset_t>(),
                    0,
                )
            };
            if result >= 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    fn drain(&self) -> SmallVec<[(usize, Cqe); QUEUE_DEPTH]> {
        self.ring.lock().drain()
    }
}

/// Page-aligned raw allocation. Raw ownership, rather than Box<[u8]>, is
/// required because the shared entry writes through this pointer after all
/// request borrows have ended.
struct AlignedBuffer {
    ptr: *mut u8,
    layout: Layout,
    len: usize,
}

impl AlignedBuffer {
    fn new(len: usize) -> io::Result<Self> {
        let page = page_size::get();
        let layout = Layout::from_size_align(page.max(len), page)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        // SAFETY: layout is nonzero and valid; the allocation is freed in Drop.
        let ptr = unsafe { alloc::alloc(layout) };
        if ptr.is_null() {
            alloc::handle_alloc_error(layout);
        }
        // SAFETY: the allocation is writable for layout.size() bytes.
        unsafe { ptr::write_bytes(ptr, 0, layout.size()) };
        Ok(Self { ptr, layout, len })
    }

    fn len(&self) -> usize {
        self.len
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        // SAFETY: ptr/layout are unchanged since allocation.
        unsafe { alloc::dealloc(self.ptr, self.layout) };
    }
}

pub(crate) struct UringEntry {
    index: usize,
    queue: Arc<UringQueue>,
    header: AlignedBuffer,
    payload: AlignedBuffer,
    iov: [libc::iovec; 2],
}

// SAFETY: the kernel owns an entry between REGISTER/COMMIT and its next CQE.
// Userspace reads only after that CQE. UringCompletion writes and commits only
// after every request borrow has ended, at most once. Arc keeps the allocation
// and queue alive through that interval, including an asynchronous reply.
unsafe impl Send for UringEntry {}
// SAFETY: see Send. UringCompletion provides the single-commit exclusion.
unsafe impl Sync for UringEntry {}

impl std::fmt::Debug for UringEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UringEntry")
            .field("index", &self.index)
            .field("qid", &self.queue.qid)
            .finish_non_exhaustive()
    }
}

impl UringEntry {
    fn new(queue: Arc<UringQueue>, index: usize, payload_size: usize) -> io::Result<Arc<Self>> {
        let header = AlignedBuffer::new(REQ_HEADER_SIZE)?;
        let payload = AlignedBuffer::new(payload_size)?;
        let mut entry = Arc::new(Self {
            index,
            queue,
            header,
            payload,
            iov: [libc::iovec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            }; 2],
        });
        let mutable = Arc::get_mut(&mut entry).expect("new ring entry has one owner");
        mutable.iov = [
            libc::iovec {
                iov_base: mutable.header.ptr.cast::<libc::c_void>(),
                iov_len: mutable.header.layout.size(),
            },
            libc::iovec {
                iov_base: mutable.payload.ptr.cast::<libc::c_void>(),
                iov_len: mutable.payload.len(),
            },
        ];
        Ok(entry)
    }

    fn commit_id(&self) -> u64 {
        // SAFETY: the aligned header reserves this u64 at ENT_COMMIT_ID.
        unsafe { ptr::read(self.header.ptr.add(ENT_COMMIT_ID).cast::<u64>()) }
    }

    fn request(&self) -> io::Result<RequestParts<'_>> {
        // SAFETY: a received CQE grants userspace access to this entry until
        // COMMIT. The header allocation is at least REQ_HEADER_SIZE bytes.
        unsafe {
            let header = std::slice::from_raw_parts(self.header.ptr, REQ_HEADER_SIZE);
            let payload_size =
                ptr::read(self.header.ptr.add(ENT_PAYLOAD_SIZE).cast::<u32>()) as usize;
            let commit_id = self.commit_id();
            if payload_size > self.payload.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "FUSE ring request exceeds its payload buffer",
                ));
            }
            let payload = std::slice::from_raw_parts(self.payload.ptr, payload_size);
            Ok((
                &header[..IN_OUT_SIZE],
                &header[IN_OUT_SIZE..IN_OUT_SIZE + OP_IN_SIZE],
                payload,
                commit_id,
            ))
        }
    }

    fn unique(&self) -> u64 {
        // SAFETY: fuse_in_header.unique is the aligned u64 at byte 8.
        unsafe { ptr::read(self.header.ptr.add(8).cast::<u64>()) }
    }

    fn release(&self, commit_id: u64) -> io::Result<()> {
        self.queue.commit(self, commit_id)
    }

    /// Writes one owned response and commits only after the request's slices
    /// have been dropped. `UringCompletion` is the only caller.
    fn reply(&self, data: &[u8], commit_id: u64) -> io::Result<()> {
        let header_len = size_of::<abi::fuse_out_header>();
        if data.len() < header_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "FUSE ring reply has no output header",
            ));
        }
        let payload_len = data.len() - header_len;
        // SAFETY: UringCompletion proves no request borrow remains and permits
        // this write once. The owned response cannot overlap the entry.
        unsafe {
            if payload_len <= self.payload.len() {
                ptr::copy_nonoverlapping(data.as_ptr(), self.header.ptr, header_len);
                ptr::copy_nonoverlapping(
                    data.as_ptr().add(header_len),
                    self.payload.ptr,
                    payload_len,
                );
            } else {
                let header = abi::fuse_out_header {
                    len: header_len as u32,
                    error: -libc::EINVAL,
                    unique: self.unique(),
                };
                ptr::copy_nonoverlapping(header.as_bytes().as_ptr(), self.header.ptr, header_len);
            }
            ptr::write(
                self.header.ptr.add(ENT_PAYLOAD_SIZE).cast::<u32>(),
                if payload_len <= self.payload.len() {
                    payload_len as u32
                } else {
                    0
                },
            );
        }
        self.queue.commit(self, commit_id)
    }

    fn open_backing(
        &self,
        channel: &ChannelSender,
        fd: std::os::fd::BorrowedFd<'_>,
    ) -> io::Result<BackingId> {
        channel.open_backing(fd)
    }

    unsafe fn wrap_backing(&self, channel: &ChannelSender, id: u32) -> BackingId {
        // SAFETY: the caller upholds ChannelSender::wrap_backing's contract.
        unsafe { channel.wrap_backing(id) }
    }
}

/// One CQE's completion. Replies are copied while RequestWithSender borrows
/// the entry; neither those buffers nor their commit are touched until the
/// borrow ends. An asynchronous reply keeps this object alive past dispatch.
#[derive(Debug)]
struct UringCompletion {
    entry: Arc<UringEntry>,
    commit_id: u64,
    channel: ChannelSender,
    dispatching: AtomicBool,
    replied: AtomicBool,
    committed: AtomicBool,
    pending: Mutex<Option<Vec<u8>>>,
}

impl UringCompletion {
    fn new(entry: Arc<UringEntry>, commit_id: u64, channel: ChannelSender) -> Arc<Self> {
        Arc::new(Self {
            entry,
            commit_id,
            channel,
            dispatching: AtomicBool::new(true),
            replied: AtomicBool::new(false),
            committed: AtomicBool::new(false),
            pending: Mutex::new(None),
        })
    }

    fn send(&self, data: &[IoSlice<'_>]) -> io::Result<()> {
        let header_len = size_of::<abi::fuse_out_header>();
        if data.first().is_none_or(|header| header.len() < header_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "FUSE ring reply has no output header",
            ));
        }
        if self
            .replied
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "FUSE ring request already has a reply",
            ));
        }
        let len = data.iter().try_fold(0usize, |total, slice| {
            total.checked_add(slice.len()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "FUSE ring reply length overflow",
                )
            })
        })?;
        let mut owned = Vec::with_capacity(len);
        for slice in data {
            owned.extend_from_slice(slice);
        }
        *self.pending.lock() = Some(owned);
        if !self.dispatching.load(Ordering::Acquire) {
            self.flush()?;
        }
        Ok(())
    }

    /// At most one caller takes the owned response. If send is still copying,
    /// its post-store dispatching observation performs the flush instead.
    fn flush(&self) -> io::Result<()> {
        match self.pending.lock().take() {
            Some(data) => self.commit(Some(data)),
            None => Ok(()),
        }
    }

    fn commit(&self, data: Option<Vec<u8>>) -> io::Result<()> {
        if self.committed.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "FUSE ring entry was already committed",
            ));
        }
        match data {
            Some(data) => self.entry.reply(&data, self.commit_id),
            None => self.entry.release(self.commit_id),
        }
    }

    /// Ends the request-borrow scope. With no asynchronous sender left, an
    /// unanswered request (forget, batch-forget or a parse failure) still
    /// recommits its entry. Otherwise a later send or the last sender's Drop
    /// performs that exactly-once completion.
    fn finish(self: Arc<Self>) -> io::Result<()> {
        self.dispatching.store(false, Ordering::Release);
        self.flush()?;
        if self.replied.load(Ordering::Acquire) {
            return Ok(());
        }
        match Arc::try_unwrap(self) {
            Ok(completion) => completion.commit(None),
            Err(_) => Ok(()),
        }
    }
}

impl Drop for UringCompletion {
    fn drop(&mut self) {
        if self.committed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Err(error) = self.entry.release(self.commit_id) {
            log::error!("Failed to release an unanswered FUSE ring entry: {error}");
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct UringReply {
    completion: Arc<UringCompletion>,
}

impl UringReply {
    fn new(completion: Arc<UringCompletion>) -> Self {
        Self { completion }
    }

    pub(crate) fn send(&self, data: &[IoSlice<'_>]) -> io::Result<()> {
        self.completion.send(data)
    }

    pub(crate) fn open_backing(&self, fd: std::os::fd::BorrowedFd<'_>) -> io::Result<BackingId> {
        self.completion
            .entry
            .open_backing(&self.completion.channel, fd)
    }

    pub(crate) unsafe fn wrap_backing(&self, id: u32) -> BackingId {
        // SAFETY: the caller upholds ChannelSender::wrap_backing's contract.
        unsafe {
            self.completion
                .entry
                .wrap_backing(&self.completion.channel, id)
        }
    }
}

#[derive(Default)]
struct WorkerState {
    entries: VecDeque<(Arc<UringEntry>, u64)>,
    stopping: bool,
}

struct WorkerShared {
    state: Mutex<WorkerState>,
    changed: Condvar,
}

pub(super) struct UringWorkers<FS: Filesystem> {
    shared: Arc<WorkerShared>,
    filesystem: Arc<crate::session::FilesystemHolder<FS>>,
    channel: Channel,
    allowed: crate::SessionACL,
    session_owner: nix::unistd::Uid,
    receive_buffer: usize,
}

impl<FS: Filesystem> Clone for UringWorkers<FS> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            filesystem: self.filesystem.clone(),
            channel: self.channel.clone(),
            allowed: self.allowed,
            session_owner: self.session_owner,
            receive_buffer: self.receive_buffer,
        }
    }
}

impl<FS: Filesystem> UringWorkers<FS> {
    pub(super) fn new(event_loop: &SessionEventLoop<FS>) -> Self {
        Self {
            shared: Arc::new(WorkerShared {
                state: Mutex::new(WorkerState::default()),
                changed: Condvar::new(),
            }),
            filesystem: event_loop.filesystem.clone(),
            channel: event_loop.ch.clone(),
            allowed: event_loop.allowed,
            session_owner: event_loop.session_owner,
            receive_buffer: event_loop.receive_buffer,
        }
    }

    pub(super) fn worker(&self, index: usize) -> UringWorker<FS> {
        UringWorker {
            shared: self.shared.clone(),
            event_loop: SessionEventLoop {
                thread_name: format!("fuser-uring-service-{index}"),
                ch: self.channel.clone(),
                filesystem: self.filesystem.clone(),
                allowed: self.allowed,
                session_owner: self.session_owner,
                receive_buffer: self.receive_buffer,
            },
        }
    }

    fn dispatch(&self, entry: Arc<UringEntry>, commit_id: u64) {
        let mut state = self.shared.state.lock();
        state.entries.push_back((entry, commit_id));
        drop(state);
        self.shared.changed.notify_one();
    }

    pub(super) fn finish(&self) {
        let mut state = self.shared.state.lock();
        state.stopping = true;
        drop(state);
        self.shared.changed.notify_all();
    }
}

pub(super) struct UringWorker<FS: Filesystem> {
    shared: Arc<WorkerShared>,
    event_loop: SessionEventLoop<FS>,
}

impl<FS: Filesystem> UringWorker<FS> {
    pub(super) fn run(self, started: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        started()?;
        loop {
            let received = {
                let mut state = self.shared.state.lock();
                while state.entries.is_empty() && !state.stopping {
                    self.shared.changed.wait(&mut state);
                }
                match state.entries.pop_front() {
                    Some(received) => Some(received),
                    None if state.stopping => None,
                    None => continue,
                }
            };
            let Some((entry, commit_id)) = received else {
                return Ok(());
            };
            let completion =
                UringCompletion::new(entry.clone(), commit_id, self.event_loop.ch.sender());
            let result: io::Result<()> = (|| {
                let (in_out, op_in, payload, received_commit) = entry.request()?;
                if received_commit != commit_id {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "FUSE ring entry commit ID changed before dispatch",
                    ));
                }
                let request = RequestWithSender::new_uring(
                    UringReply::new(completion.clone()),
                    in_out,
                    op_in,
                    payload,
                )
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Invalid FUSE ring request")
                })?;
                request.dispatch(&self.event_loop);
                drop(request);
                Ok(())
            })();
            let finished = completion.finish();
            result.and(finished)?;
        }
    }
}

pub(super) struct UringEventLoop<FS: Filesystem> {
    channel: Channel,
    qid: u16,
    payload_size: usize,
    workers: UringWorkers<FS>,
}

impl<FS: Filesystem> UringEventLoop<FS> {
    pub(super) fn new(
        event_loop: &SessionEventLoop<FS>,
        qid: u16,
        workers: UringWorkers<FS>,
    ) -> Self {
        Self {
            channel: event_loop.ch.clone(),
            qid,
            payload_size: event_loop.receive_buffer,
            workers,
        }
    }

    pub(super) fn run(self, started: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let queue = UringQueue::new(&self.channel, self.qid)?;
        let mut entries = Vec::with_capacity(QUEUE_DEPTH);
        for index in 0..QUEUE_DEPTH {
            entries.push(UringEntry::new(queue.clone(), index, self.payload_size)?);
        }
        queue.register(&entries)?;
        started()?;
        loop {
            queue.wait()?;
            for (index, cqe) in queue.drain() {
                if cqe.res < 0 {
                    let errno = -cqe.res;
                    if matches!(errno, libc::ECANCELED | libc::ENODEV | libc::ENOTCONN) {
                        return Ok(());
                    }
                    return Err(io::Error::from_raw_os_error(errno));
                }
                let entry = entries[index].clone();
                let (destroy, commit_id) = match entry.request() {
                    Ok((in_out, _, _, commit_id)) => {
                        let opcode = u32::from_ne_bytes(
                            in_out[4..8].try_into().expect("ring header has an opcode"),
                        );
                        (opcode == abi::fuse_opcode::FUSE_DESTROY as u32, commit_id)
                    }
                    Err(error) => {
                        if let Err(release) = entry.release(entry.commit_id()) {
                            log::error!("Failed to release an invalid FUSE ring entry: {release}");
                        }
                        return Err(error);
                    }
                };
                if destroy {
                    // Match the ordinary channel: acknowledge DESTROY, then
                    // leave this receive loop. No callback may retain a reply.
                    let response = abi::fuse_out_header {
                        len: size_of::<abi::fuse_out_header>() as u32,
                        error: 0,
                        unique: entry.unique(),
                    };
                    return entry.reply(response.as_bytes(), commit_id);
                }
                self.workers.dispatch(entry, commit_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_layouts_match_linux() {
        assert_eq!(size_of::<UringParams>(), 120);
        assert_eq!(size_of::<Sqe>(), 128);
        assert_eq!(size_of::<Cqe>(), 16);
        assert_eq!(REQ_HEADER_SIZE, 288);
        assert_eq!(ENT_COMMIT_ID, 264);
        assert_eq!(ENT_PAYLOAD_SIZE, 272);
    }

    #[test]
    fn request_buffers_are_page_aligned_without_box_aliasing() {
        let payload = AlignedBuffer::new(13).unwrap();
        assert_eq!(payload.ptr as usize % page_size::get(), 0);
        assert_eq!(payload.len(), 13);
        assert!(payload.layout.size() >= 13);
    }

    #[test]
    fn sqe_encodes_register_and_commit_fields() {
        let iov = [libc::iovec {
            iov_base: 0x1000 as *mut libc::c_void,
            iov_len: 4096,
        }; 2];
        let sqe = Sqe::encode(
            3,
            2,
            iov.as_ptr(),
            FUSE_IO_URING_CMD_COMMIT_AND_FETCH,
            0x7766,
        );
        assert_eq!(sqe.0[0], IORING_OP_URING_CMD);
        assert_eq!(sqe.0[1], IOSQE_FIXED_FILE);
        assert_eq!(i32::from_ne_bytes(sqe.0[4..8].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_ne_bytes(sqe.0[8..12].try_into().unwrap()),
            FUSE_IO_URING_CMD_COMMIT_AND_FETCH
        );
        assert_eq!(
            u64::from_ne_bytes(sqe.0[16..24].try_into().unwrap()),
            iov.as_ptr() as u64
        );
        assert_eq!(u32::from_ne_bytes(sqe.0[24..28].try_into().unwrap()), 2);
        assert_eq!(u64::from_ne_bytes(sqe.0[32..40].try_into().unwrap()), 3);
        assert_eq!(u64::from_ne_bytes(sqe.0[48..56].try_into().unwrap()), 0);
        assert_eq!(
            u64::from_ne_bytes(sqe.0[56..64].try_into().unwrap()),
            0x7766
        );
        assert_eq!(u16::from_ne_bytes(sqe.0[64..66].try_into().unwrap()), 3);
        assert!(sqe.0[66..].iter().all(|byte| *byte == 0));
    }
}
