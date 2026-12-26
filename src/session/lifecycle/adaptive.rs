//! Demand-sized Linux receive loops with complete original join ownership.

use std::cell::Cell;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};

use super::super::{FilesystemHolder, ReceiveControl, Session, SessionEventLoop};
use super::{ReceiverGuard, ReceiverOutcome, SessionMonitor, SessionOutcome, SessionPhase};
use crate::Filesystem;
use crate::channel::Channel;
use crate::session::SessionACL;
use nix::unistd::Uid;

const MIN_RECEIVERS: usize = 2;
// Avoid thread churn when request bursts overlap spawn latency.
const IDLE_COOLDOWN: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Debug, Default)]
struct Demand {
    active: u16,
    starting: u16,
    idle: u16,
    cooling: u16,
}

impl Demand {
    fn from_bits(bits: u64) -> Self {
        Self {
            active: bits as u16,
            starting: (bits >> 16) as u16,
            idle: (bits >> 32) as u16,
            cooling: (bits >> 48) as u16,
        }
    }

    fn into_bits(self) -> u64 {
        u64::from(self.active)
            | (u64::from(self.starting) << 16)
            | (u64::from(self.idle) << 32)
            | (u64::from(self.cooling) << 48)
    }

    fn no_idle(self) -> bool {
        self.idle == 0 && self.starting == 0
    }
}

#[derive(Debug)]
struct AdaptiveShared {
    state: AtomicU64,
    activity: AtomicU64,
    revision: AtomicU64,
    signal: Mutex<()>,
    changed: Condvar,
    work_changed: Condvar,
    maximum: usize,
}

impl AdaptiveShared {
    fn new(maximum: usize) -> Self {
        Self {
            state: AtomicU64::new(0),
            activity: AtomicU64::new(0),
            revision: AtomicU64::new(0),
            signal: Mutex::new(()),
            changed: Condvar::new(),
            work_changed: Condvar::new(),
            maximum,
        }
    }

    fn snapshot(&self) -> Demand {
        Demand::from_bits(self.state.load(Ordering::Acquire))
    }

    fn change(&self, mut update: impl FnMut(&mut Demand) -> bool) -> (Demand, bool) {
        let mut current = self.state.load(Ordering::Acquire);
        loop {
            let mut next = Demand::from_bits(current);
            if !update(&mut next) {
                return (next, false);
            }
            match self.state.compare_exchange_weak(
                current,
                next.into_bits(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return (next, true),
                Err(actual) => current = actual,
            }
        }
    }

    fn notify_manager(&self) {
        let _guard = self.signal.lock();
        self.revision.fetch_add(1, Ordering::Relaxed);
        self.changed.notify_one();
    }

    fn notify_cooler(&self) {
        let _guard = self.signal.lock();
        self.work_changed.notify_one();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkerStatus {
    Starting,
    Idle,
    Cooling,
    Busy,
    Retired,
    Finished,
}

#[derive(Debug)]
struct AdaptiveControl {
    shared: Arc<AdaptiveShared>,
    status: Cell<WorkerStatus>,
    retired: Cell<bool>,
    cooling_activity: Cell<u64>,
}

impl AdaptiveControl {
    fn new(shared: Arc<AdaptiveShared>) -> Self {
        Self {
            shared,
            status: Cell::new(WorkerStatus::Starting),
            retired: Cell::new(false),
            cooling_activity: Cell::new(0),
        }
    }

    fn entered(&self) {
        debug_assert_eq!(self.status.get(), WorkerStatus::Starting);
        let activity = self.shared.activity.load(Ordering::Acquire);
        let mut cooling = false;
        self.shared.change(|state| {
            state.starting -= 1;
            if usize::from(state.active) > MIN_RECEIVERS
                && usize::from(state.idle) + 1 > MIN_RECEIVERS
            {
                // The burst may have finished while this thread was being created.
                state.cooling += 1;
                cooling = true;
            } else {
                state.idle += 1;
            }
            true
        });
        if cooling {
            self.cooling_activity.set(activity);
            self.status.set(WorkerStatus::Cooling);
        } else {
            self.status.set(WorkerStatus::Idle);
        }
    }

    fn cancel(&self) {
        debug_assert_eq!(self.status.get(), WorkerStatus::Starting);
        self.shared.change(|state| {
            state.starting -= 1;
            state.active -= 1;
            true
        });
        self.status.set(WorkerStatus::Retired);
        self.retired.set(true);
        self.shared.notify_manager();
    }

    fn cool(&self, mut activity: u64) -> bool {
        let deadline = Instant::now() + IDLE_COOLDOWN;
        let mut signal = self.shared.signal.lock();
        loop {
            let current_activity = self.shared.activity.load(Ordering::Acquire);
            if current_activity != activity {
                let mut claimed = false;
                self.shared.change(|state| {
                    if state.no_idle() && state.cooling != 0 {
                        state.cooling -= 1;
                        state.idle += 1;
                        claimed = true;
                        true
                    } else {
                        false
                    }
                });
                if claimed {
                    self.status.set(WorkerStatus::Idle);
                    return true;
                }
                activity = current_activity;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let mut retired = false;
                self.shared.change(|state| {
                    state.cooling -= 1;
                    if usize::from(state.active) > MIN_RECEIVERS {
                        state.active -= 1;
                        retired = true;
                    } else {
                        state.idle += 1;
                    }
                    true
                });
                if retired {
                    self.status.set(WorkerStatus::Retired);
                    self.retired.set(true);
                    drop(signal);
                    self.shared.notify_manager();
                    return false;
                }
                self.status.set(WorkerStatus::Idle);
                return true;
            }
            self.shared.work_changed.wait_for(&mut signal, remaining);
        }
    }

    fn finish(&self) {
        let status = self.status.replace(WorkerStatus::Finished);
        self.shared.change(|state| {
            match status {
                WorkerStatus::Starting => {
                    state.starting -= 1;
                    state.active -= 1;
                }
                WorkerStatus::Idle => {
                    state.idle -= 1;
                    state.active -= 1;
                }
                WorkerStatus::Cooling => {
                    state.cooling -= 1;
                    state.active -= 1;
                }
                WorkerStatus::Busy => state.active -= 1,
                WorkerStatus::Retired => return false,
                WorkerStatus::Finished => unreachable!(),
            }
            true
        });
        self.shared.notify_manager();
    }
}

struct FinishReceiver<'a>(&'a AdaptiveControl);

impl Drop for FinishReceiver<'_> {
    fn drop(&mut self) {
        self.0.finish();
    }
}

impl ReceiveControl for AdaptiveControl {
    fn before_receive(&self) -> bool {
        match self.status.get() {
            WorkerStatus::Cooling => self.cool(self.cooling_activity.get()),
            WorkerStatus::Retired => false,
            _ => true,
        }
    }

    fn received(&self) {
        debug_assert_eq!(self.status.get(), WorkerStatus::Idle);
        let (state, _) = self.shared.change(|state| {
            state.idle -= 1;
            true
        });
        self.status.set(WorkerStatus::Busy);
        self.shared.activity.fetch_add(1, Ordering::Relaxed);
        let no_idle = state.no_idle();
        if no_idle && state.cooling != 0 {
            self.shared.notify_cooler();
        }
        if no_idle && state.cooling == 0 && usize::from(state.active) < self.shared.maximum {
            self.shared.notify_manager();
        }
    }

    fn dispatched(&self) -> bool {
        debug_assert_eq!(self.status.get(), WorkerStatus::Busy);
        let activity = self.shared.activity.load(Ordering::Acquire);
        let mut cooling = false;
        self.shared.change(|state| {
            if usize::from(state.active) > MIN_RECEIVERS
                && usize::from(state.idle) + 1 > MIN_RECEIVERS
            {
                state.cooling += 1;
                cooling = true;
            } else {
                state.idle += 1;
            }
            true
        });
        if cooling {
            self.cooling_activity.set(activity);
            self.status.set(WorkerStatus::Cooling);
            self.cool(activity)
        } else {
            self.status.set(WorkerStatus::Idle);
            true
        }
    }
}

struct ManagedReceiver {
    index: usize,
    thread: Option<JoinHandle<io::Result<()>>>,
}

struct ReceiverFactory<FS: Filesystem> {
    filesystem: Arc<FilesystemHolder<FS>>,
    ch: Channel,
    allowed: SessionACL,
    session_owner: Uid,
    receive_buffer: usize,
    clone_fd: bool,
    monitor: SessionMonitor,
    adaptive: Arc<AdaptiveShared>,
    next_index: usize,
}

impl<FS: Filesystem> ReceiverFactory<FS> {
    fn spawn(&mut self) -> io::Result<ManagedReceiver> {
        let index = self.next_index;
        self.next_index += 1;
        let channel = if self.clone_fd {
            self.ch.clone_fd()?
        } else {
            self.ch.clone()
        };
        let event_loop = SessionEventLoop {
            thread_name: format!("fuser-{index}"),
            filesystem: self.filesystem.clone(),
            ch: channel,
            allowed: self.allowed,
            session_owner: self.session_owner,
            receive_buffer: self.receive_buffer,
        };
        let worker_control = AdaptiveControl::new(self.adaptive.clone());
        self.adaptive.change(|state| {
            state.active += 1;
            state.starting += 1;
            true
        });
        let monitor = self.monitor.clone();
        let spawn = thread::Builder::new()
            .name(event_loop.thread_name.clone())
            .spawn(move || {
                // Declared first: unwinding revokes Serving before waking the manager.
                let finish = FinishReceiver(&worker_control);
                let mut guard = ReceiverGuard::new(monitor);
                let result = event_loop.event_loop_controlled(
                    || {
                        if let Err(error) = guard.enter() {
                            if index < MIN_RECEIVERS || error.kind() != io::ErrorKind::Interrupted {
                                return Err(error);
                            }
                            // A demand spawn racing detach has no request or error of its own.
                            worker_control.cancel();
                            guard.retire();
                            return Ok(());
                        }
                        worker_control.entered();
                        Ok(())
                    },
                    &worker_control,
                );
                if worker_control.retired.get() {
                    guard.retire();
                }
                // Publish terminal exits before demand is decremented, so the
                // manager never replaces a receiver after serving was revoked.
                drop(guard);
                drop(finish);
                result
            });
        match spawn {
            Ok(thread) => {
                let mut state = self.monitor.0.state.lock();
                state.snapshot.created += 1;
                self.monitor.0.changed(&mut state);
                Ok(ManagedReceiver {
                    index,
                    thread: Some(thread),
                })
            }
            Err(error) => {
                self.adaptive.change(|state| {
                    state.active -= 1;
                    state.starting -= 1;
                    true
                });
                Err(error)
            }
        }
    }
}

fn record_join(
    monitor: &SessionMonitor,
    slot: &mut ManagedReceiver,
    outcome: &mut Option<ReceiverOutcome>,
) {
    let thread = slot.thread.take().expect("receiver joined once");
    let result = thread.join();
    *outcome = Some(ReceiverOutcome {
        index: slot.index,
        result,
    });
    let mut state = monitor.0.state.lock();
    state.snapshot.joined += 1;
    monitor.0.changed(&mut state);
}

fn reap_finished(
    monitor: &SessionMonitor,
    threads: &mut [ManagedReceiver],
    outcomes: &mut [Option<ReceiverOutcome>],
) {
    for (slot, outcome) in threads.iter_mut().zip(outcomes) {
        if slot.thread.as_ref().is_some_and(JoinHandle::is_finished) {
            record_join(monitor, slot, outcome);
        }
    }
}

pub(super) fn run<FS: Filesystem>(session: Session<FS>, monitor: SessionMonitor) -> SessionOutcome {
    let Session {
        filesystem,
        ch,
        mount: _mount,
        allowed,
        session_owner,
        proto_version: _,
        receive_buffer,
        config,
    } = session;
    let maximum = config.n_threads.unwrap_or(1);
    let shared = &monitor.0;
    {
        let mut state = shared.state.lock();
        state.snapshot.phase = SessionPhase::Starting;
        shared.changed(&mut state);
    }
    let mut filesystem = Arc::new(filesystem);
    let adaptive = Arc::new(AdaptiveShared::new(maximum));
    let mut factory = ReceiverFactory {
        filesystem: filesystem.clone(),
        ch,
        allowed,
        session_owner,
        receive_buffer,
        clone_fd: config.clone_fd,
        monitor: monitor.clone(),
        adaptive: adaptive.clone(),
        next_index: 0,
    };
    let mut threads = Vec::with_capacity(maximum);
    let mut outcomes = Vec::with_capacity(maximum);
    let mut startup_error = None;
    for _ in 0..MIN_RECEIVERS {
        match factory.spawn() {
            Ok(receiver) => {
                threads.push(receiver);
                outcomes.push(None);
            }
            Err(error) => {
                startup_error = Some(error);
                break;
            }
        }
    }
    if startup_error.is_some() {
        shared.stopping();
    } else {
        let mut state = shared.state.lock();
        state.spawning_done = true;
        shared.serving(&mut state);
    }

    let mut revision = 0;
    while startup_error.is_none() {
        reap_finished(&monitor, &mut threads, &mut outcomes);
        if matches!(
            monitor.0.state.lock().snapshot.phase,
            SessionPhase::Stopping | SessionPhase::Joined
        ) {
            break;
        }
        let spawn_count = {
            let mut signal = adaptive.signal.lock();
            if adaptive.revision.load(Ordering::Relaxed) == revision {
                adaptive.changed.wait(&mut signal);
            }
            revision = adaptive.revision.load(Ordering::Relaxed);
            // The worker drops its monitor guard before finishing demand. This
            // post-wait check therefore orders stop before any new spawn.
            let phase = monitor.0.state.lock().snapshot.phase;
            let state = adaptive.snapshot();
            drop(signal);
            if matches!(phase, SessionPhase::Stopping | SessionPhase::Joined) {
                break;
            }
            let active = usize::from(state.active);
            if phase == SessionPhase::Serving
                && state.idle == 0
                && state.starting == 0
                && state.cooling == 0
                && active < maximum
            {
                // Double the working set so a short burst does not end before
                // one-request-at-a-time growth reaches its useful concurrency.
                active.min(maximum - active)
            } else {
                0
            }
        };
        for _ in 0..spawn_count {
            match factory.spawn() {
                Ok(receiver) => {
                    threads.push(receiver);
                    outcomes.push(None);
                }
                Err(error) => {
                    startup_error = Some(error);
                    shared.stopping();
                    break;
                }
            }
        }
    }

    for (slot, outcome) in threads.iter_mut().zip(&mut outcomes) {
        if slot.thread.is_some() {
            record_join(&monitor, slot, outcome);
        }
    }
    drop(factory);
    let cleanup = panic::catch_unwind(AssertUnwindSafe(|| {
        let holder: &mut FilesystemHolder<FS> = Arc::get_mut(&mut filesystem)
            .ok_or_else(|| io::Error::other("receiver still owns filesystem after joins"))?;
        holder.destroy();
        Ok(())
    }));
    {
        let mut state = shared.state.lock();
        state.snapshot.phase = SessionPhase::Joined;
        shared.changed(&mut state);
    }
    SessionOutcome {
        startup_error,
        receivers: outcomes
            .into_iter()
            .map(|outcome| outcome.expect("every created receiver joined"))
            .collect(),
        cleanup,
    }
}
