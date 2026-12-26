//! Demand-sized Linux receive loops with complete original join ownership.

use std::cell::Cell;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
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

#[derive(Debug)]
struct Demand {
    active: usize,
    starting: usize,
    idle: usize,
    cooling: usize,
    busy: usize,
    activity: u64,
    revision: u64,
}

#[derive(Debug)]
struct AdaptiveShared {
    state: Mutex<Demand>,
    changed: Condvar,
    work_changed: Condvar,
    maximum: usize,
}

impl AdaptiveShared {
    fn new(maximum: usize) -> Self {
        Self {
            state: Mutex::new(Demand {
                active: 0,
                starting: 0,
                idle: 0,
                cooling: 0,
                busy: 0,
                activity: 0,
                revision: 0,
            }),
            changed: Condvar::new(),
            work_changed: Condvar::new(),
            maximum,
        }
    }

    fn changed(&self, state: &mut Demand, notify: bool) {
        state.revision = state.revision.saturating_add(1);
        if notify {
            self.changed.notify_one();
        }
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
        let mut state = self.shared.state.lock();
        state.starting -= 1;
        if state.active > MIN_RECEIVERS && state.idle + 1 > MIN_RECEIVERS {
            // The burst may have finished while this thread was being created.
            state.cooling += 1;
            self.cooling_activity.set(state.activity);
            self.status.set(WorkerStatus::Cooling);
            self.shared.changed(&mut state, false);
        } else {
            state.idle += 1;
            self.status.set(WorkerStatus::Idle);
            self.shared.changed(&mut state, false);
        }
    }

    fn cancel(&self) {
        debug_assert_eq!(self.status.get(), WorkerStatus::Starting);
        let mut state = self.shared.state.lock();
        state.starting -= 1;
        state.active -= 1;
        self.status.set(WorkerStatus::Retired);
        self.retired.set(true);
        self.shared.changed(&mut state, true);
    }

    fn cool(&self, mut activity: u64) -> bool {
        let deadline = Instant::now() + IDLE_COOLDOWN;
        let mut state = self.shared.state.lock();
        loop {
            if state.activity != activity {
                if state.idle + state.starting == 0 {
                    state.cooling -= 1;
                    state.idle += 1;
                    self.status.set(WorkerStatus::Idle);
                    self.shared.changed(&mut state, false);
                    return true;
                }
                activity = state.activity;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.cooling -= 1;
                state.active -= 1;
                self.status.set(WorkerStatus::Retired);
                self.retired.set(true);
                self.shared.changed(&mut state, true);
                return false;
            }
            self.shared.work_changed.wait_for(&mut state, remaining);
        }
    }

    fn finish(&self) {
        let status = self.status.replace(WorkerStatus::Finished);
        let mut state = self.shared.state.lock();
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
            WorkerStatus::Busy => {
                state.busy -= 1;
                state.active -= 1;
            }
            WorkerStatus::Retired => {}
            WorkerStatus::Finished => unreachable!(),
        }
        self.shared.changed(&mut state, true);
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
        let mut state = self.shared.state.lock();
        state.idle -= 1;
        state.busy += 1;
        self.status.set(WorkerStatus::Busy);
        state.activity = state.activity.saturating_add(1);
        let no_idle = state.idle + state.starting == 0;
        let wake_cooler = no_idle && state.cooling != 0;
        let needs_receiver = no_idle && state.cooling == 0 && state.active < self.shared.maximum;
        self.shared.changed(&mut state, false);
        if wake_cooler {
            self.shared.work_changed.notify_one();
        }
        if needs_receiver {
            self.shared.changed.notify_one();
        }
    }

    fn dispatched(&self) -> bool {
        debug_assert_eq!(self.status.get(), WorkerStatus::Busy);
        let mut state = self.shared.state.lock();
        state.busy -= 1;
        if state.active > MIN_RECEIVERS && state.idle + 1 > MIN_RECEIVERS {
            state.cooling += 1;
            self.cooling_activity.set(state.activity);
            self.status.set(WorkerStatus::Cooling);
            self.shared.changed(&mut state, false);
            let activity = self.cooling_activity.get();
            drop(state);
            self.cool(activity)
        } else {
            state.idle += 1;
            self.status.set(WorkerStatus::Idle);
            self.shared.changed(&mut state, false);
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
        {
            let mut state = self.adaptive.state.lock();
            state.active += 1;
            state.starting += 1;
            self.adaptive.changed(&mut state, false);
        }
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
                let mut state = self.adaptive.state.lock();
                state.active -= 1;
                state.starting -= 1;
                self.adaptive.changed(&mut state, false);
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
        let needs_receiver = {
            let mut state = adaptive.state.lock();
            if state.revision == revision {
                adaptive.changed.wait(&mut state);
            }
            revision = state.revision;
            // The worker drops its monitor guard before finishing demand. This
            // post-wait check therefore orders stop before any new spawn.
            let phase = monitor.0.state.lock().snapshot.phase;
            if matches!(phase, SessionPhase::Stopping | SessionPhase::Joined) {
                break;
            }
            phase == SessionPhase::Serving
                && state.idle + state.starting + state.cooling == 0
                && state.active < maximum
        };
        if needs_receiver {
            match factory.spawn() {
                Ok(receiver) => {
                    threads.push(receiver);
                    outcomes.push(None);
                }
                Err(error) => {
                    startup_error = Some(error);
                    shared.stopping();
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
