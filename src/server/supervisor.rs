//! Stable supervisor state for versioned workers and zero-drop drain handoff.
//!
//! New sessions are always assigned to the newest active worker. Existing
//! sessions remain pinned to the worker generation that accepted them; an old
//! worker is drained when all its sessions close or its drain deadline expires.
//! Failed new workers roll back cleanly to the previous known-good worker.

use core::fmt;
use std::collections::BTreeMap;

/// Numeric worker identifier.
pub type WorkerId = u64;

/// Lifecycle state of a worker generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerState {
    Starting,
    Active,
    Draining { deadline_ms: u64 },
    Stopped,
    Failed,
}

/// Metadata and session counters for one worker generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerInfo {
    pub id: WorkerId,
    pub generation: u64,
    pub version: String,
    pub protocol_version: u16,
    pub api_version: u16,
    pub transport_version: u16,
    pub state: WorkerState,
    pub active_sessions: u64,
    pub total_sessions: u64,
    pub started_at_ms: u64,
    pub stopped_at_ms: Option<u64>,
}

/// Result of pinning a new session to the current worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionAssignment {
    pub worker_id: WorkerId,
    pub generation: u64,
    pub version: String,
}

/// Aggregate supervisor counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SupervisorStats {
    pub workers: usize,
    pub active_workers: usize,
    pub draining_workers: usize,
    pub active_sessions: u64,
}

/// Supervisor state-machine errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupervisorError {
    NoHealthyWorker,
    UnknownWorker(WorkerId),
    InvalidState {
        worker_id: WorkerId,
        expected: &'static str,
    },
    NoRollbackWorker,
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHealthyWorker => f.write_str("no healthy worker is active"),
            Self::UnknownWorker(id) => write!(f, "unknown worker {id}"),
            Self::InvalidState {
                worker_id,
                expected,
            } => {
                write!(f, "worker {worker_id} is not in state {expected}")
            }
            Self::NoRollbackWorker => f.write_str("no previous known-good worker to roll back to"),
        }
    }
}

impl std::error::Error for SupervisorError {}

/// Supervisor tracking workers, current generation, and drain deadlines.
pub struct Supervisor {
    workers: BTreeMap<WorkerId, WorkerInfo>,
    current: Option<WorkerId>,
    next_id: WorkerId,
    next_generation: u64,
    drain_timeout_ms: u64,
}

impl Supervisor {
    /// Create a supervisor with a drain timeout for retiring workers.
    pub fn new(drain_timeout_ms: u64) -> Self {
        Self {
            workers: BTreeMap::new(),
            current: None,
            next_id: 1,
            next_generation: 1,
            drain_timeout_ms: drain_timeout_ms.max(1),
        }
    }

    /// Drain timeout in milliseconds.
    pub fn drain_timeout_ms(&self) -> u64 {
        self.drain_timeout_ms
    }

    /// Register a newly started worker in `Starting` state.
    pub fn register_worker(
        &mut self,
        version: impl Into<String>,
        protocol_version: u16,
        api_version: u16,
        transport_version: u16,
        now_ms: u64,
    ) -> WorkerId {
        let id = self.next_id;
        let generation = self.next_generation;
        self.next_id = self.next_id.saturating_add(1);
        self.next_generation = self.next_generation.saturating_add(1);
        self.workers.insert(
            id,
            WorkerInfo {
                id,
                generation,
                version: version.into(),
                protocol_version,
                api_version,
                transport_version,
                state: WorkerState::Starting,
                active_sessions: 0,
                total_sessions: 0,
                started_at_ms: now_ms,
                stopped_at_ms: None,
            },
        );
        id
    }

    /// Promote a `Starting` worker to `Active`, steering new sessions to it
    /// and beginning drain of the previous active worker.
    pub fn activate_worker(
        &mut self,
        worker_id: WorkerId,
        now_ms: u64,
    ) -> Result<(), SupervisorError> {
        {
            let worker = self
                .workers
                .get(&worker_id)
                .ok_or(SupervisorError::UnknownWorker(worker_id))?;
            if worker.state != WorkerState::Starting {
                return Err(SupervisorError::InvalidState {
                    worker_id,
                    expected: "Starting",
                });
            }
        }
        if let Some(previous_id) = self.current
            && previous_id != worker_id
            && let Some(previous) = self.workers.get_mut(&previous_id)
            && previous.state == WorkerState::Active
        {
            previous.state = WorkerState::Draining {
                deadline_ms: now_ms.saturating_add(self.drain_timeout_ms),
            };
        }
        let worker = self
            .workers
            .get_mut(&worker_id)
            .ok_or(SupervisorError::UnknownWorker(worker_id))?;
        worker.state = WorkerState::Active;
        worker.stopped_at_ms = None;
        self.current = Some(worker_id);
        Ok(())
    }

    /// Assign a new session to the current active worker.
    pub fn assign_session(&mut self, _now_ms: u64) -> Result<SessionAssignment, SupervisorError> {
        let worker_id = self.current.ok_or(SupervisorError::NoHealthyWorker)?;
        let worker = self
            .workers
            .get_mut(&worker_id)
            .ok_or(SupervisorError::NoHealthyWorker)?;
        if worker.state != WorkerState::Active {
            return Err(SupervisorError::NoHealthyWorker);
        }
        worker.active_sessions = worker.active_sessions.saturating_add(1);
        worker.total_sessions = worker.total_sessions.saturating_add(1);
        Ok(SessionAssignment {
            worker_id,
            generation: worker.generation,
            version: worker.version.clone(),
        })
    }

    /// Release a session from its pinned worker. Returns the worker id when a
    /// draining worker just became empty and stopped.
    pub fn release_session(
        &mut self,
        worker_id: WorkerId,
        now_ms: u64,
    ) -> Result<Option<WorkerId>, SupervisorError> {
        let worker = self
            .workers
            .get_mut(&worker_id)
            .ok_or(SupervisorError::UnknownWorker(worker_id))?;
        worker.active_sessions = worker.active_sessions.saturating_sub(1);
        if let WorkerState::Draining { .. } = worker.state
            && worker.active_sessions == 0
        {
            worker.state = WorkerState::Stopped;
            worker.stopped_at_ms = Some(now_ms);
            return Ok(Some(worker_id));
        }
        Ok(None)
    }

    /// Fail the current worker and roll back to the previous known-good one.
    pub fn rollback_worker(
        &mut self,
        failed_id: WorkerId,
        now_ms: u64,
    ) -> Result<WorkerId, SupervisorError> {
        let failed = self
            .workers
            .get_mut(&failed_id)
            .ok_or(SupervisorError::UnknownWorker(failed_id))?;
        failed.state = WorkerState::Failed;
        failed.active_sessions = 0;
        failed.stopped_at_ms = Some(now_ms);
        let candidate = self
            .workers
            .values()
            .filter(|worker| {
                worker.id != failed_id
                    && !matches!(worker.state, WorkerState::Failed | WorkerState::Starting)
            })
            .max_by_key(|worker| worker.generation)
            .map(|worker| worker.id)
            .ok_or(SupervisorError::NoRollbackWorker)?;
        if let Some(previous) = self.workers.get_mut(&candidate) {
            previous.state = WorkerState::Active;
            previous.stopped_at_ms = None;
        }
        self.current = Some(candidate);
        Ok(candidate)
    }

    /// Stop draining workers whose deadline passed and return their IDs.
    pub fn expire_drains(&mut self, now_ms: u64) -> Vec<WorkerId> {
        let mut expired = Vec::new();
        for worker in self.workers.values_mut() {
            if let WorkerState::Draining { deadline_ms } = worker.state
                && deadline_ms <= now_ms
            {
                worker.state = WorkerState::Stopped;
                worker.stopped_at_ms = Some(now_ms);
                expired.push(worker.id);
            }
        }
        expired
    }

    /// Garbage-collect failed/stopped workers past retention while always
    /// keeping the current worker and the newest previous known-good worker.
    pub fn gc_workers(&mut self, now_ms: u64, retention_ms: u64) -> Vec<WorkerId> {
        let current = self.current;
        let previous_known_good = self
            .workers
            .values()
            .filter(|worker| {
                Some(worker.id) != current
                    && !matches!(worker.state, WorkerState::Failed | WorkerState::Starting)
            })
            .max_by_key(|worker| worker.generation)
            .map(|worker| worker.id);
        let mut remove = Vec::new();
        for worker in self.workers.values() {
            if Some(worker.id) == current || Some(worker.id) == previous_known_good {
                continue;
            }
            let removable_state =
                matches!(worker.state, WorkerState::Stopped | WorkerState::Failed);
            let expired = worker
                .stopped_at_ms
                .is_some_and(|stopped| stopped.saturating_add(retention_ms) <= now_ms);
            if removable_state && expired {
                remove.push(worker.id);
            }
        }
        for id in &remove {
            self.workers.remove(id);
        }
        remove
    }

    /// Look up one worker.
    pub fn worker(&self, worker_id: WorkerId) -> Option<&WorkerInfo> {
        self.workers.get(&worker_id)
    }

    /// Current active worker, if any.
    pub fn current_worker(&self) -> Option<&WorkerInfo> {
        self.current.and_then(|id| self.workers.get(&id))
    }

    /// Current worker id.
    pub fn current_worker_id(&self) -> Option<WorkerId> {
        self.current
    }

    /// All workers in id order.
    pub fn workers(&self) -> impl Iterator<Item = &WorkerInfo> {
        self.workers.values()
    }

    /// Aggregate counters.
    pub fn stats(&self) -> SupervisorStats {
        let mut stats = SupervisorStats {
            workers: self.workers.len(),
            ..SupervisorStats::default()
        };
        for worker in self.workers.values() {
            match worker.state {
                WorkerState::Active => stats.active_workers += 1,
                WorkerState::Draining { .. } => stats.draining_workers += 1,
                _ => {}
            }
            stats.active_sessions = stats.active_sessions.saturating_add(worker.active_sessions);
        }
        stats
    }
}
