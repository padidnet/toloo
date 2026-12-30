//! Server supervisor integration for verified staged updates.
//!
//! Activation only occurs after the signed head, compatibility versions, asset
//! hash/size, and atomic versioned install all succeed. Failed downloads or
//! installs leave the previous worker untouched.

use core::fmt;

use crate::update::fetch::Fetcher;
use crate::update::updater::{InstalledUpdate, UpdateConfig, UpdatePoller, UpdaterError};

use crate::server::supervisor::{Supervisor, SupervisorError, WorkerId};

/// Error from coordinating a server update handoff.
#[derive(Debug)]
pub enum ServerUpdateError {
    Updater(UpdaterError),
    Supervisor(SupervisorError),
}

impl fmt::Display for ServerUpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Updater(error) => write!(f, "server update error: {error}"),
            Self::Supervisor(error) => write!(f, "supervisor error: {error}"),
        }
    }
}

impl std::error::Error for ServerUpdateError {}

impl From<UpdaterError> for ServerUpdateError {
    fn from(error: UpdaterError) -> Self {
        Self::Updater(error)
    }
}

impl From<SupervisorError> for ServerUpdateError {
    fn from(error: SupervisorError) -> Self {
        Self::Supervisor(error)
    }
}

/// Result of a successful verified update activation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivatedUpdate {
    pub installed: InstalledUpdate,
    pub worker_id: WorkerId,
    pub head_epoch: u64,
    pub changed_head: bool,
}

/// Polls/stages/installs signed releases and activates new supervisor workers.
pub struct ServerUpdateCoordinator {
    poller: UpdatePoller,
}

impl ServerUpdateCoordinator {
    /// Create a coordinator over persistent updater state and a fetcher.
    pub fn new(config: UpdateConfig, fetcher: Box<dyn Fetcher>) -> Result<Self, ServerUpdateError> {
        Ok(Self {
            poller: UpdatePoller::new(config, fetcher)?,
        })
    }

    /// Access the underlying poller for inspection/tests.
    pub fn poller(&self) -> &UpdatePoller {
        &self.poller
    }

    /// Poll signed heads, stage/install a newer compatible release, and
    /// activate a fresh worker generation. Returns `Ok(None)` when already
    /// installed/current. Any failure leaves the current worker active.
    pub fn check_and_activate(
        &mut self,
        supervisor: &mut Supervisor,
        now_ms: u64,
    ) -> Result<Option<ActivatedUpdate>, ServerUpdateError> {
        let outcome = self.poller.poll(now_ms)?;
        if let Some(current) = self.poller.current_install()?
            && current.epoch >= outcome.verified.head.epoch
        {
            return Ok(None);
        }
        let staged = match self.poller.download_and_stage(&outcome.verified) {
            Ok(staged) => staged,
            Err(UpdaterError::AlreadyCurrent { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let installed = self.poller.install_staged(&staged)?;
        let worker_id = supervisor.register_worker(
            installed.version.clone(),
            outcome.verified.head.protocol_version,
            outcome.verified.head.api_version,
            outcome.verified.head.transport_version,
            now_ms,
        );
        if let Err(error) = supervisor.activate_worker(worker_id, now_ms) {
            let _ = supervisor.rollback_worker(worker_id, now_ms);
            return Err(error.into());
        }
        Ok(Some(ActivatedUpdate {
            installed,
            worker_id,
            head_epoch: outcome.verified.head.epoch,
            changed_head: outcome.changed,
        }))
    }
}
