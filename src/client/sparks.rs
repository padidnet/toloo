//! Client-side Sparks session/wallet state and local redb cache.
//!
//! Strictly API/client-only: no protocol envelope or relay server code knows
//! about Sparks. The central API authenticates every request via the user's
//! Ed25519 subject key; WSS pushes snapshots/deltas, avoiding polling reads.

use core::fmt;
use std::collections::BTreeSet;

use crate::api::sparks::{
    SPARKS_SESSION_TTL_MS, SparksError, SparksSessionToken, SparksWallet, SparksWalletDelta,
    SparksWalletSnapshot, apply_wallet_delta,
};
use crate::client::store::LocalStore;

const WALLET_CACHE_BYTES: usize = 40;

/// Client Sparks persistence error (boxed because `redb::Error` is large).
#[derive(Debug)]
pub enum ClientSparksError {
    Sparks(SparksError),
    Store(Box<redb::Error>),
}

impl fmt::Display for ClientSparksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sparks(error) => error.fmt(f),
            Self::Store(error) => write!(f, "Sparks wallet cache error: {}", error.as_ref()),
        }
    }
}

impl std::error::Error for ClientSparksError {}

impl From<SparksError> for ClientSparksError {
    fn from(error: SparksError) -> Self {
        Self::Sparks(error)
    }
}

impl From<redb::Error> for ClientSparksError {
    fn from(error: redb::Error) -> Self {
        Self::Store(Box::new(error))
    }
}

/// Client Sparks state cached in memory and `toloo.redb`.
#[derive(Debug, Default)]
pub struct ClientSparks {
    pub subject_pubkey: [u8; 32],
    pub wallet: SparksWallet,
    pub session: Option<SparksSessionToken>,
    pub active_wss_sessions: u8,
    pending_write_subjects: BTreeSet<[u8; 32]>,
}

impl ClientSparks {
    pub fn new(subject_pubkey: [u8; 32]) -> Self {
        Self {
            subject_pubkey,
            wallet: SparksWallet::default(),
            session: None,
            active_wss_sessions: 0,
            pending_write_subjects: BTreeSet::new(),
        }
    }

    /// Apply the initial WalletSnapshot pushed on WSS connect.
    pub fn apply_snapshot(&mut self, snapshot: &SparksWalletSnapshot) -> Result<(), SparksError> {
        if snapshot.subject_pubkey != self.subject_pubkey {
            return Err(SparksError::NotAuthorized);
        }
        self.wallet = snapshot.wallet;
        Ok(())
    }

    /// Apply an incremental WalletDelta pushed by the authenticated WSS.
    pub fn apply_delta(&mut self, delta: &SparksWalletDelta) -> Result<(), SparksError> {
        if delta.subject_pubkey != self.subject_pubkey {
            return Err(SparksError::NotAuthorized);
        }
        apply_wallet_delta(&mut self.wallet, delta)
    }

    /// Register a 1-hour WSS session token; enforces expiry/subject/session cap.
    pub fn register_session(
        &mut self,
        token: SparksSessionToken,
        now_ms: u64,
        max_sessions: u8,
    ) -> Result<(), SparksError> {
        if token.subject_pubkey != self.subject_pubkey {
            return Err(SparksError::NotAuthorized);
        }
        if token.expires_at_ms <= now_ms
            || token.expires_at_ms.saturating_sub(now_ms) > SPARKS_SESSION_TTL_MS
        {
            return Err(SparksError::SessionExpired);
        }
        if self.active_wss_sessions >= max_sessions.max(2) {
            return Err(SparksError::SessionLimitReached);
        }
        self.session = Some(token);
        self.active_wss_sessions = self.active_wss_sessions.saturating_add(1);
        Ok(())
    }

    pub fn session_valid(&self, now_ms: u64) -> bool {
        self.session
            .as_ref()
            .is_some_and(|session| session.expires_at_ms > now_ms)
    }

    /// Begin a serialized per-subject write (no concurrent double-spend race).
    pub fn begin_write(&mut self, subject: [u8; 32]) -> Result<(), SparksError> {
        if !self.pending_write_subjects.insert(subject) {
            return Err(SparksError::WriteInFlight);
        }
        Ok(())
    }

    /// Finish the in-flight write for a subject.
    pub fn finish_write(&mut self, subject: [u8; 32]) {
        self.pending_write_subjects.remove(&subject);
    }

    pub fn is_write_in_flight(&self, subject: &[u8; 32]) -> bool {
        self.pending_write_subjects.contains(subject)
    }

    /// Cache the wallet snapshot in `toloo.redb`.
    pub fn cache(&self, store: &LocalStore) -> Result<(), ClientSparksError> {
        store.put_sparks_wallet(&encode_wallet(&self.wallet))?;
        Ok(())
    }

    /// Load cached wallet state from `toloo.redb`.
    pub fn load_cached(&mut self, store: &LocalStore) -> Result<bool, ClientSparksError> {
        let Some(bytes) = store.get_sparks_wallet()? else {
            return Ok(false);
        };
        if let Some(wallet) = decode_wallet(&bytes) {
            self.wallet = wallet;
            return Ok(true);
        }
        Ok(false)
    }
}

fn encode_wallet(wallet: &SparksWallet) -> [u8; WALLET_CACHE_BYTES] {
    let mut out = [0u8; WALLET_CACHE_BYTES];
    out[0..8].copy_from_slice(&wallet.purchased_sparks.to_le_bytes());
    out[8..16].copy_from_slice(&wallet.earned_available_sparks.to_le_bytes());
    out[16..24].copy_from_slice(&wallet.earned_pending_sparks.to_le_bytes());
    out[24..32].copy_from_slice(&wallet.earned_pending_unlock_at_ms.to_le_bytes());
    out[32..40].copy_from_slice(&wallet.sequence.to_le_bytes());
    out
}

fn decode_wallet(bytes: &[u8]) -> Option<SparksWallet> {
    if bytes.len() != WALLET_CACHE_BYTES {
        return None;
    }
    let read = |range: std::ops::Range<usize>| -> u64 {
        u64::from_le_bytes(bytes[range].try_into().unwrap())
    };
    Some(SparksWallet {
        purchased_sparks: read(0..8),
        earned_available_sparks: read(8..16),
        earned_pending_sparks: read(16..24),
        earned_pending_unlock_at_ms: read(24..32),
        sequence: read(32..40),
    })
}
