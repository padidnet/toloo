//! Off-protocol Sparks economy and authenticated WSS client/server message
//! types. This module lives in the API layer only; `protocol` and the relay
//! server have zero awareness of Sparks.
//!
//! All reads/writes are authenticated by the user's Ed25519 subject_pubkey.
//! There is intentionally no public balance lookup endpoint.

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Sparks top-up price via App Store / Google Play IAP (micro-USD per Spark).
pub const IAP_USD_MICROS_PER_SPARK: u64 = 19_900;
/// Sparks top-up price via direct web/desktop USDC or Lightning (micro-USD/Spark).
pub const WEB_USD_MICROS_PER_SPARK: u64 = 15_000;
/// Creator/relay withdrawal payout (micro-USD per Spark).
pub const WITHDRAW_USD_MICROS_PER_SPARK: u64 = 13_000;
/// Internal spending value when reinvested into Toloo sponsorships/renewals.
pub const INTERNAL_SPEND_USD_MICROS_PER_SPARK: u64 = 15_000;
/// Minimum crypto withdrawal in Sparks ($13.00 = 1,000 Sparks).
pub const MIN_WITHDRAW_SPARKS: u64 = 1_000;
/// Uniform payout hold window in milliseconds (21 days).
pub const EARNED_HOLD_MS: u64 = 21 * 24 * 60 * 60 * 1000;
/// One-hour WSS session validity.
pub const SPARKS_SESSION_TTL_MS: u64 = 60 * 60 * 1000;
/// Maximum concurrent WSS sessions per subject_pubkey.
pub const SPARKS_MAX_CONCURRENT_SESSIONS: u8 = 4;
/// Minimum concurrent session ceiling for brand-new keys.
pub const SPARKS_MIN_CONCURRENT_SESSIONS: u8 = 2;
/// Domain for session challenge-response signatures.
pub const SPARKS_SESSION_DOMAIN: &[u8] = b"toloo-sparks-session-v1:";
/// Domain for per-write signatures.
pub const SPARKS_WRITE_DOMAIN: &[u8] = b"toloo-sparks-write-v1:";

/// Sparks API/client error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SparksError {
    InvalidField(&'static str),
    InsufficientBalance,
    WithdrawBelowMinimum,
    PendingLocked,
    InvalidSignature,
    InvalidPow { required_bits: u8 },
    SessionLimitReached,
    SessionExpired,
    WriteInFlight,
    SequenceMismatch { expected: u64, got: u64 },
    NotAuthorized,
}

impl fmt::Display for SparksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField(field) => write!(f, "invalid Sparks field: {field}"),
            Self::InsufficientBalance => f.write_str("insufficient spendable Sparks balance"),
            Self::WithdrawBelowMinimum => f.write_str("withdrawal requires at least 1,000 Sparks"),
            Self::PendingLocked => f.write_str("earned Sparks are still pending 21-day hold"),
            Self::InvalidSignature => f.write_str("invalid Sparks Ed25519 signature"),
            Self::InvalidPow { required_bits } => {
                write!(f, "Sparks proof-of-work did not meet {required_bits} bits")
            }
            Self::SessionLimitReached => f.write_str("too many concurrent Sparks sessions"),
            Self::SessionExpired => f.write_str("Sparks session token expired"),
            Self::WriteInFlight => {
                f.write_str("a Sparks write is already in flight for this subject")
            }
            Self::SequenceMismatch { expected, got } => {
                write!(
                    f,
                    "Sparks sequence mismatch: expected {expected}, got {got}"
                )
            }
            Self::NotAuthorized => f.write_str("Sparks request is not self-authenticated"),
        }
    }
}

impl std::error::Error for SparksError {}

/// Top-up rail pricing helper: returns micro-USD cost for `sparks`.
pub const fn iap_price_micros(sparks: u64) -> u64 {
    sparks.saturating_mul(IAP_USD_MICROS_PER_SPARK)
}

pub const fn web_price_micros(sparks: u64) -> u64 {
    sparks.saturating_mul(WEB_USD_MICROS_PER_SPARK)
}

pub const fn withdraw_payout_micros(sparks: u64) -> u64 {
    sparks.saturating_mul(WITHDRAW_USD_MICROS_PER_SPARK)
}

pub const fn reinvest_value_micros(sparks: u64) -> u64 {
    sparks.saturating_mul(INTERNAL_SPEND_USD_MICROS_PER_SPARK)
}

/// Dynamic BLAKE3 PoW difficulty in leading zero bits based on reputation.
pub const fn session_pow_bits(reputation_score: u8, verified_identity: bool) -> u8 {
    if !verified_identity {
        return 20;
    }
    match reputation_score {
        0..=9 => 16,
        10..=49 => 14,
        50..=99 => 12,
        _ => 9,
    }
}

/// Concurrent WSS session ceiling based on reputation/verification.
pub const fn max_concurrent_sessions(reputation_score: u8, verified_identity: bool) -> u8 {
    if !verified_identity {
        return SPARKS_MIN_CONCURRENT_SESSIONS;
    }
    if reputation_score >= 50 {
        SPARKS_MAX_CONCURRENT_SESSIONS
    } else {
        3
    }
}

/// Server challenge for the 1-hour Sparks session handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SparksSessionChallenge {
    pub subject_pubkey: [u8; 32],
    pub server_nonce: [u8; 32],
    pub required_pow_bits: u8,
    pub issued_at_ms: u64,
    pub max_sessions: u8,
}

/// Client response including Ed25519 challenge signature and BLAKE3 PoW nonce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SparksSessionRequest {
    pub subject_pubkey: [u8; 32],
    pub server_nonce: [u8; 32],
    #[serde(with = "signature_bytes")]
    pub signature: [u8; 64],
    pub pow_nonce: u64,
}

/// One-hour WSS session token returned after a valid challenge response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SparksSessionToken {
    pub subject_pubkey: [u8; 32],
    pub token: [u8; 32],
    pub expires_at_ms: u64,
    pub sequence: u64,
}

/// Digest signed in the self-authenticated session challenge response.
pub fn session_challenge_digest(
    subject_pubkey: &[u8; 32],
    server_nonce: &[u8; 32],
    pow_nonce: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SPARKS_SESSION_DOMAIN);
    hasher.update(subject_pubkey);
    hasher.update(server_nonce);
    hasher.update(&pow_nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// BLAKE3 PoW digest for a session request.
pub fn session_pow_digest(
    subject_pubkey: &[u8; 32],
    server_nonce: &[u8; 32],
    pow_nonce: u64,
) -> [u8; 32] {
    session_challenge_digest(subject_pubkey, server_nonce, pow_nonce)
}

/// Leading zero bit count for PoW verification.
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0;
    for byte in digest {
        if *byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Sign and build a session request; caller supplies mined `pow_nonce`.
pub fn sign_session_request(
    key: &SigningKey,
    challenge: &SparksSessionChallenge,
    pow_nonce: u64,
) -> Result<SparksSessionRequest, SparksError> {
    let subject_pubkey = key.verifying_key().to_bytes();
    if subject_pubkey != challenge.subject_pubkey {
        return Err(SparksError::NotAuthorized);
    }
    let digest = session_challenge_digest(&subject_pubkey, &challenge.server_nonce, pow_nonce);
    let signature = key.sign(&digest).to_bytes();
    Ok(SparksSessionRequest {
        subject_pubkey,
        server_nonce: challenge.server_nonce,
        signature,
        pow_nonce,
    })
}

/// Verify a session request against the original challenge (signature + PoW).
pub fn verify_session_request(
    challenge: &SparksSessionChallenge,
    request: &SparksSessionRequest,
) -> Result<(), SparksError> {
    if request.subject_pubkey != challenge.subject_pubkey
        || request.server_nonce != challenge.server_nonce
    {
        return Err(SparksError::NotAuthorized);
    }
    let pow = session_pow_digest(
        &request.subject_pubkey,
        &request.server_nonce,
        request.pow_nonce,
    );
    if leading_zero_bits(&pow) < challenge.required_pow_bits as u32 {
        return Err(SparksError::InvalidPow {
            required_bits: challenge.required_pow_bits,
        });
    }
    let key = VerifyingKey::from_bytes(&request.subject_pubkey)
        .map_err(|_| SparksError::InvalidSignature)?;
    let digest = session_challenge_digest(
        &request.subject_pubkey,
        &request.server_nonce,
        request.pow_nonce,
    );
    key.verify_strict(&digest, &Signature::from_bytes(&request.signature))
        .map_err(|_| SparksError::InvalidSignature)
}

/// High-risk write actions requiring fresh per-write signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum SparksWriteAction {
    Purchase = 0x01,
    Gift = 0x02,
    Withdraw = 0x03,
}

impl SparksWriteAction {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Purchase => "purchase",
            Self::Gift => "gift",
            Self::Withdraw => "withdraw",
        }
    }
}

/// Per-write fields bound into the domain-separated signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SparksWriteRequest {
    pub subject_pubkey: [u8; 32],
    pub action: SparksWriteAction,
    pub amount: u64,
    pub target: Option<[u8; 32]>,
    pub idempotency_key: [u8; 32],
    pub seq: u64,
    pub step_up_pow_nonce: Option<u64>,
    #[serde(with = "signature_bytes")]
    pub signature: [u8; 64],
}

mod signature_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error as _;
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| D::Error::custom("expected 64-byte signature"))
    }
}

/// Domain-separated digest for per-write signing.
pub fn sparks_write_digest(
    action: SparksWriteAction,
    amount: u64,
    target: Option<&[u8; 32]>,
    idempotency_key: &[u8; 32],
    seq: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SPARKS_WRITE_DOMAIN);
    hasher.update(&[action.as_u8()]);
    hasher.update(&amount.to_le_bytes());
    hasher.update(target.map_or(&[0u8; 32], |value| value));
    hasher.update(idempotency_key);
    hasher.update(&seq.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Sign a write request with a fresh Ed25519 write signature.
pub fn sign_write_request(
    key: &SigningKey,
    action: SparksWriteAction,
    amount: u64,
    target: Option<[u8; 32]>,
    idempotency_key: [u8; 32],
    seq: u64,
    step_up_pow_nonce: Option<u64>,
) -> Result<SparksWriteRequest, SparksError> {
    validate_write_fields(action, amount, target.as_ref())?;
    let digest = sparks_write_digest(action, amount, target.as_ref(), &idempotency_key, seq);
    Ok(SparksWriteRequest {
        subject_pubkey: key.verifying_key().to_bytes(),
        action,
        amount,
        target,
        idempotency_key,
        seq,
        step_up_pow_nonce,
        signature: key.sign(&digest).to_bytes(),
    })
}

/// Verify a write request's fresh subject signature and policy bounds.
pub fn verify_write_request(request: &SparksWriteRequest) -> Result<(), SparksError> {
    validate_write_fields(request.action, request.amount, request.target.as_ref())?;
    let key = VerifyingKey::from_bytes(&request.subject_pubkey)
        .map_err(|_| SparksError::InvalidSignature)?;
    let digest = sparks_write_digest(
        request.action,
        request.amount,
        request.target.as_ref(),
        &request.idempotency_key,
        request.seq,
    );
    key.verify_strict(&digest, &Signature::from_bytes(&request.signature))
        .map_err(|_| SparksError::InvalidSignature)
}

fn validate_write_fields(
    action: SparksWriteAction,
    amount: u64,
    target: Option<&[u8; 32]>,
) -> Result<(), SparksError> {
    if amount == 0 {
        return Err(SparksError::InvalidField("amount"));
    }
    match action {
        SparksWriteAction::Purchase => {
            if target.is_some() {
                return Err(SparksError::InvalidField("purchase target"));
            }
        }
        SparksWriteAction::Gift => {
            if target.is_none() {
                return Err(SparksError::InvalidField("gift target"));
            }
        }
        SparksWriteAction::Withdraw => {
            if amount < MIN_WITHDRAW_SPARKS {
                return Err(SparksError::WithdrawBelowMinimum);
            }
            if target.is_none() {
                return Err(SparksError::InvalidField("withdraw payout target"));
            }
        }
    }
    Ok(())
}

/// Unified Sparks wallet with the two sub-balances.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SparksWallet {
    /// Top-up balance, spendable first, never withdrawable.
    pub purchased_sparks: u64,
    /// Earned balance available for crypto withdrawal after hold.
    pub earned_available_sparks: u64,
    /// Earned balance pending the 21-day hold.
    pub earned_pending_sparks: u64,
    /// Unix ms when the earliest pending earned amount unlocks.
    pub earned_pending_unlock_at_ms: u64,
    pub sequence: u64,
}

impl SparksWallet {
    pub fn total_spendable(&self) -> u64 {
        self.purchased_sparks
            .saturating_add(self.earned_available_sparks)
    }

    /// Spend purchased Sparks first, then available earned Sparks.
    pub fn debit_spend(&mut self, amount: u64) -> Result<(), SparksError> {
        if amount == 0 {
            return Err(SparksError::InvalidField("amount"));
        }
        let after_purchased = self.purchased_sparks.saturating_sub(amount);
        let purchased_used = amount.min(self.purchased_sparks);
        let remainder = amount - purchased_used;
        if remainder > self.earned_available_sparks {
            return Err(SparksError::InsufficientBalance);
        }
        self.purchased_sparks = after_purchased;
        self.earned_available_sparks -= remainder;
        Ok(())
    }

    /// Withdraw only earned available Sparks (purchased is never withdrawable).
    pub fn debit_withdraw(&mut self, amount: u64) -> Result<(), SparksError> {
        if amount < MIN_WITHDRAW_SPARKS {
            return Err(SparksError::WithdrawBelowMinimum);
        }
        if amount > self.earned_available_sparks {
            return Err(SparksError::InsufficientBalance);
        }
        self.earned_available_sparks -= amount;
        Ok(())
    }

    /// Move matured pending earned Sparks to available at `now_ms`.
    pub fn settle_pending(&mut self, now_ms: u64) -> u64 {
        if self.earned_pending_sparks > 0
            && self.earned_pending_unlock_at_ms != 0
            && now_ms >= self.earned_pending_unlock_at_ms
        {
            let moved = self.earned_pending_sparks;
            self.earned_available_sparks = self.earned_available_sparks.saturating_add(moved);
            self.earned_pending_sparks = 0;
            self.earned_pending_unlock_at_ms = 0;
            moved
        } else {
            0
        }
    }
}

/// Incremental wallet change pushed by authenticated WSS (never polled).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SparksWalletDelta {
    pub subject_pubkey: [u8; 32],
    pub sequence: u64,
    pub purchased_delta: i64,
    pub earned_available_delta: i64,
    pub earned_pending_delta: i64,
    pub earned_pending_unlock_at_ms: Option<u64>,
}

/// Initial wallet snapshot pushed on WSS connect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SparksWalletSnapshot {
    pub subject_pubkey: [u8; 32],
    pub wallet: SparksWallet,
    pub server_time_ms: u64,
}

/// Authenticated WSS server → client push messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SparksWssServerMessage {
    WalletSnapshot { snapshot: SparksWalletSnapshot },
    WalletDelta { delta: SparksWalletDelta },
}

/// Authenticated WSS client → server messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SparksWssClientMessage {
    Write { request: SparksWriteRequest },
    Ack { sequence: u64 },
}

/// Apply a wallet delta with strict sequence monotonicity.
pub fn apply_wallet_delta(
    wallet: &mut SparksWallet,
    delta: &SparksWalletDelta,
) -> Result<(), SparksError> {
    let expected = wallet.sequence.saturating_add(1);
    if delta.sequence != expected {
        return Err(SparksError::SequenceMismatch {
            expected,
            got: delta.sequence,
        });
    }
    let apply = |value: u64, change: i64| -> Result<u64, SparksError> {
        if change >= 0 {
            value
                .checked_add(change as u64)
                .ok_or(SparksError::InvalidField("delta overflow"))
        } else {
            value
                .checked_sub(change.unsigned_abs())
                .ok_or(SparksError::InvalidField("delta underflow"))
        }
    };
    wallet.purchased_sparks = apply(wallet.purchased_sparks, delta.purchased_delta)?;
    wallet.earned_available_sparks =
        apply(wallet.earned_available_sparks, delta.earned_available_delta)?;
    wallet.earned_pending_sparks = apply(wallet.earned_pending_sparks, delta.earned_pending_delta)?;
    if let Some(unlock) = delta.earned_pending_unlock_at_ms {
        wallet.earned_pending_unlock_at_ms = unlock;
    }
    wallet.sequence = delta.sequence;
    Ok(())
}
