//! Decrypted `ReportPayload` layout and validation (Section 4.4).

use core::fmt;

use crate::protocol::envelope::{Envelope, parse_envelope};
use crate::protocol::types::{
    TYPE_IDENTITY, TYPE_REPORT_ABUSE, TYPE_REPORT_BUG, TYPE_REPORT_FAULT, TYPE_REPORT_MANUAL,
    TYPE_REPORT_TELEMETRY,
};

/// Maximum age of a REPORT envelope accepted from an issuer clock (24 hours).
pub const MAX_REPORT_AGE_MS: u64 = 86_400_000;
/// Fault rule `0x0001`: two valid conflicting statements by the same signer.
pub const FAULT_RULE_STATEMENT_EQUIVOCATION: u16 = 0x0001;

/// Report target kind: EVENT eid.
pub const REPORT_TARGET_EID: u8 = 0x01;
/// Report target kind: Ed25519 public key.
pub const REPORT_TARGET_PUBKEY: u8 = 0x02;
/// Report target kind: room public key.
pub const REPORT_TARGET_ROOM_PK: u8 = 0x03;
/// Report target kind: asset BLAKE3 hash.
pub const REPORT_TARGET_ASSET_HASH: u8 = 0x04;
/// Report target kind: custom opaque bytes.
pub const REPORT_TARGET_CUSTOM: u8 = 0x05;

/// Report payload parse/validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportPayloadError {
    Truncated,
    TrailingBytes,
    Invalid(&'static str),
}

impl fmt::Display for ReportPayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated ReportPayload"),
            Self::TrailingBytes => f.write_str("trailing bytes in ReportPayload"),
            Self::Invalid(field) => write!(f, "invalid ReportPayload: {field}"),
        }
    }
}
impl std::error::Error for ReportPayloadError {}

/// One typed report target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportTarget {
    Eid([u8; 32]),
    Pubkey([u8; 32]),
    RoomPk([u8; 32]),
    AssetHash([u8; 32]),
    Custom(Vec<u8>),
}

impl ReportTarget {
    pub fn encode(&self, out: &mut Vec<u8>) {
        let (kind, bytes): (u8, &[u8]) = match self {
            Self::Eid(hash) => (REPORT_TARGET_EID, hash),
            Self::Pubkey(hash) => (REPORT_TARGET_PUBKEY, hash),
            Self::RoomPk(hash) => (REPORT_TARGET_ROOM_PK, hash),
            Self::AssetHash(hash) => (REPORT_TARGET_ASSET_HASH, hash),
            Self::Custom(bytes) => (REPORT_TARGET_CUSTOM, bytes),
        };
        out.push(kind);
        out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(bytes);
    }
}

/// Decrypted plaintext ReportPayload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportPayload {
    pub targets: Vec<ReportTarget>,
    pub description: String,
    pub evidence: Vec<Vec<u8>>,
    pub type_tail: Vec<u8>,
}

impl ReportPayload {
    pub fn parse(type_id: u16, bytes: &[u8]) -> Result<Self, ReportPayloadError> {
        let mut pos = 0usize;
        let take = |pos: &mut usize, len: usize| -> Result<&[u8], ReportPayloadError> {
            let end = pos
                .checked_add(len)
                .filter(|end| *end <= bytes.len())
                .ok_or(ReportPayloadError::Truncated)?;
            let slice = &bytes[*pos..end];
            *pos = end;
            Ok(slice)
        };
        let target_count = u16::from_le_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
        let mut targets = Vec::with_capacity(target_count.min(64));
        for _ in 0..target_count {
            let kind = take(&mut pos, 1)?[0];
            let len = u16::from_le_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
            let value = take(&mut pos, len)?;
            targets.push(match kind {
                REPORT_TARGET_EID => {
                    if len != 32 {
                        return Err(ReportPayloadError::Invalid("eid target length"));
                    }
                    ReportTarget::Eid(value.try_into().unwrap())
                }
                REPORT_TARGET_PUBKEY => {
                    if len != 32 {
                        return Err(ReportPayloadError::Invalid("pubkey target length"));
                    }
                    ReportTarget::Pubkey(value.try_into().unwrap())
                }
                REPORT_TARGET_ROOM_PK => {
                    if len != 32 {
                        return Err(ReportPayloadError::Invalid("room target length"));
                    }
                    ReportTarget::RoomPk(value.try_into().unwrap())
                }
                REPORT_TARGET_ASSET_HASH => {
                    if len != 32 {
                        return Err(ReportPayloadError::Invalid("asset hash target length"));
                    }
                    ReportTarget::AssetHash(value.try_into().unwrap())
                }
                REPORT_TARGET_CUSTOM => {
                    if len == 0 || len > 1024 {
                        return Err(ReportPayloadError::Invalid("custom target length"));
                    }
                    ReportTarget::Custom(value.to_vec())
                }
                _ => return Err(ReportPayloadError::Invalid("target kind")),
            });
        }
        let desc_len = u16::from_le_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
        let description = core::str::from_utf8(take(&mut pos, desc_len)?)
            .map_err(|_| ReportPayloadError::Invalid("description UTF-8"))?
            .to_owned();
        let evidence_count = u16::from_le_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
        let mut evidence = Vec::with_capacity(evidence_count.min(16));
        for _ in 0..evidence_count {
            let len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
            evidence.push(take(&mut pos, len)?.to_vec());
        }
        let type_tail = bytes[pos..].to_vec();
        validate_report_tail(type_id, &type_tail)?;
        Ok(Self {
            targets,
            description,
            evidence,
            type_tail,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.targets.len() as u16).to_le_bytes());
        for target in &self.targets {
            target.encode(&mut out);
        }
        out.extend_from_slice(&(self.description.len() as u16).to_le_bytes());
        out.extend_from_slice(self.description.as_bytes());
        out.extend_from_slice(&(self.evidence.len() as u16).to_le_bytes());
        for blob in &self.evidence {
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            out.extend_from_slice(blob);
        }
        out.extend_from_slice(&self.type_tail);
        out
    }

    pub fn validate(&self, type_id: u16) -> Result<(), ReportPayloadError> {
        if self.targets.len() > u16::MAX as usize
            || self.description.len() > u16::MAX as usize
            || self.evidence.len() > u16::MAX as usize
        {
            return Err(ReportPayloadError::Invalid("report bounds"));
        }
        validate_report_tail(type_id, &self.type_tail)
    }

    /// Verify the objective `0x0504 Fault` rule `0x0001`
    /// (StatementEquivocation). Non-Fault reports contain no proof to verify.
    pub fn verify_fault_proof(&self, type_id: u16) -> Result<(), ReportPayloadError> {
        if type_id != TYPE_REPORT_FAULT {
            return Ok(());
        }
        validate_report_tail(type_id, &self.type_tail)?;
        let rule_id = u16::from_le_bytes(
            self.type_tail[..2]
                .try_into()
                .map_err(|_| ReportPayloadError::Truncated)?,
        );
        if rule_id != FAULT_RULE_STATEMENT_EQUIVOCATION {
            return Err(ReportPayloadError::Invalid("fault rule id"));
        }
        if self.evidence.len() != 2 {
            return Err(ReportPayloadError::Invalid("fault evidence count"));
        }
        let first = decode_signed_statement(&self.evidence[0])?;
        let second = decode_signed_statement(&self.evidence[1])?;
        if first.0 != second.0 || first.1 != second.1 || first.2 != second.2 {
            return Err(ReportPayloadError::Invalid(
                "fault statements not equivocal",
            ));
        }
        if first.3 == second.3 {
            return Err(ReportPayloadError::Invalid("fault statements identical"));
        }
        Ok(())
    }
}

/// Validate the type-specific tail of a ReportPayload.
pub fn validate_report_tail(type_id: u16, tail: &[u8]) -> Result<(), ReportPayloadError> {
    let mut pos = 0usize;
    let mut take = |len: usize| -> Result<&[u8], ReportPayloadError> {
        let end = pos
            .checked_add(len)
            .filter(|end| *end <= tail.len())
            .ok_or(ReportPayloadError::Truncated)?;
        let slice = &tail[pos..end];
        pos = end;
        Ok(slice)
    };
    match type_id {
        TYPE_REPORT_BUG => {
            let app_len = take(1)?[0] as usize;
            core::str::from_utf8(take(app_len)?)
                .map_err(|_| ReportPayloadError::Invalid("utf8"))?;
            let os_len = take(1)?[0] as usize;
            core::str::from_utf8(take(os_len)?).map_err(|_| ReportPayloadError::Invalid("utf8"))?;
            let steps_len = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
            core::str::from_utf8(take(steps_len)?)
                .map_err(|_| ReportPayloadError::Invalid("utf8"))?;
        }
        TYPE_REPORT_TELEMETRY => {
            let schema_len = take(1)?[0] as usize;
            core::str::from_utf8(take(schema_len)?)
                .map_err(|_| ReportPayloadError::Invalid("utf8"))?;
            let count = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
            for _ in 0..count {
                let key_len = take(1)?[0] as usize;
                core::str::from_utf8(take(key_len)?)
                    .map_err(|_| ReportPayloadError::Invalid("utf8"))?;
                let val_len = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
                core::str::from_utf8(take(val_len)?)
                    .map_err(|_| ReportPayloadError::Invalid("utf8"))?;
            }
        }
        TYPE_REPORT_ABUSE => {
            let _category = take(1)?[0];
            let note_len = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
            core::str::from_utf8(take(note_len)?)
                .map_err(|_| ReportPayloadError::Invalid("utf8"))?;
        }
        TYPE_REPORT_FAULT => {
            let rule_id = u16::from_le_bytes(take(2)?.try_into().unwrap());
            if rule_id != FAULT_RULE_STATEMENT_EQUIVOCATION {
                return Err(ReportPayloadError::Invalid("fault rule id"));
            }
            let _proof_kind = take(1)?[0];
        }
        TYPE_REPORT_MANUAL => {
            let subject_len = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
            core::str::from_utf8(take(subject_len)?)
                .map_err(|_| ReportPayloadError::Invalid("utf8"))?;
            let body_len = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
            core::str::from_utf8(take(body_len)?)
                .map_err(|_| ReportPayloadError::Invalid("utf8"))?;
        }
        _ => return Err(ReportPayloadError::Invalid("report type")),
    }
    if pos != tail.len() {
        return Err(ReportPayloadError::TrailingBytes);
    }
    Ok(())
}

fn decode_signed_statement(
    bytes: &[u8],
) -> Result<(u16, [u8; 32], u64, [u8; 32]), ReportPayloadError> {
    let envelope =
        parse_envelope(bytes).map_err(|_| ReportPayloadError::Invalid("fault envelope"))?;
    match envelope {
        Envelope::Statement(statement) => {
            statement
                .verify()
                .map_err(|_| ReportPayloadError::Invalid("fault statement signature"))?;
            Ok((
                statement.type_id,
                statement.header.signer_pk,
                statement.header.revision,
                statement.content_id(),
            ))
        }
        Envelope::Identity(identity) => {
            identity
                .validate_static()
                .map_err(|_| ReportPayloadError::Invalid("fault identity"))?;
            identity
                .verify_user_signature()
                .map_err(|_| ReportPayloadError::Invalid("fault identity signature"))?;
            Ok((
                TYPE_IDENTITY,
                identity.subject_pk,
                identity.sequence,
                identity.content_id(),
            ))
        }
        _ => Err(ReportPayloadError::Invalid("fault evidence not statement")),
    }
}
