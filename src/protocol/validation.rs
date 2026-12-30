//! Registry-aware strict envelope validation pipeline.

use core::fmt;

use crate::protocol::directory::DirectoryListing;
use crate::protocol::envelope::{
    Envelope, EnvelopeError, parse_event_envelope_any, parse_identity_envelope,
    parse_report_envelope, parse_statement_envelope,
};
use crate::protocol::moderation::{ModerationAction, ModerationError};
use crate::protocol::payload::{PayloadError, validate_event_payload, validate_statement_payload};
use crate::protocol::registry::{RegistryError, VerifiedRegistry};
use crate::protocol::sequencing::{MergeEnvelope, RoomGenesis, RoomSequencerCert};
use crate::protocol::types::{
    EnvelopeClass, TYPE_DIRECTORY_LISTING, TYPE_IDENTITY, TYPE_MODERATION_ACTION,
    TYPE_ROOM_GENESIS, TYPE_ROOM_MERGE, TYPE_ROOM_SEQUENCER_CERT, TypeId,
};

/// Error from the registry-aware envelope validation pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationError {
    Envelope(EnvelopeError),
    Payload(PayloadError),
    Moderation(ModerationError),
    Registry(RegistryError),
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Envelope(error) => write!(f, "envelope validation failed: {error}"),
            Self::Payload(error) => write!(f, "core payload validation failed: {error}"),
            Self::Moderation(error) => write!(f, "moderation payload validation failed: {error}"),
            Self::Registry(error) => write!(f, "dynamic payload validation failed: {error}"),
        }
    }
}

impl std::error::Error for ValidationError {}

impl From<EnvelopeError> for ValidationError {
    fn from(error: EnvelopeError) -> Self {
        Self::Envelope(error)
    }
}

impl From<PayloadError> for ValidationError {
    fn from(error: PayloadError) -> Self {
        Self::Payload(error)
    }
}

impl From<ModerationError> for ValidationError {
    fn from(error: ModerationError) -> Self {
        Self::Moderation(error)
    }
}

impl From<RegistryError> for ValidationError {
    fn from(error: RegistryError) -> Self {
        Self::Registry(error)
    }
}

/// Parse and strictly validate an envelope slice.
///
/// Core types are validated by their native rules. EVENT types in the dynamic
/// range `0x000B..=0x00FF` require an accepted [`VerifiedRegistry`] whose
/// active schema validates the payload exactly. State classes remain native
/// and never accept dynamic type IDs.
pub fn parse_validated_envelope<'a>(
    bytes: &'a [u8],
    registry: Option<&VerifiedRegistry>,
) -> Result<Envelope<'a>, ValidationError> {
    if bytes.len() < 2 {
        return Err(EnvelopeError::TooShort.into());
    }
    let type_id = u16::from_le_bytes([bytes[0], bytes[1]]);
    let class = EnvelopeClass::from_type_id(type_id).ok_or(EnvelopeError::InvalidType)?;
    match class {
        EnvelopeClass::Event => {
            let envelope = parse_event_envelope_any(bytes)?;
            envelope.validate_static()?;
            if TypeId::from_u16(type_id).is_none() {
                let registry = registry.ok_or(EnvelopeError::InvalidEventType)?;
                registry.validate_payload(type_id, envelope.payload)?;
            } else {
                validate_event_payload(type_id, envelope.header.flags, envelope.payload)?;
            }
            Ok(Envelope::Event(envelope))
        }
        EnvelopeClass::Report => {
            let envelope = parse_report_envelope(bytes)?;
            envelope.validate_static()?;
            Ok(Envelope::Report(envelope))
        }
        EnvelopeClass::User
        | EnvelopeClass::Trust
        | EnvelopeClass::Room
        | EnvelopeClass::Directory => {
            if type_id == TYPE_IDENTITY {
                let record = parse_identity_envelope(bytes)?;
                record
                    .validate_static()
                    .map_err(|_| EnvelopeError::InvalidIdentity)?;
                return Ok(Envelope::Identity(record));
            }
            let envelope = parse_statement_envelope(bytes)?;
            envelope.validate_static()?;
            if type_id == TYPE_MODERATION_ACTION {
                ModerationAction::parse(envelope.payload)?;
            } else if type_id == TYPE_DIRECTORY_LISTING {
                DirectoryListing::parse(envelope.payload)
                    .map_err(|_| EnvelopeError::InvalidStatement)?;
            } else if type_id == TYPE_ROOM_GENESIS {
                RoomGenesis::parse(envelope.payload)
                    .map_err(|_| EnvelopeError::InvalidStatement)?;
            } else if type_id == TYPE_ROOM_SEQUENCER_CERT {
                RoomSequencerCert::parse(envelope.payload)
                    .map_err(|_| EnvelopeError::InvalidStatement)?;
            } else if type_id == TYPE_ROOM_MERGE {
                MergeEnvelope::parse(envelope.payload)
                    .map_err(|_| EnvelopeError::InvalidStatement)?;
            } else {
                validate_statement_payload(type_id, envelope.payload)?;
            }
            Ok(Envelope::Statement(envelope))
        }
    }
}
