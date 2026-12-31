//! Wire helpers for bootstrap Identity registration and text Messages.

use ed25519_dalek::SigningKey;

use crate::client::bootstrap_state::BootstrapState;
use crate::protocol::envelope::{Envelope, EventHeader, build_depth1_envelope, parse_envelope};
use crate::protocol::identity::{IdentityKind, IdentityRecord};
use crate::protocol::primitives::{ATTACH_KIND_NONE, parse_message_payload};
use crate::protocol::types::TYPE_MESSAGE;

/// One decoded wire message returned by the relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireMessage {
    pub eid: [u8; 32],
    pub sender_pk: [u8; 32],
    pub text: String,
    pub timestamp_ms: u64,
}

/// Collapse whitespace like the mock composer and reject empty messages.
pub fn normalize_text(raw: &str) -> Option<String> {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Build and sign the unified Standard Identity envelope for this bootstrap state.
pub fn build_identity_envelope(
    state: &BootstrapState,
) -> Result<(Vec<u8>, [u8; 32], String), String> {
    let identity = state.identity();
    let signing = SigningKey::from_bytes(&state.seed);
    let mut record = IdentityRecord::new_draft(
        identity.public_key,
        0,
        state.issued_at_ms,
        IdentityKind::Standard,
        state.handle.clone(),
        format!("Toloo {}", state.handle),
        [0u8; 32],
    );
    record.enc_pk = identity.encryption_key;
    record
        .sign_user(&signing)
        .map_err(|error| format!("cannot sign identity: {error}"))?;
    let bytes = record
        .encode()
        .map_err(|error| format!("cannot encode identity: {error}"))?;
    let eid = parse_envelope(&bytes)
        .map_err(|error| format!("cannot parse built identity: {error}"))?
        .id();
    Ok((bytes, eid, state.handle.clone()))
}

/// Build and sign a text-only public Message event for `room_id`.
pub fn build_message_envelope(
    state: &BootstrapState,
    room_id: [u8; 32],
    text: &str,
    now_ms: u64,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let normalized = normalize_text(text).ok_or_else(|| "message text is empty".to_owned())?;
    let text_bytes = normalized.as_bytes();
    if text_bytes.len() > u16::MAX as usize {
        return Err("message text exceeds 65535 bytes".to_owned());
    }
    let mut payload = Vec::with_capacity(4 + text_bytes.len());
    payload.extend_from_slice(&(text_bytes.len() as u16).to_le_bytes());
    payload.extend_from_slice(text_bytes);
    payload.push(0); // EOF: zero entities
    payload.push(ATTACH_KIND_NONE);
    let signing = SigningKey::from_bytes(&state.seed);
    let mut header = EventHeader {
        event_type: TYPE_MESSAGE,
        channel_id: 0,
        timestamp_ms: now_ms.max(1),
        room_or_tag: room_id,
        ..Default::default()
    };
    let bytes = build_depth1_envelope(&mut header, &payload, &signing, 0)
        .map_err(|error| format!("cannot build message envelope: {error}"))?;
    let eid = parse_envelope(&bytes)
        .map_err(|error| format!("cannot parse built message: {error}"))?
        .id();
    Ok((bytes, eid))
}

/// Parse one wire envelope if it is a public text Message.
pub fn parse_wire_message(bytes: &[u8]) -> Result<Option<WireMessage>, String> {
    let envelope = parse_envelope(bytes).map_err(|error| format!("invalid envelope: {error}"))?;
    let Envelope::Event(event) = envelope else {
        return Ok(None);
    };
    if event.header.event_type != TYPE_MESSAGE {
        return Ok(None);
    }
    let message = parse_message_payload(event.header.flags, event.payload)
        .map_err(|error| format!("invalid message payload: {error}"))?;
    let text = message.body.text.to_owned();
    if text.is_empty() {
        return Ok(None);
    }
    Ok(Some(WireMessage {
        eid: event.eid(),
        sender_pk: event.header.sender_pk,
        text,
        timestamp_ms: event.header.timestamp_ms,
    }))
}

/// Compute the envelope ID exactly as the relay storage index does.
pub fn envelope_id(bytes: &[u8]) -> Result<[u8; 32], String> {
    Ok(parse_envelope(bytes)
        .map_err(|error| format!("invalid envelope: {error}"))?
        .id())
}
