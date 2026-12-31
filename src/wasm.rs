//! wasm32-unknown-unknown bridge for the outbound Noise_IKpsk2-over-WebSocket
//! transport and Protocol 1.0 helpers used by the static SolidJS web client.

use core::fmt;

use ed25519_dalek::SigningKey;
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

use crate::api::{
    API_STREAM_ID, ApiMessage, TOLOO_API_VERSION, decode_message, encode_message, local_hello,
};
use crate::config::RELEASE_PUBLISHER;
use crate::protocol::PROTOCOL_VERSION;
use crate::protocol::asset::decode_thumbhash_rgba;
use crate::protocol::private::public_key_for;
use crate::protocol::registry::verify_baseline_registry;
use crate::transport::TOLOO_TRANSPORT_VERSION;
use crate::transport::stealth::{FRAME_TYPE_DATA, RelayUri};
use crate::transport::ws_client::WsNoiseClient;

fn js_error(error: impl fmt::Display) -> JsValue {
    JsValue::from_str(&error.to_string())
}

/// Generate a cryptographically random 32-byte client seed using Web Crypto
/// through getrandom's `js` backend.
#[wasm_bindgen]
pub fn generate_seed() -> Result<Vec<u8>, JsValue> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(js_error)?;
    Ok(seed.to_vec())
}

/// Encode bytes as lowercase hex.
#[wasm_bindgen]
pub fn encode_hex_bytes(bytes: &[u8]) -> String {
    crate::api::encode_hex(bytes)
}

/// Decode a 32-byte hex seed.
#[wasm_bindgen]
pub fn decode_seed_hex(hex: &str) -> Result<Vec<u8>, JsValue> {
    let bytes = crate::api::decode_hex(hex, "seed").map_err(js_error)?;
    if bytes.len() != 32 {
        return Err(JsValue::from_str("seed must decode to 32 bytes"));
    }
    Ok(bytes)
}

/// Derive Ed25519 + X25519 public keys for a 32-byte seed as JSON:
/// `{"public_key_hex":"...","encryption_key_hex":"..."}`.
#[wasm_bindgen]
pub fn identity_from_seed(seed: &[u8]) -> Result<String, JsValue> {
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| JsValue::from_str("seed must be exactly 32 bytes"))?;
    let signing = SigningKey::from_bytes(&seed);
    let public_key = signing.verifying_key().to_bytes();
    let encryption_key = public_key_for(&seed);
    serde_json::to_string(&serde_json::json!({
        "public_key_hex": crate::api::encode_hex(&public_key),
        "encryption_key_hex": crate::api::encode_hex(&encryption_key),
    }))
    .map_err(js_error)
}

/// Canonical API `Hello` message JSON for this build and bundled baseline
/// registry; pass it to `WasmNoiseWsSession.seal_api_message`.
#[wasm_bindgen]
pub fn baseline_hello_message_json() -> Result<String, JsValue> {
    let registry = verify_baseline_registry(&RELEASE_PUBLISHER).map_err(js_error)?;
    let hello = local_hello(
        registry.payload.epoch,
        &registry.digest,
        format!("toloo-web-{}", env!("CARGO_PKG_VERSION")),
    )
    .map_err(js_error)?;
    serde_json::to_string(&ApiMessage::Hello { hello }).map_err(js_error)
}

/// Decode canonical API message bytes to JSON (strict validation).
#[wasm_bindgen]
pub fn decode_api_message_json(bytes: &[u8]) -> Result<String, JsValue> {
    let message = decode_message(bytes).map_err(js_error)?;
    serde_json::to_string(&message).map_err(js_error)
}

/// Encode API message JSON into canonical validated API bytes.
#[wasm_bindgen]
pub fn encode_api_message_json(json: &str) -> Result<Vec<u8>, JsValue> {
    let message: ApiMessage = serde_json::from_str(json).map_err(js_error)?;
    encode_message(&message).map_err(js_error)
}

/// Decode one Protocol 1.0 ThumbHash preview into 32x32 RGBA bytes.
#[wasm_bindgen]
pub fn decode_thumbhash_preview(thumbhash: &[u8]) -> Result<Vec<u8>, JsValue> {
    decode_thumbhash_rgba(thumbhash).map_err(js_error)
}

/// Protocol/API/transport version metadata for the web client.
#[wasm_bindgen]
pub fn runtime_info_json() -> String {
    serde_json::json!({
        "protocol_version": PROTOCOL_VERSION,
        "api_version": TOLOO_API_VERSION,
        "transport_version": TOLOO_TRANSPORT_VERSION,
        "noise_pattern": crate::transport::NOISE_PATTERN,
        "wasm_target": true,
    })
    .to_string()
}

/// Outbound Noise_IKpsk2-over-WebSocket session.
///
/// JS flow:
/// 1. `new WasmNoiseWsSession(relayUri, wsBaseUrl, seed, deviceId, initialPayload)`
/// 2. Open `ws_url()` with `binaryType = "arraybuffer"`.
/// 3. On open send `first_flight()` as the first binary message.
/// 4. On the first binary message call `accept_handshake_response(bytes)`.
/// 5. Use `seal_api_message(json)` and `open_message(bytes)` for API traffic.
#[wasm_bindgen]
pub struct WasmNoiseWsSession {
    inner: WsNoiseClient,
    first_flight: Vec<u8>,
}

#[wasm_bindgen]
impl WasmNoiseWsSession {
    #[wasm_bindgen(constructor)]
    pub fn new(
        relay_uri: &str,
        ws_base_url: Option<String>,
        seed: &[u8],
        device_id: f64,
        initial_payload: &[u8],
    ) -> Result<WasmNoiseWsSession, JsValue> {
        if seed.len() != 32 {
            return Err(JsValue::from_str("seed must be exactly 32 bytes"));
        }
        if !device_id.is_finite() || device_id <= 0.0 || device_id > u64::MAX as f64 {
            return Err(JsValue::from_str("device_id must be a positive integer"));
        }
        let seed: [u8; 32] = seed.try_into().unwrap();
        // Parse first with a clear error for bad relay URIs.
        let relay = RelayUri::parse(relay_uri).map_err(js_error)?;
        let (inner, first_flight) = WsNoiseClient::connect_parsed(
            &relay,
            ws_base_url.as_deref(),
            &seed,
            device_id as u64,
            initial_payload,
        )
        .map_err(js_error)?;
        Ok(Self {
            inner,
            first_flight,
        })
    }

    pub fn ws_url(&self) -> String {
        self.inner.ws_url().to_owned()
    }

    pub fn first_flight(&self) -> Vec<u8> {
        self.first_flight.clone()
    }

    pub fn relay_public_key_hex(&self) -> String {
        crate::api::encode_hex(self.inner.relay_public_key())
    }

    pub fn cipher_mode(&self) -> String {
        self.inner.cipher().name().to_owned()
    }

    pub fn is_established(&self) -> bool {
        self.inner.is_established()
    }

    pub fn accept_handshake_response(&mut self, response: &[u8]) -> Result<f64, JsValue> {
        let timestamp = self
            .inner
            .accept_handshake_response(response)
            .map_err(js_error)?;
        Ok(timestamp as f64)
    }

    pub fn seal_frame(
        &mut self,
        frame_type: u8,
        stream_id: u16,
        payload: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        self.inner
            .seal_frame(frame_type, stream_id, payload)
            .map_err(js_error)
    }

    /// Validate canonical API message JSON and seal it as a DATA frame on the
    /// reserved control stream.
    pub fn seal_api_message(&mut self, json: &str) -> Result<Vec<u8>, JsValue> {
        let message: ApiMessage = serde_json::from_str(json).map_err(js_error)?;
        let bytes = encode_message(&message).map_err(js_error)?;
        self.inner
            .seal_frame(FRAME_TYPE_DATA, API_STREAM_ID, &bytes)
            .map_err(js_error)
    }

    /// Decrypt a WS binary message (including coalesced server batches) and
    /// return a JS array of `{frame_type, stream_id, payload}` objects, plus
    /// canonical `api_message` JSON for control-stream API frames.
    pub fn open_message(&mut self, message: &[u8]) -> Result<Array, JsValue> {
        let frames = self.inner.open_message(message).map_err(js_error)?;
        let array = Array::new();
        for (header, payload) in frames {
            let object = Object::new();
            Reflect::set(
                &object,
                &JsValue::from_str("frame_type"),
                &JsValue::from_f64(header.frame_type as f64),
            )?;
            Reflect::set(
                &object,
                &JsValue::from_str("stream_id"),
                &JsValue::from_f64(header.stream_id as f64),
            )?;
            let payload_bytes = Uint8Array::from(payload.as_slice());
            Reflect::set(
                &object,
                &JsValue::from_str("payload"),
                payload_bytes.as_ref(),
            )?;
            if header.stream_id == API_STREAM_ID
                && header.frame_type == FRAME_TYPE_DATA
                && let Ok(message) = decode_message(&payload)
                && let Ok(json) = serde_json::to_string(&message)
            {
                Reflect::set(
                    &object,
                    &JsValue::from_str("api_message"),
                    &JsValue::from_str(&json),
                )?;
            }
            let _ = array.push(&object);
        }
        Ok(array)
    }
}
