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
use crate::protocol::bundle::Bundle;
use crate::protocol::private::public_key_for;
use crate::protocol::registry::verify_baseline_registry;
use crate::transport::TOLOO_TRANSPORT_VERSION;
use crate::transport::optical::{
    OpticalPreset, OpticalReassembler, playback_schedule, render_svg, slice_bundle,
};
use crate::transport::stealth::{FRAME_TYPE_DATA, RelayUri};
use crate::transport::ws_client::WsNoiseClient;
use crate::update::head::{ReleaseHead, verify_release_head};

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
        "version": env!("CARGO_PKG_VERSION"),
    })
    .to_string()
}

/// Verify a canonical signed release head against the developer identity
/// compiled into this build and return its version/asset summary as JSON.
#[wasm_bindgen]
pub fn verify_release_head_json(head_json: &str, proof_json: &str) -> Result<String, JsValue> {
    let head = ReleaseHead::parse(head_json.as_bytes()).map_err(js_error)?;
    let verified = verify_release_head(
        head_json.as_bytes(),
        proof_json.as_bytes(),
        &crate::config::RELEASE_SIGNER,
    )
    .map_err(js_error)?;
    let assets = verified
        .head
        .assets
        .iter()
        .map(|asset| {
            serde_json::json!({
                "name": asset.name,
                "platform": asset.platform,
                "size": asset.size,
                "blake3": asset.blake3,
                "url": asset.url,
            })
        })
        .collect::<Vec<_>>();
    serde_json::to_string(&serde_json::json!({
        "version": verified.head.version,
        "epoch": verified.head.epoch,
        "created_at_ms": verified.head.created_at_ms,
        "assets": assets,
    }))
    .map_err(js_error)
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

/// Sans-IO optical frame encoder exposed to the web client.
#[wasm_bindgen]
pub struct WasmOpticalEncoder {
    frames: Vec<String>,
    preset: OpticalPreset,
}

#[wasm_bindgen]
impl WasmOpticalEncoder {
    #[wasm_bindgen(constructor)]
    pub fn new(bundle_bytes: &[u8], preset: &str) -> Result<WasmOpticalEncoder, JsValue> {
        let preset = OpticalPreset::parse(preset).map_err(js_error)?;
        Bundle::decode(bundle_bytes).map_err(js_error)?;
        let frames = slice_bundle(bundle_bytes, preset).map_err(js_error)?;
        Ok(Self { frames, preset })
    }

    pub fn preset_name(&self) -> String {
        self.preset.name().to_owned()
    }

    pub fn frame_count(&self) -> u32 {
        self.frames.len() as u32
    }

    pub fn fps(&self) -> u32 {
        u32::from(self.preset.fps())
    }

    pub fn frame_duration_ms(&self) -> u32 {
        self.preset.frame_duration_ms() as u32
    }

    pub fn placement_hint(&self) -> String {
        self.preset.placement_hint().unwrap_or_default().to_owned()
    }

    pub fn frames_json(&self) -> Result<String, JsValue> {
        serde_json::to_string(&self.frames).map_err(js_error)
    }

    pub fn playlist_json(&self) -> Result<String, JsValue> {
        let total = self.frames.len() as u16;
        let playlist = playback_schedule(total, self.preset).map_err(js_error)?;
        let frames = playlist
            .into_iter()
            .filter_map(|index| {
                self.frames
                    .get(usize::from(index.saturating_sub(1)))
                    .cloned()
            })
            .collect::<Vec<_>>();
        serde_json::to_string(&frames).map_err(js_error)
    }

    pub fn frame_at(&self, index: u32) -> String {
        self.frames.get(index as usize).cloned().unwrap_or_default()
    }

    pub fn frame_svg(&self, index: u32, label: Option<String>) -> Result<String, JsValue> {
        let frame = self
            .frames
            .get(index as usize)
            .ok_or_else(|| JsValue::from_str("optical frame index out of range"))?;
        let label = label.unwrap_or_else(|| format!("{} / {}", index + 1, self.frames.len()));
        render_svg(frame, self.preset, Some(&label)).map_err(js_error)
    }
}

/// Out-of-order optical frame scanner/reassembler exposed to the web client.
#[wasm_bindgen]
pub struct WasmOpticalScanner {
    inner: OpticalReassembler,
}

#[wasm_bindgen]
impl WasmOpticalScanner {
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmOpticalScanner {
        Self {
            inner: OpticalReassembler::new(),
        }
    }

    pub fn scan_uri(&mut self, uri: &str) -> Result<JsValue, JsValue> {
        let progress = self.inner.ingest_uri(uri).map_err(js_error)?;
        let object = Object::new();
        Reflect::set(
            &object,
            &JsValue::from_str("frame_index"),
            &JsValue::from_f64(f64::from(progress.frame_index)),
        )?;
        Reflect::set(
            &object,
            &JsValue::from_str("collected"),
            &JsValue::from_f64(progress.collected as f64),
        )?;
        Reflect::set(
            &object,
            &JsValue::from_str("total"),
            &JsValue::from_f64(f64::from(progress.total)),
        )?;
        Reflect::set(
            &object,
            &JsValue::from_str("percent"),
            &JsValue::from_f64(f64::from(progress.percent)),
        )?;
        Reflect::set(
            &object,
            &JsValue::from_str("complete"),
            &JsValue::from_bool(progress.complete),
        )?;
        Ok(object.into())
    }

    pub fn collected(&self) -> u32 {
        self.inner.collected() as u32
    }

    pub fn total(&self) -> u32 {
        u32::from(self.inner.expected_total().unwrap_or(0))
    }

    pub fn percent(&self) -> f32 {
        let total = u32::from(self.inner.expected_total().unwrap_or(0));
        if total == 0 {
            0.0
        } else {
            self.inner.collected() as f32 / total as f32 * 100.0
        }
    }

    pub fn complete(&self) -> bool {
        self.inner.is_complete()
    }

    pub fn finish(&self) -> Result<Vec<u8>, JsValue> {
        self.inner.finish().map_err(js_error)
    }

    pub fn finish_bundle_json(&self) -> Result<String, JsValue> {
        let bytes = self.inner.finish().map_err(js_error)?;
        let bundle = Bundle::decode(&bytes).map_err(js_error)?;
        let info = bundle.verify().map_err(js_error)?;
        serde_json::to_string(&serde_json::json!({
            "room_id": crate::api::encode_hex(&info.room_id),
            "room_pk": crate::api::encode_hex(&info.room_pk),
            "threads": info.thread_ids.len(),
            "events": info.event_ids.len(),
            "bytes": bytes.len(),
        }))
        .map_err(js_error)
    }
}
