/// <reference types="vite/client" />

declare module '@toloo-wasm' {
  export default function init(): Promise<unknown>;

  export class WasmNoiseWsSession {
    constructor(
      relayUri: string,
      wsBaseUrl: string | undefined,
      seed: Uint8Array,
      deviceId: number,
      initialPayload: Uint8Array,
    );
    ws_url(): string;
    first_flight(): Uint8Array;
    relay_public_key_hex(): string;
    cipher_mode(): string;
    is_established(): boolean;
    accept_handshake_response(response: Uint8Array): number;
    seal_frame(frameType: number, streamId: number, payload: Uint8Array): Uint8Array;
    seal_api_message(json: string): Uint8Array;
    open_message(message: Uint8Array): WasmFrame[];
  }

  export interface WasmFrame {
    frame_type: number;
    stream_id: number;
    payload: Uint8Array;
    api_message?: string;
  }

  export class WasmOpticalEncoder {
    constructor(bundleBytes: Uint8Array, preset: string);
    preset_name(): string;
    frame_count(): number;
    fps(): number;
    frame_duration_ms(): number;
    placement_hint(): string;
    frames_json(): string;
    playlist_json(): string;
    frame_at(index: number): string;
    frame_svg(index: number, label?: string): string;
  }

  export class WasmOpticalScanner {
    constructor();
    scan_uri(uri: string): {
      frame_index: number;
      collected: number;
      total: number;
      percent: number;
      complete: boolean;
    };
    collected(): number;
    total(): number;
    percent(): number;
    complete(): boolean;
    finish(): Uint8Array;
    finish_bundle_json(): string;
  }

  export function generate_seed(): Uint8Array;
  export function encode_hex_bytes(bytes: Uint8Array): string;
  export function decode_seed_hex(hex: string): Uint8Array;
  export function identity_from_seed(seed: Uint8Array): string;
  export function baseline_hello_message_json(): string;
  export function decode_api_message_json(bytes: Uint8Array): string;
  export function encode_api_message_json(json: string): Uint8Array;
  export function decode_thumbhash_preview(thumbhash: Uint8Array): Uint8Array;
  export function runtime_info_json(): string;
  export function verify_release_head_json(
    headJson: string,
    proofJson: string,
  ): string;
}
