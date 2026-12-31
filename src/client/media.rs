//! Background ThumbHash decoding cache and media preview helpers.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};

use crate::protocol::asset::decode_thumbhash_rgba;

/// Decoded 32x32 RGBA thumbnail keyed by the asset's BLAKE3 hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedThumbnail {
    pub hash: [u8; 32],
    pub rgba: Arc<Vec<u8>>,
    pub width: u32,
    pub height: u32,
}

/// Background decode cache: callers request a decode (non-blocking), then
/// poll ready thumbnails cached by `blake3_hash` (the stable cache key).
pub struct ThumbhashCache {
    ready: HashMap<[u8; 32], Arc<DecodedThumbnail>>,
    pending: HashMap<[u8; 32], Vec<u8>>,
    tx: Sender<DecodedThumbnail>,
    rx: Receiver<DecodedThumbnail>,
}

impl Default for ThumbhashCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ThumbhashCache {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            ready: HashMap::new(),
            pending: HashMap::new(),
            tx,
            rx,
        }
    }

    /// Schedule a background decode for `(hash, thumbhash)` if not cached.
    pub fn request(&mut self, hash: [u8; 32], thumbhash: &[u8]) -> bool {
        if self.ready.contains_key(&hash) || self.pending.contains_key(&hash) {
            return false;
        }
        if thumbhash.len() < 25 || thumbhash.len() > 40 {
            return false;
        }
        let bytes = thumbhash.to_vec();
        let tx = self.tx.clone();
        self.pending.insert(hash, bytes.clone());
        let _ = std::thread::Builder::new()
            .name("toloo-thumbhash".to_owned())
            .stack_size(64 * 1024)
            .spawn(move || {
                if let Ok(rgba) = decode_thumbhash_rgba(&bytes) {
                    let _ = tx.send(DecodedThumbnail {
                        hash,
                        rgba: Arc::new(rgba),
                        width: 32,
                        height: 32,
                    });
                }
            });
        true
    }

    /// Drain completed background decodes into the ready cache.
    pub fn poll(&mut self) -> usize {
        let mut count = 0;
        while let Ok(decoded) = self.rx.try_recv() {
            self.pending.remove(&decoded.hash);
            self.ready.insert(decoded.hash, Arc::new(decoded));
            count += 1;
        }
        count
    }

    /// Blocking convenience for tests/one-shot offline rendering.
    pub fn wait_for(&mut self, hash: &[u8; 32]) -> Option<Arc<DecodedThumbnail>> {
        if let Some(value) = self.ready.get(hash) {
            return Some(value.clone());
        }
        while self.pending.contains_key(hash) {
            match self.rx.recv() {
                Ok(decoded) => {
                    self.pending.remove(&decoded.hash);
                    self.ready.insert(decoded.hash, Arc::new(decoded));
                }
                Err(_) => break,
            }
        }
        self.ready.get(hash).cloned()
    }

    pub fn get(&self, hash: &[u8; 32]) -> Option<Arc<DecodedThumbnail>> {
        self.ready.get(hash).cloned()
    }

    pub fn cached_count(&self) -> usize {
        self.ready.len()
    }
}
