//! Minimal native SSH-2 client tunnel for platforms without an OpenSSH binary.
//!
//! Implements the single algorithm suite the relay uses:
//! `curve25519-sha256`, `ssh-ed25519`, and `aes128-gcm@openssh.com`, with
//! restricted public-key authentication and one `direct-tcpip` channel to the
//! relay's internal WebSocket listener. A loopback TCP bridge exposes that
//! channel so the normal Noise-over-WebSocket client can run over it.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

const CLIENT_BANNER: &str = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5";
const MAX_PACKET: usize = 35_000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(25);
const CHANNEL_WINDOW: u32 = 2 * 1024 * 1024;
const CHANNEL_MAX_PACKET: u32 = 32_768;
const INITIAL_CHANNEL_DATA: usize = 16_384;

/// Ed25519 seed from the restricted `toloo-tunnel` OpenSSH key.
const TUNNEL_SEED: [u8; 32] = [
    0x63, 0xe6, 0x79, 0xd5, 0xd1, 0x9c, 0x70, 0x14, 0xb6, 0xff, 0x52, 0x45, 0x67, 0xac, 0xc7, 0x96,
    0x2e, 0xfd, 0xab, 0xef, 0x73, 0xb2, 0xa0, 0x47, 0x4a, 0x28, 0xc9, 0x37, 0x71, 0x1a, 0x32, 0xce,
];

const SSH_MSG_DISCONNECT: u8 = 1;
const SSH_MSG_IGNORE: u8 = 2;
const SSH_MSG_DEBUG: u8 = 4;
const SSH_MSG_SERVICE_REQUEST: u8 = 5;
const SSH_MSG_SERVICE_ACCEPT: u8 = 6;
const SSH_MSG_EXT_INFO: u8 = 7;
const SSH_MSG_KEXINIT: u8 = 20;
const SSH_MSG_NEWKEYS: u8 = 21;
const SSH_MSG_KEX_ECDH_INIT: u8 = 30;
const SSH_MSG_KEX_ECDH_REPLY: u8 = 31;
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSH_MSG_USERAUTH_FAILURE: u8 = 51;
const SSH_MSG_USERAUTH_SUCCESS: u8 = 52;
const SSH_MSG_USERAUTH_BANNER: u8 = 53;
const SSH_MSG_GLOBAL_REQUEST: u8 = 80;
const SSH_MSG_REQUEST_FAILURE: u8 = 82;
const SSH_MSG_CHANNEL_OPEN: u8 = 90;
const SSH_MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const SSH_MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
const SSH_MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const SSH_MSG_CHANNEL_DATA: u8 = 94;
const SSH_MSG_CHANNEL_EOF: u8 = 96;
const SSH_MSG_CHANNEL_CLOSE: u8 = 97;

/// Native SSH-backed loopback tunnel.
pub struct NativeTunnel {
    local_port: u16,
    shutdown: Arc<AtomicBool>,
    ssh_stream: TcpStream,
}

impl NativeTunnel {
    pub fn spawn(host: &str, port: u16) -> Result<Self, String> {
        let mut session = SshSession::connect(host, port)?;
        let (session_id, read_cipher, write_cipher) = session.handshake()?;
        session.read_cipher = Some(read_cipher);
        session.write_cipher = Some(write_cipher);
        session.authenticate(&session_id)?;
        let (server_channel, remote_window, remote_max_packet) = session.open_direct_tcpip()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| format!("cannot bind native SSH bridge: {error}"))?;
        let local_port = listener
            .local_addr()
            .map_err(|error| format!("cannot read native SSH bridge port: {error}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("cannot configure native SSH bridge: {error}"))?;
        session.stream.set_nonblocking(false).ok();
        // The handshake timeout must not leak into the long-lived tunnel.
        let _ = session.stream.set_read_timeout(None);
        let _ = session.stream.set_write_timeout(None);
        let ssh_shutdown = session
            .stream
            .try_clone()
            .map_err(|error| format!("cannot clone SSH stream: {error}"))?;
        let (reader, writer) = session.split()?;
        let writer = Arc::new(Mutex::new(writer));
        let window = Arc::new(WindowState::new(remote_window));
        let shutdown = Arc::new(AtomicBool::new(false));
        let bridge_shutdown = shutdown.clone();
        let bridge_stream = ssh_shutdown
            .try_clone()
            .map_err(|error| format!("cannot clone SSH shutdown stream: {error}"))?;
        thread::Builder::new()
            .name("toloo-ssh-native".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || {
                run_bridge(
                    listener,
                    reader,
                    writer,
                    window,
                    bridge_shutdown,
                    bridge_stream,
                    server_channel,
                    remote_max_packet.max(1),
                );
            })
            .map_err(|error| format!("cannot start native SSH bridge: {error}"))?;
        Ok(Self {
            local_port,
            shutdown,
            ssh_stream: ssh_shutdown,
        })
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn ws_base_url(&self) -> String {
        format!("ws://127.0.0.1:{}", self.local_port)
    }
}

impl Drop for NativeTunnel {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = self.ssh_stream.shutdown(Shutdown::Both);
    }
}

struct WindowState {
    window: Mutex<u32>,
    changed: Condvar,
}

impl WindowState {
    fn new(initial: u32) -> Self {
        Self {
            window: Mutex::new(initial),
            changed: Condvar::new(),
        }
    }

    fn add(&self, amount: u32) {
        let mut guard = self
            .window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = guard.saturating_add(amount);
        self.changed.notify_all();
    }

    fn take(&self, wanted: usize, shutdown: &AtomicBool) -> usize {
        let mut guard = self
            .window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if shutdown.load(Ordering::Relaxed) {
                return 0;
            }
            if *guard > 0 {
                let take = (*guard as usize).min(wanted);
                *guard -= take as u32;
                return take;
            }
            let (next, _) = self
                .changed
                .wait_timeout(guard, Duration::from_millis(100))
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard = next;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_bridge(
    listener: TcpListener,
    mut reader: SshReadHalf,
    writer: Arc<Mutex<SshWriteHalf>>,
    window: Arc<WindowState>,
    shutdown: Arc<AtomicBool>,
    ssh_shutdown: TcpStream,
    server_channel: u32,
    remote_max_packet: u32,
) {
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        match listener.accept() {
            Ok((local, _)) => {
                local.set_nonblocking(false).ok();
                let _ = local.set_nodelay(true);
                let mut local_out = match local.try_clone() {
                    Ok(stream) => stream,
                    Err(_) => break,
                };
                let reader_writer = writer.clone();
                let reader_window = window.clone();
                let reader_shutdown = shutdown.clone();
                let reader_thread = thread::Builder::new()
                    .name("toloo-ssh-native-rx".to_owned())
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        pump_ssh_to_local(
                            &mut reader,
                            &mut local_out,
                            reader_writer,
                            reader_window,
                            reader_shutdown,
                            server_channel,
                        );
                    });
                pump_local_to_ssh(
                    &local,
                    &writer,
                    &window,
                    &shutdown,
                    server_channel,
                    remote_max_packet,
                );
                shutdown.store(true, Ordering::Relaxed);
                let _ = ssh_shutdown.shutdown(Shutdown::Both);
                let _ = local.shutdown(Shutdown::Both);
                if let Ok(handle) = reader_thread {
                    let _ = handle.join();
                }
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}

fn pump_local_to_ssh(
    local: &TcpStream,
    writer: &Arc<Mutex<SshWriteHalf>>,
    window: &Arc<WindowState>,
    shutdown: &AtomicBool,
    server_channel: u32,
    remote_max_packet: u32,
) {
    let mut local = local;
    let mut buffer = [0u8; INITIAL_CHANNEL_DATA];
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let read = match local.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let mut offset = 0;
        while offset < read {
            if shutdown.load(Ordering::Relaxed) {
                return;
            }
            let chunk = window.take(
                (read - offset)
                    .min(remote_max_packet as usize)
                    .min(INITIAL_CHANNEL_DATA),
                shutdown,
            );
            if chunk == 0 {
                return;
            }
            let mut payload = Vec::with_capacity(9 + chunk);
            payload.push(SSH_MSG_CHANNEL_DATA);
            put_u32(&mut payload, server_channel);
            put_string(&mut payload, &buffer[offset..offset + chunk]);
            let result = writer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .send_packet(&payload);
            if result.is_err() {
                shutdown.store(true, Ordering::Relaxed);
                return;
            }
            offset += chunk;
        }
    }
    let mut payload = Vec::with_capacity(5);
    payload.push(SSH_MSG_CHANNEL_EOF);
    put_u32(&mut payload, server_channel);
    let mut handle = writer
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _ = handle.send_packet(&payload);
    payload[0] = SSH_MSG_CHANNEL_CLOSE;
    let _ = handle.send_packet(&payload);
}

fn pump_ssh_to_local(
    reader: &mut SshReadHalf,
    local: &mut TcpStream,
    writer: Arc<Mutex<SshWriteHalf>>,
    window: Arc<WindowState>,
    shutdown: Arc<AtomicBool>,
    server_channel: u32,
) {
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let payload = match reader.recv_packet() {
            Ok(payload) => payload,
            Err(_) => break,
        };
        let Some(&kind) = payload.first() else {
            continue;
        };
        let mut input = Reader::new(&payload[1..]);
        match kind {
            SSH_MSG_CHANNEL_DATA => {
                let _recipient = input.u32().unwrap_or(0);
                let Ok(data) = input.string() else {
                    break;
                };
                if local.write_all(data).is_err() {
                    break;
                }
                let mut adjust = Vec::with_capacity(9);
                adjust.push(SSH_MSG_CHANNEL_WINDOW_ADJUST);
                put_u32(&mut adjust, server_channel);
                put_u32(&mut adjust, data.len() as u32);
                let _ = writer
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .send_packet(&adjust);
            }
            SSH_MSG_CHANNEL_WINDOW_ADJUST => {
                let _recipient = input.u32().unwrap_or(0);
                if let Ok(amount) = input.u32() {
                    window.add(amount);
                }
            }
            SSH_MSG_CHANNEL_EOF | SSH_MSG_CHANNEL_CLOSE => {
                let _ = local.shutdown(Shutdown::Write);
                if kind == SSH_MSG_CHANNEL_CLOSE {
                    break;
                }
            }
            SSH_MSG_DISCONNECT => break,
            SSH_MSG_GLOBAL_REQUEST => {
                let _name = input.string().ok();
                let want_reply = input.boolean().unwrap_or(false);
                if want_reply {
                    let _ = writer
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .send_packet(&[SSH_MSG_REQUEST_FAILURE]);
                }
            }
            _ => {}
        }
    }
    shutdown.store(true, Ordering::Relaxed);
    let _ = local.shutdown(Shutdown::Both);
}

struct SshReadHalf {
    stream: TcpStream,
    cipher: Option<AesGcmState>,
}

impl SshReadHalf {
    fn recv_packet(&mut self) -> Result<Vec<u8>, String> {
        if let Some(cipher) = self.cipher.as_mut() {
            let mut length = [0u8; 4];
            self.stream
                .read_exact(&mut length)
                .map_err(|error| format!("SSH read length failed: {error}"))?;
            let packet_len = u32::from_be_bytes(length) as usize;
            if !(16..=MAX_PACKET).contains(&packet_len) || packet_len % 16 != 0 {
                return Err("SSH encrypted packet length out of range".to_owned());
            }
            let mut body = vec![0u8; packet_len + 16];
            self.stream
                .read_exact(&mut body)
                .map_err(|error| format!("SSH read packet failed: {error}"))?;
            let tag = *Tag::from_slice(&body[packet_len..]);
            body.truncate(packet_len);
            cipher.decrypt_packet(&length, &mut body, &tag)
        } else {
            read_plain_packet(&mut self.stream)
        }
    }
}

struct SshWriteHalf {
    stream: TcpStream,
    cipher: Option<AesGcmState>,
}

impl SshWriteHalf {
    fn send_packet(&mut self, payload: &[u8]) -> Result<(), String> {
        if let Some(cipher) = self.cipher.as_mut() {
            let packet = cipher.encrypt_packet(payload)?;
            self.stream
                .write_all(&packet)
                .and_then(|()| self.stream.flush())
                .map_err(|error| format!("SSH write failed: {error}"))
        } else {
            write_plain_packet(&mut self.stream, payload)
        }
    }
}

struct SshSession {
    stream: TcpStream,
    read_cipher: Option<AesGcmState>,
    write_cipher: Option<AesGcmState>,
    server_banner: String,
    client_banner: String,
    client_kexinit: Vec<u8>,
    server_kexinit: Vec<u8>,
    session_id: [u8; 32],
}

impl SshSession {
    fn connect(host: &str, port: u16) -> Result<Self, String> {
        let addrs = (host, port)
            .to_socket_addrs()
            .map_err(|error| format!("cannot resolve SSH relay {host}:{port}: {error}"))?
            .collect::<Vec<_>>();
        let mut last_error = None;
        let mut stream = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
                Ok(value) => {
                    stream = Some(value);
                    break;
                }
                Err(error) => last_error = Some(format!("SSH connect to {addr} failed: {error}")),
            }
        }
        let stream = stream.ok_or_else(|| {
            last_error.unwrap_or_else(|| format!("no address found for SSH relay {host}:{port}"))
        })?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
        let mut session = Self {
            stream,
            read_cipher: None,
            write_cipher: None,
            server_banner: String::new(),
            client_banner: CLIENT_BANNER.to_owned(),
            client_kexinit: Vec::new(),
            server_kexinit: Vec::new(),
            session_id: [0u8; 32],
        };
        session.exchange_banners()?;
        Ok(session)
    }

    fn exchange_banners(&mut self) -> Result<(), String> {
        self.stream
            .write_all(self.client_banner.as_bytes())
            .and_then(|()| self.stream.write_all(b"\r\n"))
            .and_then(|()| self.stream.flush())
            .map_err(|error| format!("SSH banner write failed: {error}"))?;
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while line.len() < 255 {
            self.stream
                .read_exact(&mut byte)
                .map_err(|error| format!("SSH banner read failed: {error}"))?;
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        if !line.ends_with(b"\n") {
            return Err("SSH server banner too long".to_owned());
        }
        let text = std::str::from_utf8(&line)
            .map_err(|_| "SSH server banner is not UTF-8".to_owned())?
            .trim_end_matches(['\r', '\n']);
        if !text.starts_with("SSH-2.0-") {
            return Err("SSH server did not send an SSH-2.0 banner".to_owned());
        }
        self.server_banner = text.to_owned();
        Ok(())
    }

    fn handshake(&mut self) -> Result<([u8; 32], AesGcmState, AesGcmState), String> {
        self.client_kexinit = build_kexinit()?;
        let client_kexinit = self.client_kexinit.clone();
        self.send_packet(&client_kexinit)?;
        let server = self.recv_until_type(SSH_MSG_KEXINIT)?;
        self.server_kexinit = server;
        let mut secret = [0u8; 32];
        getrandom::getrandom(&mut secret)
            .map_err(|_| "SSH ephemeral key randomness unavailable".to_owned())?;
        let client_public = x25519_dalek::x25519(secret, x25519_dalek::X25519_BASEPOINT_BYTES);
        let mut init = Vec::with_capacity(1 + 4 + 32);
        init.push(SSH_MSG_KEX_ECDH_INIT);
        put_string(&mut init, &client_public);
        self.send_packet(&init)?;
        let reply = self.recv_until_type(SSH_MSG_KEX_ECDH_REPLY)?;
        let mut input = Reader::new(&reply[1..]);
        let host_key_blob = input.string()?.to_vec();
        let server_public = input.string()?;
        let signature = input.string()?.to_vec();
        if server_public.len() != 32 {
            return Err("SSH server ephemeral key has invalid length".to_owned());
        }
        let mut server_key = [0u8; 32];
        server_key.copy_from_slice(server_public);
        let shared = x25519_dalek::x25519(secret, server_key);
        if shared.iter().all(|byte| *byte == 0) {
            return Err("SSH key exchange produced an all-zero secret".to_owned());
        }
        let k_mpint = mpint(&shared);
        let hash = exchange_hash(
            self.client_banner.as_bytes(),
            self.server_banner.as_bytes(),
            &self.client_kexinit,
            &self.server_kexinit,
            &host_key_blob,
            &client_public,
            &server_key,
            &k_mpint,
        );
        verify_host_signature(&host_key_blob, &signature, &hash)?;
        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&hash);
        self.session_id = session_id;
        let iv_c2s = derive_key(&k_mpint, &hash, b'A', &session_id, 12);
        let iv_s2c = derive_key(&k_mpint, &hash, b'B', &session_id, 12);
        let key_c2s = derive_key(&k_mpint, &hash, b'C', &session_id, 16);
        let key_s2c = derive_key(&k_mpint, &hash, b'D', &session_id, 16);
        let write_cipher = AesGcmState::new(&key_c2s, &iv_c2s)?;
        let read_cipher = AesGcmState::new(&key_s2c, &iv_s2c)?;
        self.send_packet(&[SSH_MSG_NEWKEYS])?;
        let server_newkeys = self.recv_until_type(SSH_MSG_NEWKEYS)?;
        if server_newkeys.is_empty() {
            return Err("empty SSH NEWKEYS".to_owned());
        }
        Ok((session_id, read_cipher, write_cipher))
    }

    fn authenticate(&mut self, session_id: &[u8; 32]) -> Result<(), String> {
        let mut request = Vec::new();
        request.push(SSH_MSG_SERVICE_REQUEST);
        put_string(&mut request, b"ssh-userauth");
        self.send_packet(&request)?;
        let _accept = self.recv_until_type(SSH_MSG_SERVICE_ACCEPT)?;
        let signing_key = SigningKey::from_bytes(&TUNNEL_SEED);
        let public_key = signing_key.verifying_key().to_bytes();
        let mut public_key_blob = Vec::with_capacity(64);
        put_string(&mut public_key_blob, b"ssh-ed25519");
        put_string(&mut public_key_blob, &public_key);
        let mut base = Vec::new();
        base.push(SSH_MSG_USERAUTH_REQUEST);
        put_string(&mut base, b"toloo-tunnel");
        put_string(&mut base, b"ssh-connection");
        put_string(&mut base, b"publickey");
        base.push(1);
        put_string(&mut base, b"ssh-ed25519");
        put_string(&mut base, &public_key_blob);
        let mut signed = Vec::with_capacity(4 + session_id.len() + base.len());
        put_string(&mut signed, session_id);
        signed.extend_from_slice(&base);
        let signature = signing_key.sign(&signed);
        let mut signature_blob = Vec::with_capacity(4 + 11 + 4 + 64);
        put_string(&mut signature_blob, b"ssh-ed25519");
        put_string(&mut signature_blob, &signature.to_bytes());
        put_string(&mut base, &signature_blob);
        self.send_packet(&base)?;
        let response =
            self.recv_until_type_any(&[SSH_MSG_USERAUTH_SUCCESS, SSH_MSG_USERAUTH_FAILURE])?;
        match response.first().copied() {
            Some(SSH_MSG_USERAUTH_SUCCESS) => Ok(()),
            Some(SSH_MSG_USERAUTH_FAILURE) => {
                let mut input = Reader::new(&response[1..]);
                let methods = input.string().unwrap_or_default();
                Err(format!(
                    "SSH public-key authentication failed (allowed: {})",
                    String::from_utf8_lossy(methods)
                ))
            }
            _ => Err("unexpected SSH authentication response".to_owned()),
        }
    }

    fn open_direct_tcpip(&mut self) -> Result<(u32, u32, u32), String> {
        let mut open = Vec::new();
        open.push(SSH_MSG_CHANNEL_OPEN);
        put_string(&mut open, b"direct-tcpip");
        put_u32(&mut open, 0);
        put_u32(&mut open, CHANNEL_WINDOW);
        put_u32(&mut open, CHANNEL_MAX_PACKET);
        put_string(&mut open, b"127.0.0.1");
        put_u32(&mut open, 55_502);
        put_string(&mut open, b"127.0.0.1");
        put_u32(&mut open, 0);
        self.send_packet(&open)?;
        let response = self.recv_until_type_any(&[
            SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
            SSH_MSG_CHANNEL_OPEN_FAILURE,
        ])?;
        match response.first().copied() {
            Some(SSH_MSG_CHANNEL_OPEN_CONFIRMATION) => {
                let mut input = Reader::new(&response[1..]);
                let _recipient = input.u32()?;
                let sender_channel = input.u32()?;
                let initial_window = input.u32()?;
                let max_packet = input.u32()?;
                Ok((sender_channel, initial_window, max_packet))
            }
            Some(SSH_MSG_CHANNEL_OPEN_FAILURE) => {
                let mut input = Reader::new(&response[1..]);
                let _recipient = input.u32().unwrap_or(0);
                let reason = input.u32().unwrap_or(0);
                let description = input.string().unwrap_or_default();
                Err(format!(
                    "SSH direct-tcpip channel refused ({reason}): {}",
                    String::from_utf8_lossy(description)
                ))
            }
            _ => Err("unexpected SSH channel response".to_owned()),
        }
    }

    fn split(mut self) -> Result<(SshReadHalf, SshWriteHalf), String> {
        let writer_stream = self
            .stream
            .try_clone()
            .map_err(|error| format!("cannot split SSH stream: {error}"))?;
        Ok((
            SshReadHalf {
                stream: self.stream,
                cipher: self.read_cipher.take(),
            },
            SshWriteHalf {
                stream: writer_stream,
                cipher: self.write_cipher.take(),
            },
        ))
    }

    fn send_packet(&mut self, payload: &[u8]) -> Result<(), String> {
        if let Some(cipher) = self.write_cipher.as_mut() {
            let packet = cipher.encrypt_packet(payload)?;
            self.stream
                .write_all(&packet)
                .and_then(|()| self.stream.flush())
                .map_err(|error| format!("SSH write failed: {error}"))
        } else {
            write_plain_packet(&mut self.stream, payload)
        }
    }

    fn recv_packet(&mut self) -> Result<Vec<u8>, String> {
        if let Some(cipher) = self.read_cipher.as_mut() {
            let mut length = [0u8; 4];
            self.stream
                .read_exact(&mut length)
                .map_err(|error| format!("SSH read length failed: {error}"))?;
            let packet_len = u32::from_be_bytes(length) as usize;
            if !(16..=MAX_PACKET).contains(&packet_len) || packet_len % 16 != 0 {
                return Err("SSH encrypted packet length out of range".to_owned());
            }
            let mut body = vec![0u8; packet_len + 16];
            self.stream
                .read_exact(&mut body)
                .map_err(|error| format!("SSH read packet failed: {error}"))?;
            let tag = *Tag::from_slice(&body[packet_len..]);
            body.truncate(packet_len);
            cipher.decrypt_packet(&length, &mut body, &tag)
        } else {
            read_plain_packet(&mut self.stream)
        }
    }

    fn recv_until_type(&mut self, wanted: u8) -> Result<Vec<u8>, String> {
        self.recv_until_type_any(&[wanted])
    }

    fn recv_until_type_any(&mut self, wanted: &[u8]) -> Result<Vec<u8>, String> {
        loop {
            let payload = self.recv_packet()?;
            let Some(&kind) = payload.first() else {
                continue;
            };
            if wanted.contains(&kind) {
                return Ok(payload);
            }
            match kind {
                SSH_MSG_IGNORE | SSH_MSG_DEBUG | SSH_MSG_EXT_INFO | SSH_MSG_USERAUTH_BANNER => {
                    continue;
                }
                SSH_MSG_GLOBAL_REQUEST => {
                    let mut input = Reader::new(&payload[1..]);
                    let _name = input.string().ok();
                    if input.boolean().unwrap_or(false) {
                        let _ = self.send_packet(&[SSH_MSG_REQUEST_FAILURE]);
                    }
                }
                SSH_MSG_DISCONNECT => {
                    let mut input = Reader::new(&payload[1..]);
                    let reason = input.u32().unwrap_or(0);
                    let description = input.string().unwrap_or_default();
                    return Err(format!(
                        "SSH server disconnected ({reason}): {}",
                        String::from_utf8_lossy(description)
                    ));
                }
                other => {
                    return Err(format!("unexpected SSH message type {other}"));
                }
            }
        }
    }
}

fn verify_host_signature(
    host_key_blob: &[u8],
    signature_blob: &[u8],
    exchange_hash: &[u8; 32],
) -> Result<(), String> {
    let mut host_key = Reader::new(host_key_blob);
    let key_type = host_key.string()?;
    if key_type != b"ssh-ed25519".as_slice() {
        return Err("SSH server used an unexpected host key type".to_owned());
    }
    let key_bytes = host_key.string()?;
    let key_bytes: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| "SSH server host key has invalid length".to_owned())?;
    let verifying_key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| "SSH server host key is invalid".to_owned())?;
    let mut signature = Reader::new(signature_blob);
    let signature_type = signature.string()?;
    if signature_type != b"ssh-ed25519".as_slice() {
        return Err("SSH server used an unexpected signature type".to_owned());
    }
    let signature_bytes = signature.string()?;
    let signature = Signature::from_slice(signature_bytes)
        .map_err(|_| "SSH server signature has invalid length".to_owned())?;
    verifying_key
        .verify(exchange_hash, &signature)
        .map_err(|_| "SSH server host key signature did not verify".to_owned())
}

struct AesGcmState {
    cipher: Aes128Gcm,
    nonce: [u8; 12],
}

impl AesGcmState {
    fn new(key: &[u8], iv: &[u8]) -> Result<Self, String> {
        if key.len() < 16 || iv.len() < 12 {
            return Err("short SSH AES-GCM key material".to_owned());
        }
        let cipher = Aes128Gcm::new_from_slice(&key[..16])
            .map_err(|_| "invalid SSH AES-GCM key".to_owned())?;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv[..12]);
        Ok(Self { cipher, nonce })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let nonce = self.nonce;
        let mut counter = u64::from_be_bytes(self.nonce[4..].try_into().unwrap_or([0u8; 8]));
        counter = counter.wrapping_add(1);
        self.nonce[4..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    fn encrypt_packet(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let mut padding_len = 16 - ((1 + payload.len()) % 16);
        if padding_len < 4 {
            padding_len += 16;
        }
        let packet_len = 1 + payload.len() + padding_len;
        if packet_len > MAX_PACKET {
            return Err("SSH payload too large".to_owned());
        }
        let mut plain = Vec::with_capacity(packet_len);
        plain.push(padding_len as u8);
        plain.extend_from_slice(payload);
        let mut padding = vec![0u8; padding_len];
        getrandom::getrandom(&mut padding)
            .map_err(|_| "SSH packet padding randomness unavailable".to_owned())?;
        plain.extend_from_slice(&padding);
        let nonce = self.next_nonce();
        let aad = (packet_len as u32).to_be_bytes();
        let tag = self
            .cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut plain)
            .map_err(|_| "SSH AES-GCM encryption failed".to_owned())?;
        let mut out = Vec::with_capacity(4 + plain.len() + 16);
        out.extend_from_slice(&aad);
        out.extend_from_slice(&plain);
        out.extend_from_slice(tag.as_slice());
        Ok(out)
    }

    fn decrypt_packet(
        &mut self,
        length_bytes: &[u8; 4],
        body: &mut [u8],
        tag: &Tag,
    ) -> Result<Vec<u8>, String> {
        let nonce = self.next_nonce();
        self.cipher
            .decrypt_in_place_detached(Nonce::from_slice(&nonce), length_bytes, body, tag)
            .map_err(|_| "SSH AES-GCM authentication failed".to_owned())?;
        if body.is_empty() {
            return Err("empty SSH packet".to_owned());
        }
        let padding_len = body[0] as usize;
        if padding_len < 4 || padding_len + 1 >= body.len() {
            return Err("invalid SSH packet padding".to_owned());
        }
        Ok(body[1..body.len() - padding_len].to_vec())
    }
}

fn read_plain_packet(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut length = [0u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|error| format!("SSH read length failed: {error}"))?;
    let packet_len = u32::from_be_bytes(length) as usize;
    if !(6..=MAX_PACKET).contains(&packet_len) || (4 + packet_len) % 8 != 0 {
        return Err("SSH packet length out of range".to_owned());
    }
    let mut body = vec![0u8; packet_len];
    stream
        .read_exact(&mut body)
        .map_err(|error| format!("SSH read packet failed: {error}"))?;
    let padding_len = body[0] as usize;
    if padding_len < 4 || padding_len + 1 >= packet_len {
        return Err("invalid SSH packet padding".to_owned());
    }
    Ok(body[1..packet_len - padding_len].to_vec())
}

fn write_plain_packet(stream: &mut TcpStream, payload: &[u8]) -> Result<(), String> {
    let mut padding_len = 8 - ((5 + payload.len()) % 8);
    if padding_len < 4 {
        padding_len += 8;
    }
    let packet_len = 1 + payload.len() + padding_len;
    if payload.is_empty() || packet_len > MAX_PACKET {
        return Err("SSH payload invalid length".to_owned());
    }
    let mut packet = Vec::with_capacity(4 + packet_len);
    packet.extend_from_slice(&(packet_len as u32).to_be_bytes());
    packet.push(padding_len as u8);
    packet.extend_from_slice(payload);
    let mut padding = vec![0u8; padding_len];
    getrandom::getrandom(&mut padding)
        .map_err(|_| "SSH packet padding randomness unavailable".to_owned())?;
    packet.extend_from_slice(&padding);
    stream
        .write_all(&packet)
        .and_then(|()| stream.flush())
        .map_err(|error| format!("SSH write failed: {error}"))
}

fn build_kexinit() -> Result<Vec<u8>, String> {
    let mut payload = Vec::new();
    payload.push(SSH_MSG_KEXINIT);
    let mut cookie = [0u8; 16];
    getrandom::getrandom(&mut cookie)
        .map_err(|_| "SSH KEXINIT randomness unavailable".to_owned())?;
    payload.extend_from_slice(&cookie);
    for list in [
        b"curve25519-sha256".as_slice(),
        b"ssh-ed25519".as_slice(),
        b"aes128-gcm@openssh.com".as_slice(),
        b"aes128-gcm@openssh.com".as_slice(),
        b"hmac-sha2-256".as_slice(),
        b"hmac-sha2-256".as_slice(),
        b"none".as_slice(),
        b"none".as_slice(),
        b"".as_slice(),
        b"".as_slice(),
    ] {
        put_string(&mut payload, list);
    }
    payload.push(0);
    put_u32(&mut payload, 0);
    Ok(payload)
}

#[allow(clippy::too_many_arguments)]
fn exchange_hash(
    client_banner: &[u8],
    server_banner: &[u8],
    client_kexinit: &[u8],
    server_kexinit: &[u8],
    host_key_blob: &[u8],
    client_public: &[u8; 32],
    server_public: &[u8; 32],
    k_mpint: &[u8],
) -> [u8; 32] {
    let mut data = Vec::new();
    put_string(&mut data, client_banner);
    put_string(&mut data, server_banner);
    put_string(&mut data, client_kexinit);
    put_string(&mut data, server_kexinit);
    put_string(&mut data, host_key_blob);
    put_string(&mut data, client_public);
    put_string(&mut data, server_public);
    data.extend_from_slice(k_mpint);
    let digest = Sha256::digest(&data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn derive_key(k_mpint: &[u8], hash: &[u8], letter: u8, session_id: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut first = Vec::with_capacity(k_mpint.len() + hash.len() + 1 + session_id.len());
    first.extend_from_slice(k_mpint);
    first.extend_from_slice(hash);
    first.push(letter);
    first.extend_from_slice(session_id);
    out.extend_from_slice(Sha256::digest(&first).as_slice());
    while out.len() < len {
        let mut next = Vec::with_capacity(k_mpint.len() + hash.len() + out.len());
        next.extend_from_slice(k_mpint);
        next.extend_from_slice(hash);
        next.extend_from_slice(&out);
        out.extend_from_slice(Sha256::digest(&next).as_slice());
    }
    out.truncate(len);
    out
}

fn mpint(bytes: &[u8]) -> Vec<u8> {
    // X25519 output is reinterpreted as a big-endian integer by RFC 8731
    // (no byte reversal). Strip leading zeroes and add a sign byte if needed.
    let mut value = bytes.to_vec();
    let first_nonzero = value
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(value.len().saturating_sub(1));
    value.drain(..first_nonzero);
    if value.is_empty() {
        value.push(0);
    }
    if value[0] & 0x80 != 0 {
        value.insert(0, 0);
    }
    let mut out = Vec::with_capacity(4 + value.len());
    put_u32(&mut out, value.len() as u32);
    out.extend_from_slice(&value);
    out
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        if len > self.bytes.len().saturating_sub(self.offset) {
            return Err("truncated SSH field".to_owned());
        }
        let start = self.offset;
        self.offset += len;
        Ok(&self.bytes[start..self.offset])
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes(bytes.try_into().unwrap_or([0u8; 4])))
    }

    fn boolean(&mut self) -> Result<bool, String> {
        Ok(self.take(1)?[0] != 0)
    }

    fn string(&mut self) -> Result<&'a [u8], String> {
        let len = self.u32()? as usize;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use super::mpint;

    #[test]
    fn mpint_is_big_endian_without_reversal() {
        // RFC 8731 reinterprets the X25519 output as a network-order integer.
        let encoded = mpint(&[0x01, 0x02, 0x80, 0xff]);
        assert_eq!(encoded, vec![0, 0, 0, 5, 0, 0x01, 0x02, 0x80, 0xff]);
    }

    #[test]
    fn mpint_strips_leading_zeroes() {
        assert_eq!(mpint(&[0, 0, 0x12, 0x34]), vec![0, 0, 0, 2, 0x12, 0x34]);
        assert_eq!(mpint(&[0, 0, 0, 1]), vec![0, 0, 0, 1, 1]);
    }
}
