//! SSH-2.0-shaped outer framing for Noise_IKpsk2 sessions.
//!
//! The transport exchanges ordinary SSH identification strings, then frames
//! Noise handshake and transport messages inside SSH binary packets
//! (`uint32 packet_length, uint8 padding_length, payload, random padding`).
//! Payloads are Noise_IKpsk2-authenticated and ChaChaPoly-encrypted by default;
//! `CipherMode::None` (auth-only raw frames) is also supported when explicitly
//! configured. The first connection banner is intentionally that of a common
//! OpenSSH build so the opening bytes resemble normal SSH traffic.

use std::io::{Read, Write};
use std::net::TcpStream;

use crate::transport::noise::TransportError;

/// Default client identification string (no CRLF).
pub const SSH_CLIENT_BANNER: &str = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5";
/// Default server identification string (no CRLF).
pub const SSH_SERVER_BANNER: &str = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5";
/// Maximum SSH identification line length including CRLF (RFC 4253).
pub const MAX_SSH_BANNER_BYTES: usize = 255;
/// Maximum SSH binary packet length accepted by this mimic layer.
pub const MAX_SSH_PACKET_BYTES: usize = 35_000;
const SSH_PADDING_BLOCK: usize = 8;

/// Write an SSH identification line followed by CRLF.
pub fn write_banner(stream: &mut TcpStream, banner: &str) -> Result<(), TransportError> {
    if !banner.starts_with("SSH-2.0-")
        || banner.len() + 2 > MAX_SSH_BANNER_BYTES
        || banner.bytes().any(|byte| byte == b'\r' || byte == b'\n')
    {
        return Err(TransportError::InvalidHandshake("invalid SSH banner"));
    }
    stream.write_all(banner.as_bytes())?;
    stream.write_all(b"\r\n")?;
    stream.flush()?;
    Ok(())
}

/// Read and validate one SSH identification line.
pub fn read_banner(stream: &mut TcpStream) -> Result<String, TransportError> {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while line.len() < MAX_SSH_BANNER_BYTES {
        stream.read_exact(&mut byte)?;
        line.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    if !line.ends_with(b"\n") {
        return Err(TransportError::InvalidHandshake("SSH banner too long"));
    }
    let text = std::str::from_utf8(&line)
        .map_err(|_| TransportError::InvalidHandshake("SSH banner is not UTF-8"))?
        .trim_end_matches(['\r', '\n']);
    if !text.starts_with("SSH-2.0-") {
        return Err(TransportError::InvalidHandshake("not an SSH-2.0 banner"));
    }
    Ok(text.to_owned())
}

/// Exchange SSH identification banners (both peers write first, then read).
pub fn exchange_banners(stream: &mut TcpStream, client: bool) -> Result<(), TransportError> {
    let banner = if client {
        SSH_CLIENT_BANNER
    } else {
        SSH_SERVER_BANNER
    };
    stream.write_all(banner.as_bytes())?;
    stream.write_all(b"\r\n")?;
    stream.flush()?;
    let _peer = read_banner(stream)?;
    Ok(())
}

fn padding_length(payload_len: usize) -> usize {
    let mut padding = SSH_PADDING_BLOCK - ((5 + payload_len) % SSH_PADDING_BLOCK);
    if padding < 4 {
        padding += SSH_PADDING_BLOCK;
    }
    padding
}

/// Write one SSH binary packet containing `payload`.
pub fn write_packet(stream: &mut TcpStream, payload: &[u8]) -> Result<(), TransportError> {
    if payload.is_empty() || payload.len() > MAX_SSH_PACKET_BYTES - 64 {
        return Err(TransportError::InvalidHandshake("SSH payload too large"));
    }
    let padding_len = padding_length(payload.len());
    let packet_length = 1 + payload.len() + padding_len;
    let mut header = [0u8; 5];
    header[..4].copy_from_slice(&(packet_length as u32).to_be_bytes());
    header[4] = padding_len as u8;
    let mut padding = vec![0u8; padding_len];
    if getrandom::getrandom(&mut padding).is_err() {
        return Err(TransportError::Io(
            "SSH padding randomness unavailable".to_owned(),
        ));
    }
    let mut packet = Vec::with_capacity(4 + packet_length);
    packet.extend_from_slice(&header);
    packet.extend_from_slice(payload);
    packet.extend_from_slice(&padding);
    stream.write_all(&packet)?;
    stream.flush()?;
    Ok(())
}

/// Read and validate one SSH binary packet, returning its payload.
pub fn read_packet(stream: &mut TcpStream) -> Result<Vec<u8>, TransportError> {
    let mut length_bytes = [0u8; 4];
    stream.read_exact(&mut length_bytes)?;
    let packet_length = u32::from_be_bytes(length_bytes) as usize;
    if !(6..=MAX_SSH_PACKET_BYTES).contains(&packet_length) {
        return Err(TransportError::InvalidHandshake(
            "SSH packet length out of range",
        ));
    }
    if (4 + packet_length) % SSH_PADDING_BLOCK != 0 {
        return Err(TransportError::InvalidHandshake(
            "SSH packet is not block-aligned",
        ));
    }
    let mut body = vec![0u8; packet_length];
    stream.read_exact(&mut body)?;
    let padding_len = usize::from(body[0]);
    if padding_len < 4 || padding_len + 1 >= packet_length {
        return Err(TransportError::InvalidHandshake(
            "SSH packet padding is invalid",
        ));
    }
    let payload_len = packet_length - 1 - padding_len;
    if payload_len == 0 {
        return Err(TransportError::InvalidHandshake("SSH packet payload empty"));
    }
    Ok(body[1..1 + payload_len].to_vec())
}
