//! Masked TCP length-prefixed packet framing for Toloo Stealth Transport.

use std::io::{self, Read, Write};
use std::net::TcpStream;

use crate::transport::stealth::StealthConfig;

/// Maximum encrypted transport packet carried by one TCP length frame.
pub const MAX_TCP_PACKET_BYTES: usize = 8192;

/// Derive the per-relay TCP length mask from the transport stealth config.
pub fn tcp_length_mask(config: &StealthConfig) -> u16 {
    (config.magic[0] as u16) ^ 0x5a3c
}

/// Read one masked-length TCP transport packet. Returns `Ok(None)` on clean EOF.
pub fn read_tcp_packet(stream: &mut TcpStream, mask: u16) -> io::Result<Option<Vec<u8>>> {
    let mut length_bytes = [0u8; 2];
    match stream.read_exact(&mut length_bytes) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let length = u16::from_le_bytes(length_bytes) ^ mask;
    if length == 0 || length as usize > MAX_TCP_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TCP frame length",
        ));
    }
    let mut packet = vec![0u8; length as usize];
    stream.read_exact(&mut packet)?;
    Ok(Some(packet))
}

/// Write one masked-length TCP transport packet.
pub fn write_tcp_packet(stream: &mut TcpStream, packet: &[u8], mask: u16) -> io::Result<()> {
    if packet.is_empty() || packet.len() > MAX_TCP_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP frame length out of range",
        ));
    }
    let masked = (packet.len() as u16) ^ mask;
    stream.write_all(&masked.to_le_bytes())?;
    stream.write_all(packet)?;
    stream.flush()
}
