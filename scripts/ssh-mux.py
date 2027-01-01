#!/usr/bin/env python3
"""SSH-aware TCP multiplexer for exposing Toloo SSH-mimic on port 22.

The mux preserves a real OpenSSH server on the standard SSH port while also
accepting Toloo SSH-mimic connections there. It speaks the normal SSH server
identification banner, reads the client's banner and first SSH binary packet,
and routes the connection based on that first packet:

* a valid ``SSH_MSG_KEXINIT`` (message type 20) is forwarded to the real sshd
  backend, including the buffered client banner and first packet;
* any other valid SSH binary packet is forwarded to the Toloo SSH-mimic
  backend, which expects the same banner and SSH packet framing but carries a
  Noise_IKpsk2 handshake payload.

Both backends send their own banner immediately. The mux consumes and discards
that backend banner because it already sent the client-facing banner itself,
then forwards the buffered client bytes and splices the connection.
"""

from __future__ import annotations

import argparse
import signal
import socket
import struct
import sys
import threading
import time
from typing import Optional

SSH_SERVER_BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
MAX_BANNER_BYTES = 255
MAX_PRE_BANNER_LINES = 64
MAX_PRE_BANNER_BYTES = 4096
MAX_SSH_PACKET_BYTES = 35_000
SSH_PADDING_BLOCK = 8
KEXINIT_MSG = 20
HANDSHAKE_TIMEOUT = 15.0
BUFFER_SIZE = 65536


def log(message: str) -> None:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    print(f"{stamp} ssh-mux: {message}", file=sys.stderr, flush=True)


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        data = sock.recv(size - len(chunks))
        if not data:
            raise EOFError("connection closed")
        chunks.extend(data)
    return bytes(chunks)


def recv_line(sock: socket.socket, limit: int = MAX_BANNER_BYTES) -> bytes:
    line = bytearray()
    while len(line) < limit:
        chunk = sock.recv(1)
        if not chunk:
            raise EOFError("connection closed while reading line")
        line.extend(chunk)
        if chunk == b"\n":
            return bytes(line)
    raise ValueError("line exceeds limit")


def read_client_banner(sock: socket.socket) -> tuple[bytes, bytes]:
    """Read any pre-banner lines plus the SSH identification line."""
    raw = bytearray()
    for _ in range(MAX_PRE_BANNER_LINES):
        line = recv_line(sock)
        raw.extend(line)
        stripped = line.rstrip(b"\r\n")
        if stripped.startswith(b"SSH-2.0-"):
            return bytes(raw), stripped
        if len(raw) > MAX_PRE_BANNER_BYTES:
            break
    raise ValueError("missing SSH-2.0 identification string")


def read_ssh_packet(sock: socket.socket) -> tuple[bytes, bytes]:
    """Return one raw SSH binary packet and its payload (padding removed)."""
    length_bytes = recv_exact(sock, 4)
    packet_length = struct.unpack(">I", length_bytes)[0]
    if not 6 <= packet_length <= MAX_SSH_PACKET_BYTES:
        raise ValueError(f"SSH packet length {packet_length} out of range")
    if (4 + packet_length) % SSH_PADDING_BLOCK != 0:
        raise ValueError("SSH packet is not block-aligned")
    body = recv_exact(sock, packet_length)
    padding_len = body[0]
    if padding_len < 4 or padding_len + 1 >= packet_length:
        raise ValueError("SSH packet padding is invalid")
    payload_end = packet_length - padding_len
    payload = body[1:payload_end]
    if not payload:
        raise ValueError("SSH packet payload is empty")
    return length_bytes + body, payload


def is_kexinit(payload: bytes) -> bool:
    """Validate the exact structure of an unencrypted SSH_MSG_KEXINIT."""
    if len(payload) < 17 + 10 * 4 + 1 + 4 or payload[0] != KEXINIT_MSG:
        return False
    offset = 17  # message type + 16-byte cookie
    for _ in range(10):  # ten name-lists
        if offset + 4 > len(payload):
            return False
        name_len = struct.unpack(">I", payload[offset : offset + 4])[0]
        offset += 4
        if name_len > len(payload) - offset:
            return False
        names = payload[offset : offset + name_len]
        # SSH name-lists are US-ASCII; reject binary battlefield packets.
        if any(byte < 0x20 or byte > 0x7E for byte in names):
            return False
        offset += name_len
    if offset + 5 != len(payload):
        return False
    if payload[offset] not in (0, 1):  # first_kex_packet_follows
        return False
    if struct.unpack(">I", payload[offset + 1 : offset + 5])[0] != 0:
        return False
    return True


def parse_host_port(value: str) -> tuple[str, int]:
    if value.startswith("["):
        host, sep, rest = value[1:].partition("]")
        if not sep or not rest.startswith(":"):
            raise argparse.ArgumentTypeError(f"invalid address `{value}`")
        port_text = rest[1:]
    else:
        host, sep, port_text = value.rpartition(":")
        if not sep:
            raise argparse.ArgumentTypeError(f"invalid address `{value}`")
    try:
        port = int(port_text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid port in `{value}`") from error
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port out of range in `{value}`")
    return host, port


def connect_backend(address: tuple[str, int], timeout: float) -> socket.socket:
    backend = socket.create_connection(address, timeout=timeout)
    backend.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    backend.settimeout(timeout)
    return backend


def discover_backend_banner(address: tuple[str, int], timeout: float) -> bytes:
    """Read the identification string advertised by the SSH backend.

    The SSH exchange hash includes both peers' identification strings, so the
    banner the mux sends to real SSH clients must match the banner sshd uses.
    """
    backend = connect_backend(address, timeout)
    try:
        banner = recv_line(backend).rstrip(b"\r\n")
    finally:
        backend.close()
    if not banner.startswith(b"SSH-2.0-"):
        raise ValueError("SSH backend did not send an SSH-2.0 banner")
    return banner


def relay(client: socket.socket, backend: socket.socket) -> None:
    """Splice two TCP streams; either side closing tears down both."""
    client.settimeout(None)
    backend.settimeout(None)

    def close_both() -> None:
        for sock in (client, backend):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def pump(source: socket.socket, destination: socket.socket) -> None:
        try:
            while True:
                data = source.recv(BUFFER_SIZE)
                if not data:
                    break
                destination.sendall(data)
        except OSError:
            pass
        finally:
            close_both()

    upstream = threading.Thread(
        target=pump,
        args=(backend, client),
        name="ssh-mux-upstream",
        daemon=True,
    )
    upstream.start()
    pump(client, backend)
    upstream.join(timeout=5.0)


def handle_connection(
    client: socket.socket, peer: tuple[str, int], args: argparse.Namespace
) -> None:
    backend: Optional[socket.socket] = None
    try:
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.settimeout(args.handshake_timeout)
        client_banner_raw, client_banner = read_client_banner(client)
        client.sendall(args.banner + b"\r\n")
        first_packet_raw, first_packet_payload = read_ssh_packet(client)
        route = "ssh" if is_kexinit(first_packet_payload) else "toloo"
        backend_address = (
            args.ssh_backend if route == "ssh" else args.toloo_backend
        )
        backend = connect_backend(backend_address, args.handshake_timeout)
        # Forward the exact client banner and first packet before consuming the
        # backend banner. Backend servers send their banner immediately, but
        # sending first also tolerates a backend that waits for the client.
        backend.sendall(client_banner_raw + first_packet_raw)
        backend_banner = recv_line(backend)
        if not backend_banner.rstrip(b"\r\n").startswith(b"SSH-2.0-"):
            raise ValueError("backend did not send an SSH-2.0 banner")
        log(f"{peer[0]}:{peer[1]} -> {route} ({client_banner.decode('ascii', 'replace')})")
        relay(client, backend)
    except (EOFError, OSError, ValueError) as error:
        if args.verbose:
            log(f"{peer[0]}:{peer[1]} closed during setup: {error}")
    except Exception as error:  # keep the listener alive on unexpected errors
        log(f"{peer[0]}:{peer[1]} handler error: {error!r}")
    finally:
        for sock in (backend, client):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def serve(args: argparse.Namespace) -> int:
    ipv6 = ":" in args.listen[0]
    listener = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if ipv6:
        # Accept both IPv6 and IPv4-mapped clients when listening on [::].
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    try:
        listener.bind(args.listen)
    except OSError as error:
        log(f"cannot bind {args.listen_text}: {error}")
        return 1
    listener.listen(256)
    listener.settimeout(0.5)

    stopping = threading.Event()

    def request_stop(_signum: int, _frame: object) -> None:
        stopping.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    log(
        f"listening on {args.listen_text}; ssh -> "
        f"{args.ssh_backend[0]}:{args.ssh_backend[1]}, "
        f"toloo -> {args.toloo_backend[0]}:{args.toloo_backend[1]}"
    )
    while not stopping.is_set():
        try:
            client, peer = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            if stopping.is_set():
                break
            raise
        threading.Thread(
            target=handle_connection,
            args=(client, peer, args),
            name="ssh-mux-conn",
            daemon=True,
        ).start()
    listener.close()
    log("stopped")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--listen",
        default="0.0.0.0:22",
        help="client-facing listen address (default: 0.0.0.0:22)",
    )
    parser.add_argument(
        "--ssh-backend",
        default="127.0.0.1:2222",
        help="OpenSSH backend address (default: 127.0.0.1:2222)",
    )
    parser.add_argument(
        "--toloo-backend",
        default="127.0.0.1:55503",
        help="Toloo SSH-mimic backend address (default: 127.0.0.1:55503)",
    )
    parser.add_argument(
        "--banner",
        default=None,
        help=(
            "SSH identification string sent to clients (without CRLF); "
            "default: read automatically from --ssh-backend"
        ),
    )
    parser.add_argument(
        "--handshake-timeout",
        type=float,
        default=HANDSHAKE_TIMEOUT,
        help="seconds allowed for banner/packet/backend setup",
    )
    parser.add_argument("--verbose", action="store_true")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.listen = parse_host_port(args.listen)
        args.listen_text = f"{args.listen[0]}:{args.listen[1]}"
        args.ssh_backend = parse_host_port(args.ssh_backend)
        args.toloo_backend = parse_host_port(args.toloo_backend)
    except argparse.ArgumentTypeError as error:
        parser.error(str(error))
    if args.banner is None:
        try:
            banner = discover_backend_banner(args.ssh_backend, args.handshake_timeout)
        except (EOFError, OSError, ValueError) as error:
            log(f"cannot read SSH backend banner from {args.ssh_backend}: {error}")
            return 1
    else:
        banner = args.banner.encode("ascii")
    if (
        not banner.startswith(b"SSH-2.0-")
        or len(banner) + 2 > MAX_BANNER_BYTES
        or b"\r" in banner
        or b"\n" in banner
    ):
        parser.error("banner must be an SSH-2.0 identification string without CRLF")
    args.banner = banner
    return serve(args)


if __name__ == "__main__":
    raise SystemExit(main())
