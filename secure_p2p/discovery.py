"""Finds the server on the local network: it broadcasts `ip:port` over UDP, and a client listens for that."""

import ipaddress
import socket

DISCOVERY_PORT = 5001
MAX_PORT = 65535
BROADCAST_ADDRESS = "255.255.255.255"
LOOPBACK_ADDRESS = "127.0.0.1"
# Connecting a UDP socket sends nothing. It only makes the OS pick the outgoing interface.
ROUTE_PROBE_ADDRESS = ("10.255.255.255", 1)
DATAGRAM_BYTES = 1024
ADDRESS_ENCODING = "utf-8"


def find_local_ip() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(ROUTE_PROBE_ADDRESS)
            return probe.getsockname()[0]
        except OSError:
            return LOOPBACK_ADDRESS


def parse_port(text: str) -> int | None:
    if not text.isascii() or not text.isdigit() or not 0 < int(text) <= MAX_PORT:
        return None
    return int(text)


def announce_server(ip: str, tcp_port: int, discovery_port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as broadcaster:
        broadcaster.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            broadcaster.sendto(f"{ip}:{tcp_port}".encode(ADDRESS_ENCODING), (BROADCAST_ADDRESS, discovery_port))
        except OSError:
            pass  # No broadcast-capable network yet. The server announces again until a client connects.


def bind_announcement_listener(discovery_port: int) -> socket.socket:
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        listener.bind(("", discovery_port))
    except OSError:
        listener.close()
        raise
    return listener


def parse_announcement(datagram: bytes) -> tuple[str, int] | None:
    """Any machine on the network can send to the discovery port, so anything but `ip:port` is ignored."""
    ip, _, port_text = datagram.decode(ADDRESS_ENCODING, errors="replace").rpartition(":")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    port = parse_port(port_text)
    return None if port is None else (ip, port)
