# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

# ---------------------------------------------------------------------------
# BACnet/IP BVLL Protocol Implementation
#
# This module provides parsing and building capabilities for BACnet/IP
# BVLL/BVLC packets.
#
# Design goals:
# - self-contained and standard-library only
# - no dependency on npdu.py or frame.py
# - NPDU payload is treated as opaque bytes
# - compatible with OpenFlow-based controller applications such as Ryu apps
# ---------------------------------------------------------------------------

from __future__ import annotations

# ---------------------------------------------------------------------------
# Standard library imports
# ---------------------------------------------------------------------------
import socket
import struct
from dataclasses import dataclass
from typing import Callable, Iterable, Tuple

# ---------------------------------------------------------------------------
# BVLL Type Constants
# ---------------------------------------------------------------------------

# Standard BACnet/IP BVLL type.
BVLL_TYPE_BACNET_IP = 0x81

# ---------------------------------------------------------------------------
# BVLL Function Code Constants
# ---------------------------------------------------------------------------

BVLL_RESULT = 0x00
BVLL_WRITE_BDT = 0x01
BVLL_READ_BDT = 0x02
BVLL_READ_BDT_ACK = 0x03
BVLL_FORWARDED_NPDU = 0x04
BVLL_REGISTER_FOREIGN_DEVICE = 0x05
BVLL_READ_FDT = 0x06
BVLL_READ_FDT_ACK = 0x07
BVLL_DELETE_FOREIGN_DEVICE_TABLE_ENTRY = 0x08
BVLL_DISTRIBUTE_BROADCAST_TO_NETWORK = 0x09
BVLL_ORIGINAL_UNICAST_NPDU = 0x0A
BVLL_ORIGINAL_BROADCAST_NPDU = 0x0B

# ---------------------------------------------------------------------------
# BVLL Result Codes
# ---------------------------------------------------------------------------

RESULT_SUCCESS = 0x0000
RESULT_NAK = 0x0010

# ---------------------------------------------------------------------------
# Public Data Model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BVLL:
    """
    Parsed BACnet Virtual Link Layer packet.

    Attributes
    ----------
    bvlc_type:
        BVLL type field. For BACnet/IP this should be 0x81.
    function:
        BVLL function code.
    length:
        Total packet length including the 4-byte BVLL header.
    payload:
        Raw bytes following the BVLL header.
    """

    bvlc_type: int
    function: int
    length: int
    payload: bytes

    def __repr__(self) -> str:
        """
        Return a concise representation useful for logs and debugging.
        """
        return (
            f"<BVLL type=0x{self.bvlc_type:02X} fn=0x{self.function:02X} "
            f"len={self.length} payload_len={len(self.payload)}>"
        )

# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def parse_bvll(data: bytes) -> BVLL:
    """
    Parse raw bytes into a BVLL object.

    Packet format:
        1 byte  - BVLL type
        1 byte  - function code
        2 bytes - total length (network byte order)
        N bytes - payload

    Notes
    -----
    - Declared length is trusted only if it is consistent with the input.
    - Extra trailing bytes after the declared length are ignored.
    """
    # Minimum BVLL header size is 4 bytes.
    if len(data) < 4:
        raise ValueError("BVLL packet too short (minimum 4 bytes required)")

    try:
        bvlc_type, function, length = struct.unpack("!BBH", data[:4])
    except struct.error as exc:
        raise ValueError(f"Failed to unpack BVLL header: {exc}") from exc

    if bvlc_type != BVLL_TYPE_BACNET_IP:
        raise ValueError(
            f"Unsupported BVLL type: expected 0x{BVLL_TYPE_BACNET_IP:02X}, "
            f"got 0x{bvlc_type:02X}"
        )

    if length < 4:
        raise ValueError(
            f"Invalid BVLL length: announced length {length} is less than 4"
        )

    if length > len(data):
        raise ValueError(
            f"Incomplete BVLL packet: announced length {length} exceeds "
            f"received data size {len(data)}"
        )

    payload = data[4:length]

    return BVLL(
        bvlc_type=bvlc_type,
        function=function,
        length=length,
        payload=payload,
    )

# ---------------------------------------------------------------------------
# Generic Builder
# ---------------------------------------------------------------------------


def build_bvll(function: int, payload: bytes) -> bytes:
    """
    Build a raw BVLL packet.
    """
    length = 4 + len(payload)
    header = struct.pack("!BBH", BVLL_TYPE_BACNET_IP, function, length)
    return header + payload

# ---------------------------------------------------------------------------
# Standard Message Builders
# ---------------------------------------------------------------------------


def build_result(code: int) -> bytes:
    """
    Build a BVLL Result message.
    """
    return build_bvll(BVLL_RESULT, struct.pack("!H", code))


def build_forwarded_npdu(origin_ip: str, origin_port: int, npdu: bytes) -> bytes:
    """
    Build a BVLL Forwarded-NPDU message.

    Payload layout:
        4 bytes - original IPv4 address
        2 bytes - original UDP port
        N bytes - raw NPDU
    """
    ip_bytes = socket.inet_aton(origin_ip)
    port_bytes = struct.pack("!H", origin_port)
    payload = ip_bytes + port_bytes + npdu
    return build_bvll(BVLL_FORWARDED_NPDU, payload)


def build_original_broadcast(npdu: bytes) -> bytes:
    """
    Build a BVLL Original-Broadcast-NPDU message.
    """
    return build_bvll(BVLL_ORIGINAL_BROADCAST_NPDU, npdu)


def build_original_unicast(npdu: bytes) -> bytes:
    """
    Build a BVLL Original-Unicast-NPDU message.
    """
    return build_bvll(BVLL_ORIGINAL_UNICAST_NPDU, npdu)

# ---------------------------------------------------------------------------
# Read-FDT-Ack Builder
# ---------------------------------------------------------------------------

# Type hint for the callback that returns remaining TTL for an address.
RemainingTtlCallback = Callable[[Tuple[str, int]], int]


def build_fdt_ack(
    entries: Iterable[object],
    remaining_ttl_fn: RemainingTtlCallback,
) -> bytes:
    """
    Build a BVLL Read-FDT-Ack message.

    Each entry must expose:
        - entry.addr -> (ip_address, udp_port)
        - entry.ttl_seconds -> configured TTL

    The remaining TTL is provided by the callback, which must accept
    entry.addr and return an integer number of seconds.

    Each table entry is encoded as 10 bytes:
        4 bytes - IPv4 address
        2 bytes - UDP port
        2 bytes - configured TTL
        2 bytes - remaining TTL
    """
    payload_parts = []

    for entry in entries:
        addr = entry.addr
        ttl_seconds = entry.ttl_seconds

        ip_addr, udp_port = addr
        ip_bytes = socket.inet_aton(ip_addr)
        port_bytes = struct.pack("!H", udp_port)

        remaining_ttl_val = int(remaining_ttl_fn(addr))
        remaining_ttl_bytes = struct.pack("!H", remaining_ttl_val)

        ttl_bytes = struct.pack("!H", int(ttl_seconds))

        entry_payload = ip_bytes + port_bytes + ttl_bytes + remaining_ttl_bytes
        payload_parts.append(entry_payload)

    full_payload = b"".join(payload_parts)
    return build_bvll(BVLL_READ_FDT_ACK, full_payload)

# ---------------------------------------------------------------------------
# End of module
# ---------------------------------------------------------------------------
