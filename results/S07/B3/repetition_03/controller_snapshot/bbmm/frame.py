# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

# ==============================================================================
# File: bbmm/frame.py
# Description: Ethernet/IP/UDP frame builders for BACnet/IP PacketOut handling
# Author: Mosavi
# ==============================================================================

from __future__ import annotations

# ------------------------------------------------------------------------------
# Standard library imports
# ------------------------------------------------------------------------------
import ipaddress
import socket
import struct
from typing import Optional


# ------------------------------------------------------------------------------
# Ethernet protocol constants
# ------------------------------------------------------------------------------
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = 0x8100


# ------------------------------------------------------------------------------
# IP protocol constants
# ------------------------------------------------------------------------------
IPPROTO_UDP = 17
IP_VERSION = 4
IP_IHL_NO_OPTIONS = 5
IP_HEADER_LENGTH = 20
UDP_HEADER_LENGTH = 8
IP_DONT_FRAGMENT = 0x4000
IP_DEFAULT_TTL = 64


# ------------------------------------------------------------------------------
# UDP and BACnet/IP defaults
# ------------------------------------------------------------------------------
BACNET_IP_UDP_PORT = 47808
ETHERNET_BROADCAST = "ff:ff:ff:ff:ff:ff"
IPV4_LIMITED_BROADCAST = "255.255.255.255"


# ------------------------------------------------------------------------------
# Basic validation and conversion helpers
# ------------------------------------------------------------------------------
def normalize_mac(mac: str) -> str:
    """
    Normalize a textual MAC address to lowercase colon-separated form.

    Args:
        mac:
            MAC address such as "AA:BB:CC:DD:EE:FF" or "aa-bb-cc-dd-ee-ff".

    Returns:
        Canonical MAC string in the form "aa:bb:cc:dd:ee:ff".

    Raises:
        ValueError:
            If the input cannot be parsed as a valid MAC address.
    """
    value = mac.strip().lower().replace("-", ":")
    parts = value.split(":")

    if len(parts) != 6:
        raise ValueError(f"Invalid MAC address: {mac}")

    normalized = []
    for part in parts:
        if len(part) == 0 or len(part) > 2:
            raise ValueError(f"Invalid MAC address: {mac}")
        try:
            octet = int(part, 16)
        except ValueError as exc:
            raise ValueError(f"Invalid MAC address: {mac}") from exc
        if not 0 <= octet <= 0xFF:
            raise ValueError(f"Invalid MAC address: {mac}")
        normalized.append(f"{octet:02x}")

    return ":".join(normalized)


def mac_to_bytes(mac: str) -> bytes:
    """
    Convert a textual MAC address into its 6-byte binary form.

    Args:
        mac:
            MAC address in canonical hexadecimal format.

    Returns:
        Six-byte binary MAC address.
    """
    normalized = normalize_mac(mac)
    return bytes(int(part, 16) for part in normalized.split(":"))


def ipv4_to_bytes(ip: str) -> bytes:
    """
    Convert a textual IPv4 address into its 4-byte binary form.

    Args:
        ip:
            IPv4 address in dotted-decimal notation.

    Returns:
        Four-byte binary IPv4 address.

    Raises:
        ValueError:
            If the provided IPv4 address is invalid.
    """
    try:
        return socket.inet_aton(ip)
    except OSError as exc:
        raise ValueError(f"Invalid IPv4 address: {ip}") from exc


def validate_port(port: int) -> int:
    """
    Validate a UDP/TCP port number.

    Args:
        port:
            Port number to validate.

    Returns:
        The validated port number.

    Raises:
        ValueError:
            If the port is outside the valid range.
    """
    if not 0 <= int(port) <= 65535:
        raise ValueError(f"Invalid port number: {port}")
    return int(port)


def compute_internet_checksum(data: bytes) -> int:
    """
    Compute the standard Internet checksum used by IPv4 and UDP.

    If the input length is odd, one zero byte is appended for the
    checksum calculation.

    Args:
        data:
            Raw bytes over which the checksum must be calculated.

    Returns:
        The 16-bit checksum value as an integer.
    """
    if len(data) % 2 == 1:
        data += b"\x00"

    total = 0
    for offset in range(0, len(data), 2):
        word = (data[offset] << 8) | data[offset + 1]
        total += word
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


# ------------------------------------------------------------------------------
# Ethernet header builders
# ------------------------------------------------------------------------------
def build_ethernet_header(
    src_mac: str,
    dst_mac: str,
    *,
    ether_type: int = ETHERTYPE_IPV4,
) -> bytes:
    """
    Build a standard Ethernet header.

    Args:
        src_mac:
            Source MAC address.

        dst_mac:
            Destination MAC address.

        ether_type:
            Ethernet payload type. Defaults to IPv4.

    Returns:
        Encoded 14-byte Ethernet header.
    """
    return (
        mac_to_bytes(dst_mac)
        + mac_to_bytes(src_mac)
        + struct.pack("!H", ether_type & 0xFFFF)
    )


def build_vlan_ethernet_header(
    src_mac: str,
    dst_mac: str,
    vlan_id: int,
    *,
    inner_ether_type: int = ETHERTYPE_IPV4,
    priority: int = 0,
    dei: int = 0,
) -> bytes:
    """
    Build an Ethernet header with a single IEEE 802.1Q VLAN tag.

    Args:
        src_mac:
            Source MAC address.

        dst_mac:
            Destination MAC address.

        vlan_id:
            VLAN identifier in the range 0..4095.

        inner_ether_type:
            Encapsulated EtherType after the VLAN tag.

        priority:
            VLAN priority code point (PCP) in the range 0..7.

        dei:
            Drop Eligible Indicator bit, either 0 or 1.

    Returns:
        Encoded Ethernet header including the VLAN tag.
    """
    if not 0 <= vlan_id <= 4095:
        raise ValueError(f"Invalid VLAN ID: {vlan_id}")

    if not 0 <= priority <= 7:
        raise ValueError(f"Invalid VLAN priority: {priority}")

    if dei not in (0, 1):
        raise ValueError(f"Invalid DEI bit: {dei}")

    tci = (priority << 13) | (dei << 12) | vlan_id

    return (
        mac_to_bytes(dst_mac)
        + mac_to_bytes(src_mac)
        + struct.pack("!H", ETHERTYPE_VLAN)
        + struct.pack("!H", tci)
        + struct.pack("!H", inner_ether_type & 0xFFFF)
    )


# ------------------------------------------------------------------------------
# IPv4 and UDP header builders
# ------------------------------------------------------------------------------
def build_ipv4_header(
    src_ip: str,
    dst_ip: str,
    payload_length: int,
    *,
    identification: int = 0,
    ttl: int = IP_DEFAULT_TTL,
    protocol: int = IPPROTO_UDP,
    dscp_ecn: int = 0,
    dont_fragment: bool = True,
) -> bytes:
    """
    Build an IPv4 header without options.

    Args:
        src_ip:
            Source IPv4 address.

        dst_ip:
            Destination IPv4 address.

        payload_length:
            Length of the IPv4 payload in bytes.

        identification:
            IPv4 identification field.

        ttl:
            Time-To-Live field.

        protocol:
            Upper-layer protocol number. Defaults to UDP.

        dscp_ecn:
            Combined DSCP/ECN byte.

        dont_fragment:
            Whether to set the IPv4 Don't Fragment flag.

    Returns:
        Encoded 20-byte IPv4 header.
    """
    if payload_length < 0:
        raise ValueError(f"Invalid IPv4 payload length: {payload_length}")

    if not 0 <= ttl <= 255:
        raise ValueError(f"Invalid IPv4 TTL: {ttl}")

    if not 0 <= dscp_ecn <= 255:
        raise ValueError(f"Invalid DSCP/ECN byte: {dscp_ecn}")

    version_ihl = (IP_VERSION << 4) | IP_IHL_NO_OPTIONS
    total_length = IP_HEADER_LENGTH + int(payload_length)

    if total_length > 0xFFFF:
        raise ValueError(f"IPv4 packet too large: total_length={total_length}")

    flags_fragment = IP_DONT_FRAGMENT if dont_fragment else 0

    src_ip_bytes = ipv4_to_bytes(src_ip)
    dst_ip_bytes = ipv4_to_bytes(dst_ip)

    header_wo_checksum = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        dscp_ecn,
        total_length,
        identification & 0xFFFF,
        flags_fragment,
        protocol & 0xFF if False else ttl & 0xFF,
        protocol & 0xFF,
        0,
        src_ip_bytes,
        dst_ip_bytes,
    )

    # Repack correctly with TTL and protocol in their defined fields.
    header_wo_checksum = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        dscp_ecn,
        total_length,
        identification & 0xFFFF,
        flags_fragment,
        ttl & 0xFF,
        protocol & 0xFF,
        0,
        src_ip_bytes,
        dst_ip_bytes,
    )

    checksum = compute_internet_checksum(header_wo_checksum)

    return struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        dscp_ecn,
        total_length,
        identification & 0xFFFF,
        flags_fragment,
        ttl & 0xFF,
        protocol & 0xFF,
        checksum,
        src_ip_bytes,
        dst_ip_bytes,
    )


def build_udp_header(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    """
    Build a UDP header including its checksum.

    Args:
        src_ip:
            Source IPv4 address.

        dst_ip:
            Destination IPv4 address.

        src_port:
            Source UDP port.

        dst_port:
            Destination UDP port.

        payload:
            Raw UDP payload.

    Returns:
        Encoded 8-byte UDP header.
    """
    src_port = validate_port(src_port)
    dst_port = validate_port(dst_port)

    udp_length = UDP_HEADER_LENGTH + len(payload)
    if udp_length > 0xFFFF:
        raise ValueError(f"UDP packet too large: length={udp_length}")

    header_wo_checksum = struct.pack(
        "!HHHH",
        src_port,
        dst_port,
        udp_length,
        0,
    )

    pseudo_header = struct.pack(
        "!4s4sBBH",
        ipv4_to_bytes(src_ip),
        ipv4_to_bytes(dst_ip),
        0,
        IPPROTO_UDP,
        udp_length,
    )

    checksum = compute_internet_checksum(
        pseudo_header + header_wo_checksum + payload
    )

    # For IPv4 UDP, a computed zero checksum is transmitted as all ones.
    if checksum == 0:
        checksum = 0xFFFF

    return struct.pack(
        "!HHHH",
        src_port,
        dst_port,
        udp_length,
        checksum,
    )


# ------------------------------------------------------------------------------
# Full frame builders
# ------------------------------------------------------------------------------
def build_udp_frame(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    *,
    vlan_id: Optional[int] = None,
    identification: int = 0,
    ttl: int = IP_DEFAULT_TTL,
) -> bytes:
    """
    Build a complete Ethernet/IPv4/UDP frame.

    This is the primary helper expected to be used by higher-level BBMM
    logic when converting a BVLL payload into a raw Packet-Out buffer.

    Args:
        src_mac:
            Source Ethernet MAC address.

        dst_mac:
            Destination Ethernet MAC address.

        src_ip:
            Source IPv4 address.

        dst_ip:
            Destination IPv4 address.

        src_port:
            Source UDP port.

        dst_port:
            Destination UDP port.

        payload:
            Raw UDP payload, such as a BVLL packet.

        vlan_id:
            Optional VLAN identifier. If omitted, a plain Ethernet
            header is used.

        identification:
            IPv4 identification field.

        ttl:
            IPv4 TTL value.

    Returns:
        Raw bytes of the complete Ethernet frame.
    """
    udp_header = build_udp_header(src_ip, dst_ip, src_port, dst_port, payload)
    ip_payload = udp_header + payload

    ip_header = build_ipv4_header(
        src_ip=src_ip,
        dst_ip=dst_ip,
        payload_length=len(ip_payload),
        identification=identification,
        ttl=ttl,
        protocol=IPPROTO_UDP,
    )

    if vlan_id is None:
        eth_header = build_ethernet_header(src_mac, dst_mac)
    else:
        eth_header = build_vlan_ethernet_header(src_mac, dst_mac, vlan_id)

    return eth_header + ip_header + ip_payload


def build_broadcast_frame(
    src_mac: str,
    src_ip: str,
    subnet_broadcast: str,
    udp_port: int,
    payload: bytes,
    *,
    vlan_id: Optional[int] = None,
    identification: int = 0,
    ttl: int = IP_DEFAULT_TTL,
) -> bytes:
    """
    Build a broadcast Ethernet/IPv4/UDP frame.

    The destination Ethernet address is always the all-ones broadcast
    address, while the IPv4 destination should typically be the subnet's
    directed broadcast address.

    Args:
        src_mac:
            Source Ethernet MAC address.

        src_ip:
            Source IPv4 address.

        subnet_broadcast:
            IPv4 directed broadcast address for the target subnet.

        udp_port:
            Source and destination UDP port. For BACnet/IP this is
            typically 47808.

        payload:
            Raw UDP payload, such as an Original-Broadcast-NPDU BVLL.

        vlan_id:
            Optional VLAN identifier.

        identification:
            IPv4 identification field.

        ttl:
            IPv4 TTL value.

    Returns:
        Raw bytes of the complete Ethernet broadcast frame.
    """
    validate_port(udp_port)

    return build_udp_frame(
        src_mac=src_mac,
        dst_mac=ETHERNET_BROADCAST,
        src_ip=src_ip,
        dst_ip=subnet_broadcast,
        src_port=udp_port,
        dst_port=udp_port,
        payload=payload,
        vlan_id=vlan_id,
        identification=identification,
        ttl=ttl,
    )


def build_bacnet_unicast_frame(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    payload: bytes,
    *,
    src_port: int = BACNET_IP_UDP_PORT,
    dst_port: int = BACNET_IP_UDP_PORT,
    vlan_id: Optional[int] = None,
    identification: int = 0,
    ttl: int = IP_DEFAULT_TTL,
) -> bytes:
    """
    Build a unicast BACnet/IP Ethernet frame.

    Args:
        src_mac:
            Source Ethernet MAC address.

        dst_mac:
            Destination Ethernet MAC address.

        src_ip:
            Source IPv4 address.

        dst_ip:
            Destination IPv4 address.

        payload:
            BVLL payload to encapsulate.

        src_port:
            Source UDP port.

        dst_port:
            Destination UDP port.

        vlan_id:
            Optional VLAN identifier.

        identification:
            IPv4 identification field.

        ttl:
            IPv4 TTL value.

    Returns:
        Raw bytes of the complete Ethernet frame.
    """
    return build_udp_frame(
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        payload=payload,
        vlan_id=vlan_id,
        identification=identification,
        ttl=ttl,
    )


def build_bacnet_broadcast_frame(
    src_mac: str,
    src_ip: str,
    subnet_broadcast: str,
    payload: bytes,
    *,
    udp_port: int = BACNET_IP_UDP_PORT,
    vlan_id: Optional[int] = None,
    identification: int = 0,
    ttl: int = IP_DEFAULT_TTL,
) -> bytes:
    """
    Build a BACnet/IP broadcast Ethernet frame.

    Args:
        src_mac:
            Source Ethernet MAC address.

        src_ip:
            Source IPv4 address.

        subnet_broadcast:
            Directed broadcast IPv4 address for the destination subnet.

        payload:
            BVLL payload to encapsulate.

        udp_port:
            BACnet/IP UDP port.

        vlan_id:
            Optional VLAN identifier.

        identification:
            IPv4 identification field.

        ttl:
            IPv4 TTL value.

    Returns:
        Raw bytes of the complete Ethernet broadcast frame.
    """
    return build_broadcast_frame(
        src_mac=src_mac,
        src_ip=src_ip,
        subnet_broadcast=subnet_broadcast,
        udp_port=udp_port,
        payload=payload,
        vlan_id=vlan_id,
        identification=identification,
        ttl=ttl,
    )


# ------------------------------------------------------------------------------
# Broadcast and network helpers
# ------------------------------------------------------------------------------
def network_broadcast_address(cidr: str) -> str:
    """
    Compute the directed broadcast address of an IPv4 network.

    Args:
        cidr:
            IPv4 network in CIDR notation, such as "192.168.10.0/24".

    Returns:
        Directed broadcast IPv4 address as a string.
    """
    network = ipaddress.ip_network(cidr, strict=False)
    if network.version != 4:
        raise ValueError(f"Only IPv4 networks are supported: {cidr}")
    return str(network.broadcast_address)


def is_limited_broadcast(ip: str) -> bool:
    """
    Check whether the address is the IPv4 limited broadcast address.

    Args:
        ip:
            IPv4 address string.

    Returns:
        True if the address is 255.255.255.255.
    """
    return ip.strip() == IPV4_LIMITED_BROADCAST


def is_directed_broadcast(ip: str, cidr: Optional[str] = None) -> bool:
    """
    Check whether an IPv4 address is a valid broadcast destination.

    If a CIDR is provided, the function checks whether the IP equals the
    directed broadcast address of that network. If no CIDR is provided,
    the function performs a lightweight syntactic check and accepts the
    limited broadcast address as well.

    Args:
        ip:
            IPv4 address string.

        cidr:
            Optional IPv4 network in CIDR notation.

    Returns:
        True if the address is considered a broadcast address under the
        supplied validation mode.
    """
    addr = ipaddress.ip_address(ip)
    if addr.version != 4 or addr.is_multicast:
        return False

    if cidr is None:
        return is_limited_broadcast(ip) or str(addr).endswith(".255")

    network = ipaddress.ip_network(cidr, strict=False)
    if network.version != 4:
        return False

    return str(addr) == str(network.broadcast_address)


# ------------------------------------------------------------------------------
# Public exports
# ------------------------------------------------------------------------------
__all__ = [
    "BACNET_IP_UDP_PORT",
    "ETHERNET_BROADCAST",
    "ETHERTYPE_IPV4",
    "ETHERTYPE_VLAN",
    "IPPROTO_UDP",
    "IP_DEFAULT_TTL",
    "build_ethernet_header",
    "build_vlan_ethernet_header",
    "build_ipv4_header",
    "build_udp_header",
    "build_udp_frame",
    "build_broadcast_frame",
    "build_bacnet_unicast_frame",
    "build_bacnet_broadcast_frame",
    "compute_internet_checksum",
    "ipv4_to_bytes",
    "mac_to_bytes",
    "normalize_mac",
    "network_broadcast_address",
    "is_directed_broadcast",
    "is_limited_broadcast",
    "validate_port",
]
