# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

# ==============================================================================
# File: bbmm/npdu.py
# Description: BACnet NPDU Deep Packet Inspection (DPI) Module
# Author: Mosavi
# ==============================================================================
from __future__ import annotations

# --------------------------------------------------------------------
# Standard library imports
# --------------------------------------------------------------------
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


# --------------------------------------------------------------------
# BACnet NPDU protocol constants
# --------------------------------------------------------------------
BACNET_PROTOCOL_VERSION = 0x01


# --------------------------------------------------------------------
# NPDU control octet bit masks
# --------------------------------------------------------------------
CONTROL_NETWORK_LAYER_MESSAGE = 0x80
CONTROL_DESTINATION_SPECIFIED = 0x20
CONTROL_SOURCE_SPECIFIED = 0x08
CONTROL_EXPECTING_REPLY = 0x04
CONTROL_PRIORITY_MASK = 0x03


# --------------------------------------------------------------------
# NPDU priority values
# --------------------------------------------------------------------
PRIORITY_NORMAL = 0x00
PRIORITY_URGENT = 0x01
PRIORITY_CRITICAL_EQUIPMENT = 0x02
PRIORITY_LIFE_SAFETY = 0x03


# --------------------------------------------------------------------
# BACnet network layer message types
# --------------------------------------------------------------------
NETWORK_MESSAGE_WHO_IS_ROUTER_TO_NETWORK = 0x00
NETWORK_MESSAGE_I_AM_ROUTER_TO_NETWORK = 0x01
NETWORK_MESSAGE_I_COULD_BE_ROUTER_TO_NETWORK = 0x02
NETWORK_MESSAGE_REJECT_MESSAGE_TO_NETWORK = 0x03
NETWORK_MESSAGE_ROUTER_BUSY_TO_NETWORK = 0x04
NETWORK_MESSAGE_ROUTER_AVAILABLE_TO_NETWORK = 0x05
NETWORK_MESSAGE_INIT_RT_TABLE = 0x06
NETWORK_MESSAGE_INIT_RT_TABLE_ACK = 0x07
NETWORK_MESSAGE_ESTABLISH_CONNECTION_TO_NETWORK = 0x08
NETWORK_MESSAGE_DISCONNECT_CONNECTION_TO_NETWORK = 0x09
NETWORK_MESSAGE_CHALLENGE_REQUEST = 0x0A
NETWORK_MESSAGE_SECURITY_PAYLOAD = 0x0B
NETWORK_MESSAGE_SECURITY_RESPONSE = 0x0C
NETWORK_MESSAGE_REQUEST_KEY_UPDATE = 0x0D
NETWORK_MESSAGE_UPDATE_KEY_SET = 0x0E
NETWORK_MESSAGE_UPDATE_DISTRIBUTION_KEY = 0x0F
NETWORK_MESSAGE_REQUEST_MASTER_KEY = 0x10
NETWORK_MESSAGE_SET_MASTER_KEY = 0x11
NETWORK_MESSAGE_WHAT_IS_NETWORK_NUMBER = 0x12
NETWORK_MESSAGE_NETWORK_NUMBER_IS = 0x13

# --------------------------------------------------------------------
# Proprietary network message threshold
# --------------------------------------------------------------------
PROPRIETARY_NETWORK_MESSAGE_MIN = 0x80


# --------------------------------------------------------------------
# Human-readable lookup tables
# --------------------------------------------------------------------
PRIORITY_NAMES: Dict[int, str] = {
    PRIORITY_NORMAL: "normal",
    PRIORITY_URGENT: "urgent",
    PRIORITY_CRITICAL_EQUIPMENT: "critical_equipment",
    PRIORITY_LIFE_SAFETY: "life_safety",
}

NETWORK_MESSAGE_NAMES: Dict[int, str] = {
    NETWORK_MESSAGE_WHO_IS_ROUTER_TO_NETWORK: "who_is_router_to_network",
    NETWORK_MESSAGE_I_AM_ROUTER_TO_NETWORK: "i_am_router_to_network",
    NETWORK_MESSAGE_I_COULD_BE_ROUTER_TO_NETWORK: "i_could_be_router_to_network",
    NETWORK_MESSAGE_REJECT_MESSAGE_TO_NETWORK: "reject_message_to_network",
    NETWORK_MESSAGE_ROUTER_BUSY_TO_NETWORK: "router_busy_to_network",
    NETWORK_MESSAGE_ROUTER_AVAILABLE_TO_NETWORK: "router_available_to_network",
    NETWORK_MESSAGE_INIT_RT_TABLE: "initialize_routing_table",
    NETWORK_MESSAGE_INIT_RT_TABLE_ACK: "initialize_routing_table_ack",
    NETWORK_MESSAGE_ESTABLISH_CONNECTION_TO_NETWORK: "establish_connection_to_network",
    NETWORK_MESSAGE_DISCONNECT_CONNECTION_TO_NETWORK: "disconnect_connection_to_network",
    NETWORK_MESSAGE_CHALLENGE_REQUEST: "challenge_request",
    NETWORK_MESSAGE_SECURITY_PAYLOAD: "security_payload",
    NETWORK_MESSAGE_SECURITY_RESPONSE: "security_response",
    NETWORK_MESSAGE_REQUEST_KEY_UPDATE: "request_key_update",
    NETWORK_MESSAGE_UPDATE_KEY_SET: "update_key_set",
    NETWORK_MESSAGE_UPDATE_DISTRIBUTION_KEY: "update_distribution_key",
    NETWORK_MESSAGE_REQUEST_MASTER_KEY: "request_master_key",
    NETWORK_MESSAGE_SET_MASTER_KEY: "set_master_key",
    NETWORK_MESSAGE_WHAT_IS_NETWORK_NUMBER: "what_is_network_number",
    NETWORK_MESSAGE_NETWORK_NUMBER_IS: "network_number_is",
}


# --------------------------------------------------------------------
# Data models
# --------------------------------------------------------------------
@dataclass(frozen=True)
class NPDUAddress:
    """
    Represents a BACnet network-layer address embedded in NPCI.

    Attributes:
        network:
            BACnet network number (DNET or SNET).

        mac_len:
            Length of the MAC-layer address field in bytes.

        mac:
            Raw MAC-layer address bytes as carried inside the NPDU.

    Notes:
        - For global broadcast destinations, `network` is typically 0xFFFF
          and `mac_len` is 0 with an empty `mac`.
        - For IP-based BACnet routing scenarios, the MAC bytes may encode
          an IPv4/UDP tuple depending on the router implementation.
    """

    network: int
    mac_len: int
    mac: bytes

    def is_global_broadcast(self) -> bool:
        """
        Return True if this address represents a global broadcast target.
        """
        return self.network == 0xFFFF and self.mac_len == 0 and self.mac == b""

    def is_remote_broadcast(self) -> bool:
        """
        Return True if this address represents a remote broadcast target.

        In BACnet NPDU encoding, remote broadcast is indicated by:
            - a specific destination network number
            - zero destination MAC length
        """
        return self.network != 0xFFFF and self.mac_len == 0

    def is_remote_station(self) -> bool:
        """
        Return True if this address represents a specific remote station.
        """
        return self.mac_len > 0

    def to_dict(self) -> Dict[str, object]:
        """
        Return a serializable representation of the address.
        """
        return {
            "network": self.network,
            "mac_len": self.mac_len,
            "mac_hex": self.mac.hex(),
            "is_global_broadcast": self.is_global_broadcast(),
            "is_remote_broadcast": self.is_remote_broadcast(),
            "is_remote_station": self.is_remote_station(),
        }


@dataclass(frozen=True)
class NPDU:
    """
    Represents a parsed BACnet NPDU.

    Attributes:
        version:
            BACnet protocol version. For current BACnet/IP traffic this
            is expected to be 0x01.

        control:
            Raw NPCI control octet.

        destination:
            Optional destination network-layer address.

        source:
            Optional source network-layer address.

        hop_count:
            Optional hop count. Present only when destination is specified.

        message_type:
            Optional network layer message type. Present only when the
            network-layer-message control bit is set.

        vendor_id:
            Optional vendor ID. Present only for proprietary network
            layer messages (message type >= 0x80).

        payload:
            Remaining NPDU payload:
                - APDU bytes for application traffic
                - message-specific payload for network layer messages
    """

    version: int
    control: int
    destination: Optional[NPDUAddress]
    source: Optional[NPDUAddress]
    hop_count: Optional[int]
    message_type: Optional[int]
    vendor_id: Optional[int]
    payload: bytes

    def is_network_layer_message(self) -> bool:
        """
        Return True if this NPDU carries a BACnet network layer message.
        """
        return bool(self.control & CONTROL_NETWORK_LAYER_MESSAGE)

    def is_application_layer_message(self) -> bool:
        """
        Return True if this NPDU carries an application layer payload.
        """
        return not self.is_network_layer_message()

    def has_destination(self) -> bool:
        """
        Return True if a destination address is present in NPCI.
        """
        return self.destination is not None

    def has_source(self) -> bool:
        """
        Return True if a source address is present in NPCI.
        """
        return self.source is not None

    def expects_reply(self) -> bool:
        """
        Return True if the expecting-reply bit is set.
        """
        return bool(self.control & CONTROL_EXPECTING_REPLY)

    def priority(self) -> int:
        """
        Return the raw 2-bit BACnet message priority value.
        """
        return self.control & CONTROL_PRIORITY_MASK

    def priority_name(self) -> str:
        """
        Return a human-readable priority label.
        """
        return PRIORITY_NAMES.get(self.priority(), f"unknown_{self.priority()}")

    def message_type_name(self) -> Optional[str]:
        """
        Return a human-readable network message type label, if applicable.
        """
        if self.message_type is None:
            return None

        if self.message_type >= PROPRIETARY_NETWORK_MESSAGE_MIN:
            return "proprietary_network_message"

        return NETWORK_MESSAGE_NAMES.get(self.message_type, f"unknown_0x{self.message_type:02x}")

    def is_global_broadcast(self) -> bool:
        """
        Return True if the NPDU destination is a global broadcast target.
        """
        return self.destination is not None and self.destination.is_global_broadcast()

    def is_remote_broadcast(self) -> bool:
        """
        Return True if the NPDU destination is a remote broadcast target.
        """
        return self.destination is not None and self.destination.is_remote_broadcast()

    def is_remote_station(self) -> bool:
        """
        Return True if the NPDU destination is a specific remote station.
        """
        return self.destination is not None and self.destination.is_remote_station()

    def is_router_control_message(self) -> bool:
        """
        Return True if this NPDU is one of the router/network management
        messages typically relevant to BBMD/BBMM policy or routing logic.
        """
        return self.is_network_layer_message()

    def to_dict(self) -> Dict[str, object]:
        """
        Return a serializable dictionary describing the parsed NPDU.
        """
        return {
            "version": self.version,
            "control": self.control,
            "control_hex": f"0x{self.control:02x}",
            "is_network_layer_message": self.is_network_layer_message(),
            "is_application_layer_message": self.is_application_layer_message(),
            "expects_reply": self.expects_reply(),
            "priority": self.priority(),
            "priority_name": self.priority_name(),
            "destination": None if self.destination is None else self.destination.to_dict(),
            "source": None if self.source is None else self.source.to_dict(),
            "hop_count": self.hop_count,
            "message_type": self.message_type,
            "message_type_name": self.message_type_name(),
            "vendor_id": self.vendor_id,
            "payload_len": len(self.payload),
            "payload_hex": self.payload.hex(),
        }

    def __repr__(self) -> str:
        """
        Return a concise developer-friendly representation of the NPDU.
        """
        return (
            f"<NPDU ver=0x{self.version:02x} "
            f"ctrl=0x{self.control:02x} "
            f"net_msg={self.is_network_layer_message()} "
            f"dst={self.destination is not None} "
            f"src={self.source is not None} "
            f"hop={self.hop_count} "
            f"msg_type={self.message_type} "
            f"vendor_id={self.vendor_id} "
            f"payload_len={len(self.payload)}>"
        )


# --------------------------------------------------------------------
# Internal parsing helpers
# --------------------------------------------------------------------
def _parse_address(data: bytes, offset: int, label: str) -> Tuple[NPDUAddress, int]:
    """
    Parse a BACnet NPCI address field from the given offset.

    Address format:
        - 2 bytes: network number
        - 1 byte : MAC address length
        - N bytes: MAC address

    Args:
        data:
            Full NPDU bytes.

        offset:
            Start offset of the address structure.

        label:
            Logical label used for clearer error messages.

    Returns:
        A tuple of:
            - parsed NPDUAddress
            - new offset after consuming the address

    Raises:
        ValueError:
            If the data is truncated or internally inconsistent.
    """
    if offset + 3 > len(data):
        raise ValueError(f"NPDU truncated while reading {label} address header")

    network = int.from_bytes(data[offset:offset + 2], "big")
    mac_len = data[offset + 2]
    offset += 3

    if offset + mac_len > len(data):
        raise ValueError(f"NPDU truncated while reading {label} address MAC bytes")

    mac = data[offset:offset + mac_len]
    offset += mac_len

    return NPDUAddress(network=network, mac_len=mac_len, mac=mac), offset


def _build_address(address: NPDUAddress, label: str) -> bytes:
    """
    Encode a BACnet NPCI address structure.

    Args:
        address:
            Address object to encode.

        label:
            Logical label used for clearer error messages.

    Returns:
        Encoded address bytes.

    Raises:
        ValueError:
            If the address fields are invalid.
    """
    if not 0 <= address.network <= 0xFFFF:
        raise ValueError(f"Invalid {label} network number: {address.network}")

    if not 0 <= address.mac_len <= 0xFF:
        raise ValueError(f"Invalid {label} MAC length: {address.mac_len}")

    if len(address.mac) != address.mac_len:
        raise ValueError(
            f"{label} MAC length mismatch: declared={address.mac_len} actual={len(address.mac)}"
        )

    return (
        address.network.to_bytes(2, "big")
        + bytes([address.mac_len])
        + address.mac
    )


def _validate_protocol_version(version: int) -> None:
    """
    Validate the BACnet protocol version.

    Args:
        version:
            Parsed or requested protocol version byte.

    Raises:
        ValueError:
            If the version is not supported.
    """
    if version != BACNET_PROTOCOL_VERSION:
        raise ValueError(f"Unsupported BACnet protocol version: 0x{version:02x}")


def _validate_priority(priority: int) -> None:
    """
    Validate a 2-bit NPDU priority value.

    Args:
        priority:
            Priority value to validate.

    Raises:
        ValueError:
            If the value is outside 0..3.
    """
    if priority not in (
        PRIORITY_NORMAL,
        PRIORITY_URGENT,
        PRIORITY_CRITICAL_EQUIPMENT,
        PRIORITY_LIFE_SAFETY,
    ):
        raise ValueError(f"Invalid NPDU priority: {priority}")


# --------------------------------------------------------------------
# Public parser
# --------------------------------------------------------------------
def parse_npdu(data: bytes) -> NPDU:
    """
    Parse raw BACnet NPDU bytes.

    This parser handles:
        - protocol version
        - control octet
        - destination address (if present)
        - source address (if present)
        - hop count (if destination is present)
        - network layer message type (if applicable)
        - vendor ID for proprietary network messages
        - remaining payload

    Args:
        data:
            Raw NPDU bytes, typically extracted from a BVLL payload.

    Returns:
        A fully parsed NPDU object.

    Raises:
        ValueError:
            If the NPDU is too short, truncated, or structurally invalid.
    """
    if len(data) < 2:
        raise ValueError("NPDU packet too short")

    offset = 0

    version = data[offset]
    _validate_protocol_version(version)
    offset += 1

    control = data[offset]
    offset += 1

    destination = None
    source = None
    hop_count = None
    message_type = None
    vendor_id = None

    if control & CONTROL_DESTINATION_SPECIFIED:
        destination, offset = _parse_address(data, offset, "destination")

    if control & CONTROL_SOURCE_SPECIFIED:
        source, offset = _parse_address(data, offset, "source")

    if destination is not None:
        if offset >= len(data):
            raise ValueError("NPDU truncated while reading hop count")
        hop_count = data[offset]
        offset += 1

    if control & CONTROL_NETWORK_LAYER_MESSAGE:
        if offset >= len(data):
            raise ValueError("NPDU truncated while reading network message type")

        message_type = data[offset]
        offset += 1

        if message_type >= PROPRIETARY_NETWORK_MESSAGE_MIN:
            if offset + 2 > len(data):
                raise ValueError("NPDU truncated while reading proprietary vendor ID")
            vendor_id = int.from_bytes(data[offset:offset + 2], "big")
            offset += 2

    payload = data[offset:]

    return NPDU(
        version=version,
        control=control,
        destination=destination,
        source=source,
        hop_count=hop_count,
        message_type=message_type,
        vendor_id=vendor_id,
        payload=payload,
    )


# --------------------------------------------------------------------
# Control octet helpers
# --------------------------------------------------------------------
def build_control(
    *,
    network_layer_message: bool = False,
    destination_specified: bool = False,
    source_specified: bool = False,
    expecting_reply: bool = False,
    priority: int = PRIORITY_NORMAL,
) -> int:
    """
    Construct the NPDU control octet from semantic flags.

    Args:
        network_layer_message:
            Set if the NPDU carries a network layer message instead of APDU.

        destination_specified:
            Set if DNET/DLEN/DADR are present.

        source_specified:
            Set if SNET/SLEN/SADR are present.

        expecting_reply:
            Set if a reply is expected.

        priority:
            BACnet message priority in the range 0..3.

    Returns:
        Encoded control octet as an integer.
    """
    _validate_priority(priority)

    control = priority & CONTROL_PRIORITY_MASK

    if network_layer_message:
        control |= CONTROL_NETWORK_LAYER_MESSAGE

    if destination_specified:
        control |= CONTROL_DESTINATION_SPECIFIED

    if source_specified:
        control |= CONTROL_SOURCE_SPECIFIED

    if expecting_reply:
        control |= CONTROL_EXPECTING_REPLY

    return control


# --------------------------------------------------------------------
# Public builders
# --------------------------------------------------------------------
def build_npdu(
    *,
    payload: bytes,
    destination: Optional[NPDUAddress] = None,
    source: Optional[NPDUAddress] = None,
    hop_count: Optional[int] = None,
    expecting_reply: bool = False,
    priority: int = PRIORITY_NORMAL,
    version: int = BACNET_PROTOCOL_VERSION,
) -> bytes:
    """
    Build an application-layer BACnet NPDU.

    This builder creates a standard NPDU that carries APDU/application
    payload bytes rather than a network layer control message.

    Args:
        payload:
            Application payload bytes to append after NPCI.

        destination:
            Optional destination network-layer address.

        source:
            Optional source network-layer address.

        hop_count:
            Required when destination is present. Ignored otherwise.

        expecting_reply:
            Whether the expecting-reply bit should be set.

        priority:
            BACnet message priority.

        version:
            BACnet protocol version. Defaults to 0x01.

    Returns:
        Encoded NPDU bytes.

    Raises:
        ValueError:
            If parameters are invalid or inconsistent.
    """
    _validate_protocol_version(version)
    _validate_priority(priority)

    destination_specified = destination is not None
    source_specified = source is not None

    if destination_specified:
        if hop_count is None:
            raise ValueError("hop_count is required when destination is specified")
        if not 0 <= hop_count <= 0xFF:
            raise ValueError(f"Invalid hop_count: {hop_count}")
    else:
        if hop_count is not None:
            raise ValueError("hop_count must not be set when destination is absent")

    control = build_control(
        network_layer_message=False,
        destination_specified=destination_specified,
        source_specified=source_specified,
        expecting_reply=expecting_reply,
        priority=priority,
    )

    encoded = bytearray()
    encoded.append(version)
    encoded.append(control)

    if destination is not None:
        encoded.extend(_build_address(destination, "destination"))

    if source is not None:
        encoded.extend(_build_address(source, "source"))

    if destination is not None:
        encoded.append(hop_count)

    encoded.extend(payload)

    return bytes(encoded)


def build_network_layer_npdu(
    *,
    message_type: int,
    payload: bytes = b"",
    destination: Optional[NPDUAddress] = None,
    source: Optional[NPDUAddress] = None,
    hop_count: Optional[int] = None,
    vendor_id: Optional[int] = None,
    expecting_reply: bool = False,
    priority: int = PRIORITY_NORMAL,
    version: int = BACNET_PROTOCOL_VERSION,
) -> bytes:
    """
    Build a BACnet network-layer-message NPDU.

    Args:
        message_type:
            BACnet network layer message type byte.

        payload:
            Message-specific payload bytes following the message type
            and optional vendor ID.

        destination:
            Optional destination network-layer address.

        source:
            Optional source network-layer address.

        hop_count:
            Required when destination is present. Ignored otherwise.

        vendor_id:
            Required for proprietary network message types (>= 0x80).

        expecting_reply:
            Whether the expecting-reply bit should be set.

        priority:
            BACnet message priority.

        version:
            BACnet protocol version. Defaults to 0x01.

    Returns:
        Encoded network-layer NPDU bytes.

    Raises:
        ValueError:
            If the parameters are invalid or internally inconsistent.
    """
    _validate_protocol_version(version)
    _validate_priority(priority)

    if not 0 <= message_type <= 0xFF:
        raise ValueError(f"Invalid network message type: {message_type}")

    destination_specified = destination is not None
    source_specified = source is not None

    if destination_specified:
        if hop_count is None:
            raise ValueError("hop_count is required when destination is specified")
        if not 0 <= hop_count <= 0xFF:
            raise ValueError(f"Invalid hop_count: {hop_count}")
    else:
        if hop_count is not None:
            raise ValueError("hop_count must not be set when destination is absent")

    if message_type >= PROPRIETARY_NETWORK_MESSAGE_MIN:
        if vendor_id is None:
            raise ValueError("vendor_id is required for proprietary network messages")
        if not 0 <= vendor_id <= 0xFFFF:
            raise ValueError(f"Invalid vendor_id: {vendor_id}")
    else:
        if vendor_id is not None:
            raise ValueError("vendor_id must not be set for standard network messages")

    control = build_control(
        network_layer_message=True,
        destination_specified=destination_specified,
        source_specified=source_specified,
        expecting_reply=expecting_reply,
        priority=priority,
    )

    encoded = bytearray()
    encoded.append(version)
    encoded.append(control)

    if destination is not None:
        encoded.extend(_build_address(destination, "destination"))

    if source is not None:
        encoded.extend(_build_address(source, "source"))

    if destination is not None:
        encoded.append(hop_count)

    encoded.append(message_type)

    if vendor_id is not None:
        encoded.extend(vendor_id.to_bytes(2, "big"))

    encoded.extend(payload)

    return bytes(encoded)


# --------------------------------------------------------------------
# Address factory helpers
# --------------------------------------------------------------------
def make_remote_station(network: int, mac: bytes) -> NPDUAddress:
    """
    Create an NPDU address representing a specific remote station.

    Args:
        network:
            BACnet destination or source network number.

        mac:
            Raw MAC bytes of the remote station.

    Returns:
        NPDUAddress instance.
    """
    return NPDUAddress(network=network, mac_len=len(mac), mac=mac)


def make_remote_broadcast(network: int) -> NPDUAddress:
    """
    Create an NPDU address representing a remote broadcast target.

    Args:
        network:
            BACnet destination network number.

    Returns:
        NPDUAddress instance.
    """
    return NPDUAddress(network=network, mac_len=0, mac=b"")


def make_global_broadcast() -> NPDUAddress:
    """
    Create an NPDU address representing global broadcast.
    """
    return NPDUAddress(network=0xFFFF, mac_len=0, mac=b"")


# --------------------------------------------------------------------
# Inspection helpers for policy and BBMD/BBMM logic
# --------------------------------------------------------------------
def is_application_npdu(data: bytes) -> bool:
    """
    Return True if the raw NPDU carries application-layer payload.
    """
    npdu = parse_npdu(data)
    return npdu.is_application_layer_message()


def is_network_message_npdu(data: bytes) -> bool:
    """
    Return True if the raw NPDU carries a BACnet network layer message.
    """
    npdu = parse_npdu(data)
    return npdu.is_network_layer_message()


def extract_apdu(data: bytes) -> bytes:
    """
    Extract the APDU/application payload from an application NPDU.

    Args:
        data:
            Raw NPDU bytes.

    Returns:
        APDU bytes.

    Raises:
        ValueError:
            If the NPDU is actually a network layer message.
    """
    npdu = parse_npdu(data)

    if npdu.is_network_layer_message():
        raise ValueError("NPDU contains a network layer message, not an APDU")

    return npdu.payload


def npdu_summary(data: bytes) -> Dict[str, object]:
    """
    Parse an NPDU and return a structured summary dictionary.

    This helper is useful for logging, debugging, and policy decisions.
    """
    return parse_npdu(data).to_dict()

