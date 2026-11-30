# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

# ==============================================================================
# File: bbmm/apdu.py
# Description: BACnet APDU Parser and Service Choice Decoder
# Author: Mosavi
# ==============================================================================

from __future__ import annotations

# ------------------------------------------------------------------------------
# Standard library imports
# ------------------------------------------------------------------------------

from dataclasses import dataclass
from typing import Dict, Optional


# ==============================================================================
# BACNET APDU PDU TYPE CONSTANTS
# ==============================================================================

PDU_TYPE_CONFIRMED_REQUEST = 0
PDU_TYPE_UNCONFIRMED_REQUEST = 1
PDU_TYPE_SIMPLE_ACK = 2
PDU_TYPE_COMPLEX_ACK = 3
PDU_TYPE_SEGMENT_ACK = 4
PDU_TYPE_ERROR = 5
PDU_TYPE_REJECT = 6
PDU_TYPE_ABORT = 7


PDU_TYPE_NAMES: Dict[int, str] = {
    PDU_TYPE_CONFIRMED_REQUEST: "Confirmed-Request",
    PDU_TYPE_UNCONFIRMED_REQUEST: "Unconfirmed-Request",
    PDU_TYPE_SIMPLE_ACK: "Simple-ACK",
    PDU_TYPE_COMPLEX_ACK: "Complex-ACK",
    PDU_TYPE_SEGMENT_ACK: "Segment-ACK",
    PDU_TYPE_ERROR: "Error",
    PDU_TYPE_REJECT: "Reject",
    PDU_TYPE_ABORT: "Abort",
}


# ==============================================================================
# APDU CONTROL-BYTE BIT MASKS
# ==============================================================================

# Confirmed-Request and Complex-ACK
APDU_SEGMENTED_MESSAGE_MASK = 0x08
APDU_MORE_FOLLOWS_MASK = 0x04

# Confirmed-Request
APDU_SEGMENTED_RESPONSE_ACCEPTED_MASK = 0x02

# Segment-ACK
APDU_NEGATIVE_ACK_MASK = 0x08

# Segment-ACK and Abort
APDU_SERVER_MASK = 0x01

# Segment-ACK
APDU_SEGMENT_ACK_SERVER_MASK = 0x04


# ==============================================================================
# CONFIRMED SERVICE CHOICE NAMES
# ==============================================================================

# Choices 0-32 are the commonly implemented BACnet confirmed services.
# Additional known choices are included below.
#
# A service choice not listed here is still returned numerically by the parser.
# It is not treated as a malformed APDU merely because its name is unknown.

CONFIRMED_SERVICE_NAMES: Dict[int, str] = {
    0: "AcknowledgeAlarm",
    1: "ConfirmedCOVNotification",
    2: "ConfirmedEventNotification",
    3: "GetAlarmSummary",
    4: "GetEnrollmentSummary",
    5: "SubscribeCOV",
    6: "AtomicReadFile",
    7: "AtomicWriteFile",
    8: "AddListElement",
    9: "RemoveListElement",
    10: "CreateObject",
    11: "DeleteObject",
    12: "ReadProperty",
    13: "ReadPropertyConditional",
    14: "ReadPropertyMultiple",
    15: "WriteProperty",
    16: "WritePropertyMultiple",
    17: "DeviceCommunicationControl",
    18: "ConfirmedPrivateTransfer",
    19: "ConfirmedTextMessage",
    20: "ReinitializeDevice",
    21: "VTOpen",
    22: "VTClose",
    23: "VTData",
    24: "Authenticate",
    25: "RequestKey",
    26: "ReadRange",
    27: "LifeSafetyOperation",
    28: "SubscribeCOVProperty",
    29: "GetEventInformation",
    30: "WriteGroup",
    31: "SubscribeCOVPropertyMultiple",
    32: "ConfirmedCOVNotificationMultiple",

    # Later additions with known current choice values
    44: "ConfirmedAuditNotification",
    45: "AuditLogQuery",
    49: "AuthRequest",
}


# ==============================================================================
# UNCONFIRMED SERVICE CHOICE NAMES
# ==============================================================================

UNCONFIRMED_SERVICE_NAMES: Dict[int, str] = {
    0: "I-Am",
    1: "I-Have",
    2: "UnconfirmedCOVNotification",
    3: "UnconfirmedEventNotification",
    4: "UnconfirmedPrivateTransfer",
    5: "UnconfirmedTextMessage",
    6: "TimeSynchronization",
    7: "Who-Has",
    8: "Who-Is",
    9: "UTCTimeSynchronization",
    10: "WriteGroup",
    11: "UnconfirmedCOVNotificationMultiple",

    # Later additions with known current choice values
    46: "UnconfirmedAuditNotification",
    47: "Who-Am-I",
    48: "You-Are",
}


# ==============================================================================
# APDU DATA MODEL
# ==============================================================================

@dataclass(frozen=True)
class APDU:
    """
    Parsed BACnet APDU.

    The parser decodes the APDU header and keeps the remaining service data
    as raw bytes. It does not decode the service-specific BACnet tags.

    Attributes:
        pdu_type:
            Numeric APDU PDU type, from 0 to 7.

        pdu_name:
            Human-readable APDU PDU type name.

        control_byte:
            The first byte of the APDU.

        invoke_id:
            Invoke ID, when present.

        service_choice:
            Numeric service choice, when present.

        service_name:
            Known service name, or None if the choice is not in the lookup table.

        service_group:
            "confirmed", "unconfirmed", or None.

        payload:
            Remaining service-specific data after the parsed APDU header.

        raw:
            Original APDU bytes.
    """

    pdu_type: int
    pdu_name: str
    control_byte: int
    raw: bytes

    segmented: Optional[bool] = None
    more_follows: Optional[bool] = None
    segmented_response_accepted: Optional[bool] = None

    max_segments_code: Optional[int] = None
    max_apdu_length_code: Optional[int] = None

    invoke_id: Optional[int] = None
    sequence_number: Optional[int] = None

    proposed_window_size: Optional[int] = None
    actual_window_size: Optional[int] = None

    negative_ack: Optional[bool] = None
    server: Optional[bool] = None

    service_choice: Optional[int] = None
    service_name: Optional[str] = None
    service_group: Optional[str] = None

    reason_code: Optional[int] = None
    payload: bytes = b""

    # --------------------------------------------------------------------------
    # Semantic helpers
    # --------------------------------------------------------------------------

    def is_request(self) -> bool:
        """Return True for Confirmed-Request or Unconfirmed-Request."""
        return self.pdu_type in (
            PDU_TYPE_CONFIRMED_REQUEST,
            PDU_TYPE_UNCONFIRMED_REQUEST,
        )

    def is_confirmed_service(self) -> bool:
        """Return True if this APDU carries a confirmed service choice."""
        return self.service_group == "confirmed"

    def is_unconfirmed_service(self) -> bool:
        """Return True if this APDU carries an unconfirmed service choice."""
        return self.service_group == "unconfirmed"

    def is_segmented(self) -> bool:
        """Return whether this APDU is marked as segmented."""
        return self.segmented is True

    def to_dict(self) -> Dict[str, object]:
        """
        Convert the parsed APDU to a JSON-friendly dictionary.

        Byte fields are represented as hexadecimal strings.
        """
        return {
            "pdu_type": self.pdu_type,
            "pdu_name": self.pdu_name,
            "control_byte": self.control_byte,
            "segmented": self.segmented,
            "more_follows": self.more_follows,
            "segmented_response_accepted": (
                self.segmented_response_accepted
            ),
            "max_segments_code": self.max_segments_code,
            "max_apdu_length_code": self.max_apdu_length_code,
            "invoke_id": self.invoke_id,
            "sequence_number": self.sequence_number,
            "proposed_window_size": self.proposed_window_size,
            "actual_window_size": self.actual_window_size,
            "negative_ack": self.negative_ack,
            "server": self.server,
            "service_choice": self.service_choice,
            "service_name": self.service_name,
            "service_group": self.service_group,
            "reason_code": self.reason_code,
            "payload_hex": self.payload.hex(),
            "raw_hex": self.raw.hex(),
        }


# ==============================================================================
# PRIVATE PARSER HELPERS
# ==============================================================================

def _require_length(data: bytes, minimum: int, pdu_name: str) -> None:
    """
    Ensure that data contains at least the required number of bytes.

    Raises:
        ValueError: If the APDU is shorter than the required header.
    """
    if len(data) < minimum:
        raise ValueError(
            f"{pdu_name} APDU is too short: "
            f"expected at least {minimum} bytes, got {len(data)}"
        )


def _service_details(
    pdu_type: int,
    service_choice: int,
) -> tuple[Optional[str], Optional[str]]:
    """
    Return service group and known service name for a PDU type and choice.

    Service Choice values have different meanings in the confirmed and
    unconfirmed service namespaces.
    """
    if pdu_type == PDU_TYPE_UNCONFIRMED_REQUEST:
        return (
            "unconfirmed",
            UNCONFIRMED_SERVICE_NAMES.get(service_choice),
        )

    if pdu_type in (
        PDU_TYPE_CONFIRMED_REQUEST,
        PDU_TYPE_SIMPLE_ACK,
        PDU_TYPE_COMPLEX_ACK,
        PDU_TYPE_ERROR,
    ):
        return (
            "confirmed",
            CONFIRMED_SERVICE_NAMES.get(service_choice),
        )

    return None, None


# ==============================================================================
# PUBLIC APDU PARSER
# ==============================================================================

def parse_apdu(data: bytes) -> APDU:
    """
    Parse a BACnet APDU header and return an APDU object.

    This function parses the PDU type, flags, invoke ID, service choice,
    segmentation fields, and any Reject/Abort reason code. Service-specific
    data is preserved in ``APDU.payload`` as raw bytes.

    Important:
        The input must start at the APDU byte. Do not pass the Ethernet frame,
        BVLL header, or NPDU header to this function. For an application-layer
        NPDU, pass the NPDU payload containing the APDU bytes.

    Args:
        data:
            Raw APDU bytes.

    Returns:
        APDU:
            Parsed APDU object.

    Raises:
        TypeError:
            If data is not bytes-like.

        ValueError:
            If the APDU is empty, has an unsupported PDU type, or is truncated.

    Notes:
        This parser handles individual APDU headers. It does not reassemble
        multi-segment APDUs or decode service-specific BACnet tags.
    """

    # --------------------------------------------------------------------------
    # Validate and normalize input
    # --------------------------------------------------------------------------

    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("APDU data must be bytes-like")

    data = bytes(data)

    if not data:
        raise ValueError("APDU data is empty")

    # --------------------------------------------------------------------------
    # Decode PDU type from the high nibble of the first byte
    # --------------------------------------------------------------------------

    control_byte = data[0]
    pdu_type = (control_byte >> 4) & 0x0F

    if pdu_type not in PDU_TYPE_NAMES:
        raise ValueError(f"Unsupported BACnet APDU PDU type: {pdu_type}")

    pdu_name = PDU_TYPE_NAMES[pdu_type]

    # --------------------------------------------------------------------------
    # Confirmed-Request
    #
    # Unsegmented:
    #   Byte 0: PDU type and flags
    #   Byte 1: max-segments / max-APDU-length codes
    #   Byte 2: invoke ID
    #   Byte 3: service choice
    #   Byte 4+: service parameters
    #
    # Segmented:
    #   Byte 0: PDU type and flags
    #   Byte 1: max-segments / max-APDU-length codes
    #   Byte 2: invoke ID
    #   Byte 3: sequence number
    #   Byte 4: proposed window size
    #   Byte 5: service choice
    #   Byte 6+: segment data
    # --------------------------------------------------------------------------

    if pdu_type == PDU_TYPE_CONFIRMED_REQUEST:
        segmented = bool(control_byte & APDU_SEGMENTED_MESSAGE_MASK)
        more_follows = bool(control_byte & APDU_MORE_FOLLOWS_MASK)
        segmented_response_accepted = bool(
            control_byte & APDU_SEGMENTED_RESPONSE_ACCEPTED_MASK
        )

        _require_length(
            data,
            6 if segmented else 4,
            pdu_name,
        )

        max_segments_code = (data[1] >> 4) & 0x0F
        max_apdu_length_code = data[1] & 0x0F
        invoke_id = data[2]

        if segmented:
            sequence_number = data[3]
            proposed_window_size = data[4]
            service_offset = 5
            payload_offset = 6
        else:
            sequence_number = None
            proposed_window_size = None
            service_offset = 3
            payload_offset = 4

        service_choice = data[service_offset]
        service_group, service_name = _service_details(
            pdu_type,
            service_choice,
        )

        return APDU(
            pdu_type=pdu_type,
            pdu_name=pdu_name,
            control_byte=control_byte,
            raw=data,
            segmented=segmented,
            more_follows=more_follows,
            segmented_response_accepted=(
                segmented_response_accepted
            ),
            max_segments_code=max_segments_code,
            max_apdu_length_code=max_apdu_length_code,
            invoke_id=invoke_id,
            sequence_number=sequence_number,
            proposed_window_size=proposed_window_size,
            service_choice=service_choice,
            service_name=service_name,
            service_group=service_group,
            payload=data[payload_offset:],
        )

    # --------------------------------------------------------------------------
    # Unconfirmed-Request
    #
    # Byte 0: PDU type and reserved bits
    # Byte 1: service choice
    # Byte 2+: service parameters
    # --------------------------------------------------------------------------

    if pdu_type == PDU_TYPE_UNCONFIRMED_REQUEST:
        _require_length(data, 2, pdu_name)

        service_choice = data[1]
        service_group, service_name = _service_details(
            pdu_type,
            service_choice,
        )

        return APDU(
            pdu_type=pdu_type,
            pdu_name=pdu_name,
            control_byte=control_byte,
            raw=data,
            service_choice=service_choice,
            service_name=service_name,
            service_group=service_group,
            payload=data[2:],
        )

    # --------------------------------------------------------------------------
    # Simple-ACK
    #
    # Byte 0: PDU type
    # Byte 1: invoke ID
    # Byte 2: service choice
    # Byte 3+: normally empty
    # --------------------------------------------------------------------------

    if pdu_type == PDU_TYPE_SIMPLE_ACK:
        _require_length(data, 3, pdu_name)

        invoke_id = data[1]
        service_choice = data[2]
        service_group, service_name = _service_details(
            pdu_type,
            service_choice,
        )

        return APDU(
            pdu_type=pdu_type,
            pdu_name=pdu_name,
            control_byte=control_byte,
            raw=data,
            invoke_id=invoke_id,
            service_choice=service_choice,
            service_name=service_name,
            service_group=service_group,
            payload=data[3:],
        )

    # --------------------------------------------------------------------------
    # Complex-ACK
    #
    # Unsegmented:
    #   Byte 0: PDU type and flags
    #   Byte 1: invoke ID
    #   Byte 2: service choice
    #   Byte 3+: service data
    #
    # Segmented:
    #   Byte 0: PDU type and flags
    #   Byte 1: invoke ID
    #   Byte 2: sequence number
    #   Byte 3: proposed window size
    #   Byte 4: service choice
    #   Byte 5+: segment data
    # --------------------------------------------------------------------------

    if pdu_type == PDU_TYPE_COMPLEX_ACK:
        segmented = bool(control_byte & APDU_SEGMENTED_MESSAGE_MASK)
        more_follows = bool(control_byte & APDU_MORE_FOLLOWS_MASK)

        _require_length(
            data,
            5 if segmented else 3,
            pdu_name,
        )

        invoke_id = data[1]

        if segmented:
            sequence_number = data[2]
            proposed_window_size = data[3]
            service_offset = 4
            payload_offset = 5
        else:
            sequence_number = None
            proposed_window_size = None
            service_offset = 2
            payload_offset = 3

        service_choice = data[service_offset]
        service_group, service_name = _service_details(
            pdu_type,
            service_choice,
        )

        return APDU(
            pdu_type=pdu_type,
            pdu_name=pdu_name,
            control_byte=control_byte,
            raw=data,
            segmented=segmented,
            more_follows=more_follows,
            invoke_id=invoke_id,
            sequence_number=sequence_number,
            proposed_window_size=proposed_window_size,
            service_choice=service_choice,
            service_name=service_name,
            service_group=service_group,
            payload=data[payload_offset:],
        )

    # --------------------------------------------------------------------------
    # Segment-ACK
    #
    # Byte 0: PDU type, negative-ACK and server flags
    # Byte 1: invoke ID
    # Byte 2: sequence number
    # Byte 3: actual window size
    # --------------------------------------------------------------------------

    if pdu_type == PDU_TYPE_SEGMENT_ACK:
        _require_length(data, 4, pdu_name)

        return APDU(
            pdu_type=pdu_type,
            pdu_name=pdu_name,
            control_byte=control_byte,
            raw=data,
            invoke_id=data[1],
            sequence_number=data[2],
            actual_window_size=data[3],
            negative_ack=bool(
                control_byte & APDU_NEGATIVE_ACK_MASK
            ),
            server=bool(
                control_byte & APDU_SEGMENT_ACK_SERVER_MASK
            ),
            payload=data[4:],
        )

    # --------------------------------------------------------------------------
    # Error
    #
    # Byte 0: PDU type
    # Byte 1: invoke ID
    # Byte 2: service choice
    # Byte 3+: error class, error code, and optional data
    # --------------------------------------------------------------------------

    if pdu_type == PDU_TYPE_ERROR:
        _require_length(data, 3, pdu_name)

        invoke_id = data[1]
        service_choice = data[2]
        service_group, service_name = _service_details(
            pdu_type,
            service_choice,
        )

        return APDU(
            pdu_type=pdu_type,
            pdu_name=pdu_name,
            control_byte=control_byte,
            raw=data,
            invoke_id=invoke_id,
            service_choice=service_choice,
            service_name=service_name,
            service_group=service_group,
            payload=data[3:],
        )

    # --------------------------------------------------------------------------
    # Reject
    #
    # Byte 0: PDU type
    # Byte 1: invoke ID
    # Byte 2: reject reason
    # Byte 3+: normally empty
    # --------------------------------------------------------------------------

    if pdu_type == PDU_TYPE_REJECT:
        _require_length(data, 3, pdu_name)

        return APDU(
            pdu_type=pdu_type,
            pdu_name=pdu_name,
            control_byte=control_byte,
            raw=data,
            invoke_id=data[1],
            reason_code=data[2],
            payload=data[3:],
        )

    # --------------------------------------------------------------------------
    # Abort
    #
    # Byte 0: PDU type and server flag
    # Byte 1: invoke ID
    # Byte 2: abort reason
    # Byte 3+: normally empty
    # --------------------------------------------------------------------------

    if pdu_type == PDU_TYPE_ABORT:
        _require_length(data, 3, pdu_name)

        return APDU(
            pdu_type=pdu_type,
            pdu_name=pdu_name,
            control_byte=control_byte,
            raw=data,
            invoke_id=data[1],
            server=bool(control_byte & APDU_SERVER_MASK),
            reason_code=data[2],
            payload=data[3:],
        )

    # This line should not normally be reached because all 8 PDU types
    # are handled above.
    raise ValueError(f"APDU PDU type is not implemented: {pdu_type}")


# ==============================================================================
# PUBLIC HELPER FUNCTIONS
# ==============================================================================

def get_apdu_pdu_type(data: bytes) -> int:
    """
    Return the numeric PDU type from the first APDU byte.

    Args:
        data:
            Raw APDU bytes.

    Returns:
        int:
            PDU type value from 0 to 7.

    Raises:
        TypeError:
            If data is not bytes-like.

        ValueError:
            If data is empty or contains an unsupported PDU type.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("APDU data must be bytes-like")

    data = bytes(data)

    if not data:
        raise ValueError("APDU data is empty")

    pdu_type = (data[0] >> 4) & 0x0F

    if pdu_type not in PDU_TYPE_NAMES:
        raise ValueError(f"Unsupported BACnet APDU PDU type: {pdu_type}")

    return pdu_type


def get_service_choice_name(
    pdu_type: int,
    service_choice: int,
) -> Optional[str]:
    """
    Return the known service name for a PDU type and service choice.

    Returns None when the numeric choice is not in the local name tables.
    """
    if pdu_type not in PDU_TYPE_NAMES:
        return None

    service_group, service_name = _service_details(
        pdu_type,
        service_choice,
    )

    if service_group is None:
        return None

    return service_name
