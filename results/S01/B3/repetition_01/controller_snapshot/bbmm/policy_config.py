# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

# ==============================================================================
# File: policy_config.py
# Description: Configuration loader and schema model for BACnet/SDN Policy Engine
# Integrated with NIST SP 800-82 R3 & ISA/IEC 62443 Security Standards.
# ==============================================================================

from __future__ import annotations

# ------------------------------------------------------------------------------
# Standard library imports
# ------------------------------------------------------------------------------
import ipaddress
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# ------------------------------------------------------------------------------
# Third-party library imports (PyYAML)
# ------------------------------------------------------------------------------
try:
    import yaml
except ImportError:
    yaml = None  # Fallback gracefully if yaml is not available


# ==============================================================================
# GLOBAL DEFAULT CONSTANTS
# ==============================================================================
DEFAULT_VERSION: int = 1
DEFAULT_UDP_PORT: int = 47808
DEFAULT_MAX_PAYLOAD_LEN: int = 1476
DEFAULT_MIN_REGISTRATION_TTL: int = 1
DEFAULT_MAX_REGISTRATION_TTL: int = 3600
DEFAULT_REGISTRATION_RATE: float = 5.0
DEFAULT_REGISTRATION_CAPACITY: float = 30.0
DEFAULT_BROADCAST_RATE: float = 600.0
DEFAULT_BROADCAST_CAPACITY: float = 1000.0
DEFAULT_PER_SOURCE_ENABLED: bool = False
DEFAULT_PER_SOURCE_REG_RATE: float = 2.0
DEFAULT_PER_SOURCE_REG_CAPACITY: float = 5.0
DEFAULT_PER_SOURCE_BCAST_RATE: float = 5.0
DEFAULT_PER_SOURCE_BCAST_CAPACITY: float = 10.0


# ==============================================================================
# SAFE PARSING HELPERS
# ==============================================================================

def _as_list(value: Any) -> List[Any]:
    """Ensure that the input is converted to a standard list."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, (tuple, set)):
        return list(value)
    return [value]


def _safe_int(
    value: Any,
    default: int = 0,
    minimum: Optional[int] = None,
    maximum: Optional[int] = None,
) -> int:
    """Safely convert value to integer with optional boundary clamping."""
    try:
        parsed = int(value)
    except (ValueError, TypeError):
        return default

    if minimum is not None and parsed < minimum:
        return minimum
    if maximum is not None and parsed > maximum:
        return maximum
    return parsed


def _safe_float(
    value: Any,
    default: float = 0.0,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
) -> float:
    """Safely convert value to float with optional boundary clamping."""
    try:
        parsed = float(value)
    except (ValueError, TypeError):
        return default

    if minimum is not None and parsed < minimum:
        return minimum
    if maximum is not None and parsed > maximum:
        return maximum
    return parsed


def _normalise_string_list(value: Any) -> List[str]:
    """Convert input into a list of stripped, lower-cased strings."""
    raw_list = _as_list(value)
    result = []
    for item in raw_list:
        if isinstance(item, str):
            cleaned = item.strip()
            if cleaned:
                result.append(cleaned)
    return result


def _parse_ip_addresses(raw_items: Any) -> Set[str]:
    """Parse and validate IP addresses from arbitrary raw input."""
    valid_ips: Set[str] = set()
    for item in _as_list(raw_items):
        if not item:
            continue
        try:
            ip_obj = ipaddress.ip_address(str(item).strip())
            valid_ips.add(str(ip_obj))
        except ValueError:
            continue
    return valid_ips


def _parse_networks(raw_items: Any) -> List[ipaddress.IPv4Network]:
    """Parse and validate CIDR IP networks from raw input."""
    valid_nets: List[ipaddress.IPv4Network] = []
    for item in _as_list(raw_items):
        if not item:
            continue
        try:
            net_obj = ipaddress.ip_network(str(item).strip(), strict=False)
            if isinstance(net_obj, ipaddress.IPv4Network):
                valid_nets.append(net_obj)
        except ValueError:
            continue
    return valid_nets


def _parse_zone_networks(
    raw_zones: Any,
) -> Dict[str, List[ipaddress.IPv4Network]]:
    """Parse ISA/IEC 62443 zone dictionary with network definitions."""
    zone_dict: Dict[str, List[ipaddress.IPv4Network]] = {}
    if not isinstance(raw_zones, dict):
        return zone_dict

    for zone_name, net_list in raw_zones.items():
        if not isinstance(zone_name, str):
            continue
        parsed_nets = _parse_networks(net_list)
        if parsed_nets:
            zone_dict[zone_name.strip()] = parsed_nets

    return zone_dict


# ==============================================================================
# ISA/IEC 62443 CONDUIT DATA MODEL (EXTENDED FULL-STACK DPI)
# ==============================================================================

@dataclass
class ConduitRule:
    """
    ISA/IEC 62443 Conduit Specification Model.
    Supports multi-layer inspection across Layer 3, NPDU, and APDU.
    """
    name: str
    src_zone: str
    dst_zone: str
    action: str = "allow"

    # Endpoints
    allowed_sources: Set[str] = field(default_factory=set)
    denied_sources: Set[str] = field(default_factory=set)

    # NPDU Inspection Controls
    allowed_network_message_types: Set[int] = field(default_factory=set)
    denied_network_message_types: Set[int] = field(default_factory=set)
    max_hop_count: Optional[int] = None

    # APDU Inspection Controls
    allowed_apdu_pdu_types: Set[int] = field(default_factory=set)
    allow_segmented_apdu: Optional[bool] = None

    # APDU Application Services
    allowed_confirmed_services: Set[int] = field(default_factory=set)
    denied_confirmed_services: Set[int] = field(default_factory=set)
    allowed_unconfirmed_services: Set[int] = field(default_factory=set)
    denied_unconfirmed_services: Set[int] = field(default_factory=set)


# ==============================================================================
# CONFIGURATION DATA MODEL
# ==============================================================================

@dataclass
class PolicyConfig:
    """
    Central Security Configuration Model for the BACnet SDN Engine.
    Enforces unified constraints across Transport, BVLL, NPDU, and APDU layers.
    """

    # Core Security Settings
    version: int = DEFAULT_VERSION
    udp_port: int = DEFAULT_UDP_PORT
    max_payload_len: int = DEFAULT_MAX_PAYLOAD_LEN
    fail_closed: bool = True
    default_deny: bool = True
    default_action: str = "deny"
    enable_structured_logging: bool = True

    # Zone Architecture (ISA/IEC 62443)
    zones: Dict[str, List[ipaddress.IPv4Network]] = field(default_factory=dict)

    # Global IP and Subnet ACLs
    allowed_ips: Set[str] = field(default_factory=set)
    denied_ips: Set[str] = field(default_factory=set)
    allowed_networks: List[ipaddress.IPv4Network] = field(default_factory=list)
    denied_networks: List[ipaddress.IPv4Network] = field(default_factory=list)

    # Source & Destination ACLs
    allowed_sources: Set[str] = field(default_factory=set)
    denied_sources: Set[str] = field(default_factory=set)
    allowed_destinations: Set[str] = field(default_factory=set)
    denied_destinations: Set[str] = field(default_factory=set)

    # BVLL Management ACLs
    allowed_functions: Set[int] = field(default_factory=set)
    denied_functions: Set[int] = field(default_factory=set)

    # FDT Parameters
    min_registration_ttl: int = DEFAULT_MIN_REGISTRATION_TTL
    max_registration_ttl: int = DEFAULT_MAX_REGISTRATION_TTL

    # Rate Limiting Parameters
    registration_rate: float = DEFAULT_REGISTRATION_RATE
    registration_capacity: float = DEFAULT_REGISTRATION_CAPACITY
    broadcast_rate: float = DEFAULT_BROADCAST_RATE
    broadcast_capacity: float = DEFAULT_BROADCAST_CAPACITY
    max_packets_per_sec: int = 1000

    per_source_enabled: bool = DEFAULT_PER_SOURCE_ENABLED
    per_source_reg_rate: float = DEFAULT_PER_SOURCE_REG_RATE
    per_source_reg_capacity: float = DEFAULT_PER_SOURCE_REG_CAPACITY
    per_source_bcast_rate: float = DEFAULT_PER_SOURCE_BCAST_RATE
    per_source_bcast_capacity: float = DEFAULT_PER_SOURCE_BCAST_CAPACITY

    max_registers_per_source_per_minute: int = 20
    max_broadcasts_per_source_per_minute: int = 120

    # NPDU Security Baseline
    npdu_policy_enabled: bool = True
    allowed_destination_networks: Set[int] = field(default_factory=set)
    denied_destination_networks: Set[int] = field(default_factory=set)
    allowed_source_networks: Set[int] = field(default_factory=set)
    denied_source_networks: Set[int] = field(default_factory=set)
    max_hop_count: int = 255
    min_hop_count: int = 1
    allow_network_layer_messages: bool = True
    allowed_network_message_types: Set[int] = field(default_factory=set)

    # APDU Deep Packet Inspection Baseline
    apdu_policy_enabled: bool = True
    allowed_apdu_pdu_types: Set[int] = field(default_factory=set)
    denied_apdu_pdu_types: Set[int] = field(default_factory=set)
    allow_segmented_apdu: bool = True
    max_allowed_apdu_length: int = 1476
    allowed_confirmed_services: Set[int] = field(default_factory=set)
    denied_confirmed_services: Set[int] = field(default_factory=set)
    allowed_unconfirmed_services: Set[int] = field(default_factory=set)
    denied_unconfirmed_services: Set[int] = field(default_factory=set)
    conduits: List[ConduitRule] = field(default_factory=list)

    def find_zone_for_ip(self, ip_str: str) -> Optional[str]:
        """Resolve the ISA/IEC 62443 zone name for a given IP address."""
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return None

        for zone_name, net_list in self.zones.items():
            for net in net_list:
                if addr in net:
                    return zone_name
        return None

    def get_zone_for_ip(self, ip_str: str) -> str:
        """Resolve zone name with a safe fallback to 'unknown'."""
        zone = self.find_zone_for_ip(ip_str)
        return zone if zone is not None else "unknown"


# ==============================================================================
# CONFIGURATION LOADER & PARSER
# ==============================================================================

def _resolve_config_path(config_path: Optional[Union[str, Path]]) -> Optional[Path]:
    """Find and resolve the location of the policy configuration file."""
    if config_path is not None:
        path = Path(config_path)
        if path.is_file():
            return path.resolve()

    # Search in default candidate locations
    candidates = [
        Path.cwd() / "policy.yaml",
        Path(__file__).resolve().parent / "policy.yaml",
        Path(__file__).resolve().parent.parent / "policy.yaml",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    return None


def _parse_conduits(raw_conduits: Any) -> List[ConduitRule]:
    """Parse ISA/IEC 62443 conduit definitions including NPDU & APDU extensions."""
    conduit_list: List[ConduitRule] = []
    for item in _as_list(raw_conduits):
        if not isinstance(item, dict):
            continue
        c_name = str(item.get("name", "unnamed"))
        src_z = str(item.get("src_zone") or item.get("from_zone") or "*").strip()
        dst_z = str(item.get("dst_zone") or item.get("to_zone") or "*").strip()
        action = str(item.get("action", "allow")).lower()

        # Endpoints
        allow_src = _parse_ip_addresses(item.get("allowed_sources", []))
        deny_src = _parse_ip_addresses(item.get("denied_sources", []))

        # NPDU extensions
        allow_net_msg = {_safe_int(x, -1) for x in _as_list(item.get("allowed_network_message_types", []))} - {-1}
        deny_net_msg = {_safe_int(x, -1) for x in _as_list(item.get("denied_network_message_types", []))} - {-1}
        max_hop = item.get("max_hop_count")
        if max_hop is not None:
            max_hop = _safe_int(max_hop, default=255, minimum=1, maximum=255)

        # APDU extensions
        allow_pdus = {_safe_int(x, -1) for x in _as_list(item.get("allowed_apdu_pdu_types", []))} - {-1}
        allow_seg = item.get("allow_segmented_apdu")
        if allow_seg is not None:
            allow_seg = bool(allow_seg)

        # APDU Application Services
        allow_conf = {_safe_int(x, -1) for x in _as_list(item.get("allowed_confirmed_services", []))} - {-1}
        deny_conf = {_safe_int(x, -1) for x in _as_list(item.get("denied_confirmed_services", []))} - {-1}
        allow_unconf = {_safe_int(x, -1) for x in _as_list(item.get("allowed_unconfirmed_services", []))} - {-1}
        deny_unconf = {_safe_int(x, -1) for x in _as_list(item.get("denied_unconfirmed_services", []))} - {-1}

        conduit_list.append(ConduitRule(
            name=c_name,
            src_zone=src_z,
            dst_zone=dst_z,
            action=action,
            allowed_sources=allow_src,
            denied_sources=deny_src,
            allowed_network_message_types=allow_net_msg,
            denied_network_message_types=deny_net_msg,
            max_hop_count=max_hop,
            allowed_apdu_pdu_types=allow_pdus,
            allow_segmented_apdu=allow_seg,
            allowed_confirmed_services=allow_conf,
            denied_confirmed_services=deny_conf,
            allowed_unconfirmed_services=allow_unconf,
            denied_unconfirmed_services=deny_unconf,
        ))
    return conduit_list


def load_policy_config(
    config_path: Optional[Union[str, Path]] = None,
    logger: Optional[logging.Logger] = None,
) -> PolicyConfig:
    """
    Load and construct a validated PolicyConfig instance from YAML.
    Enforces strict fallbacks if YAML parsing fails or files are absent.
    """
    log = logger or logging.getLogger(__name__)
    resolved_path = _resolve_config_path(config_path)

    raw: Dict[str, Any] = {}
    if resolved_path is not None and yaml is not None:
        try:
            with open(resolved_path, "r", encoding="utf-8") as f:
                loaded = yaml.safe_load(f)
                if isinstance(loaded, dict):
                    raw = loaded
                    log.info("Loaded policy configuration from %s", resolved_path)
        except Exception as exc:
            log.warning("Failed to load policy YAML from %s: %s", resolved_path, exc)

    # Core Parameters
    version = _safe_int(raw.get("version", DEFAULT_VERSION), default=DEFAULT_VERSION)
    udp_port = _safe_int(raw.get("udp_port", DEFAULT_UDP_PORT), default=DEFAULT_UDP_PORT)
    max_payload = _safe_int(raw.get("max_payload_len", DEFAULT_MAX_PAYLOAD_LEN), default=DEFAULT_MAX_PAYLOAD_LEN)
    fail_closed = bool(raw.get("fail_closed", True))
    default_deny = bool(raw.get("default_deny", True))
    default_action = str(raw.get("default_action", "deny")).lower()
    enable_log = bool(raw.get("enable_structured_logging", True))

    # Zones and Subnets
    zones = _parse_zone_networks(raw.get("zones", {}))
    allowed_ips = _parse_ip_addresses(raw.get("allowed_ips", []))
    denied_ips = _parse_ip_addresses(raw.get("denied_ips", []))
    allowed_networks = _parse_networks(raw.get("allowed_networks", []))
    denied_networks = _parse_networks(raw.get("denied_networks", []))

    allowed_sources = _parse_ip_addresses(raw.get("allowed_sources", []))
    denied_sources = _parse_ip_addresses(raw.get("denied_sources", []))
    allowed_destinations = _parse_ip_addresses(raw.get("allowed_destinations", []))
    denied_destinations = _parse_ip_addresses(raw.get("denied_destinations", []))

    # BVLL Functions
    allowed_functions = {_safe_int(x, -1) for x in _as_list(raw.get("allowed_functions", []))} - {-1}
    denied_functions = {_safe_int(x, -1) for x in _as_list(raw.get("denied_functions", []))} - {-1}

    # FDT & Rate limits
    min_reg_ttl = _safe_int(raw.get("min_registration_ttl", 30), default=30)
    max_reg_ttl = _safe_int(raw.get("max_registration_ttl", 3600), default=3600)
    reg_rate = _safe_float(raw.get("registration_rate", 5.0), default=5.0)
    reg_cap = _safe_float(raw.get("registration_capacity", 30.0), default=30.0)
    bcast_rate = _safe_float(raw.get("broadcast_rate", 600.0), default=600.0)
    bcast_cap = _safe_float(raw.get("broadcast_capacity", 1000.0), default=1000.0)
    max_pps = _safe_int(raw.get("max_packets_per_sec", 1000), default=1000)

    per_source = bool(raw.get("per_source_enabled", False))
    ps_reg_rate = _safe_float(raw.get("per_source_reg_rate", 2.0), default=2.0)
    ps_reg_cap = _safe_float(raw.get("per_source_reg_capacity", 5.0), default=5.0)
    ps_bcast_rate = _safe_float(raw.get("per_source_bcast_rate", 5.0), default=5.0)
    ps_bcast_cap = _safe_float(raw.get("per_source_bcast_capacity", 10.0), default=10.0)

    max_regs_per_min = _safe_int(raw.get("max_registers_per_source_per_minute", 20), default=20)
    max_bcasts_per_min = _safe_int(raw.get("max_broadcasts_per_source_per_minute", 120), default=120)

    # NPDU ACLs
    npdu_enabled = bool(raw.get("npdu_policy_enabled", True))
    allowed_dnet = {_safe_int(x, -1) for x in _as_list(raw.get("allowed_destination_networks", []))} - {-1}
    denied_dnet = {_safe_int(x, -1) for x in _as_list(raw.get("denied_destination_networks", []))} - {-1}
    allowed_snet = {_safe_int(x, -1) for x in _as_list(raw.get("allowed_source_networks", []))} - {-1}
    denied_snet = {_safe_int(x, -1) for x in _as_list(raw.get("denied_source_networks", []))} - {-1}
    max_hops = _safe_int(raw.get("max_hop_count", 255), default=255, minimum=1, maximum=255)
    min_hops = _safe_int(raw.get("min_hop_count", 1), default=1, minimum=0, maximum=255)
    allow_net_msgs = bool(raw.get("allow_network_layer_messages", True))
    allowed_net_msg_types = {_safe_int(x, -1) for x in _as_list(raw.get("allowed_network_message_types", []))} - {-1}

    # APDU ACLs
    apdu_enabled = bool(raw.get("apdu_policy_enabled", True))
    allowed_apdu_pdus = {_safe_int(x, -1) for x in _as_list(raw.get("allowed_apdu_pdu_types", []))} - {-1}
    denied_apdu_pdus = {_safe_int(x, -1) for x in _as_list(raw.get("denied_apdu_pdu_types", []))} - {-1}
    allow_seg = bool(raw.get("allow_segmented_apdu", True))
    max_apdu_len = _safe_int(raw.get("max_allowed_apdu_length", 1476), default=1476)
    allowed_conf_svc = {_safe_int(x, -1) for x in _as_list(raw.get("allowed_confirmed_services", []))} - {-1}
    denied_conf_svc = {_safe_int(x, -1) for x in _as_list(raw.get("denied_confirmed_services", []))} - {-1}
    allowed_unconf_svc = {_safe_int(x, -1) for x in _as_list(raw.get("allowed_unconfirmed_services", []))} - {-1}
    denied_unconf_svc = {_safe_int(x, -1) for x in _as_list(raw.get("denied_unconfirmed_services", []))} - {-1}
    conduits = _parse_conduits(raw.get("conduits", []))

    return PolicyConfig(
        version=version,
        udp_port=udp_port,
        max_payload_len=max_payload,
        fail_closed=fail_closed,
        default_deny=default_deny,
        default_action=default_action,
        enable_structured_logging=enable_log,
        zones=zones,
        allowed_ips=allowed_ips,
        denied_ips=denied_ips,
        allowed_networks=allowed_networks,
        denied_networks=denied_networks,
        allowed_sources=allowed_sources,
        denied_sources=denied_sources,
        allowed_destinations=allowed_destinations,
        denied_destinations=denied_destinations,
        allowed_functions=allowed_functions,
        denied_functions=denied_functions,
        min_registration_ttl=min_reg_ttl,
        max_registration_ttl=max_reg_ttl,
        registration_rate=reg_rate,
        registration_capacity=reg_cap,
        broadcast_rate=bcast_rate,
        broadcast_capacity=bcast_cap,
        max_packets_per_sec=max_pps,
        per_source_enabled=per_source,
        per_source_reg_rate=ps_reg_rate,
        per_source_reg_capacity=ps_reg_cap,
        per_source_bcast_rate=ps_bcast_rate,
        per_source_bcast_capacity=ps_bcast_cap,
        max_registers_per_source_per_minute=max_regs_per_min,
        max_broadcasts_per_source_per_minute=max_bcasts_per_min,
        npdu_policy_enabled=npdu_enabled,
        allowed_destination_networks=allowed_dnet,
        denied_destination_networks=denied_dnet,
        allowed_source_networks=allowed_snet,
        denied_source_networks=denied_snet,
        max_hop_count=max_hops,
        min_hop_count=min_hops,
        allow_network_layer_messages=allow_net_msgs,
        allowed_network_message_types=allowed_net_msg_types,
        apdu_policy_enabled=apdu_enabled,
        allowed_apdu_pdu_types=allowed_apdu_pdus,
        denied_apdu_pdu_types=denied_apdu_pdus,
        allow_segmented_apdu=allow_seg,
        max_allowed_apdu_length=max_apdu_len,
        allowed_confirmed_services=allowed_conf_svc,
        denied_confirmed_services=denied_conf_svc,
        allowed_unconfirmed_services=allowed_unconf_svc,
        denied_unconfirmed_services=denied_unconf_svc,
        conduits=conduits,
    )
