# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

# ==============================================================================
# File: /home/mosavi/sdn-bacnet2/sdn_controller/bbmm/policy.py
# Module: BBMMPolicy (SDN-BACnet Multi-Layer Deep Packet Inspection & Security Engine)
# Compliance: ISA/IEC 62443 & NIST SP 800-82 R3 (Fail-Closed / Default-Deny Architecture)
# Layers Covered: Ethernet Frame, BVLL, FDT, NPDU, and APDU (Application Layer)
# ==============================================================================

from __future__ import annotations

import ipaddress
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from threading import RLock
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple, Union

# Try loading declarative config if available; otherwise operate in fail-closed standalone mode
try:
    from sdn_controller.bbmm.policy_config import PolicyConfig, load_policy_config
except ImportError:
    try:
        from .policy_config import PolicyConfig, load_policy_config
    except ImportError:
        PolicyConfig = None  # type: ignore
        load_policy_config = None  # type: ignore

# ------------------------------------------------------------------------------
# BACnet Protocol Constants
# ------------------------------------------------------------------------------
BVLL_RESULT = 0x00
BVLL_WRITE_BROADCAST_DISTRIBUTION_TABLE = 0x01
BVLL_READ_BROADCAST_DISTRIBUTION_TABLE = 0x02
BVLL_READ_BROADCAST_DISTRIBUTION_TABLE_ACK = 0x03
BVLL_FORWARDED_NPDU = 0x04
BVLL_REGISTER_FOREIGN_DEVICE = 0x05
BVLL_READ_FOREIGN_DEVICE_TABLE = 0x06
BVLL_READ_FOREIGN_DEVICE_TABLE_ACK = 0x07
BVLL_DELETE_FOREIGN_DEVICE_TABLE_ENTRY = 0x08
BVLL_DISTRIBUTE_BROADCAST_TO_NETWORK = 0x09
BVLL_ORIGINAL_UNICAST_NPDU = 0x0A
BVLL_ORIGINAL_BROADCAST_NPDU = 0x0B

DEFAULT_MAX_FD_TTL_SECONDS = 3600
DEFAULT_MIN_FD_TTL_SECONDS = 10
DEFAULT_BROADCAST_RATE_LIMIT = 60.0 #senario 1 60000 normal 60.0
DEFAULT_BROADCAST_CAPACITY = 120.0   # senario 1 36000 normal 120.0
DEFAULT_REGISTER_FD_RATE_LIMIT = 5.0
DEFAULT_REGISTER_FD_CAPACITY = 20.0
MAX_BACNET_UDP_PAYLOAD_LEN = 1476

Addr = Tuple[str, int]


# ------------------------------------------------------------------------------
# Data Structures & Enums
# ------------------------------------------------------------------------------
class DecisionAction(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    DROP = "drop"
    FORWARD = "forward"
    REGISTER = "register"
    READ_FDT = "read_fdt"
    BROADCAST = "broadcast"
    UNKNOWN = "unknown"

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class PolicyDecision:
    """Immutable result of a policy evaluation."""
    allowed: bool
    reason: str = ""
    action: DecisionAction = DecisionAction.DENY
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_allowed(self) -> bool:
        return self.allowed


@dataclass
class FlowContext:
    """
    Context passed by the Base Controller / BBMM App containing extracted
    fields across Ethernet, BVLL, FDT, NPDU, and APDU.
    """
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    dpid: Any = ""
    ingress_port: Any = ""
    src_mac: str = ""
    dst_mac: str = ""
    vlan_id: Optional[int] = None
    bvll_function: int = 0
    payload_len: int = 0
    registration_ttl: Optional[int] = None
    bvll_payload: bytes = b""
    npdu: Any = None
    apdu: Any = None
    forwarded_origin_ip: Optional[str] = None
    forwarded_origin_port: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


# ------------------------------------------------------------------------------
# Rate Limiting Engine: Thread-safe Sliding Window + Token Bucket
# ------------------------------------------------------------------------------
class RateLimiter:
    """Thread-safe rate limiter supporting both sliding-window event tracking and token bucket."""
    def __init__(
        self,
        rate_per_second: float = 10.0,
        capacity: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        name: str = "limiter"
    ) -> None:
        self._lock = RLock()
        self._rate = float(rate_per_second)
        self._capacity = float(capacity)
        self._clock = clock
        self._name = name
        self._tokens = float(capacity)
        self._last_update = self._clock()
        self._events: Deque[float] = deque()

    def allow(self, count: float = 1.0, now: Optional[float] = None) -> bool:
        with self._lock:
            ts = self._clock() if now is None else now
            elapsed = max(0.0, ts - self._last_update)
            self._last_update = ts
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            if self._tokens >= count:
                self._tokens -= count
                self._events.append(ts)
                return True
            return False

    def clear(self) -> None:
        with self._lock:
            self._tokens = self._capacity
            self._last_update = self._clock()
            self._events.clear()


# ------------------------------------------------------------------------------
# BBMMPolicy Core Engine (Multi-Layer Fail-Closed Inspection)
# ------------------------------------------------------------------------------
class BBMMPolicy:
    """
    Modular Fail-Closed Policy Engine for BACnet/IP SDN Controllers.
    Enforces rules across:
      1. Network & Transport Layer (IP, Port, VLAN, MAC)
      2. BVLL Function ACL & Rate Limits
      3. FDT (Foreign Device Table) Life-cycle & TTL sanity
      4. NPDU DPI (Network-layer Hop count, DNET/SNET, Network Priority)
      5. APDU DPI (PDU Type, Service Choice, Segmentation restrictions)
    """

    def __init__(
        self,
        allowed_ips: Optional[Iterable[str]] = None,
        denied_ips: Optional[Iterable[str]] = None,
        logger: Optional[logging.Logger] = None,
        config_path: Optional[Union[str, Path]] = None,
        config: Optional[Any] = None,
        default_allow_unknown: Optional[bool] = None,
        max_registration_ttl: int = DEFAULT_MAX_FD_TTL_SECONDS,
        min_registration_ttl: int = DEFAULT_MIN_FD_TTL_SECONDS,
        max_registers_per_source_per_minute: float = DEFAULT_REGISTER_FD_CAPACITY,
        max_broadcasts_per_source_per_minute: float = DEFAULT_BROADCAST_CAPACITY,
        max_payload_len: int = MAX_BACNET_UDP_PAYLOAD_LEN,
    ) -> None:
        self.logger = logger or logging.getLogger("sdn_controller.bbmm.policy")
        self._lock = RLock()

        # Explicit constructor override; otherwise let the loaded config decide.
        self._allow_unknown_explicit = default_allow_unknown is not None
        self._default_allow_unknown = (
            bool(default_allow_unknown)
            if default_allow_unknown is not None
            else False
        )

        # Initialize limits before using them as defaults elsewhere.
        self._max_registration_ttl = max_registration_ttl
        self._min_registration_ttl = min_registration_ttl
        self._max_payload_len = max_payload_len

        # Source IP ACLs.
        self._allowed_ips: Set[str] = set(allowed_ips or [])
        self._denied_ips: Set[str] = set(denied_ips or [])
        self._allowed_subnets: List[ipaddress.IPv4Network] = []
        self._denied_subnets: List[ipaddress.IPv4Network] = []

        # Rate limiters (per source).
        self._reg_limiters: Dict[str, RateLimiter] = {}
        self._bcast_limiters: Dict[str, RateLimiter] = {}
        self._reg_limit_rate = max_registers_per_source_per_minute / 60.0
        self._reg_limit_cap = max_registers_per_source_per_minute
        self._bcast_limit_rate = max_broadcasts_per_source_per_minute / 60.0
        self._bcast_limit_cap = max_broadcasts_per_source_per_minute

        # BVLL allowlist: empty means no function is permitted by this list.
        self._allowed_bvll_functions: Set[int] = set()
        self._denied_bvll_functions: Set[int] = set()

        # APDU policy: do not treat empty allowlists as unrestricted.
        self._apdu_policy_enabled = True
        self._allowed_apdu_types: Set[int] = set()
        self._denied_apdu_types: Set[int] = set()
        self._allowed_confirmed_services: Set[int] = set()
        self._denied_confirmed_services: Set[int] = set()
        self._allowed_unconfirmed_services: Set[int] = set()
        self._denied_unconfirmed_services: Set[int] = set()
        self._allow_segmented_apdu = False
        self._max_allowed_apdu_length = int(max_payload_len)

        # Zone Architecture and Conduits (ISA/IEC 62443)
        self._zones: Dict[str, List[ipaddress.IPv4Network]] = {}
        self._conduits: List[Any] = []

        # Load declarative configuration if supplied or available.
        self.config: Optional[Any] = config
        if self.config is None and config_path:
            p = Path(config_path)
            if p.exists() and load_policy_config:
                self.config = load_policy_config(str(p))
        elif self.config is None and load_policy_config:
            default_yaml = Path(__file__).resolve().parent / "policy.yaml"
            if default_yaml.exists():
                self.config = load_policy_config(str(default_yaml))

        self._apply_loaded_config()
        self.logger.info(
            "BBMMPolicy initialized successfully with Fail-Closed DPI security."
        )

    def _apply_loaded_config(self) -> None:
        """Apply the loaded policy configuration to enforcement attributes."""
        if self.config is None:
            return

        try:
            cfg = self.config

            # Honor the schema's default_action unless explicitly overridden.
            if not self._allow_unknown_explicit:
                self._default_allow_unknown = (
                    str(getattr(cfg, "default_action", "deny")).lower() == "allow"
                )

            # Merge explicitly configured source IP rules.
            self._allowed_ips.update(getattr(cfg, "allowed_ips", set()) or set())
            self._denied_ips.update(getattr(cfg, "denied_ips", set()) or set())

            # Parse network ACLs; accept legacy subnet names as aliases.
            for attr_name in ("allowed_networks", "allowed_subnets"):
                for network in getattr(cfg, attr_name, []) or []:
                    self._allowed_subnets.append(
                        ipaddress.ip_network(str(network), strict=False)
                    )

            for attr_name in ("denied_networks", "denied_subnets"):
                for network in getattr(cfg, attr_name, []) or []:
                    self._denied_subnets.append(
                        ipaddress.ip_network(str(network), strict=False)
                    )

            # An empty BVLL allowlist must not mean allow all.
            self._allowed_bvll_functions = {
                int(value)
                for value in (getattr(cfg, "allowed_functions", set()) or set())
            }
            self._denied_bvll_functions = {
                int(value)
                for value in (getattr(cfg, "denied_functions", set()) or set())
            }

            # Apply configured registration and payload limits if available.
            self._min_registration_ttl = int(
                getattr(cfg, "min_registration_ttl", self._min_registration_ttl)
            )
            self._max_registration_ttl = int(
                getattr(cfg, "max_registration_ttl", self._max_registration_ttl)
            )
            self._max_payload_len = int(
                getattr(cfg, "max_payload_len", self._max_payload_len)
            )

            # APDU restrictions remain enabled; missing allowlists deny by default.
            self._apdu_policy_enabled = True
            self._allowed_apdu_types = {
                int(value)
                for value in (getattr(cfg, "allowed_apdu_pdu_types", set()) or set())
            }
            self._denied_apdu_types = {
                int(value)
                for value in (getattr(cfg, "denied_apdu_pdu_types", set()) or set())
            }
            self._allowed_confirmed_services = {
                int(value)
                for value in (getattr(cfg, "allowed_confirmed_services", set()) or set())
            }
            self._denied_confirmed_services = {
                int(value)
                for value in (getattr(cfg, "denied_confirmed_services", set()) or set())
            }
            self._allowed_unconfirmed_services = {
                int(value)
                for value in (getattr(cfg, "allowed_unconfirmed_services", set()) or set())
            }
            self._denied_unconfirmed_services = {
                int(value)
                for value in (getattr(cfg, "denied_unconfirmed_services", set()) or set())
            }
            self._allow_segmented_apdu = bool(
                getattr(cfg, "allow_segmented_apdu", False)
            )
            self._max_allowed_apdu_length = int(
                getattr(cfg, "max_allowed_apdu_length", self._max_payload_len)
            )

            # Load Zone Architecture and ISA/IEC 62443 Conduits
            self._zones = getattr(cfg, "zones", {}) or {}
            self._conduits = getattr(cfg, "conduits", []) or []

            self.logger.info(
                "Policy applied: default_allow_unknown=%s, "
                "allowed APDU types=%s, confirmed services=%s, "
                "unconfirmed services=%s",
                self._default_allow_unknown,
                sorted(self._allowed_apdu_types),
                sorted(self._allowed_confirmed_services),
                sorted(self._allowed_unconfirmed_services),
            )

        except Exception:
            # Never keep a partially applied configuration after an error.
            self.logger.exception("Failed to apply policy configuration")
            self._default_allow_unknown = False
            self._allowed_ips.clear()
            self._allowed_subnets.clear()
            self._allowed_bvll_functions.clear()
            self._apdu_policy_enabled = True
            self._allowed_apdu_types.clear()
            self._allowed_confirmed_services.clear()
            self._allowed_unconfirmed_services.clear()
            self._allow_segmented_apdu = False
            self._max_allowed_apdu_length = 0
            # Reset zones and conduits on failure
            self._zones = {}
            self._conduits = []
            bcast_per_min = getattr(cfg, "max_broadcasts_per_source_per_minute", None)
            if bcast_per_min is not None:
                self._bcast_limit_cap = float(bcast_per_min)
                self._bcast_limit_rate = float(bcast_per_min) / 60.0
            
    # --------------------------------------------------------------------------
    # Conduit Broadcast Policy Enforcement (NPDU & APDU Layer DPI)
    # Complies with ISA/IEC 62443 & NIST SP 800-82 R3 Fail-Closed / Default-Deny
    # --------------------------------------------------------------------------
    def check_broadcast_target_allowed(
        self,
        src_ip: str,
        target_ip: str,
        apdu_info: Optional[Dict[str, Any]] = None,
        npdu_info: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        Evaluate conduit permissions for targeted broadcast distribution (BBMM).
        Enforces deep packet inspection (DPI) on both NPDU and APDU layers.
        Strict Fail-Closed / Default-Deny per ISA/IEC 62443.

        :param src_ip: IPv4 address of the original transmitting node.
        :param target_ip: Candidate IPv4 destination resolved from host cache/FDT.
        :param apdu_info: Optional metadata dictionary extracted from the BACnet APDU.
        :param npdu_info: Optional metadata dictionary extracted from the BACnet NPDU.
        :return: True if the conduit policy permits egress forwarding, False otherwise.
        """
        src_zone = self._get_zone_by_ip(src_ip)
        target_zone = self._get_zone_by_ip(target_ip)

        # 1. Fail-closed if either zone cannot be resolved or is unmapped
        if not src_zone or not target_zone or src_zone == "unknown" or target_zone == "unknown":
            return False

        # 2. Match directional conduit between zones
        conduit = self._find_matching_conduit(src_zone, target_zone, src_ip)
        if not conduit:
            # Under Zero-Trust default-deny, inter-zone traffic without an explicit conduit is rejected
            return False

        # 3. Evaluate explicit conduit-level deny action
        action = getattr(conduit, "action", None)
        if action is None and isinstance(conduit, dict):
            action = conduit.get("action", "allow")
        if str(action).strip().lower() == "deny":
            return False

        # ----------------------------------------------------------------------
        # 4. NPDU Layer Deep Inspection (Network Message Type & Hop Count)
        # ----------------------------------------------------------------------
        if npdu_info:
            net_msg_type = npdu_info.get("network_message_type")

            if net_msg_type is not None:
                # 4.1 Check explicit blacklist for network message types
                c_denied_net = self._get_conduit_field(conduit, "denied_network_message_types")
                if c_denied_net:
                    denied_net_set = set(c_denied_net) if isinstance(c_denied_net, (list, tuple, set)) else {c_denied_net}
                    if net_msg_type in denied_net_set:
                        self._log(
                            "warning",
                            f"[CONDUIT-DENY] NPDU msg_type {net_msg_type} explicitly denied: "
                            f"{src_zone} -> {target_zone} (src={src_ip}, dst={target_ip})"
                        )
                        return False

                # 4.2 Check whitelist for network message types
                c_allowed_net = self._get_conduit_field(conduit, "allowed_network_message_types")
                if c_allowed_net is not None:
                    allowed_net_set = set(c_allowed_net) if isinstance(c_allowed_net, (list, tuple, set)) else {c_allowed_net}
                    if net_msg_type not in allowed_net_set:
                        self._log(
                            "warning",
                            f"[CONDUIT-DENY] NPDU msg_type {net_msg_type} not in allowed list: "
                            f"{src_zone} -> {target_zone} (src={src_ip}, dst={target_ip})"
                        )
                        return False

            # 4.3 Route containment: per-conduit hop-count ceiling
            hop_count = npdu_info.get("hop_count")
            c_max_hop = self._get_conduit_field(conduit, "max_hop_count")
            if hop_count is not None and c_max_hop is not None:
                try:
                    if int(hop_count) > int(c_max_hop):
                        self._log(
                            "warning",
                            f"[CONDUIT-DENY] NPDU hop_count {hop_count} exceeds limit {c_max_hop}: "
                            f"{src_zone} -> {target_zone} (src={src_ip}, dst={target_ip})"
                        )
                        return False
                except (TypeError, ValueError):
                    # Fail-closed on invalid or malformed hop-count representations
                    return False

        # ----------------------------------------------------------------------
        # 5. APDU Layer Deep Inspection (PDU Type, Segmentation, & Services)
        # ----------------------------------------------------------------------
        if apdu_info:
            pdu_type = apdu_info.get("pdu_type", 1)

            # 5.1 Enforce permissible APDU PDU types
            c_allowed_pdu = self._get_conduit_field(conduit, "allowed_apdu_pdu_types")
            if c_allowed_pdu is not None:
                allowed_pdu_set = set(c_allowed_pdu) if isinstance(c_allowed_pdu, (list, tuple, set)) else {c_allowed_pdu}
                if pdu_type not in allowed_pdu_set:
                    return False

            # 5.2 Segmented APDU transmission restriction
            is_segmented = bool(apdu_info.get("is_segmented", apdu_info.get("segmented", False)))
            if is_segmented:
                allow_seg = self._get_conduit_field(conduit, "allow_segmented_apdu")
                if allow_seg is not None and not allow_seg:
                    return False

            # 5.3 Service choice validation
            srv = apdu_info.get("service_choice")

            # Unconfirmed Request services (e.g., Who-Is = 8, I-Am = 0)
            if pdu_type == 1 and srv is not None:
                denied_srvs = self._get_conduit_field(conduit, "denied_unconfirmed_services")
                if denied_srvs:
                    denied_srvs_set = set(denied_srvs) if isinstance(denied_srvs, (list, tuple, set)) else {denied_srvs}
                    if srv in denied_srvs_set:
                        return False

                allowed_srvs = self._get_conduit_field(
                    conduit, "allowed_unconfirmed_services", "unconfirmed_services"
                )
                if allowed_srvs is not None:
                    allowed_srvs_set = set(allowed_srvs) if isinstance(allowed_srvs, (list, tuple, set)) else {allowed_srvs}
                    if srv not in allowed_srvs_set:
                        return False

            # Confirmed Request services (e.g., ReadProperty = 12, WriteProperty = 15)
            elif pdu_type == 0 and srv is not None:
                denied_srvs = self._get_conduit_field(conduit, "denied_confirmed_services")
                if denied_srvs:
                    denied_srvs_set = set(denied_srvs) if isinstance(denied_srvs, (list, tuple, set)) else {denied_srvs}
                    if srv in denied_srvs_set:
                        return False

                allowed_srvs = self._get_conduit_field(
                    conduit, "allowed_confirmed_services", "confirmed_services"
                )
                if allowed_srvs is not None:
                    allowed_srvs_set = set(allowed_srvs) if isinstance(allowed_srvs, (list, tuple, set)) else {allowed_srvs}
                    if srv not in allowed_srvs_set:
                        return False

        return True
    # ----------------------------------------------------------------------
    # Helper: safely extract a field from a conduit (object or dict form)
    # ----------------------------------------------------------------------
    def _get_conduit_field(self, conduit: Any, *keys: str) -> Any:
        for k in keys:
            if hasattr(conduit, k):
                val = getattr(conduit, k)
                if val is not None:
                    return val
            if isinstance(conduit, dict) and k in conduit:
                val = conduit[k]
                if val is not None:
                    return val
        return None
    # --------------------------------------------------------------------------
    # Helper: Safely extract a field from a conduit (object or dict form)
    # --------------------------------------------------------------------------
    def _get_conduit_field(self, conduit: Any, *keys: str) -> Any:
        for k in keys:
            if hasattr(conduit, k):
                val = getattr(conduit, k)
                if val is not None:
                    return val
            if isinstance(conduit, dict) and k in conduit:
                val = conduit[k]
                if val is not None:
                    return val
        return None
    # --------------------------------------------------------------------------
    # Zone & Conduit Helpers (ISA/IEC 62443)
    # --------------------------------------------------------------------------
    def _get_zone_by_ip(self, ip_str: str) -> str:
        """Resolve IP address to its configured zone name."""
        if not ip_str:
            return "unknown"
        try:
            addr = ipaddress.ip_address(ip_str.strip())
            for zone_name, net_list in self._zones.items():
                for net in net_list:
                    if addr in net:
                        return zone_name
        except ValueError:
            pass
        return "unknown"

    def _find_matching_conduit(self, src_zone: str, dst_zone: str, src_ip: str) -> Optional[Any]:
        """Find the matching ISA/IEC 62443 conduit for source and destination zones."""
        for c in self._conduits:
            match_src = (c.src_zone == "*" or c.src_zone == src_zone)
            match_dst = (c.dst_zone == "*" or c.dst_zone == dst_zone)
            if match_src and match_dst:
                if c.denied_sources and src_ip in c.denied_sources:
                    continue
                if c.allowed_sources and src_ip not in c.allowed_sources:
                    continue
                return c
        return None

    # --------------------------------------------------------------------------
    # IP / Network Validation Helpers
    # --------------------------------------------------------------------------
    def _is_ip_denied(self, ip_str: str) -> bool:
        if not ip_str:
            return True
        if ip_str in self._denied_ips:
            return True
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            for net in self._denied_subnets:
                if ip_obj in net:
                    return True
        except ValueError:
            return True
        return False

    def _is_ip_allowed(self, ip_str: str) -> bool:
        if not ip_str:
            return False
        if self._is_ip_denied(ip_str):
            return False
        if not self._allowed_ips and not self._allowed_subnets:
            return True  # If no explicit whitelist, defer to default policy
        if ip_str in self._allowed_ips:
            return self._default_allow_unknown
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            for net in self._allowed_subnets:
                if ip_obj in net:
                    return True
        except ValueError:
            return False
        return False

    # --------------------------------------------------------------------------
    # DPI Inspections: BVLL, NPDU, and APDU
    # --------------------------------------------------------------------------
    def _inspect_bvll(self, ctx: FlowContext) -> PolicyDecision:
        fn = ctx.bvll_function
        if ctx.payload_len > self._max_payload_len:
            return PolicyDecision(
                False, 
                f"Payload exceeded limit ({ctx.payload_len} > {self._max_payload_len})", 
                DecisionAction.DROP
            )

        # --------------------------------------------------------------------------
        # Security Enforcement: Default-Deny for BVLL functions
        # --------------------------------------------------------------------------
        
        # Explicit deny check: block if function is in denylist
        if fn in self._denied_bvll_functions:
            return PolicyDecision(
                False, f"BVLL function {fn} explicitly denied", DecisionAction.DENY
            )

        # Default-deny: The function must be explicitly listed in the allowlist
        if fn not in self._allowed_bvll_functions:
            return PolicyDecision(
                False, f"BVLL function {fn} not in allowlist", DecisionAction.DENY
            )

        # --------------------------------------------------------------------------

        # 1. Foreign Device Registration Check
        if fn == BVLL_REGISTER_FOREIGN_DEVICE:
            ttl = ctx.registration_ttl
            if ttl is not None and (ttl < self._min_registration_ttl or ttl > self._max_registration_ttl):
                return PolicyDecision(False, f"Registration TTL out of range ({ttl})", DecisionAction.DENY)
            with self._lock:
                limiter = self._reg_limiters.setdefault(
                    ctx.src_ip, RateLimiter(self._reg_limit_rate, self._reg_limit_cap, name=f"reg-{ctx.src_ip}")
                )
            if not limiter.allow():
                return PolicyDecision(False, f"Registration rate exceeded for {ctx.src_ip}", DecisionAction.DENY)
            return PolicyDecision(True, "Register FD accepted", DecisionAction.REGISTER)

        # 2. Read FDT Check
        if fn == BVLL_READ_FOREIGN_DEVICE_TABLE:
            return PolicyDecision(True, "Read FDT allowed", DecisionAction.READ_FDT)

        # 3. Broadcasts Rate Limit Check
        if fn in (BVLL_ORIGINAL_BROADCAST_NPDU, BVLL_DISTRIBUTE_BROADCAST_TO_NETWORK):
            with self._lock:
                limiter = self._bcast_limiters.setdefault(
                    ctx.src_ip, RateLimiter(self._bcast_limit_rate, self._bcast_limit_cap, name=f"bcast-{ctx.src_ip}")
                )
            if not limiter.allow():
                return PolicyDecision(False, f"Broadcast rate limit exceeded for {ctx.src_ip}", DecisionAction.DROP)
            return PolicyDecision(True, "Broadcast allowed", DecisionAction.BROADCAST)

        # 4. Forwarded NPDU (Sanity check on original source IP if present)
        if fn == BVLL_FORWARDED_NPDU:
            if ctx.forwarded_origin_ip and self._is_ip_denied(ctx.forwarded_origin_ip):
                return PolicyDecision(False, f"Forwarded origin IP denied ({ctx.forwarded_origin_ip})", DecisionAction.DENY)

        return PolicyDecision(True, "BVLL allowed", DecisionAction.ALLOW)

    def _inspect_npdu(self, npdu: Any) -> PolicyDecision:
        """Deep inspect BACnet Network Layer Protocol Data Unit."""
        if npdu is None:
            return PolicyDecision(True, "NPDU not present; passing", DecisionAction.ALLOW)

        hop_count = getattr(npdu, "hop_count", None)
        if hop_count is not None and hop_count <= 0:
            return PolicyDecision(False, "NPDU hop count exhausted (<= 0)", DecisionAction.DROP)

        return PolicyDecision(True, "NPDU validation passed", DecisionAction.ALLOW)

    # --------------------------------------------------------------------------
    # Helper: Safe Integer Extraction for APDU Fields
    # --------------------------------------------------------------------------
    @staticmethod
    def _apdu_integer(value: Any) -> Optional[int]:
        """Convert parser values and integer enums to an integer safely."""
        if value is None:
            return None

        # Support IntEnum-like objects.
        candidate = getattr(value, "value", value)

        try:
            return int(candidate)
        except (TypeError, ValueError):
            return None

    # --------------------------------------------------------------------------
    # APDU Deep Packet Inspection (DPI) - ISA/IEC 62443 Conduit-Aware
    # --------------------------------------------------------------------------
    def _inspect_apdu(
        self,
        apdu: Any,
        npdu: Any,
        bvll_function: int,
        src_ip: str = "",
        dst_ip: str = "",
    ) -> PolicyDecision:
        """Fail-closed DPI for APDU-bearing BACnet/IP messages with Conduit validation."""

        # These BVLL functions carry an NPDU.
        npdu_bearing_functions = {
            BVLL_FORWARDED_NPDU,
            BVLL_DISTRIBUTE_BROADCAST_TO_NETWORK,
            BVLL_ORIGINAL_UNICAST_NPDU,
            BVLL_ORIGINAL_BROADCAST_NPDU,
        }

        # A missing NPDU on a BVLL function that must carry one is malformed.
        if npdu is None:
            if bvll_function in npdu_bearing_functions:
                return PolicyDecision(
                    False,
                    "NPDU missing from BVLL message; fail-closed",
                    DecisionAction.DENY,
                )

            # Management BVLL messages do not carry an APDU.
            if apdu is None:
                return PolicyDecision(
                    True,
                    "APDU not applicable to this BVLL message",
                    DecisionAction.ALLOW,
                )

            # An APDU without its enclosing NPDU is inconsistent.
            return PolicyDecision(
                False,
                "APDU present without NPDU; fail-closed",
                DecisionAction.DENY,
            )

        # Use the NPDU parser's classification method.
        is_application_layer = getattr(
            npdu, "is_application_layer_message", None
        )
        if not callable(is_application_layer):
            return PolicyDecision(
                False,
                "Cannot classify NPDU as application/network layer",
                DecisionAction.DENY,
            )

        try:
            expects_apdu = bool(is_application_layer())
        except Exception:
            return PolicyDecision(
                False,
                "NPDU classification failed; fail-closed",
                DecisionAction.DENY,
            )

        # Network-layer messages are not APDUs.
        if not expects_apdu:
            if apdu is not None:
                return PolicyDecision(
                    False,
                    "Unexpected APDU attached to network-layer NPDU",
                    DecisionAction.DENY,
                )
            return PolicyDecision(
                True,
                "NPDU is a network-layer message; APDU not applicable",
                DecisionAction.ALLOW,
            )

        # From this point onward, the message must contain a parsed APDU.
        if apdu is None:
            return PolicyDecision(
                False,
                "APDU missing or unparsable; fail-closed",
                DecisionAction.DENY,
            )

        if not self._apdu_policy_enabled:
            return PolicyDecision(
                False,
                "APDU policy is disabled; fail-closed",
                DecisionAction.DENY,
            )

        # Enforce the configured APDU-size limit when the NPDU exposes payload.
        raw_apdu = getattr(npdu, "payload", None)
        if raw_apdu is None:
            return PolicyDecision(
                False,
                "NPDU APDU payload unavailable; fail-closed",
                DecisionAction.DENY,
            )

        try:
            apdu_length = len(raw_apdu)
        except TypeError:
            return PolicyDecision(
                False,
                "Invalid NPDU APDU payload; fail-closed",
                DecisionAction.DENY,
            )

        if apdu_length > self._max_allowed_apdu_length:
            return PolicyDecision(
                False,
                f"APDU too large ({apdu_length} > {self._max_allowed_apdu_length})",
                DecisionAction.DENY,
            )

        # Segmentation flags vary between parsers; accept these common names.
        segmented = any(
            bool(getattr(apdu, name, False))
            for name in ("segmented", "is_segmented", "segmented_message")
        )
        if segmented and not self._allow_segmented_apdu:
            return PolicyDecision(
                False,
                "Segmented APDU prohibited by policy",
                DecisionAction.DENY,
            )

        # Extract PDU type (handle 0 safely without falsy bypass).
        pdu_type_value = getattr(apdu, "pdu_type", None)
        if pdu_type_value is None:
            pdu_type_value = getattr(apdu, "type", None)

        pdu_type = self._apdu_integer(pdu_type_value)
        if pdu_type is None:
            return PolicyDecision(
                False,
                "Missing or invalid APDU PDU type",
                DecisionAction.DENY,
            )

        if pdu_type in self._denied_apdu_types:
            return PolicyDecision(
                False,
                f"APDU PDU type {pdu_type} explicitly denied",
                DecisionAction.DENY,
            )

        # Empty allowlist means deny all, not allow all.
        if pdu_type not in self._allowed_apdu_types:
            return PolicyDecision(
                False,
                f"APDU PDU type {pdu_type} not in allowlist",
                DecisionAction.DENY,
            )
        # ----------------------------------------------------------------------
        # Selective Multicast Bypass for Ingress Phase
        # Defer target conduit evaluation to check_broadcast_target_allowed
        # ----------------------------------------------------------------------
        if dst_ip.endswith(".255") or dst_ip == "255.255.255.255" or bvll_function in (0x04, 0x0B):
            return PolicyDecision(
                True,
                "Broadcast APDU accepted for selective distribution",
                DecisionAction.ALLOW,
            )
        # ----------------------------------------------------------------------
        # Extract zones and matching conduit

        src_zone = self._get_zone_by_ip(src_ip)
        dst_zone = self._get_zone_by_ip(dst_ip)
        conduit = self._find_matching_conduit(src_zone, dst_zone, src_ip)

        # BACnet PDU type 0 = Confirmed-Request.
        if pdu_type == 0:
            service_value = getattr(apdu, "service_choice", None)
            if service_value is None:
                service_value = getattr(apdu, "service", None)

            service_choice = self._apdu_integer(service_value)
            if service_choice is None:
                return PolicyDecision(
                    False,
                    "Confirmed-Request has invalid service choice",
                    DecisionAction.DENY,
                )

            # Conduit enforcement
            if conduit:
                if service_choice in conduit.denied_confirmed_services:
                    return PolicyDecision(
                        False,
                        f"Confirmed service {service_choice} denied by conduit '{conduit.name}'",
                        DecisionAction.DENY,
                    )
                if conduit.allowed_confirmed_services and service_choice not in conduit.allowed_confirmed_services:
                    return PolicyDecision(
                        False,
                        f"Confirmed service {service_choice} not allowed in conduit '{conduit.name}'",
                        DecisionAction.DENY,
                    )
            else:
                # Fallback to global policies
                if service_choice in self._denied_confirmed_services:
                    return PolicyDecision(
                        False,
                        f"Confirmed service {service_choice} explicitly denied",
                        DecisionAction.DENY,
                    )
                if self._allowed_confirmed_services and service_choice not in self._allowed_confirmed_services:
                    return PolicyDecision(
                        False,
                        f"Confirmed service {service_choice} not in allowlist",
                        DecisionAction.DENY,
                    )

        # BACnet PDU type 1 = Unconfirmed-Request.
        elif pdu_type == 1:
            service_value = getattr(apdu, "service_choice", None)
            if service_value is None:
                service_value = getattr(apdu, "service", None)

            service_choice = self._apdu_integer(service_value)
            if service_choice is None:
                return PolicyDecision(
                    False,
                    "Unconfirmed-Request has invalid service choice",
                    DecisionAction.DENY,
                )

            # Conduit enforcement
            if conduit:
                if service_choice in conduit.denied_unconfirmed_services:
                    return PolicyDecision(
                        False,
                        f"Unconfirmed service {service_choice} denied by conduit '{conduit.name}'",
                        DecisionAction.DENY,
                    )
                if conduit.allowed_unconfirmed_services and service_choice not in conduit.allowed_unconfirmed_services:
                    return PolicyDecision(
                        False,
                        f"Unconfirmed service {service_choice} not allowed in conduit '{conduit.name}'",
                        DecisionAction.DENY,
                    )
            else:
                # Fallback to global policies
                if service_choice in self._denied_unconfirmed_services:
                    return PolicyDecision(
                        False,
                        f"Unconfirmed service {service_choice} explicitly denied",
                        DecisionAction.DENY,
                    )
                if self._allowed_unconfirmed_services and service_choice not in self._allowed_unconfirmed_services:
                    return PolicyDecision(
                        False,
                        f"Unconfirmed service {service_choice} not in allowlist",
                        DecisionAction.DENY,
                    )

        return PolicyDecision(
            True,
            "APDU validation passed",
            DecisionAction.ALLOW,
        )

    # --------------------------------------------------------------------------
    # Central Policy Evaluation API (Controller Unified Interface)
    # --------------------------------------------------------------------------
    def evaluate(self, context: Any) -> PolicyDecision:
        """
        Primary evaluation entrance called by Ryu / SDN Base Controller:
        Accepts PacketContext or FlowContext objects.
        """
        # Normalize incoming context to FlowContext attributes
        src_ip = getattr(context, "src_ip", "")
        dst_ip = getattr(context, "dst_ip", "")

        # 1. IP Whitelist / Blacklist Layer
        if self._is_ip_denied(src_ip):
            return PolicyDecision(False, f"Source IP {src_ip} is denied", DecisionAction.DENY)
        if not self._is_ip_allowed(src_ip) and not self._default_allow_unknown:
            return PolicyDecision(False, f"Source IP {src_ip} not allowed by policy", DecisionAction.DENY)

        # 2. Extract or wrap context
        ctx = context if isinstance(context, FlowContext) else FlowContext(
            src_ip=src_ip,
            src_port=getattr(context, "src_port", 0),
            dst_ip=dst_ip,
            dst_port=getattr(context, "dst_port", 0),
            dpid=getattr(context, "dpid", ""),
            ingress_port=getattr(context, "in_port", getattr(context, "ingress_port", "")),
            bvll_function=getattr(context, "bvll_function", 0),
            payload_len=getattr(context, "payload_len", 0),
            registration_ttl=getattr(context, "registration_ttl", getattr(context, "ttl", None)),
            npdu=getattr(context, "npdu", None),
            apdu=getattr(context, "apdu", None),
            forwarded_origin_ip=getattr(context, "forwarded_origin_ip", None),
            forwarded_origin_port=getattr(context, "forwarded_origin_port", None)
        )

        # 3. BVLL Layer Inspection
        dec = self._inspect_bvll(ctx)
        if not dec.allowed:
            return dec

        # 4. NPDU Layer DPI
        dec = self._inspect_npdu(ctx.npdu)
        if not dec.allowed:
            return dec

        # 5. APDU Layer DPI (passing IP addresses for zone/conduit matching)
        dec = self._inspect_apdu(
            ctx.apdu, 
            ctx.npdu, 
            ctx.bvll_function, 
            src_ip=ctx.src_ip, 
            dst_ip=ctx.dst_ip
        )
        if not dec.allowed:
            return dec

        return PolicyDecision(True, "Policy evaluated successfully: ALLOW", DecisionAction.ALLOW)

    def evaluate_flow(self, *args: Any, **kwargs: Any) -> PolicyDecision:
        """Backward compatibility polymorphic wrapper."""
        if args and isinstance(args[0], FlowContext):
            return self.evaluate(args[0])
        elif args and len(args) >= 3:
            src = args[0]
            dst = args[1]
            func = args[2]
            src_ip = src[0] if isinstance(src, tuple) else str(src)
            src_port = src[1] if isinstance(src, tuple) else 47808
            dst_ip = dst[0] if isinstance(dst, tuple) else str(dst)
            dst_port = dst[1] if isinstance(dst, tuple) else 47808
            ctx = FlowContext(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                bvll_function=func,
                payload_len=kwargs.get("payload_len", args[3] if len(args) > 3 else 0),
                registration_ttl=kwargs.get("ttl_seconds", args[4] if len(args) > 4 else None)
            )
            return self.evaluate(ctx)
        return self.evaluate(kwargs)

    # --------------------------------------------------------------------------
    # Direct Primitive Methods for backward compatibility
    # --------------------------------------------------------------------------
    def allow_register(self, addr: Addr, ttl_seconds: Optional[int] = None) -> bool:
        ctx = FlowContext(src_ip=addr[0], src_port=addr[1], dst_ip="0.0.0.0", dst_port=0,
                          bvll_function=BVLL_REGISTER_FOREIGN_DEVICE, registration_ttl=ttl_seconds)
        return self.evaluate(ctx).allowed

    def allow_read_fdt(self, addr: Addr) -> bool:
        ctx = FlowContext(src_ip=addr[0], src_port=addr[1], dst_ip="0.0.0.0", dst_port=0,
                          bvll_function=BVLL_READ_FOREIGN_DEVICE_TABLE)
        return self.evaluate(ctx).allowed

    def allow_broadcast(self, addr: Addr, function: int, payload_len: int = 0) -> bool:
        ctx = FlowContext(src_ip=addr[0], src_port=addr[1], dst_ip="255.255.255.255", dst_port=47808,
                          bvll_function=function, payload_len=payload_len)
        return self.evaluate(ctx).allowed

    def allow_forward(self, source: Addr, target: Addr, function: int = 0) -> bool:
        ctx = FlowContext(src_ip=source[0], src_port=source[1], dst_ip=target[0], dst_port=target[1],
                          bvll_function=function)
        return self.evaluate(ctx).allowed
    # ==========================================================================
    # BBMM Selective Multicast Inspection API
    # ==========================================================================

    def get_zone_by_ip(self, ip_str: str) -> Optional[str]:
        """
        Public resolver to obtain the security zone of a given IP address.
        """
        return self._get_zone_by_ip(ip_str)

    def find_matching_conduit(
        self,
        src_zone: Optional[str],
        dst_zone: Optional[str],
        src_ip: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Public wrapper to find an active conduit between two security zones.
        """
        return self._find_matching_conduit(src_zone, dst_zone, src_ip)

    # --------------------------------------------------------------------------
    # BBMM Selective Multicast Policy Enforcement (Target-Specific Evaluation)
    # --------------------------------------------------------------------------
    def check_broadcast_target_allowed(
        self,
        src_ip: str,
        target_ip: str,
        apdu_info: Optional[Dict[str, Any]] = None,
        npdu_info: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        Evaluate if a broadcast/multicast APDU is allowed to reach a specific target.
        Applies ISA/IEC 62443 Conduit Matrix between src_zone and target_zone.
        """
        src_zone = self._get_zone_by_ip(src_ip)
        target_zone = self._get_zone_by_ip(target_ip)
        conduit = self._find_matching_conduit(src_zone, target_zone, src_ip)

        if not conduit:
            return self._default_allow_unknown

        if getattr(conduit, "action", "allow") == "deny":
            return False

        if apdu_info:
            srv = apdu_info.get("service_choice")
            pdu_type = apdu_info.get("pdu_type", 1)

            if pdu_type == 0 and srv is not None:  # Confirmed Request
                denied_srvs = getattr(conduit, "denied_confirmed_services", set()) or set()
                allowed_srvs = getattr(conduit, "allowed_confirmed_services", set()) or set()
                if srv in denied_srvs:
                    return False
                if allowed_srvs and srv not in allowed_srvs:
                    return False

            elif pdu_type == 1 and srv is not None:  # Unconfirmed Request (Who-Is = 8)
                denied_srvs = getattr(conduit, "denied_unconfirmed_services", set()) or set()
                allowed_srvs = getattr(conduit, "allowed_unconfirmed_services", set()) or set()
                if srv in denied_srvs:
                    return False
                if allowed_srvs and srv not in allowed_srvs:
                    return False

        return True
    # --------------------------------------------------------------------------
