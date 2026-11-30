# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

# ==============================================================================
# BACnet SDN BBMM/Ryu Controller Application
# ------------------------------------------------------------------------------
# Purpose:
#   - Parse incoming BACnet/IP traffic from PacketIn
#   - Extract BVLL and NPDU information
#   - Apply policy decisions
#   - Use Foreign Device Table (FDT) for registration and ACK generation
#   - Use host_table for OpenFlow egress resolution
#   - Serialize outgoing frames with frame.py
#   - Avoid duplicate logic already implemented in bvll.py / fdt.py / frame.py
#
# Architecture:
#   - The controller operates entirely through OpenFlow PacketIn/PacketOut
#   - No independent UDP listener is used
#   - FDT membership and OpenFlow reachability are handled separately
#   - A forwarding target must be present in both FDT and host_table
# ==============================================================================

import logging
import os
import sys
import socket
import hashlib
import csv
import struct
import time
from typing import Dict, Tuple
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(CURRENT_DIR)
if PARENT_DIR not in sys.path:
    sys.path.insert(0, PARENT_DIR)
from sdn_observer import publish_event
from bbmm.apdu import parse_apdu, APDU
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
import sdn_observer as observer
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.lib.packet import (
    arp,
    ethernet,
    ether_types,
    ipv4,
    packet,
    udp,
    vlan,
)
from ryu.ofproto import ofproto_v1_3


# ==============================================================================
# Project Modules
# ------------------------------------------------------------------------------
# The application uses all project modules as part of the integrated pipeline.
# ==============================================================================

from bvll import (
    BVLL_TYPE_BACNET_IP,
    BVLL_RESULT,
    BVLL_WRITE_BDT,
    BVLL_READ_BDT,
    BVLL_READ_BDT_ACK,
    BVLL_FORWARDED_NPDU,
    BVLL_REGISTER_FOREIGN_DEVICE,
    BVLL_READ_FDT,
    BVLL_READ_FDT_ACK,
    BVLL_DELETE_FOREIGN_DEVICE_TABLE_ENTRY,
    BVLL_DISTRIBUTE_BROADCAST_TO_NETWORK,
    BVLL_ORIGINAL_UNICAST_NPDU,
    BVLL_ORIGINAL_BROADCAST_NPDU,
    parse_bvll,
    build_result,
    build_forwarded_npdu,
    build_original_broadcast,
    build_original_unicast,
    build_fdt_ack,
)

from fdt import ForeignDeviceTable
from frame import build_udp_frame
from sdn_controller.bbmm.policy import BBMMPolicy, FlowContext, PolicyDecision
from npdu import parse_npdu


# ==============================================================================
# Local Constants
# ------------------------------------------------------------------------------
# BACnet/IP default UDP port.
# ==============================================================================

BACNET_UDP_PORT = 47808


# ==============================================================================
# OpenFlow Port Mapping
# ------------------------------------------------------------------------------
# These values must match the OVS port mapping created by start-ovs.sh.
# ==============================================================================

DEVICE_PORT = 1
SUPERVISOR_PORT = 2
CORE_PORT = 3


# ==============================================================================
# Virtual Layer-3 Endpoints
# ------------------------------------------------------------------------------
# Each virtual endpoint represents a controller-owned IP/MAC identity on one
# logical network segment.
#
# The "port" field is an OpenFlow output/input port. It is not a UDP port.
# ==============================================================================

VIRTUAL_ENDPOINTS = {
    "10.10.3.10": {
        "mac": "02:00:00:00:03:10",
        "port": SUPERVISOR_PORT,
        "role": "supervisor_gateway",
    },
    "10.10.4.10": {
        "mac": "02:00:00:00:04:10",
        "port": DEVICE_PORT,
        "role": "device_gateway",
    },
    "10.10.2.20": {
        "mac": "02:00:00:00:02:20",
        "port": CORE_PORT,
        "role": "bbmm_virtual_endpoint",
    },
}


# ==============================================================================
# BVLL Function Groups
# ------------------------------------------------------------------------------
# Management functions do not necessarily carry an NPDU and must never be
# forced through parse_npdu().
# ==============================================================================

BVLL_MANAGEMENT_FUNCTIONS = {
    BVLL_RESULT,
    BVLL_WRITE_BDT,
    BVLL_READ_BDT,
    BVLL_READ_BDT_ACK,
    BVLL_REGISTER_FOREIGN_DEVICE,
    BVLL_READ_FDT,
    BVLL_READ_FDT_ACK,
    BVLL_DELETE_FOREIGN_DEVICE_TABLE_ENTRY,
}


# ==============================================================================
# BVLL Data-Carrying Functions
# ------------------------------------------------------------------------------
# These BVLL functions carry either a raw NPDU or a Forwarded-NPDU structure.
# ==============================================================================

BVLL_NPDU_FUNCTIONS = {
    BVLL_FORWARDED_NPDU,
    BVLL_DISTRIBUTE_BROADCAST_TO_NETWORK,
    BVLL_ORIGINAL_UNICAST_NPDU,
    BVLL_ORIGINAL_BROADCAST_NPDU,
}


# ==============================================================================
# Helper Data Structures
# ------------------------------------------------------------------------------
# PacketContext contains all information required by policy and handlers.
#
# The raw BVLL payload is retained because management messages, especially
# Register-Foreign-Device, carry management data rather than an NPDU.
# ==============================================================================

@dataclass(frozen=True)
class PacketContext:
    """
    Immutable context describing one received BACnet/IP packet.
    """

    src_ip: str
    src_port: int
    src_mac: str
    dpid: int
    ingress_port: int
    bvll_function: int

    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    payload_len: int = 0

    npdu: Optional[Any] = None
    bvll_payload: bytes = b""

    registration_ttl: Optional[int] = None

    forwarded_origin_ip: Optional[str] = None
    forwarded_origin_port: Optional[int] = None

    vlan_id: Optional[int] = None
    apdu: Optional["APDU"] = None

# ==============================================================================
# Main Ryu Application
# ==============================================================================

class BACnetSDNApp(app_manager.RyuApp):
    """
    BBMM / BACnet SDN controller application.

    Design goals:
      - Use BVLL parser/builders from bvll.py
      - Use NPDU parser from npdu.py
      - Use FDT from fdt.py
      - Use policy engine from policy.py
      - Use frame serializer from frame.py
      - Avoid using a BACnet UDP port as an OpenFlow output port
      - Avoid broadcast flooding across multiple BACnet/IP subnets
      - Keep FDT membership separate from OpenFlow host reachability
      - Process BVLL management functions before NPDU parsing
      - Operate entirely through OpenFlow PacketIn and PacketOut
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # ==========================================================================
    # Initialization
    # ==========================================================================

    def __init__(self, *args, **kwargs):
        """
        Initialize controller state, policy, FDT, and learning tables.
        """

        super(BACnetSDNApp, self).__init__(*args, **kwargs)

        # ----------------------------------------------------------------------
        # Logging
        # ----------------------------------------------------------------------

        self.logger = logging.getLogger("bacnet_sdn_app")

        # ----------------------------------------------------------------------
        # OpenFlow Host Learning Table
        # ----------------------------------------------------------------------
        # host_table maps a host IP address to its L2 and OpenFlow location.
        #
        # Example:
        #
        # {
        #     "10.10.3.20": {
        #         "dpid": 1,
        #         "port": 2,
        #         "mac": "02:42:0a:0a:03:14",
        #         "last_seen": 1700000000.0,
        #     }
        # }
        #
        # IMPORTANT:
        #   - "port" is an OpenFlow switch port.
        #   - "port" is not the BACnet UDP port.
        # ----------------------------------------------------------------------

        self.host_table: Dict[str, Dict[str, object]] = {}

        # ----------------------------------------------------------------------
        # Foreign Device Table
        # ----------------------------------------------------------------------
        # FDT contains logical BACnet foreign-device registrations:
        #
        #   (IP address, UDP port, TTL, expiration, last seen)
        #
        # FDT does not contain MAC addresses or OpenFlow output ports.
        # ----------------------------------------------------------------------

        self.fdt = ForeignDeviceTable(logger=self.logger)

        # ----------------------------------------------------------------------
        # Policy Engine
        # ----------------------------------------------------------------------

        self.policy = BBMMPolicy(logger=self.logger)

        # ----------------------------------------------------------------------
        # Duplicate Suppression Cache
        # ----------------------------------------------------------------------
        # Cache key:
        #
        #   (
        #       source IP,
        #       source UDP port,
        #       BVLL function,
        #       bounded NPDU prefix,
        #   )
        # ----------------------------------------------------------------------
        # Cache key includes both source and destination endpoints.
        # This prevents packets sent to different destinations from being
        # incorrectly classified as duplicates
        self.seen_cache: Dict[
            Tuple[str, int, str, int, int, bytes],
            float,
        ] = {}
        # Suppress immediate duplicate Packet-In events only for a short time.
        self.seen_cache_ttl = 1.0

        # ----------------------------------------------------------------------
        # Periodic Cleanup
        # ----------------------------------------------------------------------

        self.last_cleanup = time.time()
        self.cleanup_interval = 3.0

        # ----------------------------------------------------------------------
        # Startup Diagnostics
        # ----------------------------------------------------------------------

        self.logger.info(
            "BACnet SDN application initialized: "
            "bacnet_port=%s virtual_endpoints=%s",
            BACNET_UDP_PORT,
            list(VIRTUAL_ENDPOINTS.keys()),
        )

    # ==========================================================================
    # Datapath Setup
    # ==========================================================================

   # @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    #def switch_features_handler(self, ev):
        """
        Install the table-miss flow entry.

        The table-miss rule sends unmatched packets to the controller without
        truncation so Ethernet, ARP, IPv4, UDP, BVLL, and NPDU can be parsed.
        """

        #datapath = ev.msg.datapath
        #ofproto = datapath.ofproto
        #parser = datapath.ofproto_parser

        # ----------------------------------------------------------------------
        # Match all packets not handled by a higher-priority rule
        # ----------------------------------------------------------------------

        #match = parser.OFPMatch()

        # ----------------------------------------------------------------------
        # Send the complete frame to the controller
        # ----------------------------------------------------------------------

        #actions = [
            #parser.OFPActionOutput(
                #ofproto.OFPP_CONTROLLER,
                #ofproto.OFPCML_NO_BUFFER,
            #)
        #]

        #self.add_flow(
            #datapath=datapath,
            #priority=0,
            #match=match,
            #actions=actions,
        #)

        #self.logger.info(
            #"Switch features handled: dpid=%s table_miss=installed",
            #datapath.id,
        #)

    # ==========================================================================
    # Flow Installation
    # ==========================================================================

    def add_flow(
        self,
        datapath,
        priority,
        match,
        actions,
        buffer_id=None,
    ):
        """
        Install an OpenFlow 1.3 flow rule in the connected switch.
        """

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        instructions = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                actions,
            )
        ]

        # ----------------------------------------------------------------------
        # Use the supplied switch buffer when one is available
        # ----------------------------------------------------------------------

        if buffer_id is not None:
            flow_mod = parser.OFPFlowMod(
                datapath=datapath,
                buffer_id=buffer_id,
                priority=priority,
                match=match,
                instructions=instructions,
            )

        # ----------------------------------------------------------------------
        # Otherwise install the rule without a buffer reference
        # ----------------------------------------------------------------------

        else:
            flow_mod = parser.OFPFlowMod(
                datapath=datapath,
                priority=priority,
                match=match,
                instructions=instructions,
            )

        datapath.send_msg(flow_mod)

    # ==========================================================================
    # Dashboard helper
    # ==========================================================================
    def _publish_bacnet_event(self, event_type, **fields):
        """
        Publish a BACnet event to the dashboard-safe event bus.

        All values must be JSON serializable because sdn_observer.py calls
        json.dumps() directly.
        """
        safe_fields = {}

        for key, value in fields.items():
            if isinstance(value, (str, int, float, bool)) or value is None:
                safe_fields[key] = value
            else:
                safe_fields[key] = str(value)

        try:
            publish_event(
                "BACnetSDNApp",
                event_type,
                safe_fields,
            )
        except Exception:
            self.logger.exception(
                "Failed to publish BACnet event: %s",
                event_type,
            )

    def process_packet_in(self, ev):
        """
        Public Packet-In entry point used by SDNRouter.

        Keep the actual parsing and forwarding logic in one handler so native
        Ryu events and synthetic delegated events follow the same pipeline.
        """
        timing_path = os.environ.get('BBMM_TIMING_CSV')
        if not timing_path:
            return self._packet_in_handler(ev)
        start_wall = time.time_ns()
        start = time.monotonic_ns()
        outcome = 'returned'
        try:
            return self._packet_in_handler(ev)
        except Exception:
            outcome = 'exception'
            raise
        finally:
            end = time.monotonic_ns()
            try:
                payload = self._extract_udp_payload(ev.msg.data)
                digest = hashlib.sha256(payload).hexdigest() if payload is not None else ''
                new_file = not os.path.exists(timing_path)
                with open(timing_path, 'a', newline='', encoding='utf-8') as timing_file:
                    writer = csv.writer(timing_file)
                    if new_file:
                        writer.writerow(['start_unix_ns', 'start_monotonic_ns', 'end_monotonic_ns',
                                         'elapsed_ns', 'udp_payload_sha256', 'outcome'])
                    writer.writerow([start_wall, start, end, end-start, digest, outcome])
            except Exception:
                self.logger.exception('Unable to record BBMM processing time')

    # ==========================================================================
    # PacketIn Processing
    # ==========================================================================
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _native_packet_in_handler(self, ev):
        # SDNRouter delegates BACnet UDP explicitly. Keep native ARP handling
        # for virtual endpoints; standalone BBMM retains its native UDP path.
        if app_manager.lookup_service_brick('SDNRouter') is not None:
            if packet.Packet(ev.msg.data).get_protocol(arp.arp) is None:
                return
        return self._packet_in_handler(ev)

    def _packet_in_handler(self, ev):
        """
        Main PacketIn entry point.

        Correct processing pipeline:

          PacketIn
             |
             +-- Ethernet parsing
             |
             +-- ARP processing
             |      |
             |      +-- Host learning
             |      +-- Virtual endpoint response
             |
             +-- IPv4 parsing
             |
             +-- UDP parsing
             |
             +-- BACnet/IP port validation
             |
             +-- Host learning
             |
             +-- BVLL parsing
                    |
                    +-- Management function
                    |      |
                    |      +-- Policy
                    |      +-- FDT operation
                    |      +-- BVLL response
                    |
                    +-- NPDU-carrying function
                           |
                           +-- NPDU extraction
                           +-- NPDU parsing
                           +-- Duplicate suppression
                           +-- Policy
                           +-- Forwarding handler
        """

        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto

        in_port = msg.match.get(
            "in_port",
            ofproto.OFPP_CONTROLLER,
        )

        # ----------------------------------------------------------------------
        # Perform periodic FDT cleanup before processing the packet
        # ----------------------------------------------------------------------

        self._maybe_cleanup()

        # ----------------------------------------------------------------------
        # Parse the complete Ethernet frame
        # ----------------------------------------------------------------------

        pkt = packet.Packet(msg.data)

        eth_pkt = pkt.get_protocol(ethernet.ethernet)

        if eth_pkt is None:
            self.logger.debug(
                "Ignoring packet without an Ethernet header: dpid=%s port=%s",
                datapath.id,
                in_port,
            )
            return

        # ----------------------------------------------------------------------
        # Extract VLAN ID (if the Ethernet frame is 802.1Q tagged)
        # ----------------------------------------------------------------------
        # The VLAN header must be read from the same parsed packet object.
        # If the frame is untagged, vlan_id remains None.
        # ----------------------------------------------------------------------

        vlan_id = None
        try:
            vlan_hdr = pkt.get_protocol(vlan.vlan)
            if vlan_hdr is not None:
                vlan_id = int(vlan_hdr.vid)
        except Exception as exc:
            self.logger.debug(
                "VLAN extraction failed: dpid=%s port=%s error=%s",
                datapath.id,
                in_port,
                exc,
            )
            vlan_id = None

        # ----------------------------------------------------------------------
        # Process ARP before requiring IPv4 or UDP
        # ----------------------------------------------------------------------
        # ARP packets do not contain IPv4 or UDP headers. They must therefore
        # be handled before IPv4 and UDP validation.
        # ----------------------------------------------------------------------

        arp_pkt = pkt.get_protocol(arp.arp)

        if arp_pkt is not None:
            self._handle_arp(
                datapath=datapath,
                msg=msg,
                in_port=in_port,
                eth_pkt=eth_pkt,
                arp_pkt=arp_pkt,
            )
            return

        # ----------------------------------------------------------------------
        # Parse IPv4
        # ----------------------------------------------------------------------

        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        if ip_pkt is None:
            self.logger.debug(
                "Ignoring non-IPv4 packet: "
                "dpid=%s port=%s ethertype=0x%04X",
                datapath.id,
                in_port,
                eth_pkt.ethertype,
            )
            return

        # ----------------------------------------------------------------------
        # Validate IPv4 protocol number
        # ----------------------------------------------------------------------

        if ip_pkt.proto != socket.IPPROTO_UDP:
            self.logger.debug(
                "Ignoring non-UDP IPv4 packet: "
                "src=%s dst=%s protocol=%s",
                ip_pkt.src,
                ip_pkt.dst,
                ip_pkt.proto,
            )
            return

        # ----------------------------------------------------------------------
        # Parse UDP
        # ----------------------------------------------------------------------

        udp_pkt = pkt.get_protocol(udp.udp)

        if udp_pkt is None:
            self.logger.debug(
                "Ignoring IPv4 packet without a UDP header: src=%s dst=%s",
                ip_pkt.src,
                ip_pkt.dst,
            )
            return

        # ----------------------------------------------------------------------
        # Detect BACnet/IP traffic
        # ----------------------------------------------------------------------
        # A packet is considered relevant when either source or destination UDP
        # port is the BACnet/IP default port.
        # ----------------------------------------------------------------------

        if (
            udp_pkt.src_port != BACNET_UDP_PORT
            and udp_pkt.dst_port != BACNET_UDP_PORT
        ):
            self.logger.debug(
                "Ignoring non-BACnet UDP traffic: %s:%s -> %s:%s",
                ip_pkt.src,
                udp_pkt.src_port,
                ip_pkt.dst,
                udp_pkt.dst_port,
            )
            return

        # ----------------------------------------------------------------------
        # Learn the source host before BVLL and NPDU parsing
        # ----------------------------------------------------------------------
        # Management functions may not contain an NPDU. Host learning must
        # therefore not depend on successful NPDU parsing.
        # ----------------------------------------------------------------------

        self._learn_host(
            ip_addr=ip_pkt.src,
            mac_addr=eth_pkt.src,
            dpid=datapath.id,
            port=in_port,
        )

        # ----------------------------------------------------------------------
        # Extract the UDP payload
        # ----------------------------------------------------------------------

        udp_payload = self._extract_udp_payload(msg.data)
        udp_len = getattr(udp_pkt, "total_length", 0) or 0

        self.logger.info(
            "BACnet UDP Packet-In: msg_len=%d udp_len=%d "
            "payload_len=%d payload_hex=%s",
            len(msg.data),
            udp_len,
            len(udp_payload),
            udp_payload.hex(),
        )

        self._publish_bacnet_event(
            "BACNET_PACKET_IN",
            dpid=datapath.id,
            in_port=in_port,
            src_ip=ip_pkt.src,
            dst_ip=ip_pkt.dst,
            src_port=udp_pkt.src_port,
            dst_port=udp_pkt.dst_port,
            udp_len=udp_len,
            payload_len=len(udp_payload),
            payload_hex=udp_payload.hex(),
            eth_src=eth_pkt.src,
            eth_dst=eth_pkt.dst,
        )

        if not udp_payload:
            self.logger.warning(
                "BACnet UDP packet has no payload: %s:%s -> %s:%s",
                ip_pkt.src,
                udp_pkt.src_port,
                ip_pkt.dst,
                udp_pkt.dst_port,
            )
            return

        # ----------------------------------------------------------------------
        # Parse BVLL
        # ----------------------------------------------------------------------

        try:
            bvll_packet = parse_bvll(udp_payload)

        except Exception as exc:
            self.logger.warning(
                "BVLL parse failed: src=%s:%s dst=%s:%s error=%s",
                ip_pkt.src,
                udp_pkt.src_port,
                ip_pkt.dst,
                udp_pkt.dst_port,
                exc,
            )
            return

        # ----------------------------------------------------------------------
        # Validate BVLL type
        # ----------------------------------------------------------------------

        if bvll_packet.bvlc_type != BVLL_TYPE_BACNET_IP:
            self.logger.warning(
                "Ignoring unsupported BVLL type: "
                "type=0x%02X function=0x%02X src=%s",
                bvll_packet.bvlc_type,
                bvll_packet.function,
                ip_pkt.src,
            )
            return

        self.logger.info(
            "BVLL packet received: "
            "function=0x%02X src=%s:%s dst=%s:%s payload_len=%s",
            bvll_packet.function,
            ip_pkt.src,
            udp_pkt.src_port,
            ip_pkt.dst,
            udp_pkt.dst_port,
            len(bvll_packet.payload),
        )

        # ----------------------------------------------------------------------
        # Dispatch BVLL management messages before NPDU extraction
        # ----------------------------------------------------------------------
        # Management messages intentionally bypass the NPDU duplicate cache.
        # For example, repeated Register-Foreign-Device messages may represent
        # a valid FDT refresh operation.
        # ----------------------------------------------------------------------

        if bvll_packet.function in BVLL_MANAGEMENT_FUNCTIONS:
            self._dispatch_management_function(
                datapath=datapath,
                eth_pkt=eth_pkt,
                ip_pkt=ip_pkt,
                udp_pkt=udp_pkt,
                bvll_packet=bvll_packet,
                in_port=in_port,
            )
            return

        # ----------------------------------------------------------------------
        # Reject unknown functions before attempting NPDU parsing
        # ----------------------------------------------------------------------

        if bvll_packet.function not in BVLL_NPDU_FUNCTIONS:
            self.logger.warning(
                "Unsupported BVLL function rejected: "
                "function=0x%02X src=%s:%s",
                bvll_packet.function,
                ip_pkt.src,
                udp_pkt.src_port,
            )
            return

        # ----------------------------------------------------------------------
        # Extract NPDU and Forwarded-NPDU origin information
        # ----------------------------------------------------------------------

        (
            raw_npdu,
            forwarded_origin_ip,
            forwarded_origin_port,
        ) = self._extract_raw_npdu(
            bvll_payload=bvll_packet.payload,
            bvll_function=bvll_packet.function,
        )

        if raw_npdu is None:
            self.logger.warning(
                "No usable NPDU extracted: function=0x%02X src=%s:%s",
                bvll_packet.function,
                ip_pkt.src,
                udp_pkt.src_port,
            )
            return

        # ----------------------------------------------------------------------
        # Parse NPDU for deep packet inspection
        # ----------------------------------------------------------------------

        try:
            npdu_obj = parse_npdu(raw_npdu)
        except Exception as exc:
            self.logger.warning(
                "NPDU parse failed: function=0x%02X src=%s:%s error=%s",
                bvll_packet.function,
                ip_pkt.src,
                udp_pkt.src_port,
                exc,
            )
            return

        # ----------------------------------------------------------------------
        # Parse APDU (only when NPDU indicates an application-layer message)
        # ----------------------------------------------------------------------
        # The APDU parser is invoked exclusively on the NPDU payload of
        # application-layer messages. A failed APDU parse must not abort the
        # pipeline; apdu_obj simply remains None.
        # ----------------------------------------------------------------------

        apdu_obj = None
        try:
            if getattr(npdu_obj, "is_application_layer_message", None) and npdu_obj.is_application_layer_message():
                if getattr(npdu_obj, "payload", None):
                    apdu_obj = parse_apdu(npdu_obj.payload)
        except Exception as exc:
            self.logger.debug("APDU parse failed: %s", exc)

        # ----------------------------------------------------------------------
        # Build context for NPDU-carrying traffic
        # ----------------------------------------------------------------------

        context = PacketContext(
            src_ip=ip_pkt.src,
            src_port=udp_pkt.src_port,
            src_mac=eth_pkt.src,
            dpid=datapath.id,
            ingress_port=in_port,
            bvll_function=bvll_packet.function,
            dst_ip=ip_pkt.dst,
            dst_port=udp_pkt.dst_port,
            payload_len=len(raw_npdu),
            npdu=npdu_obj,
            bvll_payload=bvll_packet.payload,
            registration_ttl=None,
            forwarded_origin_ip=forwarded_origin_ip,
            forwarded_origin_port=forwarded_origin_port,
            vlan_id=vlan_id,
            apdu=apdu_obj,
        )

        # ----------------------------------------------------------------------
        # Log the aggregated PacketContext details
        # ----------------------------------------------------------------------

        npdu_details = "None"

        if context.npdu:
            npdu_details = (
                f"Ver={context.npdu.version}, "
                f"Ctrl=0x{context.npdu.control:02X}, "
                f"NetMsg={getattr(context.npdu, 'network_message', False)}"
            )

        apdu_details = "None"

        if context.apdu is not None:
            apdu_details = (
                f"PDUType={getattr(context.apdu, 'pdu_type', '?')}, "
                f"ServiceChoice={getattr(context.apdu, 'service_choice', '?')}"
            )

        self.logger.info(
            "\n"
            "==================== [AGGR PACKET CONTEXT] ====================\n"
            "  Switch Info:   DPID=%s, IngressPort=%s\n"
            "  Layer 2:       SrcMAC=%s -> DstMAC=%s, VLAN=%s\n"
            "  Layer 3/4:     Src=%s:%d -> Dst=%s:%d\n"
            "  BVLL Layer:    Func=0x%02X, PayloadLen=%d\n"
            "  NPDU Layer:    %s, RawNPDULen=%d\n"
            "  APDU Layer:    %s\n"
            "  Forwarded:     Origin=%s:%s\n"
            "===============================================================",
            context.dpid,
            context.ingress_port,
            context.src_mac,
            eth_pkt.dst,
            context.vlan_id,
            context.src_ip,
            context.src_port,
            context.dst_ip,
            context.dst_port,
            context.bvll_function,
            len(context.bvll_payload)
            if context.bvll_payload
            else 0,
            npdu_details,
            context.payload_len,
            apdu_details,
            context.forwarded_origin_ip,
            context.forwarded_origin_port,
        )


        # ----------------------------------------------------------------------
        # Trace the parsed BACnet packet before duplicate and policy checks
        # ----------------------------------------------------------------------

        self.logger.info(
            "[TRACE] NPDU pipeline: "
            "function=0x%02X src=%s:%s dst=%s:%s "
            "dpid=%s ingress_port=%s raw_npdu_len=%s "
            "raw_npdu_prefix=%s",
            context.bvll_function,
            context.src_ip,
            context.src_port,
            context.dst_ip,
            context.dst_port,
            context.dpid,
            context.ingress_port,
            len(raw_npdu),
            raw_npdu[:16].hex(),
        )

        # ----------------------------------------------------------------------
        # Suppress duplicate data-carrying NPDUs.
        # Management functions have already been dispatched above.
        # _is_duplicate uses the complete raw_npdu and endpoint-aware key.
        # ----------------------------------------------------------------------

        if self._is_duplicate(
            context,
            raw_npdu,
        ):
            self.logger.warning(
                "[TRACE] NPDU DROP: duplicate packet detected "
                "function=0x%02X src=%s:%s dst=%s:%s "
                "raw_npdu_prefix=%s",
                context.bvll_function,
                context.src_ip,
                context.src_port,
                context.dst_ip,
                context.dst_port,
                raw_npdu[:16].hex(),
            )
            return

        self.logger.info(
            "[TRACE] NPDU accepted by duplicate check "
            "function=0x%02X src=%s:%s dst=%s:%s",
            context.bvll_function,
            context.src_ip,
            context.src_port,
            context.dst_ip,
            context.dst_port,
        )

        # ----------------------------------------------------------------------
        # Apply policy to NPDU-carrying traffic
        # ----------------------------------------------------------------------

        decision = self._apply_policy(
            context=context,
            payload_len=len(raw_npdu),
        )

        if not decision.allowed:
            self.logger.info(
                "Policy denied BACnet packet: "
                "function=0x%02X src=%s:%s reason=%s",
                context.bvll_function,
                context.src_ip,
                context.src_port,
                decision.reason,
            )
            return

        # ----------------------------------------------------------------------
        # Dispatch broadcast functions
        # ----------------------------------------------------------------------

        if bvll_packet.function in (
            BVLL_ORIGINAL_BROADCAST_NPDU,
            BVLL_DISTRIBUTE_BROADCAST_TO_NETWORK,
        ):
            self._handle_broadcast(
                datapath=datapath,
                eth_pkt=eth_pkt,
                ip_pkt=ip_pkt,
                udp_pkt=udp_pkt,
                raw_npdu=raw_npdu,
                bvll_function=bvll_packet.function,
                in_port=in_port,
                context=context,
            )
            return

        # ----------------------------------------------------------------------
        # Dispatch Forwarded-NPDU
        # ----------------------------------------------------------------------

        if bvll_packet.function == BVLL_FORWARDED_NPDU:
            self._handle_forwarded_npdu(
                datapath=datapath,
                eth_pkt=eth_pkt,
                ip_pkt=ip_pkt,
                udp_pkt=udp_pkt,
                raw_npdu=raw_npdu,
                origin_ip=forwarded_origin_ip,
                origin_port=forwarded_origin_port,
                in_port=in_port,
                context=context,
            )
            return

        # ----------------------------------------------------------------------
        # Dispatch Original-Unicast-NPDU
        # ----------------------------------------------------------------------

        if bvll_packet.function == BVLL_ORIGINAL_UNICAST_NPDU:
            self._handle_unicast(
                datapath=datapath,
                eth_pkt=eth_pkt,
                ip_pkt=ip_pkt,
                udp_pkt=udp_pkt,
                raw_npdu=raw_npdu,
                in_port=in_port,
            )
            return

        # ----------------------------------------------------------------------
        # Final fallback for an unsupported NPDU-carrying function
        # ----------------------------------------------------------------------

        self.logger.warning(
            "NPDU-carrying BVLL function reached the final fallback: "
            "function=0x%02X",
            bvll_packet.function,
        )

    # ==========================================================================
    # BVLL Management Dispatch
    # ==========================================================================

    def _dispatch_management_function(
        self,
        datapath,
        eth_pkt,
        ip_pkt,
        udp_pkt,
        bvll_packet,
        in_port: int,
    ) -> None:
        """
        Dispatch BVLL management functions without forcing NPDU parsing.

        Currently supported management operations:
          - Register-Foreign-Device
          - Read-FDT

        Other management operations are recognized and logged explicitly but
        are not processed until their handlers and policy rules are implemented.
        """

        function = bvll_packet.function
        payload = bvll_packet.payload

        # ----------------------------------------------------------------------
        # Extract the actual registration TTL before policy evaluation
        # ----------------------------------------------------------------------

        registration_ttl = None

        if function == BVLL_REGISTER_FOREIGN_DEVICE:
            registration_ttl = self._parse_registration_ttl(payload)

            if registration_ttl is None:
                self.logger.warning(
                    "Invalid Register-Foreign-Device payload: "
                    "src=%s:%s payload_len=%s",
                    ip_pkt.src,
                    udp_pkt.src_port,
                    len(payload),
                )
                return

        # ----------------------------------------------------------------------
        # Build a management-specific packet context
        # ----------------------------------------------------------------------

        context = PacketContext(
            src_ip=ip_pkt.src,
            src_port=udp_pkt.src_port,
            src_mac=eth_pkt.src,
            dpid=datapath.id,
            ingress_port=in_port,
            bvll_function=function,
            dst_ip=ip_pkt.dst,
            dst_port=udp_pkt.dst_port,
            payload_len=len(payload),
            npdu=None,
            bvll_payload=payload,
            registration_ttl=registration_ttl,
            forwarded_origin_ip=None,
            forwarded_origin_port=None,
        )

        # ----------------------------------------------------------------------
        # Register-Foreign-Device
        # ----------------------------------------------------------------------

        if function == BVLL_REGISTER_FOREIGN_DEVICE:
            decision = self._apply_policy(
                context=context,
                payload_len=len(payload),
            )

            if not decision.allowed:
                self.logger.warning(
                    "Policy denied foreign-device registration: "
                    "src=%s:%s ttl=%s reason=%s",
                    ip_pkt.src,
                    udp_pkt.src_port,
                    registration_ttl,
                    decision.reason,
                )
                return

            self._handle_register_foreign_device(
                datapath=datapath,
                eth_pkt=eth_pkt,
                ip_pkt=ip_pkt,
                udp_pkt=udp_pkt,
                payload=payload,
                in_port=in_port,
                ttl_seconds=registration_ttl,
            )
            return

        # ----------------------------------------------------------------------
        # Read-FDT
        # ----------------------------------------------------------------------

        if function == BVLL_READ_FDT:
            decision = self._apply_policy(
                context=context,
                payload_len=len(payload),
            )

            if not decision.allowed:
                self.logger.warning(
                    "Policy denied Read-FDT request: "
                    "src=%s:%s reason=%s",
                    ip_pkt.src,
                    udp_pkt.src_port,
                    decision.reason,
                )
                return

            self._handle_read_fdt(
                datapath=datapath,
                eth_pkt=eth_pkt,
                ip_pkt=ip_pkt,
                udp_pkt=udp_pkt,
                in_port=in_port,
            )
            return

        # ----------------------------------------------------------------------
        # BVLL Result
        # ----------------------------------------------------------------------

        if function == BVLL_RESULT:
            self.logger.info(
                "BVLL Result received and ignored by controller: "
                "src=%s:%s payload=%s",
                ip_pkt.src,
                udp_pkt.src_port,
                payload.hex(),
            )
            return

        # ----------------------------------------------------------------------
        # Read-FDT-ACK
        # ----------------------------------------------------------------------

        if function == BVLL_READ_FDT_ACK:
            self.logger.warning(
                "Read-FDT-ACK received but no inbound ACK handler is enabled: "
                "src=%s:%s payload_len=%s",
                ip_pkt.src,
                udp_pkt.src_port,
                len(payload),
            )
            return

        # ----------------------------------------------------------------------
        # Write-BDT
        # ----------------------------------------------------------------------

        if function == BVLL_WRITE_BDT:
            self.logger.warning(
                "Write-BDT is recognized but not supported: src=%s:%s",
                ip_pkt.src,
                udp_pkt.src_port,
            )
            return

        # ----------------------------------------------------------------------
        # Read-BDT
        # ----------------------------------------------------------------------

        if function == BVLL_READ_BDT:
            self.logger.warning(
                "Read-BDT is recognized but not supported: src=%s:%s",
                ip_pkt.src,
                udp_pkt.src_port,
            )
            return

        # ----------------------------------------------------------------------
        # Read-BDT-ACK
        # ----------------------------------------------------------------------

        if function == BVLL_READ_BDT_ACK:
            self.logger.warning(
                "Read-BDT-ACK is recognized but not supported: src=%s:%s",
                ip_pkt.src,
                udp_pkt.src_port,
            )
            return

        # ----------------------------------------------------------------------
        # Delete-Foreign-Device-Table-Entry
        # ----------------------------------------------------------------------

        if function == BVLL_DELETE_FOREIGN_DEVICE_TABLE_ENTRY:
            self.logger.warning(
                "Delete-FDT-Entry is recognized but not supported: src=%s:%s",
                ip_pkt.src,
                udp_pkt.src_port,
            )
            return

        # ----------------------------------------------------------------------
        # Management fallback
        # ----------------------------------------------------------------------

        self.logger.warning(
            "Unhandled BVLL management function: "
            "function=0x%02X src=%s:%s",
            function,
            ip_pkt.src,
            udp_pkt.src_port,
        )

    # ==========================================================================
    # UDP Payload Extraction
    # ==========================================================================

    def _extract_udp_payload(self, data: bytes) -> bytes:
        """
        Extract UDP payload from Ethernet II, optional VLAN tags, and IPv4.
        """
        if len(data) < 14:
            return b""

        ether_type = int.from_bytes(data[12:14], "big")
        ip_offset = 14

        # Support one or more IEEE 802.1Q/802.1ad VLAN tags.
        while ether_type in (0x8100, 0x88A8, 0x9100):
            if len(data) < ip_offset + 4:
                return b""

            ether_type = int.from_bytes(
                data[ip_offset + 2:ip_offset + 4],
                "big",
            )
            ip_offset += 4

        if ether_type != 0x0800:
            return b""

        if len(data) < ip_offset + 20:
            return b""

        version_ihl = data[ip_offset]
        ip_version = version_ihl >> 4
        ip_header_len = (version_ihl & 0x0F) * 4

        if ip_version != 4 or ip_header_len < 20:
            return b""

        if len(data) < ip_offset + ip_header_len:
            return b""

        ip_total_len = int.from_bytes(
            data[ip_offset + 2:ip_offset + 4],
            "big",
        )

        if ip_total_len < ip_header_len + 8:
            return b""

        # Reject all fragmented IPv4 datagrams.
        # 0x2000 is More Fragments and 0x1FFF is fragment offset.
        flags_fragment = int.from_bytes(
            data[ip_offset + 6:ip_offset + 8],
            "big",
        )

        if flags_fragment & 0x3FFF:
            return b""

        if data[ip_offset + 9] != 17:
            return b""

        ip_end = ip_offset + ip_total_len

        if ip_end > len(data):
            return b""

        udp_offset = ip_offset + ip_header_len

        if udp_offset + 8 > ip_end:
            return b""

        udp_len = int.from_bytes(
            data[udp_offset + 4:udp_offset + 6],
            "big",
        )

        if udp_len < 8:
            return b""

        udp_end = udp_offset + udp_len

        if udp_end > ip_end or udp_end > len(data):
            return b""

        return bytes(data[udp_offset + 8:udp_end])

    # ==========================================================================
    # NPDU Extraction
    # ==========================================================================

    def _extract_raw_npdu(
        self,
        bvll_payload: bytes,
        bvll_function: int,
    ) -> Tuple[Optional[bytes], Optional[str], Optional[int]]:
        """
        Extract NPDU bytes and optional Forwarded-NPDU origin metadata.

        Returns:
          - raw NPDU bytes
          - original source IP for Forwarded-NPDU
          - original source UDP port for Forwarded-NPDU

        Forwarded-NPDU payload layout:
          - 4 bytes: original IPv4 address
          - 2 bytes: original UDP port
          - remaining bytes: raw NPDU
        """

        if not bvll_payload:
            return None, None, None

        # ----------------------------------------------------------------------
        # Original-Unicast-NPDU and Original-Broadcast-NPDU
        # ----------------------------------------------------------------------

        if bvll_function in (
            BVLL_ORIGINAL_UNICAST_NPDU,
            BVLL_ORIGINAL_BROADCAST_NPDU,
        ):
            return bvll_payload, None, None

        # ----------------------------------------------------------------------
        # Distribute-Broadcast-To-Network
        # ----------------------------------------------------------------------

        if bvll_function == BVLL_DISTRIBUTE_BROADCAST_TO_NETWORK:
            return bvll_payload, None, None

        # ----------------------------------------------------------------------
        # Forwarded-NPDU
        # ----------------------------------------------------------------------

        if bvll_function == BVLL_FORWARDED_NPDU:
            if len(bvll_payload) < 6:
                self.logger.warning(
                    "Forwarded-NPDU payload is shorter than six bytes"
                )
                return None, None, None

            try:
                origin_ip = socket.inet_ntoa(bvll_payload[:4])
                origin_port = struct.unpack(
                    "!H",
                    bvll_payload[4:6],
                )[0]

            except (OSError, struct.error) as exc:
                self.logger.warning(
                    "Forwarded-NPDU origin parsing failed: %s",
                    exc,
                )
                return None, None, None

            raw_npdu = bvll_payload[6:]

            if not raw_npdu:
                self.logger.warning(
                    "Forwarded-NPDU does not contain an NPDU"
                )
                return None, origin_ip, origin_port

            return raw_npdu, origin_ip, origin_port

        return None, None, None

    # ==========================================================================
    # Register-Foreign-Device TTL Parsing
    # ==========================================================================

    def _parse_registration_ttl(
        self,
        payload: bytes,
    ) -> Optional[int]:
        """
        Parse the two-byte TTL from Register-Foreign-Device payload.

        BVLL Register-Foreign-Device payload:
          - bytes 0-1: TTL in seconds, unsigned network byte order

        The same parsed TTL is passed to both policy and FDT registration. This
        prevents policy from checking a default TTL while FDT stores another.
        """

        if payload is None or len(payload) < 2:
            return None

        try:
            return struct.unpack("!H", payload[:2])[0]

        except struct.error:
            return None

    # ==========================================================================
    # Host Learning and Topology Resolution
    # ==========================================================================

    def _learn_host(
        self,
        ip_addr: str,
        mac_addr: str,
        dpid: int,
        port: int,
    ) -> None:
        """
        Learn or refresh the OpenFlow location of an IP endpoint.

        host_table provides:
          - IP address
          - MAC address
          - datapath ID
          - OpenFlow port
          - last-seen timestamp

        It does not provide:
          - BACnet foreign-device TTL
          - BACnet UDP registration port
          - FDT expiration information
        """

        if not ip_addr or not mac_addr:
            return

        previous = self.host_table.get(ip_addr)

        current = {
            "dpid": dpid,
            "port": port,
            "mac": mac_addr,
            "last_seen": time.time(),
        }

        self.host_table[ip_addr] = current

        if previous is None:
            self.logger.info(
                "Host learned: ip=%s mac=%s dpid=%s port=%s",
                ip_addr,
                mac_addr,
                dpid,
                port,
            )
            return

        if (
            previous.get("dpid") != dpid
            or previous.get("port") != port
            or previous.get("mac") != mac_addr
        ):
            self.logger.info(
                "Host location updated: "
                "ip=%s old_mac=%s old_dpid=%s old_port=%s "
                "new_mac=%s new_dpid=%s new_port=%s",
                ip_addr,
                previous.get("mac"),
                previous.get("dpid"),
                previous.get("port"),
                mac_addr,
                dpid,
                port,
            )

    # ==========================================================================
    # Host Resolution
    # ==========================================================================

    def _resolve_host(
        self,
        ip_addr: str,
    ) -> Optional[Dict[str, object]]:
        """
        Resolve an IP endpoint to its learned OpenFlow location.
        """

        return self.host_table.get(ip_addr)

    # ==========================================================================
    # FDT Entry Address Extraction
    # ==========================================================================

    def _get_fdt_entry_address(
        self,
        entry,
    ) -> Optional[Tuple[str, int]]:
        """
        Extract an (IP, UDP port) tuple from an FDT entry object.

        The current fdt.py exposes ForeignDeviceEntry.addr. The tuple fallback
        keeps diagnostics robust if entries are represented directly as tuples.
        """

        address = getattr(entry, "addr", None)

        if (
            isinstance(address, tuple)
            and len(address) == 2
        ):
            return address[0], int(address[1])

        if (
            isinstance(entry, tuple)
            and len(entry) == 2
        ):
            return entry[0], int(entry[1])

        return None

    # ==========================================================================
    # FDT Membership Check
    # ==========================================================================

    def _fdt_contains(
        self,
        ip_addr: str,
        udp_port: Optional[int] = None,
    ) -> bool:
        """
        Return True when an active FDT entry exists.

        fdt.py currently has no contains() method. Therefore this helper uses
        the public entries() API without modifying fdt.py.
        """

        for entry in self.fdt.entries():
            address = self._get_fdt_entry_address(entry)

            if address is None:
                continue

            entry_ip, entry_port = address

            if entry_ip != ip_addr:
                continue

            if udp_port is not None and entry_port != udp_port:
                continue

            return True

        return False

    # ==========================================================================
    # FDT Address Resolution
    # ==========================================================================

    def _resolve_fdt_address(
        self,
        ip_addr: str,
        preferred_port: Optional[int] = None,
    ) -> Optional[Tuple[str, int]]:
        """
        Resolve a host IP to an active FDT address tuple.

        If preferred_port matches an active entry, it is selected first.
        Otherwise, the first active entry for the IP address is returned.
        """

        fallback = None

        for entry in self.fdt.entries():
            address = self._get_fdt_entry_address(entry)

            if address is None:
                continue

            entry_ip, entry_port = address

            if entry_ip != ip_addr:
                continue

            if preferred_port is not None and entry_port == preferred_port:
                return entry_ip, entry_port

            if fallback is None:
                fallback = (entry_ip, entry_port)

        return fallback

    # ==========================================================================
    # FDT Diagnostic Snapshot
    # ==========================================================================

    def _format_fdt_snapshot(self) -> List[Dict[str, object]]:
        """
        Convert active FDT entries to a readable diagnostic representation.
        """

        result = []

        for entry in self.fdt.entries():
            address = self._get_fdt_entry_address(entry)

            if address is None:
                result.append(
                    {
                        "entry": repr(entry),
                    }
                )
                continue

            result.append(
                {
                    "ip": address[0],
                    "port": address[1],
                    "ttl_seconds": getattr(
                        entry,
                        "ttl_seconds",
                        None,
                    ),
                    "remaining_ttl": self.fdt.remaining_ttl(address),
                    "expires_at": getattr(
                        entry,
                        "expires_at",
                        None,
                    ),
                    "last_seen": getattr(
                        entry,
                        "last_seen",
                        None,
                    ),
                    "host_learned": address[0] in self.host_table,
                }
            )

        return result

    # ==========================================================================
    # Policy Evaluation
    # ==========================================================================

    def _apply_policy(
        self,
        context: PacketContext,
        payload_len: int,
    ) -> PolicyDecision:
        """
        Apply the policy engine to the current packet context.

        Evaluation strategy:

          1. Context-aware API:
             If the policy engine exposes evaluate(context), the complete
             PacketContext is passed to it for DPI-based policy evaluation.

          2. Fail-closed behavior:
             If an application-layer message requires an APDU but the APDU
             is missing or could not be parsed, the packet is denied.

          3. Legacy API fallback:
             If evaluate() is not available, the existing allow_* methods
             are used.

          4. Default-deny behavior:
             Unknown or unmatched BVLL traffic is denied instead of being
             allowed by default.
        """

        address = (
            context.src_ip,
            context.src_port,
        )

        apdu = getattr(
            context,
            "apdu",
            None,
        )

        vlan_id = getattr(
            context,
            "vlan_id",
            None,
        )

        # ----------------------------------------------------------------------
        # Log all inputs supplied to the policy engine
        # ----------------------------------------------------------------------

        self.logger.info(
            "Policy evaluation: "
            "function=0x%02X src=%s:%s dst=%s:%s "
            "in_dpid=%s in_port=%s payload_len=%s "
            "vlan_id=%s apdu=%s",
            context.bvll_function,
            context.src_ip,
            context.src_port,
            context.dst_ip,
            context.dst_port,
            context.dpid,
            context.ingress_port,
            payload_len,
            vlan_id,
            "yes" if apdu is not None else "no",
        )

        # ----------------------------------------------------------------------
        # Fail-closed guard for unparsable application-layer payloads
        # ----------------------------------------------------------------------
        # This check is performed before context-aware evaluation so that
        # malformed application-layer traffic cannot be allowed accidentally
        # by a permissive policy implementation.
        # ----------------------------------------------------------------------

        if self._is_apdu_required_and_missing(context):
            self.logger.warning(
                "Policy: unparsable APDU -> DROP (fail-closed) "
                "function=0x%02X src=%s:%s",
                context.bvll_function,
                context.src_ip,
                context.src_port,
            )

            return PolicyDecision(
                allowed=False,
                reason="fail-closed: apdu unparsable",
            )

        # ----------------------------------------------------------------------
        # Preferred path: context-aware policy evaluation
        # ----------------------------------------------------------------------
        # The policy engine receives the complete PacketContext and may make
        # decisions based on APDU service_choice, service_name, VLAN, NPDU,
        # source, destination, and forwarded origin information.
        #
        # The evaluate(context) implementation must also use default-deny
        # behavior when no policy rule matches.
        # ----------------------------------------------------------------------

        evaluate = getattr(
            self.policy,
            "evaluate",
            None,
        )

        if callable(evaluate):
            decision = evaluate(context)

            self.logger.info(
                "Policy decision (context-aware): "
                "function=0x%02X src=%s:%s allowed=%s reason=%s",
                context.bvll_function,
                context.src_ip,
                context.src_port,
                decision.allowed,
                decision.reason,
            )

            return decision

        # ----------------------------------------------------------------------
        # Legacy API fallback for management traffic
        # ----------------------------------------------------------------------

        if context.bvll_function == BVLL_REGISTER_FOREIGN_DEVICE:
            ttl_seconds = self._extract_registration_ttl(context)

            decision = self.policy.allow_register(
                address,
                ttl_seconds,
            )

        elif context.bvll_function == BVLL_READ_FDT:
            decision = self.policy.allow_read_fdt(address)

        # ----------------------------------------------------------------------
        # Legacy API fallback for broadcast traffic
        # ----------------------------------------------------------------------

        elif context.bvll_function in (
            BVLL_ORIGINAL_BROADCAST_NPDU,
            BVLL_DISTRIBUTE_BROADCAST_TO_NETWORK,
        ):
            decision = self.policy.allow_broadcast(
                address,
                context.bvll_function,
                payload_len,
            )

        # ----------------------------------------------------------------------
        # Legacy API fallback for forwarded and unicast traffic
        # ----------------------------------------------------------------------

        elif context.bvll_function in (
            BVLL_FORWARDED_NPDU,
            BVLL_ORIGINAL_UNICAST_NPDU,
        ):
            if context.bvll_function == BVLL_FORWARDED_NPDU:
                source_ip = (
                    context.forwarded_origin_ip
                    or context.src_ip
                )

                source_port = (
                    context.forwarded_origin_port
                    or context.src_port
                )

            else:
                source_ip = context.src_ip
                source_port = context.src_port

            source = (
                source_ip,
                source_port,
            )

            self.logger.info(
                "Forward policy source selected: "
                "function=0x%02X source=%s:%s "
                "relay=%s:%s",
                context.bvll_function,
                source_ip,
                source_port,
                context.src_ip,
                context.src_port,
            )

            decision = self.policy.allow_forward(
                source=source,
                target=(
                    context.dst_ip,
                    context.dst_port,
                ),
                function=context.bvll_function,
            )

        # ----------------------------------------------------------------------
        # Default-deny behavior for unknown or unmatched BVLL traffic
        # ----------------------------------------------------------------------

        else:
            self.logger.warning(
                "Policy: unknown or unmatched traffic -> DROP "
                "(fail-closed) function=0x%02X src=%s:%s",
                context.bvll_function,
                context.src_ip,
                context.src_port,
            )

            decision = PolicyDecision(
                allowed=False,
                reason="default-deny: unknown or unmatched traffic",
            )

        # ----------------------------------------------------------------------
        # Log the complete decision
        # ----------------------------------------------------------------------

        self.logger.info(
            "Policy decision: "
            "function=0x%02X src=%s:%s allowed=%s reason=%s",
            context.bvll_function,
            context.src_ip,
            context.src_port,
            decision.allowed,
            decision.reason,
        )

        return decision

    # ==========================================================================
    # APDU Presence Check
    # ==========================================================================

    def _is_apdu_required_and_missing(
        self,
        context: PacketContext,
    ) -> bool:
        """
        Return True when an application-layer message requires an APDU but
        the APDU is missing or could not be parsed.

        The getattr() calls keep this helper compatible with PacketContext
        versions that do not yet define an apdu field.
        """

        if not hasattr(
            context,
            "apdu",
        ):
            return False

        npdu = getattr(
            context,
            "npdu",
            None,
        )

        apdu = getattr(
            context,
            "apdu",
            None,
        )

        if npdu is None:
            return False

        is_app_layer = getattr(
            npdu,
            "is_application_layer_message",
            False,
        )

        try:
            if callable(is_app_layer):
                is_app_layer = is_app_layer()

        except Exception:
            return False

        return bool(is_app_layer) and apdu is None

    # ==========================================================================
    # Registration TTL Extraction from Context
    # ==========================================================================

    def _extract_registration_ttl(
        self,
        context: PacketContext,
    ) -> int:
        """
        Return the actual Register-Foreign-Device TTL.

        The context stores the TTL parsed before policy evaluation. If an older
        caller does not provide registration_ttl, parse the raw BVLL payload as a
        defensive fallback.
        """
        # ----------------------------------------------------------------------
        # Trace the TTL source used for Foreign Device registration
        # ----------------------------------------------------------------------

        self.logger.info(
            "[TRACE] Extracting registration TTL: "
            "context_ttl=%s payload_len=%s payload_prefix=%s",
            context.registration_ttl,
            len(context.bvll_payload or b""),
            (context.bvll_payload or b"")[:8].hex(),
        )

        if context.registration_ttl is not None:
            self.logger.info(
                "[TRACE] Registration TTL obtained from PacketContext: ttl=%s",
                context.registration_ttl,
            )
            return context.registration_ttl

        parsed_ttl = self._parse_registration_ttl(
            context.bvll_payload,
        )

        if parsed_ttl is not None:
            self.logger.info(
                "[TRACE] Registration TTL parsed from BVLL payload: ttl=%s",
                parsed_ttl,
            )
            return parsed_ttl

        self.logger.warning(
            "[TRACE] Registration TTL unavailable; "
            "using compatibility default=60"
        )

        return 60

        # ----------------------------------------------------------------------
        # Defensive fallback for compatibility with unexpected callers
        # ----------------------------------------------------------------------

        self.logger.warning(
            "Registration TTL was unavailable; using compatibility default=60"
        )

        return 60

    # ==========================================================================
    # Duplicate Suppression
    # ==========================================================================

    def _is_duplicate(
        self,
        context: PacketContext,
        raw_npdu: bytes,
    ) -> bool:
        """
        Prevent repeated processing of the same logical NPDU for a short time.
        """

        now = time.time()

        # ----------------------------------------------------------------------
        # Use a bounded prefix to avoid storing entire NPDUs in memory
        # ----------------------------------------------------------------------

        #digest = raw_npdu[:64]
        # Hash the complete NPDU so packets differing after the first 64 bytes
        # are not incorrectly classified as duplicates.
        digest = hashlib.blake2s(
            raw_npdu,
            digest_size=16,
            ).digest()


        # Use the complete network direction as part of the duplicate key.
        key = (
            context.src_ip,
            context.src_port,
            context.dst_ip,
            context.dst_port,
            context.bvll_function,
            digest,
        )

        # ----------------------------------------------------------------------
        # Remove expired duplicate-cache entries
        # ----------------------------------------------------------------------

        expired_keys = [
            cache_key
            for cache_key, timestamp in self.seen_cache.items()
            if now - timestamp > self.seen_cache_ttl
        ]

        for cache_key in expired_keys:
            self.seen_cache.pop(
                cache_key,
                None,
            )

        # ----------------------------------------------------------------------
        # Detect a duplicate
        # ----------------------------------------------------------------------

        if key in self.seen_cache:
            return True

        # ----------------------------------------------------------------------
        # Store a new cache entry
        # ----------------------------------------------------------------------

        self.seen_cache[key] = now

        return False

    # ==========================================================================
    # Register-Foreign-Device Handler
    # ==========================================================================

    def _handle_register_foreign_device(
        self,
        datapath,
        eth_pkt,
        ip_pkt,
        udp_pkt,
        payload: bytes,
        in_port: int,
        ttl_seconds: Optional[int] = None,
    ) -> None:
        """
        Register or refresh a foreign device and return a successful BVLL Result.

        host_table learning has already occurred before this handler runs.
        Therefore, successful completion means the endpoint can have both:
          - logical FDT membership
          - learned OpenFlow reachability
        """
        # ----------------------------------------------------------------------
        # Trace incoming Foreign Device registration
        # ----------------------------------------------------------------------

        self.logger.info(
            "[TRACE] FDT registration received: "
            "src=%s:%s in_port=%s payload_len=%s "
            "payload_prefix=%s ttl_argument=%s",
            ip_pkt.src,
            udp_pkt.src_port,
            in_port,
            len(payload),
            payload[:8].hex(),
            ttl_seconds,
        )

        # ----------------------------------------------------------------------
        # Parse TTL only when the dispatcher did not supply it
        # ----------------------------------------------------------------------

        if ttl_seconds is None:
            ttl_seconds = self._parse_registration_ttl(payload)

        if ttl_seconds is None:
            self.logger.warning(
                "Foreign-device registration rejected because TTL is invalid: "
                "src=%s:%s",
                ip_pkt.src,
                udp_pkt.src_port,
            )
            return

        address = (
            ip_pkt.src,
            udp_pkt.src_port,
        )

        # ----------------------------------------------------------------------
        # Register or refresh the FDT entry
        # ----------------------------------------------------------------------
        self.logger.info(
            "[TRACE] Applying FDT registration: "
            "address=%s:%s ttl=%s",
            address[0],
            address[1],
            ttl_seconds,
        )

        self.fdt.register(
            address,
            ttl_seconds,
        )
        self.logger.info(
            "[TRACE] FDT registration completed: "
            "address=%s:%s host_info=%s",
            address[0],
            address[1],
            self._resolve_host(address[0]),
        )

        # ----------------------------------------------------------------------
        # Verify both logical registration and OpenFlow reachability
        # ----------------------------------------------------------------------

        host_info = self._resolve_host(ip_pkt.src)
        fdt_present = self._fdt_contains(
            ip_addr=ip_pkt.src,
            udp_port=udp_pkt.src_port,
        )

        self.logger.info(
            "Foreign device registered: "
            "address=%s:%s ttl=%s fdt_present=%s host_info=%s",
            ip_pkt.src,
            udp_pkt.src_port,
            ttl_seconds,
            fdt_present,
            host_info,
        )

        # ----------------------------------------------------------------------
        # Log the current active FDT snapshot
        # ----------------------------------------------------------------------

        self.logger.info(
            "Current FDT entries: %s",
            self._format_fdt_snapshot(),
        )

        # ----------------------------------------------------------------------
        # Build a successful BVLL Result response
        # ----------------------------------------------------------------------

        response = build_result(0x0000)

        # ----------------------------------------------------------------------
        # Send the Result to the registered foreign device
        # ----------------------------------------------------------------------

        self._send_bacnet_reply(
            datapath=datapath,
            eth_pkt=eth_pkt,
            ip_pkt=ip_pkt,
            udp_pkt=udp_pkt,
            bacnet_payload=response,
            in_port=in_port,
            vlan_id=None,
        )

        self.logger.info(
            "BVLL Result sent for foreign-device registration: "
            "address=%s:%s result=0x0000",
            ip_pkt.src,
            udp_pkt.src_port,
        )

    # ==========================================================================
    # Read-FDT Handler
    # ==========================================================================

    def _handle_read_fdt(
        self,
        datapath,
        eth_pkt,
        ip_pkt,
        udp_pkt,
        in_port: int,
    ) -> None:
        """
        Build and return an FDT ACK using the official bvll.py builder.
        """

        entries = self.fdt.entries()

        # ----------------------------------------------------------------------
        # Build Read-FDT-ACK
        # ----------------------------------------------------------------------

        response = build_fdt_ack(
            entries=entries,
            remaining_ttl_fn=self.fdt.remaining_ttl,
        )
        if not host_info:
            self.logger.warning(
               "Unicast forwarding dropped: "
               "target=%s not found in host_table; fdt_present=%s known_hosts=%s",
               target_ip,
               fdt_present,
               list(self.host_table.keys()),
               )
            return

        if not fdt_present:
            self.logger.warning(
               "Unicast forwarding dropped: "
               "target=%s not present in FDT; host_info=%s",
                target_ip,
                host_info,
           )
            return

        # ----------------------------------------------------------------------
        # Return the ACK to the requester
        # ----------------------------------------------------------------------

        self._send_bacnet_reply(
            datapath=datapath,
            eth_pkt=eth_pkt,
            ip_pkt=ip_pkt,
            udp_pkt=udp_pkt,
            bacnet_payload=response,
            in_port=in_port,
            vlan_id=None,
        )

        self.logger.info(
            "Returned FDT ACK: requester=%s:%s entries=%s",
            ip_pkt.src,
            udp_pkt.src_port,
            len(entries),
        )

    # ==========================================================================
    # Broadcast Handling
    # ==========================================================================

    def _handle_broadcast(
        self,
        datapath,
        eth_pkt,
        ip_pkt,
        udp_pkt,
        raw_npdu: bytes,
        bvll_function: int,
        in_port: int,
        context: Optional[Any] = None,
    ) -> None:
        """
        Forward an accepted BACnet broadcast to eligible registered endpoints.

        Forwarding requirements:
          - Target must have an active FDT entry
          - Target must have an active host_table mapping
          - Target must belong to the current datapath
          - Target must not be the source endpoint
          - Target output port must not be the ingress port

        OFPP_FLOOD is never used.
        """

        self.logger.info(
            "Broadcast forwarding started: "
            "function=0x%02X source=%s:%s",
            bvll_function,
            ip_pkt.src,
            udp_pkt.src_port,
        )

        self._forward_to_known_hosts(
            datapath=datapath,
            eth_pkt=eth_pkt,
            ip_pkt=ip_pkt,
            udp_pkt=udp_pkt,
            bacnet_payload=build_original_broadcast(raw_npdu),
            in_port=in_port,
            exclude_ip=ip_pkt.src,
            context=context,

        )

    # ==========================================================================
    # Unicast Handling
    # ==========================================================================

    def _handle_unicast(
        self,
        datapath,
        eth_pkt,
        ip_pkt,
        udp_pkt,
        raw_npdu: bytes,
        in_port: int,
    ) -> None:
        """
        Handle BVLL Original-Unicast-NPDU (0x0A).
        
        According to BACnet/IP standard (ANSI/ASHRAE 135 Annex J), Unicast NPDUs
        are routed directly based on target IP/Port mapping (host_table).
        Foreign Device Table (FDT) is NOT required for local unicast delivery.
        """
        target_ip = ip_pkt.dst
        target_port = udp_pkt.dst_port

        host_info = self._resolve_host(target_ip)
        fdt_present = self._fdt_contains(target_ip)

        self.logger.info(
            "[TRACE] Unicast resolution: target=%s target_port=%s host_info=%s fdt_present=%s known_hosts=%s",
            target_ip,
            target_port,
            host_info,
            fdt_present,
            list(self.host_table.keys()),
        )

        # 1. Target must be known in the SDN network (OVS host table)
        if not host_info:
            self.logger.warning(
                "[TRACE] UNICAST DROP: destination is unknown target=%s target_port=%s known_hosts=%s",
                target_ip,
                target_port,
                list(self.host_table.keys()),
            )
            return

        out_port = host_info.get("port")
        dst_mac = host_info.get("mac")
        target_dpid = host_info.get("dpid")

        if target_dpid != datapath.id:
            self.logger.warning(
                "[TRACE] UNICAST DROP: datapath mismatch target=%s target_dpid=%s current_dpid=%s",
                target_ip,
                target_dpid,
                datapath.id,
            )
            return

        if out_port is None or dst_mac is None:
            self.logger.warning(
                "[TRACE] UNICAST DROP: incomplete host_info target=%s host_info=%s",
                target_ip,
                host_info,
            )
            return

        # 2. Forward BACnet Original-Unicast-NPDU directly
        # Reconstruct BVLL Original-Unicast payload (Function 0x0A)
        bacnet_payload = build_original_unicast(raw_npdu)

        self.logger.info(
            "[TRACE] UNICAST FORWARD: target=%s port=%s out_port=%s dst_mac=%s",
            target_ip,
            target_port,
            out_port,
            dst_mac,
        )

        self._send_bacnet_reply_to_host(
            datapath=datapath,
            eth_pkt=eth_pkt,
            ip_pkt=ip_pkt,
            udp_pkt=udp_pkt,
            bacnet_payload=bacnet_payload,
            target_ip=target_ip,
            in_port=in_port,
            fdt_required=False,
        )

    # ==========================================================================
    # Forwarded-NPDU Handling
    # ==========================================================================

    def _handle_forwarded_npdu(
        self,
        datapath,
        eth_pkt,
        ip_pkt,
        udp_pkt,
        raw_npdu: bytes,
        origin_ip: Optional[str],
        origin_port: Optional[int],
        in_port: int,
        context: Optional[Any] = None,
    ) -> None:
        """
        Handle Forwarded-NPDU while preserving original sender metadata.
        """

        if origin_ip is None or origin_port is None:
            self.logger.warning(
                "Forwarded-NPDU dropped because origin metadata is missing"
            )
            return

        self.logger.info(
            "Forwarded-NPDU received: "
            "origin=%s:%s relay=%s:%s",
            origin_ip,
            origin_port,
            ip_pkt.src,
            udp_pkt.src_port,
        )

        # ----------------------------------------------------------------------
        # Rebuild Forwarded-NPDU through the official BVLL builder
        # ----------------------------------------------------------------------

        forwarded_payload = build_forwarded_npdu(
            origin_ip,
            origin_port,
            raw_npdu,
        )

        self._forward_to_known_hosts(
            datapath=datapath,
            eth_pkt=eth_pkt,
            ip_pkt=ip_pkt,
            udp_pkt=udp_pkt,
            bacnet_payload=forwarded_payload,
            in_port=in_port,
            exclude_ip=ip_pkt.src,
            context=context,
        )

    # ==========================================================================
    # Selective Broadcast Forwarding to Known Endpoints (BBMM Engine)
    # ==========================================================================

    def _forward_to_known_hosts(
        self,
        datapath: Any,
        eth_pkt: Any,
        ip_pkt: Any,
        udp_pkt: Any,
        bacnet_payload: bytes,
        in_port: int,
        exclude_ip: Optional[str] = None,
        context: Optional[Any] = None,
    ) -> None:
        """
        Forward BACnet broadcast to known endpoints (FDT + host_table) selectively.
        Enforces conduit security policies at both NPDU and APDU levels per target.
        """
        dpid = getattr(datapath, "id", None)
        src_ip = getattr(ip_pkt, "src", None) or exclude_ip

        # ----------------------------------------------------------------------
        # Extract APDU layer metadata from PacketContext
        # ----------------------------------------------------------------------
        apdu_info: Optional[Dict[str, Any]] = None
        if context is not None and hasattr(context, "apdu") and context.apdu is not None:
            apdu_obj = context.apdu
            apdu_info = {
                "pdu_type": getattr(apdu_obj, "pdu_type", None),
                "service_choice": getattr(apdu_obj, "service_choice", None),
                "segmented": getattr(apdu_obj, "segmented", False),
            }

        # ----------------------------------------------------------------------
        # Extract NPDU layer metadata from PacketContext
        # ----------------------------------------------------------------------
        npdu_info: Optional[Dict[str, Any]] = None
        if context is not None and hasattr(context, "npdu") and context.npdu is not None:
            npdu_obj = context.npdu
            is_net_msg = getattr(npdu_obj, "is_network_layer_message", False)
            if callable(is_net_msg):
                try:
                    is_net_msg = is_net_msg()
                except Exception:
                    is_net_msg = False

            npdu_info = {
                "is_network_message": bool(is_net_msg),
                "network_message_type": getattr(npdu_obj, "network_message_type", None),
                "hop_count": getattr(npdu_obj, "hop_count", None),
            }

        # ----------------------------------------------------------------------
        # Collect eligible destination hosts passing conduit security matrix
        # ----------------------------------------------------------------------
        targets = self._collect_forward_targets(
            dpid=dpid,
            ingress_port=in_port,
            exclude_ip=src_ip,
            src_ip=src_ip,
            apdu_info=apdu_info,
            npdu_info=npdu_info,
        )

        if not targets:
            self.logger.warning(
                "No eligible forwarding targets: src=%s excluded=%s fdt=%s hosts=%s",
                src_ip,
                exclude_ip,
                list(self.fdt.entries()) if hasattr(self, "fdt") and self.fdt else [],
                list(self.host_table.keys()) if hasattr(self, "host_table") and isinstance(self.host_table, dict) else [],
            )
            return

        for target_ip in targets:
            self._send_bacnet_reply_to_host(
                datapath=datapath,
                eth_pkt=eth_pkt,
                ip_pkt=ip_pkt,
                udp_pkt=udp_pkt,
                bacnet_payload=bacnet_payload,
                target_ip=target_ip,
                in_port=in_port,
            )

    # ==========================================================================
    # Forward Target Collection & Conduit Access Matrix Evaluation (BBMM)
    # ==========================================================================

    def _collect_forward_targets(
        self,
        dpid: int,
        ingress_port: Optional[int] = None,
        exclude_ip: Optional[str] = None,
        src_ip: Optional[str] = None,
        apdu_info: Optional[Dict[str, Any]] = None,
        npdu_info: Optional[Dict[str, Any]] = None,
    ) -> List[str]:
        """
        Collect forwarding targets for BACnet broadcast distribution (BBMM).

        Aggregates candidate destination IP addresses from both active FDT
        registrations and learned OpenFlow hosts (host_table), then applies
        OpenFlow forwarding validation and ISA/IEC 62443 Conduit security policies
        across NPDU and APDU inspection layers.
        Strict Fail-Closed / Default-Deny per NIST SP 800-82 R3.

        :param dpid: Datapath ID of the OpenFlow switch handling the frame.
        :param ingress_port: Physical or logical switch port where the packet entered.
        :param exclude_ip: IPv4 address to exclude (typically the sender to avoid reflection).
        :param src_ip: Resolved source IPv4 of the transmitting device.
        :param apdu_info: Parsed APDU metadata dictionary (e.g., pdu_type, service_choice).
        :param npdu_info: Parsed NPDU metadata dictionary (e.g., network_message_type, hop_count).
        :return: List of candidate target IPv4 addresses approved for distribution.
        """
        targets: List[str] = []
        seen_ips: Set[str] = set()

        # ----------------------------------------------------------------------
        # Step 1: Aggregate Candidate Target IPs (FDT + host_table)
        # ----------------------------------------------------------------------
        candidate_ips: Set[str] = set()

        # Collect targets from Foreign Device Table if populated
        if hasattr(self, "fdt") and self.fdt is not None:
            for entry in self.fdt.entries():
                address = self._get_fdt_entry_address(entry)
                if address is not None:
                    candidate_ips.add(address[0])
                else:
                    self.logger.warning(
                        "Ignoring malformed FDT entry during target collection: %r",
                        entry,
                    )

        # Collect targets from OpenFlow learned hosts (direct zone endpoints)
        if hasattr(self, "host_table") and isinstance(self.host_table, dict):
            for learned_ip in self.host_table.keys():
                candidate_ips.add(learned_ip)

        # Resolve active policy engine instance
        policy_inst = getattr(self, "policy", None) or getattr(self, "policy_engine", None)

        # ----------------------------------------------------------------------
        # Step 2: Validate Reachability and Enforce Security Policies
        # ----------------------------------------------------------------------
        for target_ip in candidate_ips:

            # Exclude origin sender (reflection prevention)
            if exclude_ip is not None and target_ip == exclude_ip:
                continue

            # Prevent duplicate evaluation and forwarding
            if target_ip in seen_ips:
                continue

            # Ensure target is resolved in OpenFlow host table
            host_info = self._resolve_host(target_ip)
            if host_info is None:
                self.logger.debug(
                    "Forwarding target unresolved in host_table: target=%s",
                    target_ip,
                )
                continue

            # Verify target is attached to the same datapath switch
            if host_info.get("dpid") != dpid:
                self.logger.warning(
                    "Forwarding target is on another datapath: "
                    "target=%s target_dpid=%s current_dpid=%s",
                    target_ip,
                    host_info.get("dpid"),
                    dpid,
                )
                continue

            # Validate OpenFlow physical output port
            out_port = host_info.get("port")
            if out_port is None:
                self.logger.warning(
                    "Forwarding target has no OpenFlow port: target=%s",
                    target_ip,
                )
                continue

            # Split-Horizon: Do not send back out of the ingress port
            if ingress_port is not None and out_port == ingress_port:
                self.logger.debug(
                    "Skipping target on ingress port: target=%s port=%s",
                    target_ip,
                    out_port,
                )
                continue

            # ------------------------------------------------------------------
            # BBMMPolicy Conduit: NPDU and APDU Evaluation (Target Multicast)
            # Fail closed: allow a target only when the policy explicitly allows it.
            # ------------------------------------------------------------------
            effective_src = src_ip or exclude_ip
            is_allowed = False

            if effective_src and policy_inst:
                # Mode 1: Use the policy engine's complete target check.
                if hasattr(policy_inst, "check_broadcast_target_allowed"):
                    is_allowed = bool(
                        policy_inst.check_broadcast_target_allowed(
                            src_ip=effective_src,
                            target_ip=target_ip,
                            apdu_info=apdu_info,
                            npdu_info=npdu_info,
                        )
                    )

                # Mode 2: Fall back to explicit zone and conduit matching.
                elif (
                    hasattr(policy_inst, "_get_zone_by_ip")
                    and hasattr(policy_inst, "_find_matching_conduit")
                ):
                    src_zone = policy_inst._get_zone_by_ip(effective_src)
                    dst_zone = policy_inst._get_zone_by_ip(target_ip)

                    if (
                        src_zone
                        and dst_zone
                        and src_zone != "unknown"
                        and dst_zone != "unknown"
                    ):
                        conduit = policy_inst._find_matching_conduit(
                            src_zone,
                            dst_zone,
                            effective_src,
                        )

                        if isinstance(conduit, dict):
                            action = conduit.get("action")
                        else:
                            action = getattr(conduit, "action", None)

                        is_allowed = (
                            conduit is not None
                            and str(action).strip().lower() == "allow"
                        )

            if not is_allowed:
                self.logger.info(
                    "[BBMM-CONDUIT-BLOCKED] Suppressed by Policy: "
                    "src=%s -> dst=%s | APDU: %s | NPDU: %s",
                    effective_src,
                    target_ip,
                    apdu_info,
                    npdu_info,
                )
                continue

            seen_ips.add(target_ip)
            targets.append(target_ip)

        return targets

    # ==========================================================================
    # Controller-Generated BACnet Reply
    # ==========================================================================

    def _send_bacnet_reply(
        self,
        datapath,
        eth_pkt,
        ip_pkt,
        udp_pkt,
        bacnet_payload: bytes,
        in_port: int,
        vlan_id: Optional[int] = None,
    ) -> None:
        """
        Send a controller-generated BACnet response to the original requester.

        For a controller-generated response, the original IPv4 and UDP
        endpoints are reversed:

            Original request:
                source      -> destination

            Controller reply:
                destination -> source

        vlan_id is retained for compatibility with existing call sites.
        """

        requester_ip = ip_pkt.src
        requester_port = udp_pkt.src_port

        controller_ip = ip_pkt.dst
        controller_port = udp_pkt.dst_port

        payload_length = (
            len(bacnet_payload)
            if isinstance(bacnet_payload, (bytes, bytearray))
            else 0
        )

        datapath_id = getattr(datapath, "id", "unknown")

        self.logger.debug(
            "[BACNET-REPLY] Preparing controller-generated response: "
            "requester=%s:%s controller=%s:%s "
            "payload_length=%d in_port=%s vlan_id=%s datapath=%s",
            requester_ip,
            requester_port,
            controller_ip,
            controller_port,
            payload_length,
            in_port,
            vlan_id,
            datapath_id,
        )

        self.logger.debug(
            "[BACNET-REPLY] Output addressing after reversal: "
            "src=%s:%s dst=%s:%s target_ip=%s "
            "controller_reply=True fdt_required=False",
            controller_ip,
            controller_port,
            requester_ip,
            requester_port,
            requester_ip,
        )

        self._send_bacnet_reply_to_host(
            datapath=datapath,
            eth_pkt=eth_pkt,
            ip_pkt=ip_pkt,
            udp_pkt=udp_pkt,
            bacnet_payload=bacnet_payload,
            target_ip=requester_ip,
            in_port=in_port,
            fdt_required=False,
            controller_reply=True,
        )

        self.logger.debug(
            "[BACNET-REPLY] Response handed to Packet-Out path: "
            "target=%s:%s",
            requester_ip,
            requester_port,
        )

    # ==========================================================================
    # BACnet Frame Transmission to a Host
    # ==========================================================================

    def _send_bacnet_reply_to_host(
        self,
        datapath,
        eth_pkt,
        ip_pkt,
        udp_pkt,
        bacnet_payload: bytes,
        target_ip: str,
        in_port: int,
        fdt_required: bool = False,
        controller_reply: bool = False,
    ) -> None:
        """
        Build and send a BACnet/IP frame through an OpenFlow output port.

        Transmission modes:

        1. Forwarding mode:
           Preserve the original IPv4 and UDP source fields and send the
           packet to the resolved destination host.

        2. Controller-reply mode:
           Reverse the IPv4 and UDP direction so that a response generated
           by the controller is sent back to the original requester.

        3. FDT mode:
           Resolve the destination IPv4 address and UDP port from the
           Foreign Device Table when explicitly required.
        """

        # ------------------------------------------------------------------
        # Resolve the destination host in the SDN host table
        # ------------------------------------------------------------------
        host_info = self._resolve_host(target_ip)

        if not host_info:
            self.logger.warning(
                "[BACNET-OUT] Cannot send BACnet packet: "
                "unknown host target=%s",
                target_ip,
            )
            return

        out_port = host_info.get("port")
        dst_mac = host_info.get("mac")

        if out_port is None or dst_mac is None:
            self.logger.warning(
                "[BACNET-OUT] Cannot send BACnet packet: "
                "incomplete host information target=%s host_info=%s",
                target_ip,
                host_info,
            )
            return

        # ------------------------------------------------------------------
        # Resolve IPv4 and UDP addresses
        # ------------------------------------------------------------------

        if controller_reply:
            # --------------------------------------------------------------
            # Controller-generated response
            #
            # Original request:
            #     ip_pkt.src       -> ip_pkt.dst
            #
            # Controller response:
            #     ip_pkt.dst       -> ip_pkt.src
            # --------------------------------------------------------------

            src_ip = ip_pkt.dst
            src_port = udp_pkt.dst_port

            dst_ip = ip_pkt.src
            dst_port = udp_pkt.src_port

        elif fdt_required:
            # --------------------------------------------------------------
            # Foreign Device / FDT destination
            # --------------------------------------------------------------

            fdt_address = self._fdt_address_for_target(target_ip)

            if not fdt_address:
                self.logger.warning(
                    "[BACNET-OUT] Cannot send BACnet packet: "
                    "target=%s is not in FDT",
                    target_ip,
                )
                return

            dst_ip, dst_port = fdt_address

            # Preserve the original source for forwarded traffic.
            src_ip = ip_pkt.src
            src_port = udp_pkt.src_port

        else:
            # --------------------------------------------------------------
            # Normal unicast forwarding
            #
            # FDT is not required for normal unicast forwarding.
            # --------------------------------------------------------------

            src_ip = ip_pkt.src
            src_port = udp_pkt.src_port

            dst_ip = target_ip
            dst_port = udp_pkt.dst_port

        # ------------------------------------------------------------------
        # Validate resolved IPv4 and UDP addresses
        # ------------------------------------------------------------------

        resolved_addresses = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
        }

        if any(value is None for value in resolved_addresses.values()):
            self.logger.error(
                "[BACNET-OUT] Refusing to send frame with unresolved "
                "address fields: %s",
                resolved_addresses,
            )
            return

        # ------------------------------------------------------------------
        # Resolve Ethernet source MAC
        # ------------------------------------------------------------------

        src_mac = eth_pkt.dst

        endpoint = self._virtual_endpoint_for_port(out_port)

        if endpoint is not None and endpoint.get("mac"):
            src_mac = endpoint["mac"]

        if src_mac is None or dst_mac is None:
            self.logger.error(
                "[BACNET-OUT] Refusing to send frame with unresolved MAC "
                "addresses: src_mac=%s dst_mac=%s",
                src_mac,
                dst_mac,
            )
            return

        # ------------------------------------------------------------------
        # Log the fully resolved output frame
        #
        # Important:
        # This log must remain after all address variables are assigned.
        # ------------------------------------------------------------------

        self.logger.debug(
            "[BACNET-OUT] Resolved output frame: "
            "mode=%s target_ip=%s "
            "ip_src=%s ip_dst=%s "
            "udp_src=%s udp_dst=%s "
            "out_port=%s src_mac=%s dst_mac=%s",
            "controller-reply" if controller_reply else "forward",
            target_ip,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            out_port,
            src_mac,
            dst_mac,
        )

        # ------------------------------------------------------------------
        # Build Ethernet / IPv4 / UDP / BACnet frame
        # ------------------------------------------------------------------

        pkt = packet.Packet()

        pkt.add_protocol(
            ethernet.ethernet(
                ethertype=ether_types.ETH_TYPE_IP,
                src=src_mac,
                dst=dst_mac,
            )
        )

        pkt.add_protocol(
            ipv4.ipv4(
                src=src_ip,
                dst=dst_ip,
                proto=17,
                ttl=64,
            )
        )

        pkt.add_protocol(
            udp.udp(
                src_port=src_port,
                dst_port=dst_port,
            )
        )

        pkt.add_protocol(bacnet_payload)

        pkt.serialize()

        # ------------------------------------------------------------------
        # Send the reconstructed frame through OpenFlow Packet-Out
        # ------------------------------------------------------------------

        ofp = datapath.ofproto
        ofp_parser = datapath.ofproto_parser

        actions = [
            ofp_parser.OFPActionOutput(out_port)
        ]

        packet_out = ofp_parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofp.OFP_NO_BUFFER,
            in_port=in_port,
            actions=actions,
            data=pkt.data,
        )

        datapath.send_msg(packet_out)

        self.logger.info(
            "[BACNET-OUT] Packet-Out sent successfully: "
            "mode=%s src=%s:%s dst=%s:%s "
            "out_port=%s src_mac=%s dst_mac=%s",
            "controller-reply" if controller_reply else "forward",
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            out_port,
            src_mac,
            dst_mac,
        )

    # ==========================================================================
    # Virtual Endpoint Resolution
    # ==========================================================================

    def _virtual_endpoint_for_port(
        self,
        port: int,
    ) -> Optional[Dict[str, object]]:
        """
        Resolve the virtual endpoint associated with an OpenFlow port.
        """

        for endpoint in VIRTUAL_ENDPOINTS.values():
            if endpoint.get("port") == port:
                return endpoint

        return None

    # ==========================================================================
    # Raw PacketOut Transmission
    # ==========================================================================

    def _send_raw_packet(
        self,
        datapath,
        out_port: int,
        data: bytes,
    ) -> None:
        """
        Send a raw Ethernet frame through one OpenFlow output port.
        """

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        actions = [
            parser.OFPActionOutput(out_port)
        ]

        packet_out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=ofproto.OFPP_CONTROLLER,
            actions=actions,
            data=data,
        )
        publish_event("BACnetSDNApp", "BACNET_OUT", {
            "dpid": datapath.id, "port": out_port, "len": len(data)
        })
        
        self.logger.info(
            "[TRACE] Sending OpenFlow Packet-Out: "
            "dpid=%s out_port=%s packet_len=%s",
            datapath.id,
            out_port,
            len(data),
        )

        datapath.send_msg(packet_out)

        self.logger.debug(
            "Raw PacketOut sent: dpid=%s out_port=%s frame_len=%s",
            datapath.id,
            out_port,
            len(data),
        )

    # ==========================================================================
    # ARP Processing
    # ==========================================================================

    def _handle_arp(
        self,
        datapath,
        msg,
        in_port,
        eth_pkt,
        arp_pkt,
    ) -> bool:
        """
        Learn ARP senders and answer requests for controller-owned virtual IPs.

        This method must remain inside BACnetSDNApp. A module-level function
        would not be available through self._handle_arp().
        """

        if arp_pkt is None:
            return False

        # ----------------------------------------------------------------------
        # Learn the source endpoint from every valid ARP packet
        # ----------------------------------------------------------------------

        if arp_pkt.src_ip and arp_pkt.src_mac:
            self._learn_host(
                ip_addr=arp_pkt.src_ip,
                mac_addr=arp_pkt.src_mac,
                dpid=datapath.id,
                port=in_port,
            )

        # ----------------------------------------------------------------------
        # Process only ARP requests
        # ----------------------------------------------------------------------

        if arp_pkt.opcode != arp.ARP_REQUEST:
            self.logger.debug(
                "ARP packet learned but no response was required: "
                "opcode=%s src=%s",
                arp_pkt.opcode,
                arp_pkt.src_ip,
            )
            return True

        # ----------------------------------------------------------------------
        # Resolve the requested virtual IP
        # ----------------------------------------------------------------------

        endpoint = VIRTUAL_ENDPOINTS.get(arp_pkt.dst_ip)

        if endpoint is None:
            self.logger.debug(
                "Ignoring ARP request for unmanaged IP: "
                "requested_ip=%s source_ip=%s source_mac=%s port=%s",
                arp_pkt.dst_ip,
                arp_pkt.src_ip,
                arp_pkt.src_mac,
                in_port,
            )
            return True

        expected_port = endpoint["port"]
        virtual_mac = endpoint["mac"]

        # ----------------------------------------------------------------------
        # Prevent a virtual endpoint from answering on the wrong segment
        # ----------------------------------------------------------------------

        if in_port != expected_port:
            self.logger.warning(
                "Rejected ARP request for virtual endpoint on wrong port: "
                "requested_ip=%s received_port=%s expected_port=%s "
                "source_ip=%s source_mac=%s",
                arp_pkt.dst_ip,
                in_port,
                expected_port,
                arp_pkt.src_ip,
                arp_pkt.src_mac,
            )
            return True

        # ----------------------------------------------------------------------
        # Build the Ethernet and ARP reply
        # ----------------------------------------------------------------------

        reply = packet.Packet()

        reply.add_protocol(
            ethernet.ethernet(
                ethertype=ether_types.ETH_TYPE_ARP,
                dst=arp_pkt.src_mac,
                src=virtual_mac,
            )
        )

        reply.add_protocol(
            arp.arp(
                opcode=arp.ARP_REPLY,
                src_mac=virtual_mac,
                src_ip=arp_pkt.dst_ip,
                dst_mac=arp_pkt.src_mac,
                dst_ip=arp_pkt.src_ip,
            )
        )

        reply.serialize()

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        actions = [
            parser.OFPActionOutput(in_port)
        ]

        packet_out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=ofproto.OFPP_CONTROLLER,
            actions=actions,
            data=reply.data,
        )

        datapath.send_msg(packet_out)

        self.logger.info(
            "ARP reply sent: "
            "%s is-at %s to %s/%s via dpid=%s port=%s role=%s",
            arp_pkt.dst_ip,
            virtual_mac,
            arp_pkt.src_ip,
            arp_pkt.src_mac,
            datapath.id,
            in_port,
            endpoint.get("role"),
        )

        return True

    # ==========================================================================
    # Periodic Maintenance
    # ==========================================================================

    def _maybe_cleanup(self) -> None:
        """
        Periodically remove expired FDT and duplicate-cache entries.
        """

        now = time.time()

        if now - self.last_cleanup < self.cleanup_interval:
            return

        # ----------------------------------------------------------------------
        # Remove expired FDT entries
        # ----------------------------------------------------------------------

        removed_entries = self.fdt.cleanup()

        # ----------------------------------------------------------------------
        # Remove stale duplicate-cache entries
        # ----------------------------------------------------------------------

        expired_cache_keys = [
            cache_key
            for cache_key, timestamp in self.seen_cache.items()
            if now - timestamp > self.seen_cache_ttl
        ]

        for cache_key in expired_cache_keys:
            self.seen_cache.pop(
                cache_key,
                None,
            )

        self.last_cleanup = now

        if removed_entries or expired_cache_keys:
            self.logger.info(
                "Periodic cleanup completed: "
                "expired_fdt_entries=%s expired_cache_entries=%s",
                removed_entries,
                len(expired_cache_keys),
            )
