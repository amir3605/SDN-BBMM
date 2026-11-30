# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

# ---------------------------------------------------------------------
# SDN ROUTER APPLICATION
# ---------------------------------------------------------------------
# Purpose:
# - Provide Layer-3 routing between:
#       BAS network:      10.10.3.0/24
#       AHU network:      10.10.4.0/24
#       lighting network: 10.10.5.0/24
# - Intercept BACnet/IP traffic on UDP/47808
# - Delegate BACnet/IP packets to BACnetSDNApp
# - Route normal IPv4 traffic between the two networks
# - Provide Proxy ARP for virtual gateway IP addresses
# - Respond to ICMP Echo Requests sent to the virtual gateways
#
# Network assumptions:
# - OVS port 1 -> AHU network -> 10.10.4.0/24
# - OVS port 2 -> BAS network -> 10.10.3.0/24
#
# Important:
# - This application requires OpenFlow 1.3.
# - BACnetSDNApp must be loaded together with this application
#   if BACnet delegation is required.
# ---------------------------------------------------------------------


# ---------------------------------------------------------------------
# Standard library imports
# ---------------------------------------------------------------------

import ipaddress
import os
import sys


# ---------------------------------------------------------------------
# Ryu imports
# ---------------------------------------------------------------------

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
)
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import (
    arp,
    ethernet,
    ether_types,
    icmp,
    ipv4,
    packet,
    udp,
)


# ---------------------------------------------------------------------
# Local module path
# ---------------------------------------------------------------------

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR in sys.path:
    sys.path.remove(CURRENT_DIR)
sys.path.insert(0, CURRENT_DIR)


# ---------------------------------------------------------------------
# Local SDN observer imports
# ---------------------------------------------------------------------

import sdn_observer
from sdn_observer import format_packet_info, publish_event


# ---------------------------------------------------------------------
# Runtime observer verification
# ---------------------------------------------------------------------

print(
    "[DEBUG] sdn_observer loaded from: {}".format(
        getattr(sdn_observer, "__file__", "unknown")
    )
)
print(
    "[DEBUG] sdn_observer has publish_event: {}".format(
        hasattr(sdn_observer, "publish_event")
    )
)
print(
    "[DEBUG] sdn_observer has format_packet_info: {}".format(
        hasattr(sdn_observer, "format_packet_info")
    )
)

# ---------------------------------------------------------------------
# Helper Classes for BACnet Delegation
# Moved outside the function to prevent recreation on every packet
# ---------------------------------------------------------------------

class SyntheticPacketInMessage(object):
    """
    Minimal message compatible with BACnetSDNApp.
    """
    def __init__(self, datapath, data, in_port):
        self.datapath = datapath
        self.data = data
        self.match = {
            "in_port": in_port,
        }

class SyntheticPacketInEvent(object):
    """
    Minimal event wrapper compatible with Ryu handlers.
    """
    def __init__(self, msg):
        self.msg = msg


# ---------------------------------------------------------------------
# SDN Router Application
# ---------------------------------------------------------------------


class SDNRouter(app_manager.RyuApp):
    """
    Layer-3 SDN router for the BAS and AHU networks.
    """

    # -----------------------------------------------------------------
    # OpenFlow version
    # -----------------------------------------------------------------

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # -----------------------------------------------------------------
    # Protocol constants
    # -----------------------------------------------------------------

    BACNET_UDP_PORT = 47808

    # -----------------------------------------------------------------
    # Constructor
    # -----------------------------------------------------------------

    def __init__(self, *args, **kwargs):
        super(SDNRouter, self).__init__(*args, **kwargs)

        # -------------------------------------------------------------
        # OVS port mapping
        # -------------------------------------------------------------
        # Port 1 is connected to the AHU network.
        # Port 2 is connected to the BAS network.
        # -------------------------------------------------------------

        self.AHU_PORT = 1
        self.BAS_PORT = 2
        self.LIGHTING_PORT = 5

        # -------------------------------------------------------------
        # Virtual gateway MAC addresses
        # -------------------------------------------------------------

        self.gateway_macs = {
            # BAS virtual gateway
            "10.10.3.1": "00:0c:29:e0:ca:fa",

            # AHU virtual gateway
            "10.10.4.1": "00:0c:29:e0:ca:f0",

            # lighting virtual gateway
            "10.10.5.1": "00:0c:29:e0:ca:f5",
        }

        # -------------------------------------------------------------
        # Routed IPv4 subnets
        # -------------------------------------------------------------

        self.subnet_3 = ipaddress.ip_network("10.10.3.0/24")
        self.subnet_4 = ipaddress.ip_network("10.10.4.0/24")
        self.subnet_5 = ipaddress.ip_network("10.10.5.0/24")

        # -------------------------------------------------------------
        # Static routing table
        # -------------------------------------------------------------

        self.routing_table = {
            "10.10.3.0/24": {
                "port": self.BAS_PORT,
                "gateway": "10.10.3.1",
            },
            "10.10.4.0/24": {
                "port": self.AHU_PORT,
                "gateway": "10.10.4.1",
            },
            "10.10.5.0/24": {
                "port": self.LIGHTING_PORT,
                "gateway": "10.10.5.1",
            },
        }

        # -------------------------------------------------------------
        # Dynamic ARP table
        # -------------------------------------------------------------
        # Key   : IPv4 address
        # Value : MAC address
        # -------------------------------------------------------------

        self.arp_table = {}

        # -------------------------------------------------------------
        # Pending packets
        # -------------------------------------------------------------
        # Key   : destination IPv4 address
        # Value : list of pending packet dictionaries
        # -------------------------------------------------------------

        self.pending_packets = {}

        # -------------------------------------------------------------
        # Active ARP resolutions
        # -------------------------------------------------------------
        # This set prevents duplicate ARP Requests.
        # -------------------------------------------------------------

        self.arp_pending = set()

        # -------------------------------------------------------------
        # Installed fast-path flows
        # -------------------------------------------------------------
        # Key:
        #   (datapath_id, ingress_port, destination_ip)
        #
        # This prevents sending duplicate FlowMod messages for the
        # same directional route.
        # -------------------------------------------------------------

        self.installed_flows = set()

        # -------------------------------------------------------------
        # BACnet application cache
        # -------------------------------------------------------------

        self._bacnet_sdn_app = None

        # -------------------------------------------------------------
        # Startup logging
        # -------------------------------------------------------------

        self.logger.info("----------------------------------------------------")
        self.logger.info("[INIT] SDNRouter initialized")
        self.logger.info(
            
            "[INIT] BAS network: 10.10.3.0/24 via port %d",
            self.BAS_PORT,
        )
        self.logger.info(

            "[INIT] AHU network: 10.10.4.0/24 via port %d",
            self.AHU_PORT,
        )

        self.logger.info(
            "[INIT] LIGHTING network: 10.10.5.0/24 via port %d",
            self.LIGHTING_PORT,
        )

        self.logger.info(
            "[INIT] BACnet port: UDP/%d",
            self.BACNET_UDP_PORT,

        )
        self.logger.info("----------------------------------------------------")

    # -----------------------------------------------------------------
    # Switch Features Handler
    # -----------------------------------------------------------------

    @set_ev_cls(
        ofp_event.EventOFPSwitchFeatures,
        CONFIG_DISPATCHER,
    )
    def switch_features_handler(self, ev):
        """
        Configure the switch after connection.

        Installed base flows:
        - Priority 0  : table-miss
        - Priority 100: ARP to controller
        - Priority 90 : IPv4 to controller
        """

        datapath = ev.msg.datapath
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser

        self.logger.info(
            "[SWITCH] Features received from dpid=%s",
            datapath.id,
        )

        # -------------------------------------------------------------
        # Request complete Packet-In payload
        # -------------------------------------------------------------

        set_config = parser.OFPSetConfig(
            datapath=datapath,
            flags=0,
            miss_send_len=65535,
        )
        datapath.send_msg(set_config)

        # -------------------------------------------------------------
        # Delete stale flows
        # -------------------------------------------------------------

        delete_flows = parser.OFPFlowMod(
            datapath=datapath,
            command=ofp.OFPFC_DELETE,
            out_port=ofp.OFPP_ANY,
            out_group=ofp.OFPG_ANY,
        )
        datapath.send_msg(delete_flows)

        # -------------------------------------------------------------
        # Action for sending packets to the controller
        # -------------------------------------------------------------

        controller_actions = [
            parser.OFPActionOutput(
                ofp.OFPP_CONTROLLER,
                ofp.OFPCML_NO_BUFFER,
            )
        ]

        # -------------------------------------------------------------
        # Table-miss flow
        # -------------------------------------------------------------

        self.add_flow(
            datapath=datapath,
            priority=0,
            match=parser.OFPMatch(),
            actions=controller_actions,
        )

        # -------------------------------------------------------------
        # ARP packets to controller
        # -------------------------------------------------------------

        self.add_flow(
            datapath=datapath,
            priority=100,
            match=parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_ARP,
            ),
            actions=controller_actions,
        )
        self.add_flow(
            datapath=datapath,
            priority=200,
            match=parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ip_proto=17,
                udp_dst=self.BACNET_UDP_PORT,
            ),
            actions=controller_actions,
        )

        self.add_flow(
            datapath=datapath,
            priority=200,
            match=parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ip_proto=17,
                udp_src=self.BACNET_UDP_PORT,
            ),
            actions=controller_actions,
        )

        # -------------------------------------------------------------
        # IPv4 packets to controller
        # -------------------------------------------------------------

        self.add_flow(
            datapath=datapath,
            priority=90,
            match=parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
            ),
            actions=controller_actions,
        )

        self.logger.info("[SWITCH] Base flows installed successfully")

    # -----------------------------------------------------------------
    # Generic Flow Installation Helper
    # -----------------------------------------------------------------

    def add_flow(
        self,
        datapath,
        priority,
        match,
        actions,
        idle_timeout=0,
    ):
        """
        Install an OpenFlow rule and publish a safe observer event.
        """

        ofp = datapath.ofproto
        parser = datapath.ofproto_parser

        instructions = [
            parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS,
                actions,
            )
        ]

        flow_mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout,
            buffer_id=ofp.OFP_NO_BUFFER,
        )

        # -------------------------------------------------------------
        # Publish only JSON-serializable scalar values
        # -------------------------------------------------------------

        try:
            publish_event(
                "SDNRouter",
                "FLOW_MOD",
                {
                    "dpid": int(datapath.id),
                    "priority": int(priority),
                    "match": str(match),
                    "idle": int(idle_timeout),
                },
            )
        except Exception as exc:
            self.logger.warning(
                "[OBSERVER] FLOW_MOD publish failed: %s",
                exc,
            )

        datapath.send_msg(flow_mod)

        self.logger.info(
            "[FLOW-ADD] dpid=%s priority=%d match=%s",
            datapath.id,
            priority,
            match,
        )

    # -----------------------------------------------------------------
    # Main Packet-In Handler
    # -----------------------------------------------------------------

    @set_ev_cls(
        ofp_event.EventOFPPacketIn,
        MAIN_DISPATCHER,
    )
    def _packet_in_handler(self, ev):
        """
        Main entry point for packets received from the switch.
        """

        msg = ev.msg
        datapath = msg.datapath
        in_port = msg.match.get("in_port")

        # -------------------------------------------------------------
        # Decode the complete packet
        # -------------------------------------------------------------

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:
            self.logger.debug("[PKT] Ethernet header not found")
            return

        # -------------------------------------------------------------
        # Ignore LLDP packets
        # -------------------------------------------------------------

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            self.logger.debug("[PKT] LLDP packet ignored")
            return

        self.logger.info(
            "[PKT] dpid=%s in_port=%s eth_type=0x%04x src=%s dst=%s",
            datapath.id,
            in_port,
            eth.ethertype,
            eth.src,
            eth.dst,
        )

        # -------------------------------------------------------------
        # Publish safe Packet-In event
        # -------------------------------------------------------------
        # Never send the raw Ryu Ethernet object to JSON.
        # Only scalar fields are used here.
        # -------------------------------------------------------------

        try:
            packet_info = {
                "dpid": int(datapath.id),
                "in_port": int(in_port),
                "src_mac": str(eth.src),
                "dst_mac": str(eth.dst),
                "ethertype": int(eth.ethertype),
            }

            publish_event(
                "SDNRouter",
                "PACKET_IN",
                packet_info,
            )
        except Exception as exc:
            self.logger.warning(
                "[OBSERVER] PACKET_IN publish failed: %s",
                exc,
            )

        # -------------------------------------------------------------
        # ARP processing
        # -------------------------------------------------------------

        arp_pkt = pkt.get_protocol(arp.arp)

        if arp_pkt is not None:
            self._handle_arp(
                datapath=datapath,
                in_port=in_port,
                eth=eth,
                arp_pkt=arp_pkt,
            )
            return

        # -------------------------------------------------------------
        # IPv4 processing
        # -------------------------------------------------------------

        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        if ip_pkt is None:
            self.logger.debug("[PKT] Non-ARP and non-IPv4 packet dropped")
            return

        # -------------------------------------------------------------
        # Extract transport protocols from the complete Packet object
        # -------------------------------------------------------------

        udp_pkt = pkt.get_protocol(udp.udp)
        icmp_pkt = pkt.get_protocol(icmp.icmp)

        self.logger.info(
            "[IP] src=%s dst=%s proto=%d ttl=%d",
            ip_pkt.src,
            ip_pkt.dst,
            ip_pkt.proto,
            ip_pkt.ttl,
        )

        # -------------------------------------------------------------
        # BACnet/IP delegation
        # -------------------------------------------------------------
        if self._is_bacnet_packet(udp_pkt):
            raw_len = len(msg.data) if msg.data is not None else 0

            self.logger.info(
               "[BACNET] UDP/47808 detected "
               "dpid=%s in_port=%s "
               "src=%s:%s dst=%s:%s "
               "eth_src=%s eth_dst=%s "
               "frame_len=%s",
               datapath.id,
               in_port,
               ip_pkt.src,
               udp_pkt.src_port,
               ip_pkt.dst,
               udp_pkt.dst_port,
               eth.src,
               eth.dst,
               raw_len,
             )

            self._handle_bacnet_packet(
              datapath=datapath,
              in_port=in_port,
              eth=eth,
              ip_pkt=ip_pkt,
              udp_pkt=udp_pkt,
              raw_data=msg.data,
            )
            return


        # -------------------------------------------------------------
        # Normal IPv4 routing
        # -------------------------------------------------------------

        self._handle_ip(
            datapath=datapath,
            in_port=in_port,
            eth=eth,
            ip_pkt=ip_pkt,
            icmp_pkt=icmp_pkt,
            packet_data=msg.data,
            install_flow=True,
        )

    # -----------------------------------------------------------------
    # Packet Classification
    # -----------------------------------------------------------------

    def _is_bacnet_packet(self, udp_pkt):
        """
        Return True if the packet uses UDP/47808.
        """

        if udp_pkt is None:
            return False

        return (
            udp_pkt.src_port == self.BACNET_UDP_PORT
            or udp_pkt.dst_port == self.BACNET_UDP_PORT
        )

    # -----------------------------------------------------------------
    # Source IP Validation
    # -----------------------------------------------------------------

    def _is_valid_source_for_port(self, in_port, src_ip_str):
        """
        Validate that source IP belongs to the ingress network.
        """

        try:
            src_ip = ipaddress.ip_address(src_ip_str)
        except ValueError:
            return False

        if in_port == self.BAS_PORT:
            return src_ip in self.subnet_3

        if in_port == self.AHU_PORT:
            return src_ip in self.subnet_4

        if in_port == self.LIGHTING_PORT:
            return src_ip in self.subnet_5

        return False

    # -----------------------------------------------------------------
    # BACnet Application Lookup
    # -----------------------------------------------------------------

    def _get_bacnet_sdn_app(self):
        """
        Find BACnetSDNApp among loaded Ryu applications.
        Retries if the app was not found previously.
        """

        if self._bacnet_sdn_app is not None:
            return self._bacnet_sdn_app

        try:
            self._bacnet_sdn_app = app_manager.lookup_service_brick(
                "BACnetSDNApp"
            )
        except Exception as exc:
            self.logger.warning(
                "[BACNET] Application lookup failed: %s",
                exc,
            )
            self._bacnet_sdn_app = None

        if self._bacnet_sdn_app is None:
            self.logger.warning("[BACNET] BACnetSDNApp is not loaded yet")
        else:
            self.logger.info("[BACNET] BACnetSDNApp found and linked")

        return self._bacnet_sdn_app


    # -----------------------------------------------------------------
    # BACnet Packet Delegation
    # -----------------------------------------------------------------

    def _handle_bacnet_packet(
        self,
        datapath,
        in_port,
        eth,
        ip_pkt,
        udp_pkt,
        raw_data,
    ):
        """
        Delegate a BACnet/IP Packet-In to BACnetSDNApp.

        If BACnetSDNApp or one of its handlers is unavailable,
        fall back to normal L3 routing.
        """

        payload_len = len(raw_data) if raw_data is not None else 0

        self.logger.info(
            "[BACNET] Delegation requested dpid=%s in_port=%s src=%s:%s dst=%s:%s eth_src=%s eth_dst=%s payload_len=%s",
            datapath.id,
            in_port,
            ip_pkt.src,
            udp_pkt.src_port,
            ip_pkt.dst,
            udp_pkt.dst_port,
            eth.src,
            eth.dst,
            payload_len,
        )

        # -------------------------------------------------------------
        # Find BACnetSDNApp
        # -------------------------------------------------------------

        bacnet_app = self._get_bacnet_sdn_app()

        if bacnet_app is None:
            self.logger.error(
                "[BACNET] BACnetSDNApp was not found dpid=%s in_port=%s src=%s:%s dst=%s:%s",
                datapath.id,
                in_port,
                ip_pkt.src,
                udp_pkt.src_port,
                ip_pkt.dst,
                udp_pkt.dst_port,
            )

            self.logger.warning(
                "[BACNET] Using L3 fallback because BACnetSDNApp is unavailable"
            )

            self._handle_ip(
                datapath=datapath,
                in_port=in_port,
                eth=eth,
                ip_pkt=ip_pkt,
                icmp_pkt=None,
                packet_data=raw_data,
                install_flow=False,
            )
            return

        self.logger.info(
            "[BACNET] BACnetSDNApp found: %s",
            type(bacnet_app).__name__,
        )

        # -------------------------------------------------------------
        # Create synthetic Packet-In event
        # -------------------------------------------------------------

        class _SyntheticPacketInMsg(object):
            def __init__(self, datapath, data, in_port):
                self.datapath = datapath
                self.data = data
                self.match = {"in_port": in_port}

        class _SyntheticPacketInEvent(object):
            def __init__(self, msg):
                self.msg = msg

        synthetic_msg = _SyntheticPacketInMsg(
            datapath=datapath,
            data=raw_data,
            in_port=in_port,
        )

        synthetic_event = _SyntheticPacketInEvent(
            msg=synthetic_msg,
        )

        self.logger.info(
            "[BACNET] Synthetic Packet-In event created dpid=%s in_port=%s data_len=%s",
            datapath.id,
            in_port,
            payload_len,
        )

        # -------------------------------------------------------------
        # Preferred public handler
        # -------------------------------------------------------------

        if hasattr(bacnet_app, "process_packet_in"):
            handler_name = "process_packet_in"

            self.logger.info(
                "[BACNET] Delegating packet to BACnetSDNApp.%s src=%s:%s dst=%s:%s",
                handler_name,
                ip_pkt.src,
                udp_pkt.src_port,
                ip_pkt.dst,
                udp_pkt.dst_port,
            )

            try:
                result = bacnet_app.process_packet_in(
                    synthetic_event
                )

                self.logger.info(
                    "[BACNET] Delegation completed successfully handler=%s dpid=%s in_port=%s src=%s:%s dst=%s:%s result_type=%s",
                    handler_name,
                    datapath.id,
                    in_port,
                    ip_pkt.src,
                    udp_pkt.src_port,
                    ip_pkt.dst,
                    udp_pkt.dst_port,
                    type(result).__name__,
                )

                return

            except Exception as exc:
                self.logger.exception(
                    "[BACNET] Delegation failed handler=%s src=%s:%s dst=%s:%s error=%s",
                    handler_name,
                    ip_pkt.src,
                    udp_pkt.src_port,
                    ip_pkt.dst,
                    udp_pkt.dst_port,
                    exc,
                )

        # -------------------------------------------------------------
        # Legacy private handler
        # -------------------------------------------------------------

        if hasattr(bacnet_app, "_packet_in_handler"):
            handler_name = "_packet_in_handler"

            self.logger.warning(
                "[BACNET] Public process_packet_in not found or failed; using legacy handler %s",
                handler_name,
            )

            try:
                result = bacnet_app._packet_in_handler(
                    synthetic_event
                )

                self.logger.info(
                    "[BACNET] Legacy BACnet delegation completed handler=%s dpid=%s in_port=%s src=%s:%s dst=%s:%s result_type=%s",
                    handler_name,
                    datapath.id,
                    in_port,
                    ip_pkt.src,
                    udp_pkt.src_port,
                    ip_pkt.dst,
                    udp_pkt.dst_port,
                    type(result).__name__,
                )

                return

            except Exception as exc:
                self.logger.exception(
                    "[BACNET] Legacy delegation failed handler=%s src=%s:%s dst=%s:%s error=%s",
                    handler_name,
                    ip_pkt.src,
                    udp_pkt.src_port,
                    ip_pkt.dst,
                    udp_pkt.dst_port,
                    exc,
                )

        # -------------------------------------------------------------
        # Last-resort L3 fallback
        # -------------------------------------------------------------

        self.logger.error(
            "[BACNET] No usable BACnetSDNApp handler found; using L3 fallback"
        )

        self._handle_ip(
            datapath=datapath,
            in_port=in_port,
            eth=eth,
            ip_pkt=ip_pkt,
            icmp_pkt=None,
            packet_data=raw_data,
            install_flow=False,
        )

    # -----------------------------------------------------------------
    # ARP Processing
    # -----------------------------------------------------------------

    def _handle_arp(self, datapath, in_port, eth, arp_pkt):
        """
        Learn ARP information, answer gateway ARP requests,
        and release packets waiting for ARP resolution.
        """

        # -------------------------------------------------------------
        # Learn source IP-to-MAC mapping (Basic validation added)
        # -------------------------------------------------------------

        if arp_pkt.src_ip and arp_pkt.src_ip != "0.0.0.0" and arp_pkt.src_mac:
            self.arp_table[arp_pkt.src_ip] = arp_pkt.src_mac

        self.logger.info(
            "[ARP] opcode=%d src_ip=%s dst_ip=%s src_mac=%s",
            arp_pkt.opcode,
            arp_pkt.src_ip,
            arp_pkt.dst_ip,
            arp_pkt.src_mac,
        )

        # -------------------------------------------------------------
        # Proxy ARP for virtual gateways
        # -------------------------------------------------------------

        if (
            arp_pkt.opcode == arp.ARP_REQUEST
            and arp_pkt.dst_ip in self.gateway_macs
        ):
            reply_mac = self.gateway_macs[arp_pkt.dst_ip]

            self.logger.info(
                "[ARP] Proxy reply for %s via port %d",
                arp_pkt.dst_ip,
                in_port,
            )

            self._send_arp_reply(
                datapath=datapath,
                out_port=in_port,
                src_mac=reply_mac,
                dst_mac=eth.src,
                src_ip=arp_pkt.dst_ip,
                dst_ip=arp_pkt.src_ip,
            )
            return

        # -------------------------------------------------------------
        # Process ARP Reply
        # -------------------------------------------------------------

        if arp_pkt.opcode != arp.ARP_REPLY:
            return

        resolved_ip = arp_pkt.src_ip

        # -------------------------------------------------------------
        # Update ARP table with the latest reply
        # -------------------------------------------------------------

        self.arp_table[resolved_ip] = arp_pkt.src_mac
        self.arp_pending.discard(resolved_ip)

        # -------------------------------------------------------------
        # Release packets waiting for this destination
        # -------------------------------------------------------------

        pending_list = self.pending_packets.pop(resolved_ip, [])

        if not pending_list:
            return

        self.logger.info(
            "[ARP] Resolved %s -> %s; releasing %d packet(s)",
            resolved_ip,
            arp_pkt.src_mac,
            len(pending_list),
        )

        for pending in pending_list:
            try:
                self._route_packet(
                    datapath=pending["datapath"],
                    in_port=pending["in_port"],
                    eth=pending["eth"],
                    ip_pkt=pending["ip_pkt"],
                    packet_data=pending["packet_data"],
                    install_flow=pending["install_flow"],
                )
            except Exception as exc:
                self.logger.exception(
                    "[ARP] Failed to release pending packet: %s",
                    exc,
                )

    # -----------------------------------------------------------------
    # Send Proxy ARP Reply
    # -----------------------------------------------------------------

    def _send_arp_reply(
        self,
        datapath,
        out_port,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
    ):
        """
        Send an ARP Reply from the controller.
        """

        ofp = datapath.ofproto
        parser = datapath.ofproto_parser

        try:
            # ---------------------------------------------------------
            # Build Ethernet header
            # ---------------------------------------------------------

            pkt = packet.Packet()

            pkt.add_protocol(
                ethernet.ethernet(
                    dst=dst_mac,
                    src=src_mac,
                    ethertype=ether_types.ETH_TYPE_ARP,
                )
            )

            # ---------------------------------------------------------
            # Build ARP Reply
            # ---------------------------------------------------------

            pkt.add_protocol(
                arp.arp(
                    opcode=arp.ARP_REPLY,
                    src_mac=src_mac,
                    src_ip=src_ip,
                    dst_mac=dst_mac,
                    dst_ip=dst_ip,
                )
            )

            pkt.serialize()

            # ---------------------------------------------------------
            # Build Packet-Out
            # ---------------------------------------------------------

            out = parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=ofp.OFP_NO_BUFFER,
                in_port=ofp.OFPP_CONTROLLER,
                actions=[
                    parser.OFPActionOutput(out_port)
                ],
                data=pkt.data,
            )

            # ---------------------------------------------------------
            # Send Packet-Out to OVS & Publish Event
            # Fixed naming and log consistency
            # ---------------------------------------------------------
            
            self.logger.info(
                "[ARP-OUT] dpid=%s out_port=%s src_ip=%s dst_ip=%s",
                datapath.id,
                out_port,
                src_ip,
                dst_ip,
            )

            try:
                publish_event(
                    "SDNRouter",
                    "ARP_OUT",
                    {
                        "dpid": int(datapath.id),
                        "out_port": int(out_port),
                        "src_ip": str(src_ip),
                        "dst_ip": str(dst_ip),
                        "src_mac": str(src_mac),
                        "dst_mac": str(dst_mac),
                    },
                )
            except Exception as exc:
                self.logger.warning(
                    "[OBSERVER] ARP_OUT publish failed: %s",
                    exc,
                )
                
            datapath.send_msg(out)

            self.logger.info(
                "[ARP] Reply sent src_ip=%s dst_ip=%s port=%d",
                src_ip,
                dst_ip,
                out_port,
            )

        except Exception as exc:
            self.logger.exception(
                "[ARP] Failed to send ARP Reply: %s",
                exc,
            )

    # -----------------------------------------------------------------
    # IPv4 Routing Entry Point
    # -----------------------------------------------------------------

    def _handle_ip(
        self,
        datapath,
        in_port,
        eth,
        ip_pkt,
        icmp_pkt,
        packet_data,
        install_flow=True,
    ):
        """
        Process normal IPv4 traffic.

        Routing logic:
        1. Validate source IP.
        2. Handle local gateway ICMP.
        3. Find destination route.
        4. Reject same-port forwarding.
        5. Forward if ARP is known.
        6. Otherwise queue and send ARP Request.
        """

        src_ip = ip_pkt.src
        dst_ip = ip_pkt.dst

        # -------------------------------------------------------------
        # Validate source subnet
        # -------------------------------------------------------------

        if not self._is_valid_source_for_port(in_port, src_ip):
            self.logger.warning(
                "[ROUTE] Invalid source IP %s for port %d",
                src_ip,
                in_port,
            )
            return

        # -------------------------------------------------------------
        # Handle ICMP Echo Request sent to local virtual gateway
        # -------------------------------------------------------------

        local_gateway_ip = self._gateway_ip_for_port(in_port)

        if dst_ip == local_gateway_ip:
            if (
                icmp_pkt is not None
                and icmp_pkt.type == icmp.ICMP_ECHO_REQUEST
            ):
                self._handle_gateway_icmp(
                    datapath=datapath,
                    in_port=in_port,
                    eth=eth,
                    ip_pkt=ip_pkt,
                    icmp_pkt=icmp_pkt,
                )
            else:
                self.logger.info(
                    "[ICMP] Non-echo packet sent to gateway %s",
                    dst_ip,
                )

            return

        # -------------------------------------------------------------
        # Find route for destination
        # -------------------------------------------------------------

        out_port, gateway_ip = self._lookup_route(dst_ip)

        if out_port is None:
            self.logger.warning(
                "[ROUTE] No route for destination %s",
                dst_ip,
            )
            return

        # -------------------------------------------------------------
        # Do not forward within the same ingress network
        # -------------------------------------------------------------

        if in_port == out_port:
            self.logger.warning(
                "[ROUTE] Same-port forwarding blocked src=%s dst=%s port=%d",
                src_ip,
                dst_ip,
                in_port,
            )
            return

        # -------------------------------------------------------------
        # Destination MAC is already known
        # -------------------------------------------------------------

        if dst_ip in self.arp_table:
            self.logger.info("[ROUTE] ARP table entry exists for %s", dst_ip)

            self._route_packet(
                datapath=datapath,
                in_port=in_port,
                eth=eth,
                ip_pkt=ip_pkt,
                packet_data=packet_data,
                install_flow=install_flow,
            )
            return

        # -------------------------------------------------------------
        # Queue packet until ARP resolution completes
        # -------------------------------------------------------------

        self.logger.info("[ROUTE] ARP miss for %s; queueing packet", dst_ip)

        pending = {
            "datapath": datapath,
            "in_port": in_port,
            "eth": eth,
            "ip_pkt": ip_pkt,
            "packet_data": packet_data,
            "install_flow": install_flow,
        }

        self.pending_packets.setdefault(dst_ip, []).append(pending)

        # -------------------------------------------------------------
        # Send only one ARP Request for this destination
        # -------------------------------------------------------------

        if dst_ip in self.arp_pending:
            self.logger.info("[ROUTE] ARP already pending for %s", dst_ip)
            return

        self.arp_pending.add(dst_ip)

        self.logger.info(
            "[ROUTE] Starting ARP resolution target=%s gateway=%s port=%d",
            dst_ip,
            gateway_ip,
            out_port,
        )

        self._inject_arp_request(
            datapath=datapath,
            out_port=out_port,
            gateway_ip=gateway_ip,
            target_ip=dst_ip,
        )

    # -----------------------------------------------------------------
    # Forward Packet After ARP Resolution
    # -----------------------------------------------------------------

    def _route_packet(
        self,
        datapath,
        in_port,
        eth,
        ip_pkt,
        packet_data,
        install_flow=True,
    ):
        """
        Forward a packet after destination MAC resolution.
        """

        src_ip = ip_pkt.src
        dst_ip = ip_pkt.dst

        # -------------------------------------------------------------
        # Find route again
        # -------------------------------------------------------------

        out_port, gateway_ip = self._lookup_route(dst_ip)

        if out_port is None:
            self.logger.warning("[ROUTE] Route disappeared for %s", dst_ip)
            return

        # -------------------------------------------------------------
        # Prevent same-port forwarding
        # -------------------------------------------------------------

        if in_port == out_port:
            self.logger.warning(
                "[ROUTE] Same-port forwarding rejected %s -> %s",
                src_ip,
                dst_ip,
            )
            return

        # -------------------------------------------------------------
        # Get destination MAC
        # -------------------------------------------------------------

        dst_mac = self.arp_table.get(dst_ip)

        if dst_mac is None:
            self.logger.warning(
                "[ROUTE] Destination MAC is unknown for %s",
                dst_ip,
            )
            return

        gateway_mac = self.gateway_macs.get(gateway_ip)

        if gateway_mac is None:
            self.logger.error(
                "[ROUTE] Gateway MAC not found for %s",
                gateway_ip,
            )
            return

        parser = datapath.ofproto_parser
        ofp = datapath.ofproto

        # -------------------------------------------------------------
        # Actions for routed IPv4 packet
        # -------------------------------------------------------------
        # The source MAC is replaced with the virtual gateway MAC
        # of the destination subnet.
        # The destination MAC is replaced with the target host MAC.
        # The IPv4 TTL is decremented.
        # -------------------------------------------------------------

        actions = [
            parser.OFPActionSetField(
                eth_src=gateway_mac
            ),
            parser.OFPActionSetField(
                eth_dst=dst_mac
            ),
            parser.OFPActionDecNwTtl(),
            parser.OFPActionOutput(out_port),
        ]

        # -------------------------------------------------------------
        # Install fast-path flow for non-BACnet traffic
        # -------------------------------------------------------------

        if install_flow:
            # ---------------------------------------------------------
            # Build a unique key for this directional routed flow.
            #
            # The ingress port is included because traffic in the
            # reverse direction enters through a different port.
            # ---------------------------------------------------------

            flow_key = (
                int(datapath.id),
                int(in_port),
                str(dst_ip),
            )

            if flow_key not in self.installed_flows:
                match = parser.OFPMatch(
                    in_port=int(in_port),
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_dst=str(dst_ip),
                )

                self.add_flow(
                    datapath=datapath,
                    priority=100,
                    match=match,
                    actions=actions,
                    idle_timeout=60,
                )

                self.installed_flows.add(flow_key)

                self.logger.info(
                    "[FLOW-CACHE] New routed flow cached: %s",
                    flow_key,
                )
            else:
                self.logger.debug(
                    "[FLOW-CACHE] Flow already exists: %s",
                    flow_key,
                )

        # -------------------------------------------------------------
        # Send the current packet immediately
        # -------------------------------------------------------------

        packet_out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofp.OFP_NO_BUFFER,
            in_port=ofp.OFPP_CONTROLLER,
            actions=actions,
            data=packet_data,
        )

        # -------------------------------------------------------------
        # Publish observer event for PACKET_OUT (Added functionality)
        # -------------------------------------------------------------
        try:
            publish_event(
                "SDNRouter",
                "PACKET_OUT",
                {
                    "dpid": int(datapath.id),
                    "in_port": int(in_port),
                    "out_port": int(out_port),
                    "src_ip": str(src_ip),
                    "dst_ip": str(dst_ip),
                    "src_mac": str(gateway_mac),
                    "dst_mac": str(dst_mac),
                    "ethertype": int(ether_types.ETH_TYPE_IP),
                    "fast_flow": bool(install_flow)
                },
            )
        except Exception as exc:
            self.logger.warning(
                "[OBSERVER] PACKET_OUT publish failed: %s",
                exc,
            )

        datapath.send_msg(packet_out)

        self.logger.info(
            "[ROUTE] Forwarded src=%s dst=%s in_port=%d out_port=%d "
            "src_mac=%s dst_mac=%s fast_flow=%s",
            src_ip,
            dst_ip,
            in_port,
            out_port,
            gateway_mac,
            dst_mac,
            install_flow,
        )

    # -----------------------------------------------------------------
    # Inject ARP Request
    # -----------------------------------------------------------------

    def _inject_arp_request(
        self,
        datapath,
        out_port,
        gateway_ip,
        target_ip,
    ):
        """
        Inject an ARP Request into the destination network.
        """

        ofp = datapath.ofproto
        parser = datapath.ofproto_parser

        gateway_mac = self.gateway_macs.get(gateway_ip)

        if gateway_mac is None:
            self.logger.error(
                "[ARP] No gateway MAC for IP %s",
                gateway_ip,
            )
            self.arp_pending.discard(target_ip)
            return

        try:
            # ---------------------------------------------------------
            # Build ARP Request packet
            # ---------------------------------------------------------

            pkt = packet.Packet()

            pkt.add_protocol(
                ethernet.ethernet(
                    dst="ff:ff:ff:ff:ff:ff",
                    src=gateway_mac,
                    ethertype=ether_types.ETH_TYPE_ARP,
                )
            )

            pkt.add_protocol(
                arp.arp(
                    opcode=arp.ARP_REQUEST,
                    src_mac=gateway_mac,
                    src_ip=gateway_ip,
                    dst_mac="00:00:00:00:00:00",
                    dst_ip=target_ip,
                )
            )

            pkt.serialize()

            # ---------------------------------------------------------
            # Build Packet-Out
            # ---------------------------------------------------------

            out = parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=ofp.OFP_NO_BUFFER,
                in_port=ofp.OFPP_CONTROLLER,
                actions=[
                    parser.OFPActionOutput(out_port)
                ],
                data=pkt.data,
            )

            # ---------------------------------------------------------
            # This line is essential.
            # Without it, the ARP packet is never sent to OVS.
            # ---------------------------------------------------------

            datapath.send_msg(out)

            self.logger.info(
                "[ARP] Request injected gateway_ip=%s target_ip=%s port=%d",
                gateway_ip,
                target_ip,
                out_port,
            )

        except Exception as exc:
            self.arp_pending.discard(target_ip)
            self.logger.exception(
                "[ARP] Failed to inject ARP Request: %s",
                exc,
            )

    # -----------------------------------------------------------------
    # Handle ICMP Echo Request to Virtual Gateway
    # -----------------------------------------------------------------

    def _handle_gateway_icmp(
        self,
        datapath,
        in_port,
        eth,
        ip_pkt,
        icmp_pkt,
    ):
        """
        Respond locally to an ICMP Echo Request.

        The reply is sent back through the same switch port from which
        the request was received.
        """

        if icmp_pkt is None:
            return

        if icmp_pkt.type != icmp.ICMP_ECHO_REQUEST:
            return

        ofp = datapath.ofproto
        parser = datapath.ofproto_parser

        # -------------------------------------------------------------
        # Build Ethernet Reply
        # -------------------------------------------------------------

        reply_eth = ethernet.ethernet(
            dst=eth.src,
            src=eth.dst,
            ethertype=ether_types.ETH_TYPE_IP,
        )

        # -------------------------------------------------------------
        # Build IPv4 Reply
        # -------------------------------------------------------------

        reply_ip = ipv4.ipv4(
            version=4,
            header_length=5,
            tos=ip_pkt.tos,
            total_length=0,
            identification=0,
            flags=0,
            offset=0,
            ttl=64,
            proto=ip_pkt.proto,
            csum=0,
            src=ip_pkt.dst,
            dst=ip_pkt.src,
            option=None,
        )

        # -------------------------------------------------------------
        # Build ICMP Echo Reply
        # -------------------------------------------------------------

        reply_icmp = icmp.icmp(
            type_=icmp.ICMP_ECHO_REPLY,
            code=0,
            csum=0,
            data=icmp_pkt.data,
        )

        # -------------------------------------------------------------
        # Serialize complete reply packet
        # -------------------------------------------------------------

        pkt = packet.Packet()
        pkt.add_protocol(reply_eth)
        pkt.add_protocol(reply_ip)
        pkt.add_protocol(reply_icmp)
        pkt.serialize()

        # -------------------------------------------------------------
        # Send reply to the original ingress port
        # -------------------------------------------------------------

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofp.OFP_NO_BUFFER,
            in_port=ofp.OFPP_CONTROLLER,
            actions=[
                parser.OFPActionOutput(in_port)
            ],
            data=pkt.data,
        )

        datapath.send_msg(out)

        self.logger.info(
            "[ICMP] Echo Reply sent gateway=%s destination=%s port=%d",
            ip_pkt.dst,
            ip_pkt.src,
            in_port,
        )

    # -----------------------------------------------------------------
    # Routing Table Lookup
    # -----------------------------------------------------------------

    def _lookup_route(self, dst_ip_str):
        """
        Return:
            (output_port, gateway_ip)
        """

        try:
            dst_ip = ipaddress.ip_address(dst_ip_str)
        except ValueError:
            self.logger.error(
                "[ROUTE] Invalid destination IP: %s",
                dst_ip_str,
            )
            return None, None

        # -------------------------------------------------------------
        # Destination belongs to BAS network
        # -------------------------------------------------------------

        if dst_ip in self.subnet_3:
            route = self.routing_table["10.10.3.0/24"]
            return route["port"], route["gateway"]

        # -------------------------------------------------------------
        # Destination belongs to AHU network
        # -------------------------------------------------------------

        if dst_ip in self.subnet_4:
            route = self.routing_table["10.10.4.0/24"]
            return route["port"], route["gateway"]
        # -------------------------------------------------------------
        # Destination belongs to LIGHTING network
        # -------------------------------------------------------------

        if dst_ip in self.subnet_5:
            route = self.routing_table["10.10.5.0/24"]
            return route["port"], route["gateway"]

        self.logger.warning(
            "[ROUTE] No route for destination %s",
            dst_ip_str,
        )
        return None, None

    # -----------------------------------------------------------------
    # Gateway IP Lookup by OVS Port
    # -----------------------------------------------------------------

    def _gateway_ip_for_port(self, port):
        """
        Return the virtual gateway IP associated with an OVS port.
        """

        for route in self.routing_table.values():
            if route["port"] == port:
                return route["gateway"]

        return None
