# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

# ==============================================================================
# File: traditional_controller.py
# Component: Condition B2 Controller (SDN-Passthrough / L3 Router without BBMM)
# Environment: Ryu SDN Framework (OpenFlow 1.3)
# Author: Seyed Amirhossein Mosavi
# Description:
#   Implements Condition B2 (SDN-Passthrough / Conventional SDN).
#   Acts as an L3 OpenFlow router, virtual ARP gateway, and multi-subnet 
#   BACnet broadcast replicator connecting:
#     - Subnet 3: 10.10.3.0/24 (BAS-Server)
#     - Subnet 4: 10.10.4.0/24 (AHU-Field Device)
#     - Subnet 5: 10.10.5.0/24 (Lighting Subnet)
# ==============================================================================

import ipaddress
import json
try:
    import redis
except ImportError:
    redis = None
from collections import defaultdict

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
)
from ryu.ofproto import ofproto_v1_3
from ryu.lib import mac
from ryu.lib.packet import (
    packet,
    ethernet,
    arp,
    ipv4,
    udp,
    tcp,
    icmp,
    ether_types,
)


class TraditionalController(app_manager.RyuApp):
    """
    Condition B2: SDN-Passthrough controller supporting full multi-subnet 
    L3 routing, ARP proxies, and BACnet UDP port 47808 broadcast replication.
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    SUBNET_3 = ipaddress.ip_network("10.10.3.0/24")
    SUBNET_4 = ipaddress.ip_network("10.10.4.0/24")
    SUBNET_5 = ipaddress.ip_network("10.10.5.0/24")

    GW_IP_3 = "10.10.3.1"
    GW_MAC_3 = "00:00:5e:00:53:03"

    GW_IP_4 = "10.10.4.1"
    GW_MAC_4 = "00:00:5e:00:53:04"

    GW_IP_5 = "10.10.5.1"
    GW_MAC_5 = "00:00:5e:00:53:05"

    BACNET_PORT = 47808

    def __init__(self, *args, **kwargs):
        super(TraditionalController, self).__init__(*args, **kwargs)

        self.arp_table = {}
        self.ip_to_port = {}
        self.subnet_to_port = {}
        self.pending_packets = defaultdict(list)

        try:
            self.redis_client = redis.Redis(
                host="127.0.0.1",
                port=6379,
                db=0,
            )
            self.redis_channel = "sdn_events"
            self.logger.info("[Condition B2] Redis client initialized.")
        except Exception as exc:
            self.redis_client = None
            self.logger.warning("[Condition B2] Redis client failed: %s", exc)

        self.logger.info("[Condition B2] Traditional Controller with multi-subnet replication initialized.")

    def publish_event(self, event_type, data):
        if self.redis_client:
            try:
                payload = {
                    "component": "TRADITIONAL_PASSTHROUGH",
                    "type": event_type,
                    "data": data,
                }
                self.redis_client.publish(self.redis_channel, json.dumps(payload))
            except Exception:
                pass

    def _emit(self, event_type, data):
        self.logger.info("[Condition B2][%s] %s", event_type, json.dumps(data, sort_keys=True, default=str))
        self.publish_event(event_type, data)

    def _learn_host(self, src_ip, src_mac, in_port):
        self.arp_table[src_ip] = src_mac
        self.ip_to_port[src_ip] = in_port

        src_ip_obj = ipaddress.ip_address(src_ip)
        if src_ip_obj in self.SUBNET_3:
            self.subnet_to_port[self.SUBNET_3] = in_port
        elif src_ip_obj in self.SUBNET_4:
            self.subnet_to_port[self.SUBNET_4] = in_port
        elif src_ip_obj in self.SUBNET_5:
            self.subnet_to_port[self.SUBNET_5] = in_port

    def add_flow(self, datapath, priority, match, actions, buffer_id=None, idle_timeout=60, hard_timeout=300):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            buffer_id=buffer_id if buffer_id is not None else ofproto.OFP_NO_BUFFER,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # 1. ARP Trap
        self.add_flow(datapath, priority=100,
                      match=parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP),
                      actions=[parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)],
                      idle_timeout=0, hard_timeout=0)

        # 2. BACnet UDP Interception (Port 47808)
        self.add_flow(datapath, priority=300,
                      match=parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ip_proto=17, udp_dst=self.BACNET_PORT),
                      actions=[parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)],
                      idle_timeout=0, hard_timeout=0)

        # 3. Table-miss
        self.add_flow(datapath, priority=0,
                      match=parser.OFPMatch(),
                      actions=[parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)],
                      idle_timeout=0, hard_timeout=0)

        self._emit("SWITCH_READY", {"dpid": datapath.id})

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt:
            self._handle_arp(datapath, in_port, eth, arp_pkt)
            return

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt:
            self._learn_host(ip_pkt.src, eth.src, in_port)
            udp_pkt = pkt.get_protocol(udp.udp)

            # Replicate BACnet UDP traffic across all active subnets (3, 4, 5)
            if udp_pkt and udp_pkt.dst_port == self.BACNET_PORT:
                self._handle_bacnet_traffic(datapath, in_port, msg, eth, ip_pkt, udp_pkt)
                return

            self._handle_ipv4(datapath, in_port, msg, eth, ip_pkt)
            return

    def _handle_arp(self, datapath, in_port, eth, arp_pkt):
        src_ip = arp_pkt.src_ip
        src_mac = arp_pkt.src_mac
        dst_ip = arp_pkt.dst_ip

        self._learn_host(src_ip, src_mac, in_port)

        if src_ip in self.pending_packets:
            queued = self.pending_packets.pop(src_ip)
            for p_datapath, p_in_port, p_msg, p_eth, p_ip in queued:
                self._forward_l3(p_datapath, p_in_port, p_msg, p_eth, p_ip)

        if arp_pkt.opcode == arp.ARP_REQUEST:
            target_mac = None
            if dst_ip == self.GW_IP_3:
                target_mac = self.GW_MAC_3
            elif dst_ip == self.GW_IP_4:
                target_mac = self.GW_MAC_4
            elif dst_ip == self.GW_IP_5:
                target_mac = self.GW_MAC_5

            if target_mac:
                self._send_arp_reply(datapath, in_port, dst_ip, target_mac, src_ip, src_mac)

    def _send_arp_reply(self, datapath, port, reply_ip, reply_mac, target_ip, target_mac):
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(ethertype=ether_types.ETH_TYPE_ARP, dst=target_mac, src=reply_mac))
        pkt.add_protocol(arp.arp(opcode=arp.ARP_REPLY, src_mac=reply_mac, src_ip=reply_ip, dst_mac=target_mac, dst_ip=target_ip))
        pkt.serialize()

        parser = datapath.ofproto_parser
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=datapath.ofproto.OFP_NO_BUFFER,
                                   in_port=datapath.ofproto.OFPP_CONTROLLER,
                                   actions=[parser.OFPActionOutput(port)], data=pkt.data)
        datapath.send_msg(out)

    def _handle_bacnet_traffic(self, datapath, in_port, msg, eth, ip_pkt, udp_pkt):
        """
        Replicates BACnet discovery/broadcast traffic across Subnets 3, 4, and 5.
        """
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        active_ports = []

        for subnet, port in self.subnet_to_port.items():
            if port != in_port and port not in active_ports:
                active_ports.append(port)

        if not active_ports:
            active_ports = [ofproto.OFPP_FLOOD]

        # Build multi-output packet transmission across active subnets
        actions = [parser.OFPActionOutput(p) for p in active_ports]

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        )
        datapath.send_msg(out)

        self._emit("BACNET_REPLICATED_ALL_SUBNETS", {
            "src_ip": ip_pkt.src,
            "dst_ip": ip_pkt.dst,
            "out_ports": active_ports,
        })

    def _handle_ipv4(self, datapath, in_port, msg, eth, ip_pkt):
        self._forward_l3(datapath, in_port, msg, eth, ip_pkt)

    def _forward_l3(self, datapath, in_port, msg, eth, ip_pkt):
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        dst_ip = ip_pkt.dst

        if dst_ip not in self.arp_table or dst_ip not in self.ip_to_port:
            self.pending_packets[dst_ip].append((datapath, in_port, msg, eth, ip_pkt))
            self._probe_arp(datapath, dst_ip)
            return

        dst_mac = self.arp_table[dst_ip]
        out_port = self.ip_to_port[dst_ip]

        dst_ip_obj = ipaddress.ip_address(dst_ip)
        if dst_ip_obj in self.SUBNET_3:
            src_gw_mac = self.GW_MAC_3
        elif dst_ip_obj in self.SUBNET_4:
            src_gw_mac = self.GW_MAC_4
        elif dst_ip_obj in self.SUBNET_5:
            src_gw_mac = self.GW_MAC_5
        else:
            src_gw_mac = self.GW_MAC_3

        actions = [
            parser.OFPActionSetField(eth_src=src_gw_mac),
            parser.OFPActionSetField(eth_dst=dst_mac),
            parser.OFPActionDecNwTtl(),
            parser.OFPActionOutput(out_port),
        ]

        match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ipv4_src=ip_pkt.src, ipv4_dst=dst_ip)
        self.add_flow(datapath, priority=200, match=match, actions=actions, idle_timeout=60, hard_timeout=300)

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        )
        datapath.send_msg(out)

    def _probe_arp(self, datapath, target_ip):
        target_ip_obj = ipaddress.ip_address(target_ip)
        if target_ip_obj in self.SUBNET_3:
            sender_ip, sender_mac = self.GW_IP_3, self.GW_MAC_3
        elif target_ip_obj in self.SUBNET_4:
            sender_ip, sender_mac = self.GW_IP_4, self.GW_MAC_4
        elif target_ip_obj in self.SUBNET_5:
            sender_ip, sender_mac = self.GW_IP_5, self.GW_MAC_5
        else:
            return

        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(ethertype=ether_types.ETH_TYPE_ARP, dst=mac.BROADCAST_STR, src=sender_mac))
        pkt.add_protocol(arp.arp(opcode=arp.ARP_REQUEST, src_mac=sender_mac, src_ip=sender_ip, dst_mac=mac.DONTCARE_STR, dst_ip=target_ip))
        pkt.serialize()

        parser = datapath.ofproto_parser
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=datapath.ofproto.OFP_NO_BUFFER,
                                   in_port=datapath.ofproto.OFPP_CONTROLLER,
                                   actions=[parser.OFPActionOutput(datapath.ofproto.OFPP_FLOOD)], data=pkt.data)
        datapath.send_msg(out)
