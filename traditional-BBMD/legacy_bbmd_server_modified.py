#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

import os
import time
import socket
import struct
import select
import json
import csv
import ipaddress
import fcntl
import array
from datetime import datetime, timezone

BACNET_PORT = 47808
BUFFER_SIZE = 4096
FDT_MAX_ENTRIES = int(os.getenv("BBMD_FDT_MAX_ENTRIES", "100000"))
BYTES_PER_FDT_ENTRY = int(os.getenv("BBMD_BYTES_PER_FDT_ENTRY", "64"))
MAX_SIMULATED_RAM_BYTES = int(os.getenv("BBMD_MAX_SIM_RAM_BYTES", "81920000"))
TARGET_ENDPOINTS = [("10.10.4.20", BACNET_PORT), ("10.10.5.20", BACNET_PORT)]
BVLL_TYPE_BACNET_IP = 0x81
BVLL_RESULT = 0x00
BVLL_REGISTER_FOREIGN_DEVICE = 0x05
BVLL_DISTRIBUTE_BROADCAST = 0x09
BVLL_ORIGINAL_BROADCAST_NPDU = 0x0B
BVLL_FORWARDED_NPDU = 0x04


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat()


def utc_now_compact():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def safe_int(value, default=0):
    try:
        return int(value)
    except Exception:
        return default


def local_ipv4_networks(bind_ip="0.0.0.0"):
    networks = set()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _, name in socket.if_nameindex():
            encoded_name = struct.pack("256s", name.encode()[:15])
            try:
                address_data = fcntl.ioctl(sock.fileno(), 0x8915, encoded_name)
                mask_data = fcntl.ioctl(sock.fileno(), 0x891B, encoded_name)
                address = socket.inet_ntoa(address_data[20:24])
                netmask = socket.inet_ntoa(mask_data[20:24])
                if not address.startswith("127."):
                    networks.add(ipaddress.IPv4Network((address, netmask), strict=False))
            except OSError:
                continue
    finally:
        sock.close()

    configured = os.getenv("BBMD_LOCAL_SUBNETS", "")
    for value in filter(None, (part.strip() for part in configured.split(","))):
        network = ipaddress.ip_network(value, strict=False)
        if network.version == 4:
            networks.add(network)

    if bind_ip != "0.0.0.0":
        address = ipaddress.ip_address(bind_ip)
        if address.version == 4 and not any(address in network for network in networks):
            networks.add(ipaddress.IPv4Network(f"{bind_ip}/24", strict=False))
    return networks


class ForeignDeviceEntry:
    def __init__(self, ip, port, ttl):
        self.ip = ip
        self.port = port
        self.ttl = ttl
        self.registered_at = time.time()
        self.expires_at = self.registered_at + ttl

    def is_expired(self, now):
        return now > self.expires_at


class LegacyBBMD:
    def __init__(self, bind_ip="0.0.0.0", port=BACNET_PORT):
        self.bind_ip = bind_ip
        self.port = port
        self.local_networks = local_ipv4_networks(bind_ip)
        self.fdt = {}
        self.is_crashed = False
        self.start_time = time.time()
        self.crash_timestamp_utc = None
        self.uptime_before_crash_sec = 0.0
        self.run_id = utc_now_compact()
        self.events_csv = f"legacy_bbmd_events_{self.run_id}.csv"
        self.summary_json = f"legacy_bbmd_summary_{self.run_id}.json"
        self.metrics = {"condition":"B1_LEGACY_BBMD", "run_id":self.run_id,
            "start_time_utc":utc_now_iso(), "status":"RUNNING", "total_packets_received":0,
            "total_packets_dropped_post_crash":0, "broadcasts_received":0,
            "broadcasts_forwarded_unicast":0, "fdt_registrations_received":0,
            "fdt_active_entries":0, "simulated_memory_used_bytes":0, "crashed":False,
            "crash_time_utc":None, "uptime_seconds":0.0, "crash_reason":None}
        self._init_events_csv()

    def _init_events_csv(self):
        if not os.path.exists(self.events_csv):
            with open(self.events_csv, "w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(["timestamp_utc","event","src_ip","src_port","bvll_func","detail","fdt_active","sim_mem_bytes","dst_count"])

    def _log_event(self, event, src_ip="", src_port=0, bvll_func=-1, detail="", dst_count=0):
        with open(self.events_csv, "a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow([utc_now_iso(),event,src_ip,src_port,bvll_func,detail,
                self.metrics["fdt_active_entries"],self.metrics["simulated_memory_used_bytes"],dst_count])
        print(f"[{event}] src={src_ip}:{src_port} func=0x{bvll_func:02X} fdt={self.metrics['fdt_active_entries']} mem={self.metrics['simulated_memory_used_bytes']}B {detail}")

    def _is_local_subnet(self, ip):
        try:
            address = ipaddress.ip_address(ip)
            return any(address.version == network.version and address in network for network in self.local_networks)
        except ValueError:
            return False

    def _cleanup_expired_entries(self, now):
        for key in [key for key, entry in self.fdt.items() if entry.is_expired(now)]:
            del self.fdt[key]
        self.metrics["fdt_active_entries"] = len(self.fdt)
        self.metrics["simulated_memory_used_bytes"] = len(self.fdt) * BYTES_PER_FDT_ENTRY

    def _trigger_memory_crash(self, reason):
        self.is_crashed = True
        self.crash_timestamp_utc = utc_now_iso()
        self.uptime_before_crash_sec = round(time.time() - self.start_time, 3)
        self.metrics.update(status="CRASHED_OOM", crashed=True, crash_time_utc=self.crash_timestamp_utc,
            uptime_seconds=self.uptime_before_crash_sec, crash_reason=reason)
        self._log_event("CRASH", bvll_func=-1, detail=f"reason={reason} cap_entries={FDT_MAX_ENTRIES} cap_mem={MAX_SIMULATED_RAM_BYTES}B active_entries={len(self.fdt)}")
        print("\n" + "!" * 78 + "\n [CRITICAL] BBMD PROCESS CRASHED - SIMULATED OUT OF MEMORY\n" + "!" * 78 + "\n")
        self._export_telemetry()

    def _register_foreign_device(self, ip, port, ttl, sock):
        if self._is_local_subnet(ip):
            self._log_event("FDT_REGISTER_IGNORED_LOCAL_SUBNET", ip, port, BVLL_REGISTER_FOREIGN_DEVICE, "registration_from_local_subnet_ignored")
            return False
        self._cleanup_expired_entries(time.time())
        key = (ip, port)
        count = len(self.fdt) + (key not in self.fdt)
        if count > FDT_MAX_ENTRIES or count * BYTES_PER_FDT_ENTRY > MAX_SIMULATED_RAM_BYTES:
            self._trigger_memory_crash("FDT_TABLE_OVERFLOW_OUT_OF_MEMORY")
            return False
        self.fdt[key] = ForeignDeviceEntry(ip, port, ttl)
        self.metrics["fdt_active_entries"] = len(self.fdt)
        self.metrics["simulated_memory_used_bytes"] = len(self.fdt) * BYTES_PER_FDT_ENTRY
        try:
            sock.sendto(struct.pack("!BBHH", BVLL_TYPE_BACNET_IP, BVLL_RESULT, 6, 0), (ip, port))
        except Exception:
            pass
        self._log_event("FDT_REGISTER", ip, port, BVLL_REGISTER_FOREIGN_DEVICE, f"ttl={ttl}")
        return True

    def _make_forwarded_npdu(self, payload, src_ip, src_port):
        if len(payload) < 4:
            return b""
        kind, _, _ = struct.unpack("!BBH", payload[:4])
        if kind != BVLL_TYPE_BACNET_IP:
            return b""
        npdu = payload[4:]
        return struct.pack("!BBH", BVLL_TYPE_BACNET_IP, BVLL_FORWARDED_NPDU, 10 + len(npdu)) + socket.inet_aton(src_ip) + struct.pack("!H", src_port) + npdu

    def _forward_broadcast_to_targets(self, data, src_ip, src_port, sock):
        forwarded = self._make_forwarded_npdu(data, src_ip, src_port)
        if not forwarded:
            return
        destinations = {(ip, port) for ip, port in TARGET_ENDPOINTS if ip != src_ip}
        now = time.time()
        for (ip, port), entry in list(self.fdt.items()):
            if not entry.is_expired(now) and ip != src_ip:
                destinations.add((ip, port))
        sent = 0
        for destination in destinations:
            try:
                sock.sendto(forwarded, destination)
                sent += 1
                self.metrics["broadcasts_forwarded_unicast"] += 1
            except Exception:
                pass
        self._log_event("BCAST_FWD", src_ip, src_port, BVLL_FORWARDED_NPDU, f"forwarded_to={sent} (unicast) unique_targets", sent)

    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind((self.bind_ip, self.port))
        except Exception as exc:
            print(f"[FATAL] Failed to bind BBMD socket to {self.bind_ip}:{self.port} - {exc}")
            return
        print("=" * 78)
        print(" Legacy BBMD Appliance Emulator Started (Condition B1)")
        print(f" Listening on          : {self.bind_ip}:{self.port}")
        print(f" FDT Max Entries       : {FDT_MAX_ENTRIES}")
        print(f" Simulated RAM Cap     : {MAX_SIMULATED_RAM_BYTES} Bytes")
        print(f" Bytes per FDT Entry   : {BYTES_PER_FDT_ENTRY}")
        print(f" BDT Target Endpoints  : {TARGET_ENDPOINTS}")
        print(f" Telemetry (events)    : {self.events_csv}")
        print(f" Telemetry (summary)   : {self.summary_json}")
        print("=" * 78)
        try:
            while True:
                ready, _, _ = select.select([sock], [], [], 1.0)
                if not ready:
                    continue
                data, (src_ip, src_port) = sock.recvfrom(BUFFER_SIZE)
                self.metrics["total_packets_received"] += 1
                if self.is_crashed:
                    self.metrics["total_packets_dropped_post_crash"] += 1
                    continue
                if len(data) < 4:
                    self._log_event("DROP_MALFORMED", src_ip, src_port, detail=f"packet_too_short len={len(data)}")
                    continue
                bvll_type, bvll_func, bvll_len = struct.unpack("!BBH", data[:4])
                if bvll_type != BVLL_TYPE_BACNET_IP:
                    self._log_event("DROP_INVALID_BVLL", src_ip, src_port, bvll_func, f"invalid_magic=0x{bvll_type:02X} expected=0x81")
                    continue
                if bvll_len != len(data):
                    self._log_event("DROP_INVALID_LENGTH", src_ip, src_port, bvll_func, f"declared={bvll_len} actual={len(data)}")
                    continue
                if bvll_func == BVLL_REGISTER_FOREIGN_DEVICE:
                    self.metrics["fdt_registrations_received"] += 1
                    ttl = safe_int(struct.unpack("!H", data[4:6])[0]) if len(data) >= 6 else 0
                    self._register_foreign_device(src_ip, src_port, ttl, sock)
                elif bvll_func in (BVLL_ORIGINAL_BROADCAST_NPDU, BVLL_DISTRIBUTE_BROADCAST):
                    self.metrics["broadcasts_received"] += 1
                    self._forward_broadcast_to_targets(data, src_ip, src_port, sock)
        except KeyboardInterrupt:
            print("\n[INFO] BBMD stopped by user.")
        finally:
            if not self.is_crashed:
                self.metrics["uptime_seconds"] = round(time.time() - self.start_time, 3)
                self.metrics["status"] = "STOPPED"
                self._export_telemetry()
            sock.close()

    def _export_telemetry(self):
        if not self.is_crashed:
            self.metrics["uptime_seconds"] = round(time.time() - self.start_time, 3)
        with open(self.summary_json, "w", encoding="utf-8") as jf:
            json.dump(self.metrics, jf, indent=4)
        print(f"[INFO] Telemetry exported -> {self.summary_json} | {self.events_csv}")


if __name__ == "__main__":
    LegacyBBMD(bind_ip=os.getenv("BBMD_BIND_IP", "0.0.0.0")).start()
