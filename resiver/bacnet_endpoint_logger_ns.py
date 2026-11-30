#!/usr/bin/env python3
# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

"""BACnet endpoint logger for BAS, AHU and Lighting; architectures B1/B2/B3.

Usage: python3 bacnet_endpoint_logger_ns.py [scenario role condition duration ttl target_ip]
With no arguments the existing interactive selection remains available.
"""
import csv
import datetime as dt
import json
import socket
import struct
import sys
import threading
import time
from pathlib import Path

PORT=47808
# Linux IP_PKTINFO supplies the actual IPv4 destination of each received datagram.
IP_PKTINFO = getattr(socket, "IP_PKTINFO", 8)
FIELDS=['run_id','scenario','architecture','role','event_type','rx_timestamp_unix_ns','rx_monotonic_ns',
        'tx_timestamp_unix_ns','elapsed_ns','destination_ip','destination_port','sender_ip','sender_port','origin_ip','origin_port','bvll_function','service_choice',
        'stream','sequence','packet_key','packet_type','payload_len','payload_hex','status','error']


def register_packet(ttl):
    return struct.pack('!BBHH',0x81,0x05,6,ttl)


def decode(data,scenario):
    """Decode only fields needed for the experiment, preserving malformed frames."""
    r=dict(bvll_function='',service_choice='',origin_ip='',origin_port='',stream='',sequence='',packet_key='',packet_type='NON_BACNET')
    n=int(str(scenario).upper().replace('S',''))
    if n==2 and len(data)>=8 and data[:4]==b'\xaa\xbb\x12\x34':
        seq=struct.unpack('!I',data[4:8])[0]
        r.update(stream='test',sequence=seq,packet_key=f'test:{seq}')
        return r
    if len(data)<4 or data[0]!=0x81: return r
    fn=data[1];r['bvll_function']=fn
    r['packet_type']={0:'BVLL_RESULT',4:'FORWARDED_NPDU',9:'DISTRIBUTE_BROADCAST',10:'ORIGINAL_UNICAST',11:'ORIGINAL_BROADCAST'}.get(fn,'BVLL_OTHER')
    if fn not in (4,9,10,11): return r
    off=4
    if fn==4:
        if len(data)<10:return r
        r['origin_ip']=socket.inet_ntoa(data[4:8]);r['origin_port']=int.from_bytes(data[8:10],'big');off=10
    npdu=data[off:]
    if n==3 and len(npdu)>=6 and npdu[:2]==b'\x07\x00':
        seq=int.from_bytes(npdu[2:6],'big');r.update(stream='test',sequence=seq,packet_key=f'test:{seq}');return r
    if len(npdu)<2 or npdu[0]!=1:return r
    # Unified generator uses either a local NPDU or a global destination.
    apdu_offset=6 if npdu[1]==0x20 and len(npdu)>=6 else 2 if npdu[1]==0 else None
    if apdu_offset is None:return r
    apdu=npdu[apdu_offset:]
    if n==4 and len(apdu)>=5 and apdu[0]==0xf0:
        seq=int.from_bytes(apdu[1:5],'big');r.update(stream='test',sequence=seq,packet_key=f'test:{seq}');return r
    if n==5 and apdu==b'\x10\x08':r.update(stream='duplicate');return r
    if len(apdu)>=2 and apdu[0]==0x10:
        service=apdu[1];r['service_choice']=service
        if service==8 and len(apdu)>=6 and apdu[2]==0x0b:
            seq=int.from_bytes(apdu[3:6],'big');stream='probe' if n==5 else 'test';r.update(stream=stream,sequence=seq,packet_key=f'{stream}:{seq}')
        elif service==4 and len(apdu)>=13 and apdu[2:8]==b'\x09\x2a\x19\x01\x2e\x24' and apdu[12]==0x2f:
            seq=int.from_bytes(apdu[8:12],'big');r.update(stream='private_transfer',sequence=seq,packet_key=f'private_transfer:{seq}')
    return r


def resolve_configuration():
    argv=sys.argv
    scenario=argv[1].strip() if len(argv)>=2 else (input('Scenario 1-8 [1]: ').strip() or '1')
    scenario=scenario.upper().replace('S','')
    if not scenario.isdigit() or not 1<=int(scenario)<=8: raise ValueError('Scenario must be 1-8')
    role=argv[2].lower() if len(argv)>=3 else (input('Role AHU/BAS/Lighting [ahu]: ').strip().lower() or 'ahu')
    condition=argv[3].upper() if len(argv)>=4 else (input('Architecture B1/B2/B3 [B3]: ').strip().upper() or 'B3')
    if role not in ('ahu','bas','lighting') or condition not in ('B1','B2','B3'): raise ValueError('Invalid role or architecture')
    duration=int(argv[4]) if len(argv)>=5 else int(input('Duration seconds (0 = until stopped) [300]: ').strip() or '300')
    ttl=int(argv[5]) if len(argv)>=6 else int(input('FDT registration TTL seconds [300]: ').strip() or '300')
    if duration<0 or not 1<=ttl<=65535:raise ValueError('Invalid duration or TTL')
    target=None
    if condition in ('B1','B3'):
        default='10.10.3.10' if condition=='B1' else '10.10.1.100'
        target=argv[6].strip() if len(argv)>=7 else (input(f'BBMD/controller IP [{default}]: ').strip() or default)
    run_id=argv[7].strip() if len(argv)>=8 else input('Run ID from orchestrator (Enter = independent ID): ').strip()
    run_id=run_id or dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    if any(not (c.isalnum() or c in '-_') for c in run_id):raise ValueError('Invalid run ID')
    return int(scenario),role,condition,duration,ttl,target,run_id


def main():
    scenario,role,condition,duration,ttl,target,run_id=resolve_configuration()
    name=f's{scenario:02d}_{condition.lower()}_{run_id}_{role}'
    events_path=Path(name+'_receiver_events.csv');summary_path=Path(name+'_receiver_summary.json')
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    pktinfo_enabled = False
    if sys.platform.startswith('linux') and hasattr(sock, 'recvmsg'):
        try:
            sock.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
            pktinfo_enabled = True
        except OSError:
            pass
    sock.bind(('0.0.0.0',PORT));sock.settimeout(0.25)
    start=time.monotonic_ns();stopping=threading.Event();lock=threading.Lock()
    stats={'run_id':run_id,'scenario':f'S{scenario:02d}','architecture':condition,'role':role,'duration_sec':duration,
           'total_received':0,'test_received':0,'management_or_other_received':0,'receive_errors':0,
           'registration_sent':0,'registration_errors':0,'events_file':str(events_path)}
    print(f'Listening {role} S{scenario:02d} {condition}, UDP/{PORT}; run ID {run_id}; events {events_path}')
    with events_path.open('x',newline='',encoding='utf-8',buffering=1) as f:
        writer=csv.DictWriter(f,fieldnames=FIELDS);writer.writeheader()
        def write(row):
            row.update(run_id=run_id,scenario=f'S{scenario:02d}',architecture=condition,role=role)
            with lock:writer.writerow(row)
        def renew():
            while not stopping.is_set():
                payload=register_packet(ttl);before=time.time_ns();status='sent_to_local_socket';error=''
                try:sock.sendto(payload,(target,PORT));stats['registration_sent']+=1
                except OSError as exc:status='send_error';error=str(exc);stats['registration_errors']+=1
                write(dict(event_type='registration_tx',tx_timestamp_unix_ns=before,destination_ip=target,destination_port=PORT,
                           payload_len=len(payload),payload_hex=payload.hex(),status=status,error=error))
                if stopping.wait(max(1,ttl*0.8)):break
        thread=None
        if target:
            thread=threading.Thread(target=renew,daemon=True);thread.start()
        try:
            while not stopping.is_set() and (not duration or (time.monotonic_ns()-start)<duration*1_000_000_000):
                try:
                    destination_ip = ''
                    if pktinfo_enabled:
                        data, ancillary, flags, addr = sock.recvmsg(65535, socket.CMSG_SPACE(12))
                        for level, kind, value in ancillary:
                            if level == socket.IPPROTO_IP and kind == IP_PKTINFO and len(value) >= 12:
                                destination_ip = socket.inet_ntoa(value[8:12])
                                break
                    else:
                        data,addr=sock.recvfrom(65535)
                except socket.timeout:continue
                except OSError as exc:
                    stats['receive_errors']+=1;print('Receive error:',exc);continue
                rx_wall=time.time_ns();rx_mono=time.monotonic_ns();info=decode(data,scenario)
                stats['total_received']+=1
                if info['stream']:stats['test_received']+=1
                else:stats['management_or_other_received']+=1
                write(dict(event_type='packet_rx',rx_timestamp_unix_ns=rx_wall,rx_monotonic_ns=rx_mono,elapsed_ns=rx_mono-start,
                           sender_ip=addr[0],sender_port=addr[1],destination_ip=destination_ip,destination_port=PORT,payload_len=len(data),payload_hex=data.hex(),status='received',**info))
        except KeyboardInterrupt:print('\nStopped by user')
        finally:
            stopping.set()
            if thread:thread.join(timeout=2)
            sock.close()
    with summary_path.open('x',encoding='utf-8') as f:json.dump(stats,f,indent=2)
    print('Saved',events_path,summary_path,'received',stats['total_received'])

if __name__=='__main__':
    try:main()
    except (ValueError,OSError) as exc:print('Error:',exc,file=sys.stderr);sys.exit(2)
