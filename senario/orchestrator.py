#!/usr/bin/env python3
# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

"""Interactive BACnet validation traffic generator for architectures B1, B2, B3.

Run on the BBMD VM for B1 and on the controller VM for B2/B3. Destination and
source must be chosen so packets actually traverse the path under evaluation.
"""
import argparse
import csv
import datetime as dt
import ipaddress
import json
import math
import socket
import struct
import time
from pathlib import Path

PORT = 47808
NAMES = {1:'Who-Is delivery', 2:'Invalid BVLL', 3:'Invalid NPDU', 4:'Invalid APDU',
         5:'Duplicate suppression', 6:'Rate limiter', 7:'Zone isolation', 8:'APDU service filter'}
DEFAULT_RATES = {1:1.0, 2:1.0, 3:1.0, 4:1.0, 5:1.5, 6:50.0, 7:1.0, 8:1.0}
FIELDS = ['run_id','scenario','architecture','stream','sequence','packet_key',
          'send_start_unix_ns','send_end_unix_ns','send_start_monotonic_ns','send_end_monotonic_ns',
          'source_ip','source_port','destination_ip','destination_port','payload_len','payload_hex','status','error']


def wrap(npdu):
    return struct.pack('!BBH', 0x81, 0x0b, 4 + len(npdu)) + npdu


def whois(seq):
    # Three-octet BACnet context unsigned tags. Different Who-Is limits preserve
    # valid message syntax while giving the receiver a protocol-visible key.
    if not 1 <= seq <= 0x3fffff:
        raise ValueError('Who-Is sequence exceeds the BACnet device-instance range')
    return b'\x10\x08\x0b' + seq.to_bytes(3,'big') + b'\x1b\x3f\xff\xff'


def private_transfer(seq):
    # UnconfirmedPrivateTransfer: context 0 vendor ID, context 1 service,
    # opening context 2, application unsigned sequence, closing context 2.
    return b'\x10\x04\x09\x2a\x19\x01\x2e\x24' + struct.pack('!I',seq) + b'\x2f'


def make_packet(scenario, seq, stream):
    if scenario == 2:
        return struct.pack('!BBHI',0xaa,0xbb,0x1234,seq) + b'SDN_NON_BACNET'
    if scenario == 3:
        return wrap(b'\x07\x00' + struct.pack('!I',seq))
    if scenario == 4:
        return wrap(b'\x01\x00\xf0' + struct.pack('!I',seq))
    if scenario == 5 and stream == 'duplicate':
        return wrap(b'\x01\x00\x10\x08')
    apdu = private_transfer(seq) if stream == 'private_transfer' else whois(seq)
    npdu = b'\x01\x20\xff\xff\x00\xff' if scenario == 7 else b'\x01\x00'
    return wrap(npdu + apdu)


def prompt(label, default, convert=str):
    while True:
        v = input(f'{label} [{default}]: ').strip() or str(default)
        try: return convert(v)
        except ValueError as exc: print('Invalid value:', exc)


def arguments():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--architecture',choices=['B1','B2','B3']); p.add_argument('--scenario',type=int,choices=range(1,9))
    p.add_argument('--duration',type=float); p.add_argument('--delay',type=float)
    p.add_argument('--start-at',help='Local start time, ISO format YYYY-MM-DDTHH:MM:SS')
    p.add_argument('--source',default=None,help='Local IPv4, default: OS route selection')
    p.add_argument('--destination',default=None,help='Broadcast IPv4 for test network')
    p.add_argument('--interface',default=None,help='Optional Linux interface for SO_BINDTODEVICE')
    p.add_argument('--rate',type=float,default=None,help='Packets/s, shared by all architectures')
    p.add_argument('--s05-target-count',type=int,default=2000,help='Default S05 total packets including probes')
    p.add_argument('--run-id',default=None); p.add_argument('--output-dir',default='.')
    return p.parse_args()


def main():
    a=arguments()
    architecture=a.architecture or prompt('Architecture B1/B2/B3','B3',lambda x: x.upper() if x.upper() in ('B1','B2','B3') else (_ for _ in ()).throw(ValueError('Choose B1, B2 or B3')))
    if a.scenario is None:
        for n,name in NAMES.items(): print(f'  {n}: {name}')
        scenario=prompt('Scenario 1-8',1,lambda x: int(x) if int(x) in NAMES else (_ for _ in ()).throw(ValueError('Choose 1 to 8')))
    else: scenario=a.scenario
    duration=a.duration if a.duration is not None else prompt('Duration in seconds',300,float)
    if a.start_at and a.delay is not None: raise ValueError('Use either --start-at or --delay')
    if a.start_at:
        start_at=dt.datetime.fromisoformat(a.start_at)
        delay=start_at.timestamp()-time.time()
        if delay < 0: raise ValueError('Start time is in the past')
    elif a.delay is not None: delay=a.delay
    else:
        start=prompt('Start: delay in seconds, or local time YYYY-MM-DDTHH:MM:SS','0')
        try: delay=float(start)
        except ValueError:
            delay=dt.datetime.fromisoformat(start).timestamp()-time.time()
            if delay < 0: raise ValueError('Start time is in the past')
    destination=a.destination or prompt('Broadcast destination IP','255.255.255.255')
    source=a.source or prompt('Local source IP (auto = OS route selection)','auto')
    run_id=a.run_id
    if run_id is None and (a.architecture is None or a.scenario is None):
        run_id=input('Shared run ID (Enter = generate automatically): ').strip()
    run_id=run_id or dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    if a.s05_target_count < 1: raise ValueError('S05 target count must be positive')
    rate=a.rate if a.rate is not None else (float(a.s05_target_count)/duration if scenario == 5 else DEFAULT_RATES[scenario])
    if not all(math.isfinite(x) for x in (duration, delay, rate)) or duration <= 0 or delay < 0 or rate <= 0: raise ValueError('Duration and rate must be finite and positive; delay must be nonnegative')
    target_count = max(1, round(duration * rate))
    interval_ns = max(1, round(1e9/rate))
    probe_stride = max(1, round(2 * rate))
    ipaddress.IPv4Address(destination)
    if source.lower() != 'auto': ipaddress.IPv4Address(source)
    if not run_id or any(not (c.isalnum() or c in '-_') for c in run_id): raise ValueError('run-id must contain letters, digits, - or _')
    out=Path(a.output_dir); out.mkdir(parents=True,exist_ok=True)
    prefix=f's{scenario:02d}_{architecture.lower()}_{run_id}'
    events_path=out/(prefix+'_sender_events.csv'); summary_path=out/(prefix+'_sender_summary.json')
    # Exclusive creation protects previous evidence from accidental overwrite.
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
    if a.interface: sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,a.interface.encode()+b'\0')
    sock.bind(('0.0.0.0' if source.lower()=='auto' else source,0))
    sock.connect((destination,PORT))
    actual_source,src_port=sock.getsockname()
    print(f'Run ID: {run_id} | S{scenario:02} {architecture} | {actual_source}:{src_port} -> {destination}:{PORT} | {rate:g} packets/s')
    print('Use the same run ID on receivers. Successful sends mean local socket acceptance only.')
    sent=errors=attempted=0; interrupted=False; start_ns=None; last_start_ns=None
    with events_path.open('x',newline='',encoding='utf-8',buffering=1) as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader()
        try:
            if delay: print(f'Starting in {delay:g} seconds');time.sleep(delay)
            start_ns=time.monotonic_ns(); next_ns=start_ns; last_start_ns=None
            while attempted < target_count:
                remaining=(next_ns-time.monotonic_ns())/1e9
                if remaining>0: time.sleep(remaining)
                attempted+=1
                # S08 sends Who-Is and private transfers in a 20:1 ratio, total <= chosen rate.
                stream='private_transfer' if scenario==7 or (scenario==8 and attempted%21==1) else ('duplicate' if scenario==5 else 'test')
                if scenario == 5 and (attempted-1) % probe_stride == 0:
                    stream='probe'
                payload=make_packet(scenario,attempted,stream)
                before_wall=time.time_ns();before_mono=time.monotonic_ns();status='sent_to_local_socket';error=''
                try: sock.send(payload);sent+=1
                except OSError as exc: status='send_error';error=str(exc);errors+=1
                after_mono=time.monotonic_ns();after_wall=time.time_ns()
                w.writerow(dict(run_id=run_id,scenario=f'S{scenario:02d}',architecture=architecture,stream=stream,
                    sequence=attempted,packet_key='' if stream=='duplicate' else f'{stream}:{attempted}',
                    send_start_unix_ns=before_wall,send_end_unix_ns=after_wall,send_start_monotonic_ns=before_mono,
                    send_end_monotonic_ns=after_mono,source_ip=actual_source,source_port=src_port,
                    destination_ip=destination,destination_port=PORT,payload_len=len(payload),payload_hex=payload.hex(),status=status,error=error))
                # Keep the original schedule when possible, without catch-up bursts.
                last_start_ns=before_mono
                next_ns=max(start_ns+attempted*interval_ns, last_start_ns+interval_ns)
        except KeyboardInterrupt: interrupted=True
        finally: sock.close()
    summary={'run_id':run_id,'scenario':f'S{scenario:02d}','architecture':architecture,'duration_s':duration,'delay_s':delay,
             'rate_pps':rate,'source_ip':actual_source,'source_port':src_port,'destination_ip':destination,
             'attempted':attempted,'sent_to_local_socket':sent,'send_errors':errors,'interrupted':interrupted,
             'target_count':target_count, 'actual_send_span_s':(last_start_ns-start_ns)/1e9 if start_ns is not None and last_start_ns is not None else None,
             's05_target_total':a.s05_target_count if scenario==5 and a.rate is None else None,
             's05_probe_interval_s':2 if scenario==5 else None,
             'events_file':str(events_path),'note':'Send/receive difference is end-to-end latency, not controller CPU processing time.'}
    with summary_path.open('x',encoding='utf-8') as f: json.dump(summary,f,indent=2)
    print(f'Sent {sent}, errors {errors}. Events: {events_path}; summary: {summary_path}')

if __name__=='__main__':
    main()
