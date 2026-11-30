#!/usr/bin/env python3
# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

"""Read-only live dashboard for a Mininet batch; listens on loopback only."""
import csv
import io
import ipaddress
import json
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

ASSET = Path(__file__).with_name('dashboard.html')
ROLES = ('bas', 'ahu', 'lighting')


def delivery_kind(address):
    if not address:
        return 'unknown'
    try:
        ip = ipaddress.ip_address(address)
        if ip.is_multicast: return 'multicast'
        if address == '255.255.255.255' or (ip.version == 4 and address.endswith('.255')):
            return 'broadcast'
        return 'unicast'
    except ValueError:
        return 'unknown'


def csv_rows(path):
    if path is None or not path.exists(): return []
    try:
        text = path.read_text(encoding='utf-8')
        # Do not expose an incomplete row while another process is writing it.
        if text and not text.endswith('\n'):
            text = text.rsplit('\n', 1)[0] + '\n' if '\n' in text else ''
        return list(csv.DictReader(io.StringIO(text)))
    except (OSError, csv.Error, UnicodeError):
        return []


def first(folder, pattern):
    return next(folder.glob(pattern), None) if folder.is_dir() else None


def log_events(folder, architecture, cache=None):
    path = folder / ('bbmd.log' if architecture == 'B1' else 'controller.log')
    if not path.exists(): return {}, []
    entry = cache.get(str(path)) if cache is not None else None
    try:
        if entry is None or path.stat().st_size < entry['offset']:
            entry = {'offset':0, 'pending':b'', 'counts':Counter(), 'recent':deque(maxlen=25)}
            if cache is not None: cache[str(path)] = entry
        with path.open('rb') as f:
            f.seek(entry['offset'])
            raw = f.read()
            entry['offset'] = f.tell()
        lines = (entry['pending'] + raw).split(b'\n')
        entry['pending'] = lines.pop()
        for raw_line in lines:
            line = raw_line.decode('utf-8', errors='replace').strip()
            upper = line.upper()
            category = None
            if '[BBMM-CONDUIT-BLOCKED]' in upper or '[CONDUIT-DENY]' in upper:
                category = 'zone_policy'
            elif 'DUPLICATE PACKET DETECTED' in upper:
                category = 'duplicate'
            elif 'RATE' in upper and ('EXCEEDED' in upper or 'DROP' in upper or 'DENIED' in upper):
                category = 'rate_limit'
            elif ('ALLOWED=FALSE' in upper or ' DROP' in upper or '[DROP_' in upper or '-> DROP' in upper
                  or 'POLICY DENIED' in upper or 'PARSE FAILED:' in upper or 'FUNCTION REJECTED:' in upper):
                category = 'other_drop'
            if category:
                entry['counts'][category] += 1
                entry['recent'].append({'category':category,'message':line[:700]})
    except OSError:
        return {}, []
    return dict(entry['counts']), list(entry['recent'])


def snapshot(batch, log_cache=None):
    state_path = batch / 'batch_summary.json'
    try:
        state = json.loads(state_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {'status':'starting','runs':[]}
    result = {'status': state.get('status'), 'runs': state.get('runs', []),
              'batch_id': state.get('batch_id'), 'duration': state.get('duration_seconds_per_run')}
    runs = result['runs']
    if not runs: return result
    current = next((r for r in reversed(runs) if r.get('status') == 'running'), runs[-1])
    folder = Path(current['run_folder'])
    architecture = current['architecture']
    tx = csv_rows(first(folder, '*_sender_events.csv'))
    sent = [r for r in tx if r.get('status') == 'sent_to_local_socket']
    receivers = {}
    events = []
    for row in sent[-12:]:
        events.append({'time_ns':row.get('send_start_unix_ns',''), 'kind':'send', 'role':'sender',
                       'description':'{} #{} → {}'.format(row.get('stream',''), row.get('sequence',''), row.get('destination_ip',''))})
    for role in ROLES:
        rows = csv_rows(first(folder, '*_{}_receiver_events.csv'.format(role)))
        packets = [r for r in rows if r.get('event_type') == 'packet_rx' and r.get('stream')]
        types = Counter(delivery_kind(r.get('destination_ip', '')) for r in packets)
        receivers[role] = {'received': len(packets), 'types': dict(types),
                           'last': packets[-1] if packets else None}
        for row in [r for r in rows if r.get('event_type') in ('packet_rx','registration_tx')][-15:]:
            if row['event_type'] == 'registration_tx':
                events.append({'time_ns': row.get('tx_timestamp_unix_ns',''), 'kind':'registration', 'role':role,
                               'description':'Register-Foreign-Device → {} ({})'.format(
                                   row.get('destination_ip') or '?', row.get('status') or '?')})
            else:
                kind = delivery_kind(row.get('destination_ip',''))
                events.append({'time_ns':row.get('rx_timestamp_unix_ns',''), 'kind':'receive', 'role':role,
                               'description':'{} #{} • {} → {} • BVLL {}'.format(
                                   row.get('stream') or row.get('packet_type') or 'other', row.get('sequence',''),kind,
                                   row.get('destination_ip') or '?', row.get('bvll_function') or '?')})
    events.sort(key=lambda x: int(x['time_ns']) if x['time_ns'].isdigit() else 0, reverse=True)
    counts, drops = log_events(folder, architecture, log_cache)
    result.update(current=current, sent=len(sent), send_errors=sum(r.get('status')=='send_error' for r in tx),
                  receivers=receivers, packet_events=events[:35], drop_counts=counts, drop_events=list(reversed(drops)))
    return result


def start_server(batch, port=5500):
    """Start read-only localhost server; return server and port."""
    batch = Path(batch)
    log_cache = {}
    lock = threading.Lock()
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                if self.path == '/':
                    data = ASSET.read_bytes(); content = 'text/html; charset=utf-8'
                elif self.path == '/api/state':
                    with lock:
                        state = snapshot(batch, log_cache)
                    data = json.dumps(state, ensure_ascii=False).encode('utf-8'); content = 'application/json; charset=utf-8'
                else:
                    self.send_error(404); return
                self.send_response(200)
                self.send_header('Content-Type', content)
                self.send_header('Cache-Control','no-store')
                self.send_header('X-Content-Type-Options','nosniff')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers(); self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass
        def log_message(self, format, *args):
            pass
    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]
