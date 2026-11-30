#!/usr/bin/env python3
# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

"""Run selected BACnet architectures and scenarios sequentially on Mininet.

Execute with sudo /usr/bin/python3; see README.md for assumptions and validation.
"""
import argparse
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent.parent
RYU = ROOT / 'venv_native/bin/ryu-manager'
PYTHON = '/usr/bin/python3'


def pick_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def choice(label, values, default):
    while True:
        value = (input('{} [{}]: '.format(label, default)).strip() or str(default)).upper()
        if value in values:
            return value
        print('Choose:', ', '.join(values))


def run_single(a):
    from resource_monitor import ProcessMonitor
    if os.geteuid() != 0:
        raise SystemExit('Run with sudo /usr/bin/python3 mininet_lab/run_experiment.py')
    try:
        from mininet.net import Mininet
        from mininet.node import OVSSwitch, RemoteController
        from mininet.link import TCLink
        from mininet.log import setLogLevel
    except ImportError as exc:
        raise SystemExit('Mininet not available in /usr/bin/python3: {}'.format(exc))
    arch = a.architecture
    scenario = a.scenario
    duration = a.duration
    delay = a.delay
    if duration <= 0 or delay < 0 or (a.rate is not None and a.rate <= 0):
        raise SystemExit('Duration/rate must be positive, delay nonnegative')
    run_id = a.run_id or datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    if not all(c.isalnum() or c in '-_' for c in run_id):
        raise SystemExit('Invalid run ID')
    if arch != 'B1' and not RYU.is_file():
        raise SystemExit('Missing Ryu executable: {}'.format(RYU))
    policy = ROOT / 'senario' / ('senario{}'.format(scenario)) / 'policy.yaml'
    if arch == 'B3' and not policy.is_file():
        raise SystemExit('Missing scenario policy: {}'.format(policy))
    run = ROOT / 'mininet_runs' / ('s{:02d}_{}_{}'.format(scenario, arch.lower(), run_id))
    run.mkdir(parents=True, exist_ok=False)
    if policy.is_file():
        shutil.copy2(policy, run / 'scenario_policy.yaml')
    manifest = {'architecture': arch, 'scenario': 'S{:02d}'.format(scenario),
                'run_id': run_id, 'duration_seconds': duration, 'delay_seconds': delay,
                'rate_override_pps': a.rate, 'source_ip': '10.10.1.100',
                'scenario_policy_sha256': hashlib.sha256(policy.read_bytes()).hexdigest() if policy.is_file() else None,
                'note': 'Policy is applied only for B3; verify forwarding and FDT in architecture logs.'}
    (run / 'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    processes = []
    monitor = None
    files = []
    net = None
    token = 'm{:04x}'.format(os.getpid() & 0xffff)
    setLogLevel('warning')

    def logfile(name):
        f = (run / name).open('w', encoding='utf-8')
        files.append(f)
        return f

    def start(node, args, name, env=None, cwd=None):
        log = logfile(name)
        proc = node.popen(args, stdout=log, stderr=subprocess.STDOUT,
                          cwd=str(cwd or run), env=env)
        processes.append(proc)
        return proc

    try:
        ofport = pick_port()
        if arch != 'B1':
            # The active controller uses a hardcoded policy path. A private copy
            # preserves the project's active policy and records the tested code.
            if arch == 'B3':
                copy = run / 'sdn_controller'
                shutil.copytree(ROOT / 'sdn_controller', copy,
                                ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
                shutil.copy2(policy, copy / 'bbmm' / 'policy.yaml')
                apps = [str(copy / 'base_controller.py'), str(copy / 'bbmm' / 'bacnet_sdn_app.py')]
            else:
                apps = [str(ROOT / 'traditional.SDN' / 'traditional_controller.py')]
            env = os.environ.copy()
            env['PYTHONPATH'] = str(run) + os.pathsep + str(ROOT)
            if arch == 'B3':
                env['BBMM_TIMING_CSV'] = str(run / 'controller_packet_timing.csv')
            controller_log = logfile('controller.log')
            controller = subprocess.Popen([str(RYU), '--ofp-listen-host', '127.0.0.1',
                '--ofp-tcp-listen-port', str(ofport), '--wsapi-port', str(pick_port())] + apps,
                cwd=str(run), env=env, stdout=controller_log, stderr=subprocess.STDOUT)
            processes.append(controller)
            monitor = ProcessMonitor(controller.pid, run/'controller_resources.csv')
            monitor.start()
            time.sleep(2)
            if controller.poll() is not None:
                raise RuntimeError('Controller exited; see controller.log')
        net = Mininet(controller=None, switch=OVSSwitch, link=TCLink, build=False, autoSetMacs=True)
        if arch != 'B1':
            net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=ofport)
            sw = net.addSwitch(token+'s', dpid='0000000000000001', protocols='OpenFlow13', failMode='secure')
            ahu = net.addHost(token+'a', ip='10.10.4.20/24', defaultRoute='via 10.10.4.1')
            bas = net.addHost(token+'b', ip='10.10.3.20/24', defaultRoute='via 10.10.3.1')
            lighting = net.addHost(token+'l', ip='10.10.5.20/24', defaultRoute='via 10.10.5.1')
            sender = net.addHost(token+'t', ip='10.10.1.100/24')
            for host, port in ((ahu,1),(bas,2),(sender,3),(lighting,5)):
                net.addLink(host, sw, port2=port)
        else:
            switches = [net.addSwitch(token+'s'+str(i), dpid='{0:016x}'.format(i), failMode='standalone') for i in (3,4,5)]
            bas = net.addHost(token+'b', ip='10.10.3.20/24', defaultRoute='via 10.10.3.1')
            ahu = net.addHost(token+'a', ip='10.10.4.20/24', defaultRoute='via 10.10.4.1')
            lighting = net.addHost(token+'l', ip='10.10.5.20/24', defaultRoute='via 10.10.5.1')
            bbmd = net.addHost(token+'d', ip='10.10.3.10/24', defaultRoute='via 10.10.3.1')
            sender = net.addHost(token+'t', ip='10.10.3.100/24')
            router = net.addHost(token+'r', ip=None)
            for node, sw in ((bas,switches[0]),(bbmd,switches[0]),(sender,switches[0]),(ahu,switches[1]),(lighting,switches[2])):
                net.addLink(node, sw)
            for sw in switches:
                net.addLink(router, sw)
        net.build(); net.start()
        if arch == 'B1':
            for i, interface in enumerate(x for x in router.intfList() if x.name != 'lo'):
                interface.setIP('10.10.{}.1/24'.format(i+3))
            router.cmd('sysctl -w net.ipv4.ip_forward=1')
            sender.cmd('ip addr add 10.10.1.100/32 dev {}'.format(sender.defaultIntf().name))
            bbmdproc = start(bbmd, [PYTHON, '-u', str(ROOT/'traditional-BBMD/legacy_bbmd_server_modified.py')], 'bbmd.log')
            monitor = ProcessMonitor(bbmdproc.pid, run/'controller_resources.csv')
            monitor.start()
            time.sleep(1)
            if bbmdproc.poll() is not None: raise RuntimeError('BBMD exited; see bbmd.log')
        else:
            connected = False
            for _ in range(50):
                if controller.poll() is not None: raise RuntimeError('Controller exited; see controller.log')
                result = subprocess.run(['ovs-vsctl', 'get', 'Bridge', sw.name, 'controller'],
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                controller_id = result.stdout.strip().strip('[]')
                if controller_id:
                    status = subprocess.run(['ovs-vsctl', 'get', 'Controller', controller_id, 'is_connected'],
                                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                    if status.stdout.strip() == 'true':
                        connected = True
                        break
                time.sleep(.2)
            if not connected: raise RuntimeError('Switch did not connect to controller; see controller.log')
            time.sleep(3)
        receivers=[]
        for role, host, gateway in (('ahu',ahu,'10.10.4.1'),('bas',bas,'10.10.3.1'),('lighting',lighting,'10.10.5.1')):
            # Give B2 a packet from each subnet so its learning table is populated.
            if arch == 'B2': host.cmd('ping -c 1 -W 1 {} >/dev/null 2>&1'.format(gateway))
            target='10.10.3.10' if arch=='B1' else gateway if arch=='B3' else 'unused'
            recv=start(host,[PYTHON,'-u',str(ROOT/'resiver/bacnet_endpoint_logger_ns.py'),str(scenario),role,arch,'0','300',target,run_id],role+'.log')
            receivers.append(recv)
        time.sleep(4)
        if any(proc.poll() is not None for proc in receivers):
            raise RuntimeError('A receiver exited; check ahu.log, bas.log and lighting.log')
        args=[PYTHON,'-u',str(ROOT/'senario/orchestrator.py'),'--architecture',arch,'--scenario',str(scenario),
              '--duration',str(duration),'--delay',str(delay),'--source','10.10.1.100',
              '--destination','255.255.255.255','--run-id',run_id,'--output-dir',str(run)]
        if a.rate is not None: args += ['--rate', str(a.rate)]
        if a.s05_target_count is not None: args += ['--s05-target-count', str(a.s05_target_count)]
        print('Run:', run, flush=True)
        print('Receivers ready; sender starting. Live logs are in the run directory.', flush=True)
        tx=start(sender,args,'sender.log')
        last_progress = 0
        while tx.poll() is None:
            now = time.monotonic()
            if now - last_progress >= 2:
                def count_lines(pattern, marker=None):
                    path = next(run.glob(pattern), None)
                    if path is None: return 0
                    try:
                        with path.open(encoding='utf-8') as f:
                            return sum(1 for line in f if marker in line) if marker else max(0, sum(1 for _ in f)-1)
                    except OSError: return 0
                print('[live] sent={} | BAS={} AHU={} Lighting={} (test/other received events)'.format(
                    count_lines('*_sender_events.csv'), count_lines('*_bas_receiver_events.csv', ',packet_rx,'),
                    count_lines('*_ahu_receiver_events.csv', ',packet_rx,'),
                    count_lines('*_lighting_receiver_events.csv', ',packet_rx,')), flush=True)
                last_progress = now
            time.sleep(.25)
        code=tx.returncode
        if code: raise RuntimeError('Sender failed ({}); see sender.log'.format(code))
        time.sleep(2)
        for proc in receivers: proc.send_signal(signal.SIGINT)
        for proc in receivers: proc.wait(timeout=5)
        next(run.glob('*_sender_events.csv'))
        receiver_csv=sorted(run.glob('*_receiver_events.csv'))
        if len(receiver_csv)!=3: raise RuntimeError('Expected three receiver CSV files')
        print('Finished. Results:', run, flush=True)
    except BaseException:
        with (run / 'runner_error.log').open('a', encoding='utf-8') as error_log:
            traceback.print_exc(file=error_log)
        raise
    finally:
        if monitor is not None:
            monitor.stop()
        for proc in reversed(processes):
            if proc.poll() is None: proc.send_signal(signal.SIGINT)
        for proc in reversed(processes):
            if proc.poll() is None:
                try: proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try: proc.wait(timeout=2)
                    except subprocess.TimeoutExpired: proc.kill(); proc.wait()
        if net is not None: net.stop()
        for f in files:
            if not f.closed: f.close()
        # Return the generated evidence to the invoking desktop user.
        uid, gid = os.environ.get('SUDO_UID'), os.environ.get('SUDO_GID')
        if uid and gid:
            for base, dirs, names in os.walk(str(run)):
                os.chown(base,int(uid),int(gid))
                for name in dirs+names:
                    path=os.path.join(base,name)
                    if not os.path.islink(path): os.chown(path,int(uid),int(gid))
            parent=run.parent
            if parent.exists() and parent.stat().st_uid == 0: os.chown(str(parent),int(uid),int(gid))


def selection(values, available, label):
    """Accept all, comma/space-separated names, and scenario ranges."""
    selected = set()
    for value in values:
        for item in value.upper().replace(',', ' ').split():
            if item in ('ALL', '*'):
                selected.update(available)
            elif label == 'scenario' and '-' in item:
                parts = item.split('-')
                if len(parts) != 2 or not all(x.lstrip('S').isdigit() for x in parts):
                    raise ValueError('Invalid scenario range: ' + item)
                lo, hi = (int(x.lstrip('S')) for x in parts)
                if lo > hi or lo < 1 or hi > 8:
                    raise ValueError('Scenario range must be between 1 and 8')
                selected.update(str(n) for n in range(lo, hi + 1))
            else:
                if label == 'scenario':
                    item = item.lstrip('S')
                    if item.isdigit(): item = str(int(item))
                if item not in available:
                    raise ValueError('Invalid {}: {}'.format(label, item))
                selected.add(item)
    if not selected:
        raise ValueError('Select at least one ' + label)
    return [item for item in available if item in selected]


def prompt_selection(label, available, default):
    while True:
        raw = input('{} [{}]: '.format(label, default)).strip() or default
        try:
            return selection([raw], available, 'scenario' if available[0] == '1' else 'architecture')
        except ValueError as exc:
            print('Invalid selection:', exc)


def chown_outputs(path):
    uid, gid = os.environ.get('SUDO_UID'), os.environ.get('SUDO_GID')
    if uid and gid and path.exists():
        for base, dirs, names in os.walk(str(path)):
            os.chown(base, int(uid), int(gid))
            for name in dirs + names:
                entry = os.path.join(base, name)
                if not os.path.islink(entry): os.chown(entry, int(uid), int(gid))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--architecture', '--architectures', nargs='+', dest='architectures',
                   help='B1 B2 B3 or all; comma-separated values also accepted')
    p.add_argument('--scenario', '--scenarios', nargs='+', dest='scenarios',
                   help='1-8 or all; e.g. 1 3 5 or 1-4')
    p.add_argument('--duration', type=float, help='Seconds per architecture/scenario combination')
    p.add_argument('--delay', type=float, help='Start delay for each combination')
    p.add_argument('--rate', type=float, help='Override packet rate for all selected scenarios')
    p.add_argument('--repetitions', type=int, default=1, help='Independent repetitions per architecture/scenario (default: 1)')
    p.add_argument('--s05-target-count', type=int, help='Override default S05 target count when no rate override is set')
    p.add_argument('--run-id', help='Shared identifier for this batch')
    p.add_argument('--no-ui', action='store_true', help='Disable the local live dashboard')
    p.add_argument('--single-run', action='store_true', help=argparse.SUPPRESS)
    a = p.parse_args()
    if a.repetitions < 1:
        raise ValueError('Repetitions must be at least 1')
    if a.s05_target_count is not None and a.s05_target_count < 1:
        raise ValueError('S05 target count must be positive')
    arches = selection(a.architectures, ('B1','B2','B3'), 'architecture') if a.architectures else prompt_selection(
        'Architectures (all or B1,B2,B3)', ('B1','B2','B3'), 'B3')
    scenarios = selection(a.scenarios, tuple(str(n) for n in range(1,9)), 'scenario') if a.scenarios else prompt_selection(
        'Scenarios (all, 1,3,5 or 1-8)', tuple(str(n) for n in range(1,9)), '1')
    duration = a.duration if a.duration is not None else float(input('Duration per run in seconds [60]: ').strip() or '60')
    delay = a.delay if a.delay is not None else float(input('Delay before each run in seconds [5]: ').strip() or '5')
    if not math.isfinite(duration) or duration <= 0 or not math.isfinite(delay) or delay < 0 or (
            a.rate is not None and (not math.isfinite(a.rate) or a.rate <= 0)):
        raise ValueError('Duration/rate must be positive and finite; delay must be nonnegative and finite')
    run_id = a.run_id or datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    if not run_id or not all(c.isalnum() or c in '-_' for c in run_id):
        raise ValueError('Invalid run ID')
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo /usr/bin/python3 mininet_lab/run_experiment.py')
    if a.single_run:
        if len(arches)!=1 or len(scenarios)!=1:
            raise ValueError('Single run requires one architecture and one scenario')
        a.architecture, a.scenario, a.duration, a.delay, a.run_id = arches[0], int(scenarios[0]), duration, delay, run_id
        return run_single(a)
    combinations = []
    for repetition in range(1, a.repetitions+1):
        ordered = arches[(repetition-1) % len(arches):] + arches[:(repetition-1) % len(arches)]
        for arch in ordered:
            for scenario in scenarios:
                child_id = run_id if a.repetitions == 1 else '{}-r{:02d}'.format(run_id, repetition)
                combinations.append((arch,int(scenario),repetition,child_id))
    root = ROOT/'mininet_runs'
    batch = root/('batch_'+run_id)
    for arch, scenario, repetition, child_id in combinations:
        existing = root/('s{:02d}_{}_{}'.format(scenario,arch.lower(),child_id))
        if existing.exists():
            raise ValueError('Run path already exists: {}'.format(existing))
    batch.mkdir(parents=True, exist_ok=False)
    summary = {'batch_id':run_id,'architectures':arches,'scenarios':['S{:02d}'.format(int(x)) for x in scenarios],
               'duration_seconds_per_run':duration,'delay_seconds_per_run':delay,'rate_override_pps':a.rate,'s05_target_count':a.s05_target_count,'repetitions':a.repetitions,
               'status':'running','runs':[]}
    state = batch/'batch_summary.json'
    def save():
        temp = batch/'batch_summary.json.tmp'
        temp.write_text(json.dumps(summary, indent=2), encoding='utf-8')
        temp.replace(state)
    save()
    interrupted = False
    dashboard = None
    if not a.no_ui:
        try:
            from live_dashboard import start_server
            dashboard, port = start_server(batch)
            print('Live dashboard: http://127.0.0.1:{}/'.format(port), flush=True)
            print('Open this address in your browser while the batch is running.', flush=True)
        except (OSError, ImportError) as exc:
            print('Live dashboard unavailable on 127.0.0.1:5500: {}. Terminal progress remains available.'.format(exc), flush=True)
    try:
        print('Batch {}: {} runs, {} seconds sending per run ({} seconds total, excluding setup and delays).'.format(
            run_id,len(combinations),duration,duration*len(combinations)),flush=True)
        for index,(arch,scenario,repetition,child_id) in enumerate(combinations, 1):
            folder = root/('s{:02d}_{}_{}'.format(scenario,arch.lower(),child_id))
            row = {'architecture':arch,'scenario':'S{:02d}'.format(scenario),'repetition':repetition,'run_id':child_id,'run_folder':str(folder),'status':'running'}
            summary['runs'].append(row); save()
            command = [PYTHON,str(Path(__file__).resolve()),'--single-run','--architecture',arch,'--scenario',str(scenario),
                       '--duration',str(duration),'--delay',str(delay),'--run-id',child_id]
            if a.rate is not None: command += ['--rate',str(a.rate)]
            if a.s05_target_count is not None: command += ['--s05-target-count',str(a.s05_target_count)]
            print('\n[{}/{}] {} S{:02d}'.format(index,len(combinations),arch,scenario),flush=True)
            try:
                result = subprocess.run(command, check=False)
                row['exit_code'] = result.returncode
                row['status'] = 'completed' if result.returncode == 0 else 'failed'
            except KeyboardInterrupt:
                row['status']='interrupted'; interrupted=True
            except OSError as exc:
                row['status']='failed'; row['error']=str(exc)
            save()
            if interrupted: break
            if row['status'] == 'failed': print('Run failed; continuing with the remaining combinations.',flush=True)
    finally:
        summary['status'] = ('interrupted' if interrupted else 'failed' if any(
            r['status'] != 'completed' for r in summary['runs']) else 'completed')
        save()
        if dashboard is not None:
            dashboard.shutdown()
            dashboard.server_close()
        chown_outputs(batch)
        if root.stat().st_uid == 0 and os.environ.get('SUDO_UID') and os.environ.get('SUDO_GID'):
            os.chown(str(root),int(os.environ['SUDO_UID']),int(os.environ['SUDO_GID']))
        print('Batch status: {}. Summary: {}'.format(summary['status'], state),flush=True)
    if interrupted: return 130
    return 0 if summary['status']=='completed' else 1


if __name__ == '__main__':
    try: sys.exit(main() or 0)
    except KeyboardInterrupt: print('\nInterrupted; network cleanup requested.', file=sys.stderr); sys.exit(130)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print('Error:', exc, file=sys.stderr); sys.exit(1)
