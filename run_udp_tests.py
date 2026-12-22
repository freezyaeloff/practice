#!/usr/bin/env python3
"""Run real UDP loopback experiments on Linux with per-core monitoring."""
import argparse
from collections import deque
import csv
import datetime
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time

from monitor import core_average, cpu, cpu_percent

SCENARIOS = ('baseline', 'tx-cpu', 'rx-cpu', 'both-cpu')
SATURATION_PERCENT = 95.0
TX_STRESS_EXTRA_SECONDS = 40
CAPTURE_KILL_AFTER = 10
PRINT_LOCK = threading.Lock()


def load_csv(path):
    with open(path, newline='') as f:
        return list(csv.DictReader(f))


def stress_targets(scenario, sender_cpu, receiver_cpu):
    targets = []
    if scenario in ('tx-cpu', 'both-cpu'):
        targets.append(('tx', sender_cpu))
    if scenario in ('rx-cpu', 'both-cpu'):
        targets.append(('rx', receiver_cpu))
    return targets


def stop_group(process):
    if process is None:
        return
    # Kill the group even if its monitor/wrapper has already exited.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=4)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=4)


class ConsoleOutput:
    """Forward output live; keep only a small RAM buffer for readiness/errors."""
    def __init__(self, name, process):
        self.name = name
        self.process = process
        self.lines = deque(maxlen=80)
        self.changed = threading.Condition()
        self.thread = threading.Thread(target=self.read, daemon=True)
        self.thread.start()

    def read(self):
        try:
            for line in self.process.stdout:
                with self.changed:
                    self.lines.append(line)
                    self.changed.notify_all()
                with PRINT_LOCK:
                    print(f'[{self.name}] {line}', end='', flush=True)
        finally:
            self.process.stdout.close()
            with self.changed:
                self.changed.notify_all()

    def wait_for(self, phrase, seconds=8):
        deadline = time.monotonic() + seconds
        with self.changed:
            while True:
                text = ''.join(self.lines)
                if phrase in text:
                    return
                if self.process.poll() is not None:
                    raise RuntimeError(f'{self.name} stopped before readiness:\n{text[-2000:]}')
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError(f'{self.name}: no readiness message {phrase!r}')
                self.changed.wait(timeout=min(remaining, 0.2))


def wait_saturated(targets, processes, seconds=12):
    if not targets:
        return
    previous = {core: cpu(core) for _, core in targets}
    deadline = time.monotonic() + seconds
    consecutive = 0
    while time.monotonic() < deadline:
        time.sleep(1)
        for role, _ in targets:
            if processes[f'stress-{role}'].poll() is not None:
                raise RuntimeError(f'stress-{role} stopped during warmup; see terminal output')
        current = {core: cpu(core) for core in previous}
        loads = {core: cpu_percent(previous[core], current[core])[0] for core in previous}
        print('  Warmup: ' + ', '.join(f'CPU {core}: {load:.1f}%' for core, load in loads.items()), flush=True)
        consecutive = consecutive + 1 if min(loads.values()) >= SATURATION_PERCENT else 0
        if consecutive >= 2:
            return
        previous = current
    raise RuntimeError('Stress did not saturate its CPUs (need >=95% for two intervals). '
                       'Check VM CPU limits and competing tasks.')


def count_capture(path, run_id, sent, packet_bytes):
    sequences = set()
    own_count = 0
    with path.open('rb') as f:
        header = f.read(24)
        formats = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>',
                   b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\x3c\x4d': '>'}
        if len(header) != 24 or header[:4] not in formats:
            raise RuntimeError('Not a classic PCAP')
        endian = formats[header[:4]]
        link = struct.unpack(endian + 'I', header[20:24])[0] & 0xffff
        offsets = {0: 4, 1: 14, 101: 0, 108: 4, 113: 16, 276: 20}
        if link not in offsets:
            raise RuntimeError(f'Unsupported PCAP link type {link}')
        while True:
            record = f.read(16)
            if not record:
                break
            if len(record) != 16:
                raise RuntimeError('Truncated PCAP record header')
            length = struct.unpack(endian + '4I', record)[2]
            if length > 16 * 1024 * 1024:
                raise RuntimeError('Invalid PCAP record size')
            packet = f.read(length)
            if len(packet) != length:
                raise RuntimeError('Truncated PCAP packet')
            offset = offsets[link]
            if link == 1 and packet[12:14] != b'\x08\x00':
                continue
            ip = packet[offset:]
            if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
                continue
            if int.from_bytes(ip[6:8], 'big') & 0x3fff:
                continue
            udp = ip[(ip[0] & 15) * 4:]
            if len(udp) < 20:
                continue
            data = udp[8:int.from_bytes(udp[4:6], 'big')]
            if len(data) == packet_bytes and data[:4] == b'PACK':
                _, run, seq = struct.unpack('!3I', data[:12])
                if run == run_id:
                    own_count += 1
                    sequences.add(seq)
    return dict(capture_packets=own_count, capture_unique=len(sequences),
                sent_absent_from_capture=sent - sum(0 <= x < sent for x in sequences))



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--rates', type=int, nargs='+', default=[1, 3, 5, 7, 10])
    parser.add_argument('--seconds', type=int, default=60)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--port', type=int, default=5002)
    parser.add_argument('--sender-cpu', type=int, default=0)
    parser.add_argument('--receiver-cpu', type=int, default=1)
    parser.add_argument('--capture-cpu', type=int, default=2)
    parser.add_argument('--workers', type=int, default=4, help='stress-ng workers per stressed CPU')
    parser.add_argument('--rcvbuf', type=int, default=4096)
    parser.add_argument('--sleep-us', type=int, default=1000, help='sender pause in microseconds')
    parser.add_argument('--no-capture', action='store_true',
                        help='skip PCAP only; keep CPU sampling, CSV and graphs')
    parser.add_argument('--scenarios', nargs='+', choices=SCENARIOS, default=list(SCENARIOS))
    args = parser.parse_args()
    if platform.system() != 'Linux':
        parser.error('Run this script inside Linux/WSL.')
    if any(not 1 <= r <= 100 for r in args.rates):
        parser.error('Rates must be in 1..100 Mbps.')
    if not 1 <= args.seconds <= 3600 or not 1 <= args.repeats <= 20:
        parser.error('seconds: 1..3600; repeats: 1..20')
    if not 1 <= args.port <= 65535 or not 1 <= args.workers <= 16 or args.rcvbuf < 0:
        parser.error('Invalid port, workers, or receive buffer.')
    if not 1 <= args.sleep_us <= 1000000:
        parser.error('Sender pause must be in 1..1000000 microseconds.')
    if len(set(args.rates)) != len(args.rates) or len(set(args.scenarios)) != len(args.scenarios):
        parser.error('Do not repeat a rate or scenario in the argument list.')
    cpus = [args.sender_cpu, args.receiver_cpu, args.capture_cpu]
    if len(set(cpus)) != 3 or not set(cpus) <= os.sched_getaffinity(0):
        parser.error('Choose three distinct allowed logical CPUs for sender/receiver/capture.')
    lab = args.lab.resolve()
    for name in ['sender', 'receiver', 'monitor.py', 'plot_udp_results.py']:
        if not (lab / name).is_file():
            parser.error(f'Missing {lab / name}')
    for name in ['sender', 'receiver']:
        if not os.access(lab / name, os.X_OK):
            parser.error(f'{name} is not executable. Build it with g++ -std=c++17 -O2 {name}.cpp -o {name}.')
    if importlib.util.find_spec('matplotlib') is None:
        parser.error('On Ubuntu/WSL install matplotlib: sudo apt install python3-matplotlib')
    needed = ['taskset']
    if not args.no_capture:
        needed.extend(['sudo', 'tcpdump', 'timeout'])
    if any(s != 'baseline' for s in args.scenarios):
        needed.append('stress-ng')
    for name in needed:
        if shutil.which(name) is None:
            parser.error(f'Required command missing: {name}')
    import socket
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET, kind) as s:
            try:
                s.bind(('0.0.0.0', args.port))
            except OSError as exc:
                parser.error(f'Port {args.port} is busy: {exc}')
    if not args.no_capture:
        print('sudo is required only for packet capture. Enter your Linux password if prompted.', flush=True)
        subprocess.run(['sudo', '-v'], check=True)
    (lab / 'results').mkdir(exist_ok=True)
    root = lab / 'results' / ('autotest-' + datetime.datetime.now().strftime('%Y%m%d-%H%M%S') + f'-{os.getpid()}')
    root.mkdir()
    settings = vars(args).copy()
    settings['lab'] = str(lab)
    settings.update(kernel=platform.release(), allowed_cpus=sorted(os.sched_getaffinity(0)),
                    started_at=datetime.datetime.now().astimezone().isoformat(),
                    stress_cpu_load_percent=100, saturation_threshold_percent=SATURATION_PERCENT,
                    note='Per-logical-CPU busy excludes idle, iowait and steal. Baseline means no added stress. '
                         'Affinity does not isolate physical cores, SMT siblings or the network stack.')
    (root / 'settings.json').write_text(json.dumps(settings, indent=2), encoding='utf-8')
    print(f'RESULTS: {root}', flush=True)
    env = dict(os.environ, LC_ALL='C', PYTHONUNBUFFERED='1')
    # Keep monitor overhead off both measured CPUs.
    monitor = ['taskset', '-c', str(args.capture_cpu), sys.executable, str(lab / 'monitor.py')]
    import pwd
    username = pwd.getpwuid(os.getuid()).pw_name
    summary_path = root / 'summary.csv'
    total = len(args.rates) * args.repeats * len(args.scenarios)
    number = 0
    invalid_stress_runs = 0
    killed_captures = 0
    for scenario in args.scenarios:
        # A CPU-starved sender can take longer to finish its planned packet count.
        extra = TX_STRESS_EXTRA_SECONDS if scenario in ('tx-cpu', 'both-cpu') else 0
        for rate in args.rates:
            for repeat in range(1, args.repeats + 1):
                number += 1
                folder = root / f'{scenario}-{rate}-r{repeat}'
                folder.mkdir()
                processes = {}
                outputs = {}
                print(f'[{number}/{total}] {scenario}: {rate} Mbps, {args.seconds}s', flush=True)
                try:
                    commands = {}
                    def launch(name, command):
                        commands[name] = command
                        (folder / 'commands.json').write_text(json.dumps(commands, indent=2), encoding='utf-8')
                        # sudo stays in the authenticated terminal session.
                        child = subprocess.Popen(command, cwd=lab, env=env, stdout=subprocess.PIPE,
                                                 stderr=subprocess.STDOUT, text=True,
                                                 encoding='utf-8', errors='replace', bufsize=1,
                                                 start_new_session=(name != 'capture'))
                        processes[name] = child
                        outputs[name] = ConsoleOutput(name, child)
                        return child

                    if not args.no_capture:
                        subprocess.run(['sudo', '-v'], check=True)
                    targets = stress_targets(scenario, args.sender_cpu, args.receiver_cpu)
                    for role, core in targets:
                        launch(f'stress-{role}', ['taskset', '-c', str(core), 'stress-ng',
                               '--cpu', str(args.workers), '--cpu-load', '100',
                               '--timeout', f'{args.seconds + 60 + extra}s'])
                    wait_saturated(targets, processes)
                    cap = None
                    if not args.no_capture:
                        cap_duration = args.seconds + 15 + extra
                        cap = launch('capture', ['sudo', '-n', 'timeout', '--foreground', '--verbose',
                            '--signal=TERM', f'--kill-after={CAPTURE_KILL_AFTER}s',
                            str(cap_duration), 'taskset', '-c', str(args.capture_cpu),
                            'tcpdump', '-i', 'lo', '-nn', '-s', '0', '-B', '32768',
                            '-Z', username, '-w', str(folder / 'data.pcap'),
                            f'udp dst port {args.port} and udp[8:4] = 0x5041434b'])
                        outputs['capture'].wait_for('listening on')
                    rx = launch('receiver', monitor + ['--out', str(folder / 'rx-system.csv'),
                        '--cpu', str(args.receiver_cpu), '--iface', 'lo', '--',
                        'taskset', '-c', str(args.receiver_cpu), str(lab / 'receiver'),
                        str(args.port), str(folder / 'rx.csv'), str(args.rcvbuf), '2000'])
                    outputs['receiver'].wait_for(f'Ожидание передатчика на порту {args.port}')
                    tx = launch('sender', monitor + ['--out', str(folder / 'tx-system.csv'),
                        '--cpu', str(args.sender_cpu), '--iface', 'lo', '--',
                        'taskset', '-c', str(args.sender_cpu), str(lab / 'sender'),
                        '127.0.0.1', str(args.port), str(rate), str(args.seconds), str(folder / 'tx.csv'),
                        '0', str(args.sleep_us)])
                    if tx.wait(timeout=args.seconds + 10 + extra) != 0:
                        raise RuntimeError('Sender failed; see terminal output')
                    if rx.wait(timeout=12) != 0:
                        raise RuntimeError('Receiver failed; see terminal output')
                    for role, _ in targets:
                        if processes[f'stress-{role}'].poll() is not None:
                            raise RuntimeError(f'stress-{role} ended before receiver completion')
                    for role, _ in targets:
                        stop_group(processes[f'stress-{role}'])
                    cap_rc = None
                    if cap is not None:
                        # End capture after RX, without sleeping through the extra margin.
                        # If sudo cannot relay SIGTERM, GNU timeout still bounds the capture.
                        if extra and cap.poll() is None:
                            try:
                                cap.send_signal(signal.SIGTERM)
                            except (PermissionError, ProcessLookupError):
                                pass
                        cap_rc = cap.wait(timeout=20 + extra + CAPTURE_KILL_AFTER)
                        if cap_rc in (137, -signal.SIGKILL):
                            killed_captures += 1
                            print(f'  WARNING: capture killed ({cap_rc}) in {folder.name}. '
                                  'Keeping TX/RX results, skipping potentially incomplete PCAP.',
                                  file=sys.stderr, flush=True)
                        elif cap_rc not in (0, 124):
                            raise RuntimeError(f'Capture failed with status {cap_rc}; see terminal output')
                    capture_ok = cap_rc in (0, 124)
                    r = load_csv(folder / 'rx.csv')[-1]
                    t = load_csv(folder / 'tx.csv')[-1]
                    if r['run_id'] != t['run_id'] or r['sent'] != t['sent']:
                        raise RuntimeError('TX/RX run mismatch')
                    if r['status'] != 'complete' or t['status'] != 'complete' or r['lost'] == '':
                        raise RuntimeError('Incomplete UDP run; raw logs/CSV remain saved')
                    timeline = load_csv(folder / 'tx.csv.timeline.csv')[-1]
                    end = float(timeline['unix_seconds'])
                    start = end - float(timeline['elapsed_seconds'])
                    averages = {role: core_average(folder / f'{role}-system.csv', start, end)
                                for role in ('tx', 'rx')}
                    saturated = all(averages[role] >= SATURATION_PERCENT for role, _ in targets)
                    invalid_stress_runs += not saturated
                    capture_metrics = (count_capture(folder / 'data.pcap', int(r['run_id']),
                                                     int(r['sent']), int(r['packet_bytes']))
                                       if capture_ok else
                                       dict(capture_packets='', capture_unique='', sent_absent_from_capture=''))
                    result = dict(scenario=scenario, repeat=repeat, **r, **capture_metrics,
                                  sender_cpu=args.sender_cpu, receiver_cpu=args.receiver_cpu,
                                  tx_core_busy_mean_percent=averages['tx'],
                                  rx_core_busy_mean_percent=averages['rx'],
                                  transfer_start_unix_seconds=start, transfer_end_unix_seconds=end,
                                  stress_saturation_valid=int(saturated), capture_exit_code=cap_rc)
                    result['capture_complete_vs_sender'] = (
                        int(result['sent_absent_from_capture'] == 0) if capture_ok else '')
                    result['folder'] = folder.name
                    with summary_path.open('a', newline='') as f:
                        writer = csv.DictWriter(f, fieldnames=list(result))
                        if f.tell() == 0:
                            writer.writeheader()
                        writer.writerow(result)
                    print(f"  TX={r['tx_mbps']} Mbps; sent={r['sent']}; received={r['received']}; "
                          f"lost={r['lost']}; remaining={r['remaining']}; socket_drops={r['rx_socket_drops']}; "
                          f"not_in_pcap={result['sent_absent_from_capture']}", flush=True)
                    print(f"  CPU {args.sender_cpu} (TX): {averages['tx']:.1f}%; "
                          f"CPU {args.receiver_cpu} (RX): {averages['rx']:.1f}%", flush=True)
                    if not saturated:
                        print('  INVALID STRESS: mean CPU busy during transfer is below 95%; '
                              'stress_saturation_valid=0. Inspect CPU graphs and VM limits.', flush=True)
                    if capture_ok and not result['capture_complete_vs_sender']:
                        print('  PCAP is incomplete vs sender; capture gaps are not delivery loss.', flush=True)
                finally:
                    for name, process in processes.items():
                        if name != 'capture':
                            stop_group(process)
                    cap = processes.get('capture')
                    if cap is not None and cap.poll() is None:
                        print('Waiting for bounded capture to close safely...', flush=True)
                        try:
                            cap.wait(timeout=cap_duration + CAPTURE_KILL_AFTER + 5)
                        except subprocess.TimeoutExpired:
                            print('Capture wrapper did not finish; see terminal output.', flush=True)
                    for output in outputs.values():
                        output.thread.join(timeout=2)
    from plot_udp_results import generate_report
    report = generate_report(root)
    print(f'DONE. Summary: {summary_path}\nGraphs: {report}', flush=True)
    print('Zero packet loss is a valid result.', flush=True)
    if killed_captures:
        print(f'WARNING: {killed_captures} captures killed. Check capture_exit_code in summary.csv.',
              file=sys.stderr, flush=True)
    return 1 if invalid_stress_runs or killed_captures else 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print('\nInterrupted. Completed experiments remain saved.', file=sys.stderr)
        raise SystemExit(130)
    except Exception as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        raise SystemExit(1)
