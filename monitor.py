#!/usr/bin/env python3
"""Linux: sample one logical CPU and a command's process, not total CPU usage."""
import argparse
import csv
import os
from pathlib import Path
import subprocess
import time


def cpu(cpu_id):
    label = f'cpu{cpu_id}'
    for line in Path('/proc/stat').read_text().splitlines():
        fields = line.split()
        if fields and fields[0] == label:
            # guest/guest_nice are already counted in user/nice.
            return list(map(int, fields[1:9]))
    raise ValueError(f'Logical CPU {cpu_id} is unavailable in /proc/stat')


def cpu_percent(before, current):
    delta = [max(0, b - a) for a, b in zip(before, current)]
    total = sum(delta)
    if not total:
        return 0.0, 0.0
    # Steal is hypervisor time, not work executed on this CPU.
    busy = total - delta[3] - delta[4] - delta[7]
    return 100 * busy / total, 100 * delta[7] / total


def core_average(path, start, end):
    """Time-weighted CPU mean restricted to the sender's actual transfer window."""
    weighted = covered = 0.0
    with open(path, newline='') as source:
        for row in csv.DictReader(source):
            right = float(row['unix_seconds'])
            left = right - float(row['interval_seconds'])
            overlap = max(0.0, min(right, end) - max(left, start))
            weighted += overlap * float(row['core_cpu_busy_percent'])
            covered += overlap
    if covered <= 0:
        raise ValueError(f'No CPU samples overlap the transfer window: {path}')
    return weighted / covered


def udp_counters():
    lines = Path('/proc/net/snmp').read_text().splitlines()
    for a, b in zip(lines, lines[1:]):
        if a.startswith('Udp:') and b.startswith('Udp:'):
            return dict(zip(a.split()[1:], map(int, b.split()[1:])))
    return {}


def interface_drops(iface):
    for line in Path('/proc/net/dev').read_text().splitlines():
        name, sep, values = line.partition(':')
        if sep and name.strip() == iface:
            fields = values.split()
            return fields[3], fields[11]
    raise ValueError(f'No such network interface: {iface}')


def process_stat(pid):
    try:
        stat = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        return int(stat[11]) + int(stat[12]), int(stat[21])
    except FileNotFoundError:
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True)
    parser.add_argument('--cpu', required=True, type=int, help='Logical CPU measured in /proc/stat')
    parser.add_argument('--iface', default='lo')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command:
        parser.error('Specify a command after --')
    if args.cpu < 0:
        parser.error('--cpu must be nonnegative')
    try:
        before = cpu(args.cpu)
        interface_drops(args.iface)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    fields = ['unix_seconds', 'elapsed_seconds', 'interval_seconds', 'cpu_id',
              'core_cpu_busy_percent', 'core_cpu_steal_percent', 'memory_used_percent',
              'process_cpu_percent', 'process_rss_mb', 'udp_rcvbuf_errors',
              'udp_sndbuf_errors', 'rx_dropped', 'tx_dropped']
    with open(args.out, 'x', newline='') as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        started = previous = time.monotonic()
        process = subprocess.Popen(command)
        initial = process_stat(process.pid)
        previous_proc = initial[0] if initial else None
        try:
            while True:
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
                now = time.monotonic()
                epoch = time.time()
                current = cpu(args.cpu)
                busy, steal = cpu_percent(before, current)
                memory = {line.split(':')[0]: int(line.split()[1])
                          for line in Path('/proc/meminfo').read_text().splitlines()}
                udp = udp_counters()
                rx_dropped, tx_dropped = interface_drops(args.iface)
                row = dict(unix_seconds=f'{epoch:.6f}', elapsed_seconds=now-started,
                           interval_seconds=now-previous, cpu_id=args.cpu,
                           core_cpu_busy_percent=busy, core_cpu_steal_percent=steal,
                           memory_used_percent=100*(1-memory['MemAvailable']/memory['MemTotal']),
                           udp_rcvbuf_errors=udp.get('RcvbufErrors', ''),
                           udp_sndbuf_errors=udp.get('SndbufErrors', ''),
                           rx_dropped=rx_dropped, tx_dropped=tx_dropped)
                stat = process_stat(process.pid)
                if stat is not None:
                    ticks, rss_pages = stat
                    if previous_proc is not None:
                        row['process_cpu_percent'] = 100*(ticks-previous_proc)/os.sysconf('SC_CLK_TCK')/max(now-previous, 1e-6)
                    row['process_rss_mb'] = rss_pages*os.sysconf('SC_PAGE_SIZE')/1024**2
                    previous_proc = ticks
                writer.writerow(row)
                output.flush()
                before, previous = current, now
                if process.poll() is not None:
                    break
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait()
        return process.returncode


if __name__ == '__main__':
    raise SystemExit(main())
