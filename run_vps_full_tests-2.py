#!/usr/bin/env python3
"""Полная серия WSL → свой VPS: UDP, PCAP с двух сторон, CPU и три вида графиков."""
import argparse
from contextlib import ExitStack, suppress
import csv
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time


MODES = ('baseline', 'tx-cpu', 'rx-cpu', 'both-cpu')
TX_STRESS_MODES = ('tx-cpu', 'both-cpu')
TX_STRESS_EXTRA_SECONDS = 40
LAB = Path.home() / 'practice'
ENV = dict(os.environ, LC_ALL='C', PYTHONUNBUFFERED='1')


def use_lab():
    os.chdir(LAB)
    sys.path.insert(0, str(LAB))


def process(stack, folder, name, cmd, *, grouped=True, stdin=None):
    log = folder / f'{name}.log'
    with log.open('wb') as output:
        p = subprocess.Popen(cmd, stdin=stdin, stdout=output, stderr=subprocess.STDOUT,
                             env=ENV, start_new_session=grouped)
    if grouped:
        stack.callback(stop, p)
    else:
        stack.callback(stop_capture, p)
    return p, log


def stop(p):
    if p.poll() is not None:
        return
    with suppress(ProcessLookupError):
        os.killpg(p.pid, signal.SIGTERM)
    try:
        p.wait(timeout=4)
    except subprocess.TimeoutExpired:
        with suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGKILL)
        p.wait(timeout=4)


def stop_capture(p):
    if p.poll() is None:
        with suppress(ProcessLookupError, PermissionError):
            p.send_signal(signal.SIGINT)
        with suppress(subprocess.TimeoutExpired):
            p.wait(timeout=3)
    # GNU timeout bounds the remaining lifetime, including privileged capture.


def ready(p, log, marker, seconds=12):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if marker in log.read_text(encoding='utf-8', errors='replace'):
            return
        if p.poll() is not None:
            break
        time.sleep(0.1)
    raise RuntimeError(f'{log}: не дождались {marker!r}\n'
                       + log.read_text(encoding='utf-8', errors='replace')[-2500:])


def check_exit(p, log, seconds, codes=(0,)):
    try:
        code = p.wait(timeout=seconds)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f'{log}: превышен таймаут') from exc
    if code not in codes:
        raise RuntimeError(f'{log}: код {code}\n'
                           + log.read_text(encoding='utf-8', errors='replace')[-2500:])


def device(peer):
    route = subprocess.check_output(['ip', '-j', '-4', 'route', 'get', peer], text=True)
    return json.loads(route)[0]['dev']


def preflight(role, needs_stress, needs_plots):
    binary = LAB / ('sender' if role == 'tx' else 'receiver')
    if not os.access(binary, os.X_OK) or not (LAB / 'monitor.py').is_file():
        raise RuntimeError(f'В {LAB} нужны собранный {binary.name} и monitor.py из репозитория')
    required = ['taskset', 'ip', 'tcpdump', 'timeout']
    if needs_stress:
        required.append('stress-ng')
    if needs_plots:
        required += ['ssh', 'scp']
        import matplotlib  # Проверяем до начала длинной серии.
        from plot_udp_results import generate_report
    if os.getuid() != 0:
        required.append('sudo')
    for tool in required:
        if shutil.which(tool) is None:
            raise RuntimeError(f'Не найдена команда {tool!r} ({role})')
    if not {0, 1} <= os.sched_getaffinity(0):
        raise RuntimeError(f'Нужны доступные логические CPU 0 и 1 ({role})')
    if role == 'rx' and os.getuid() != 0:
        raise RuntimeError('Для удалённого PCAP запусти через SSH-пользователя root')


def prepare_side(stack, folder, role, peer, budget, port, snaplen, loaded, commands):
    iface = device(peer)
    load = None
    if loaded:
        cmd = ['taskset', '-c', '0', 'stress-ng', '--cpu', '4',
               '--cpu-load', '100', '--timeout', f'{budget + 45}s']
        commands['stress'] = cmd
        load, log = process(stack, folder, f'stress-{role}', cmd)
        time.sleep(2)
        if load.poll() is not None:
            raise RuntimeError(f'{log}: stress-ng остановился до прогона')
    privilege = ['sudo', '-n'] if os.getuid() != 0 else []
    direction = 'dst' if role == 'tx' else 'src'
    cmd = privilege + ['timeout', '--foreground','--verbose','--signal=TERM', '--kill-after=3s', str(budget + 20),
                       'taskset', '-c', '1', 'tcpdump', '-i', iface, '-nn', '-s', str(snaplen),
                       '-B', '32768', '-Z', pwd.getpwuid(os.getuid()).pw_name,
                       '-w', str(folder / f'{role}.pcap'),
                       f'ip and udp dst port {port} and {direction} host {peer} and udp[8:4] = 0x5041434b']
    commands['capture'] = cmd
    cap, log = process(stack, folder, f'capture-{role}', cmd, grouped=False)
    ready(cap, log, 'listening on')
    return iface, load, cap, log


def monitor_cmd(folder, role, iface, argv):
    return ['taskset', '-c', '1', sys.executable, str(LAB / 'monitor.py'),
            '--out', str(folder / f'{role}-system.csv'), '--cpu', '0', '--iface', iface,
            '--', 'taskset', '-c', '0', *map(str, argv)]


def receiver_worker(folder, seconds, port, snaplen, mode, rcvbuf):
    peer = str(ipaddress.IPv4Address(os.environ['SSH_CONNECTION'].split()[0]))
    # Even an idle receiver must wait for a CPU-starved sender to finish.
    extra = TX_STRESS_EXTRA_SECONDS if mode in TX_STRESS_MODES else 0
    folder.mkdir(parents=True, exist_ok=False)
    commands = {}
    with ExitStack() as stack:
        iface, load, cap, cap_log = prepare_side(
            stack, folder, 'rx', peer, seconds + extra, port, snaplen, mode in ('rx-cpu', 'both-cpu'), commands)
        commands['receiver'] = monitor_cmd(folder, 'rx', iface, [
            LAB / 'receiver', port, folder / 'rx.csv', rcvbuf, 2000])
        (folder / 'commands-rx.json').write_text(json.dumps(commands, indent=2))
        rx, log = process(stack, folder, 'receiver', commands['receiver'])
        ready(rx, log, 'Ожидание передатчика')
        print('VPS_READY', flush=True)
        check_exit(rx, log, seconds + 18 + extra)
        if load is not None and load.poll() is not None:
            raise RuntimeError('stress-ng на VPS закончился до конца замера')
        if extra:
            stop_capture(cap)
        check_exit(cap, cap_log, 25 + extra, (0, 124))


def rows(path):
    with path.open(newline='') as f:
        return list(csv.DictReader(f))


def cpu_window(path):
    last = rows(path)[-1]
    return float(last['unix_seconds']) - float(last['elapsed_seconds'])


def align_rx_cpu(folder, shift):
    original = folder / 'rx-system.csv'
    original.rename(folder / 'rx-system.raw.csv')
    measurements = rows(folder / 'rx-system.raw.csv')
    for r in measurements:
        r['unix_seconds'] = f"{float(r['unix_seconds']) + shift:.6f}"
    with original.open('x', newline='') as out:
        writer = csv.DictWriter(out, fieldnames=list(measurements[0]))
        writer.writeheader()
        writer.writerows(measurements)


def packet_counts(path, run_id, sent, packet_bytes):
    magic = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>',
             b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\x3c\x4d': '>'}
    offsets = {0: 4, 1: 14, 101: 0, 108: 4, 113: 16, 228: 0, 276: 20}
    seen = set()
    packets = 0
    with path.open('rb') as f:
        header = f.read(24)
        if len(header) != 24 or header[:4] not in magic:
            raise RuntimeError(f'Не classic PCAP: {path}')
        endian = magic[header[:4]]
        link = struct.unpack_from(endian + 'I', header, 20)[0] & 0xffff
        if link not in offsets:
            raise RuntimeError(f'{path}: неподдерживаемый тип канального уровня {link}')
        while rec := f.read(16):
            if len(rec) != 16:
                raise RuntimeError(f'Обрезанная запись PCAP: {path}')
            size = struct.unpack_from(endian + 'I', rec, 8)[0]
            if size > 1_000_000:
                raise RuntimeError(f'Некорректный размер записи PCAP: {path}')
            frame = f.read(size)
            if len(frame) != size:
                raise RuntimeError(f'Обрезанный кадр PCAP: {path}')
            start = offsets[link]
            if link == 1:
                while start <= len(frame) and frame[start - 2:start] in (b'\x81\x00', b'\x88\xa8'):
                    start += 4
                if frame[start - 2:start] != b'\x08\x00':
                    continue
            ip = frame[start:]
            if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
                continue
            if int.from_bytes(ip[6:8], 'big') & 0x3fff:
                continue
            udp = ip[(ip[0] & 15) * 4:]
            if (len(udp) < 20 or int.from_bytes(udp[4:6], 'big') != packet_bytes + 8
                    or udp[8:12] != b'PACK'):
                continue
            rid, seq = struct.unpack_from('!II', udp, 12)
            if rid == run_id:
                packets += 1
                if 0 <= seq < sent:
                    seen.add(seq)
    return packets, len(seen), sent - len(seen)


def summarize(folder, mode, repeat):
    from monitor import core_average
    tx = rows(folder / 'tx.csv')[-1]
    rx = rows(folder / 'rx.csv')[-1]
    if (tx['run_id'] != rx['run_id'] or tx['sent'] != rx['sent']
            or tx['status'] != 'complete' or rx['status'] != 'complete' or rx['lost'] == ''):
        raise RuntimeError(f'{folder}: незавершённый или несогласованный прогон')
    tx_start = cpu_window(folder / 'tx.csv.timeline.csv')
    rx_start = cpu_window(folder / 'rx.csv.timeline.csv')
    duration = float(tx['actual_seconds'])
    busy = {role: core_average(folder / f'{role}-system.csv', start, start + duration)
            for role, start in (('tx', tx_start), ('rx', rx_start))}
    align_rx_cpu(folder, tx_start - rx_start)
    stressed = {'tx-cpu': ('tx',), 'rx-cpu': ('rx',), 'both-cpu': ('tx', 'rx')}.get(mode, ())
    good = all(busy[role] >= 95 for role in stressed)
    result = dict(scenario=mode, repeat=repeat, **rx, sender_cpu=0, receiver_cpu=0,
                  tx_core_busy_mean_percent=busy['tx'], rx_core_busy_mean_percent=busy['rx'],
                  transfer_start_unix_seconds=tx_start, transfer_end_unix_seconds=tx_start + duration,
                  rx_transfer_start_raw_unix_seconds=rx_start,
                  stress_saturation_valid=int(good), folder=folder.name)
    for role in ('tx', 'rx'):
        packets, unique, absent = packet_counts(folder / f'{role}.pcap', int(rx['run_id']),
                                                int(rx['sent']), int(rx['packet_bytes']))
        log = (folder / f'capture-{role}.log').read_text(encoding='utf-8', errors='replace')
        dropped = re.search(r'(\d+) packets? dropped by kernel', log)
        result.update({f'{role}_capture_packets': packets, f'{role}_capture_unique': unique,
                       f'{role}_sent_absent_from_capture': absent,
                       f'{role}_capture_kernel_drops': int(dropped[1]) if dropped else ''})
    print(f"  TX={rx['tx_mbps']} Мбит/с, lost={rx['lost']}, drops={rx['rx_socket_drops']}; "
          f"CPU TX={busy['tx']:.1f}%, RX={busy['rx']:.1f}%", flush=True)
    if not good:
        print('  Внимание: нагрузка на выбранном CPU была ниже 95%.', flush=True)
    return result


def one_run(args, conn, copy, ip, folder, mode, rate, repeat, worker):
    folder.mkdir()
    extra = TX_STRESS_EXTRA_SECONDS if mode in TX_STRESS_MODES else 0
    rel = folder.relative_to(LAB)
    snaplen = 0 if args.full_pcap else 96
    commands = {}
    if os.getuid() != 0:
        subprocess.run(['sudo', '-v'], check=True)
    with ExitStack() as stack:
        with worker.open('rb') as code:
            cmd = ['python3', '-u', '-', '--worker', str(rel), str(args.seconds),
                   str(args.port), str(snaplen), mode, str(args.rcvbuf)]
            remote, ssh_log = process(stack, folder, 'ssh', conn + [shlex.join(cmd)], stdin=code)
        iface, load, cap, cap_log = prepare_side(
            stack, folder, 'tx', ip, args.seconds + extra, args.port, snaplen,
            mode in TX_STRESS_MODES, commands)
        ready(remote, ssh_log, 'VPS_READY')
        commands['sender'] = monitor_cmd(folder, 'tx', iface, [
            LAB / 'sender', ip, args.port, rate, args.seconds, folder / 'tx.csv', 0, args.sleep_us])
        (folder / 'commands-tx.json').write_text(json.dumps(commands, indent=2))
        tx, log = process(stack, folder, 'sender', commands['sender'])
        check_exit(tx, log, args.seconds + 8 + extra)
        if load is not None and load.poll() is not None:
            raise RuntimeError('stress-ng в WSL закончился до конца замера')
        check_exit(remote, ssh_log, 26 + extra)
        if extra:
            # RX has finished. Don't wait for the full capture budget on fast runs.
            stop_capture(cap)
        check_exit(cap, cap_log, 25 + extra if extra else 10, (0, 124))
    subprocess.run(copy + [f'{args.host}:practice/{rel}/*', str(folder)], check=True)
    return summarize(folder, mode, repeat)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--host', help='root@IPv4 собственного VPS')
    p.add_argument('--rates', nargs='+', type=int, default=[5, 10, 20, 50, 100])
    p.add_argument('--seconds', type=int, default=60)
    p.add_argument('--repeats', type=int, default=3)
    p.add_argument('--port', type=int, default=5002)
    p.add_argument('--rcvbuf', type=int, default=4096)
    p.add_argument('--sleep-us', type=int, default=1000)
    p.add_argument('--scenarios', nargs='+', choices=MODES, default=MODES)
    p.add_argument('--full-pcap', action='store_true', help='сохранять всю полезную нагрузку')
    p.add_argument('--worker', nargs=6, help=argparse.SUPPRESS)
    p.add_argument('--preflight-rx', choices=['baseline', 'stress'], help=argparse.SUPPRESS)
    args = p.parse_args()
    worker = Path(__file__).resolve()
    use_lab()
    if args.preflight_rx:
        preflight('rx', args.preflight_rx == 'stress', False)
        return
    if args.worker:
        folder, seconds, port, snaplen, mode, rcvbuf = args.worker
        receiver_worker(LAB / folder, int(seconds), int(port), int(snaplen), mode, int(rcvbuf))
        return
    if not args.host or not re.fullmatch(r'root@[0-9.]+', args.host):
        p.error('Укажи --host root@IPv4')
    try:
        ip = str(ipaddress.IPv4Address(args.host.split('@', 1)[1]))
    except ipaddress.AddressValueError:
        p.error('Укажи корректный IPv4 сервера')
    if (not all(1 <= r <= 100 for r in args.rates) or not 1 <= args.seconds <= 120
            or not 1 <= args.repeats <= 3 or not 1024 <= args.port <= 65535 or args.rcvbuf < 0
            or not 1 <= args.sleep_us <= 1000000
            or len(set(args.rates)) != len(args.rates)
            or len(set(args.scenarios)) != len(args.scenarios)
            or len(args.rates) * args.repeats * len(args.scenarios) > 60):
        p.error('Проверь параметры: до 100 Мбит/с, 120 с, 3 повторов и 60 прогонов')
    needs_stress = any(s != 'baseline' for s in args.scenarios)
    preflight('tx', needs_stress, True)
    from plot_udp_results import generate_report
    root = LAB / 'results' / f"vps-full-{datetime.now():%Y%m%d-%H%M%S}-{os.getpid()}"
    root.mkdir(parents=True, exist_ok=False)
    (root / 'settings.json').write_text(json.dumps(
        dict(vars(args), capture_snaplen=0 if args.full_pcap else 96,
             clock_note='RX system samples are aligned to its local start of the UDP run. '
                        'Original wall-clock timestamps are in rx-system.raw.csv.'),
        ensure_ascii=False, indent=2), encoding='utf-8')
    print(f'Результаты: {root}', flush=True)
    total = len(args.rates) * args.repeats * len(args.scenarios)
    summary = root / 'summary.csv'
    done = 0

    with tempfile.TemporaryDirectory(prefix='udp-ssh-') as tmp:
        sock = str(Path(tmp) / 'ssh')
        ssh = ['ssh', '-4', '-S', sock]
        subprocess.run(ssh + ['-M', '-fN', '-o', 'ControlPersist=no', args.host], check=True)
        conn = ssh + ['-o', 'BatchMode=yes', args.host]
        copy = ['scp', '-4', '-o', f'ControlPath={sock}', '-o', 'BatchMode=yes']
        try:
            with worker.open('rb') as code:
                subprocess.run(conn + [shlex.join([
                    'python3', '-u', '-', '--preflight-rx', 'stress' if needs_stress else 'baseline'])],
                    stdin=code, check=True)
            for mode in args.scenarios:
                for rate in args.rates:
                    for repeat in range(1, args.repeats + 1):
                        print(f'[{done + 1}/{total}] {mode}: {rate} Мбит/с, повтор {repeat}', flush=True)
                        item = one_run(args, conn, copy, ip, root / f'{mode}-{rate}-r{repeat}',
                                       mode, rate, repeat, worker)
                        with summary.open('a', encoding='utf-8', newline='') as out:
                            w = csv.DictWriter(out, fieldnames=list(item))
                            if not done:
                                w.writeheader()
                            w.writerow(item)
                        done += 1
        finally:
            subprocess.run(ssh + ['-O', 'exit', args.host],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            if done:
                print(f'Графики ({done}/{total}): {generate_report(root)}', flush=True)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('Остановлено. Записанные результаты сохранены.', file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print(f'Ошибка: {exc}', file=sys.stderr)
        sys.exit(1)
