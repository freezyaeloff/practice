"""Короткие проверки на loopback, без stress-ng: python3 test.py"""
import csv
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import tempfile
import time

src = Path(__file__).resolve().parent


def row(path):
    with open(path) as f:
        return list(csv.DictReader(f))[-1]


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for name in ('sender', 'receiver'):
        subprocess.run(['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                        str(src / (name + '.cpp')), '-o', name], check=True)
    for mode in ('complete', 'stop_tx', 'stop_rx', 'invalid'):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        rx = subprocess.Popen(['./receiver', str(port), 'rx.csv', '0', '100'],
                              stdout=subprocess.PIPE, text=True)
        tx = None
        try:
            assert 'Ожидание' in rx.stdout.readline()
            if mode == 'invalid':
                with socket.create_connection(('127.0.0.1', port)) as control:
                    control.sendall(b'7 1 1 10 0 1000\n')
                    assert control.recv(1) == b'R'
                    with socket.socket(type=socket.SOCK_DGRAM) as udp:
                        for data in [b'x', bytes(1316)] + [
                            struct.pack('!III', 0x5041434b, run, seq) + bytes(1304)
                            for run, seq in [(8, 0), (7, 10), (7, 1), (7, 0), (7, 1)]]:
                            udp.sendto(data, ('127.0.0.1', port))
                        control.sendall(b'2 2 0 1 interrupted\n')
                        assert rx.wait(timeout=3) == 0
                r = row('rx.csv')
                for k in ('bad_size', 'bad_magic', 'foreign_run', 'bad_seq', 'duplicates', 'reordered'):
                    assert r[k] == '1', (k, r)
                assert r['lost'] == '0'
            else:
                tx = subprocess.Popen(['./sender', '127.0.0.1', str(port), '2',
                                       '1' if mode == 'complete' else '10', 'tx.csv', '0', '20000'],
                                      stdout=subprocess.PIPE, text=True)
                assert 'Отправка' in tx.stdout.readline()
                if mode != 'complete':
                    time.sleep(.15)
                    if mode == 'stop_rx':
                        rx.send_signal(signal.SIGTERM)
                    else:
                        tx.send_signal(signal.SIGINT)
                assert tx.wait(timeout=5) == rx.wait(timeout=5) == 0
                t, r = row('tx.csv'), row('rx.csv')
                assert int(t['attempts']) == int(t['sent']) + int(t['send_errors'])
                assert int(t['planned']) == int(t['attempts']) + int(t['remaining'])
                if mode == 'stop_rx':
                    assert r['status'] == 'interrupted' and r['lost'] == r['sent'] == ''
                    assert t['status'] == 'peer_closed'
                else:
                    assert t['status'] == r['status'] == ('complete' if mode == 'complete' else 'interrupted')
                    assert r['sent'] == t['sent'] and int(r['lost']) == int(t['sent']) - int(r['received'])
                    assert (int(t['remaining']) == 0) == (mode == 'complete')
                    assert int(t['max_batch']) > 1
            print('OK', mode)
        finally:
            for proc in (tx, rx):
                if proc and proc.poll() is None:
                    proc.kill()
                    proc.wait()
