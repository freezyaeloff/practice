"""Серия на loopback: python3 series.py baseline results/base"""
import argparse
import os
from pathlib import Path
import shutil
import signal
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('mode', choices=['baseline', 'tx-cpu', 'rx-cpu', 'both-cpu'])
p.add_argument('directory', type=Path)
p.add_argument('--rates', nargs='+', type=int, default=[1, 3, 5, 7, 10])
p.add_argument('--seconds', type=int, default=60)
p.add_argument('--repeats', type=int, default=3)
p.add_argument('--sleep-us', type=int, default=1000)
p.add_argument('--rcvbuf', type=int, default=4096)
args = p.parse_args()
cpus = sorted(os.sched_getaffinity(0))
if len(cpus) < 2:
    p.error('Для раздельной нагрузки нужны два доступных логических CPU')
if (not all(1 <= r <= 1000 for r in args.rates) or not 1 <= args.seconds <= 3600
        or not 1 <= args.sleep_us <= 1000000 or args.repeats < 1 or args.rcvbuf < 0):
    p.error('Проверь скорость, длительность, число повторов, паузу и буфер')
for exe in ['taskset'] + ([] if args.mode == 'baseline' else ['stress-ng']):
    if not shutil.which(exe):
        p.error('Не найден ' + exe)
src = Path(__file__).resolve().parent
if not all(os.access(src / exe, os.X_OK) for exe in ('sender', 'receiver')):
    p.error('Сначала собери sender и receiver рядом со скриптом')
args.directory.mkdir(parents=True, exist_ok=False)
txcore, rxcore = map(str, cpus[:2])
loads = {'baseline': [], 'tx-cpu': [txcore], 'rx-cpu': [rxcore], 'both-cpu': [txcore, rxcore]}
stress = []
try:
    for core in loads[args.mode]:
        stress.append(subprocess.Popen(['taskset', '-c', core, 'stress-ng', '--cpu', '4'],
                                       start_new_session=True))
    for rate in args.rates:
        for i in range(args.repeats):
            print(f'{args.mode}: {rate} Мбит/с, повтор {i+1}', flush=True)
            with subprocess.Popen(['taskset', '-c', rxcore, src / 'receiver', '5001',
                                   args.directory / 'rx.csv', str(args.rcvbuf)],
                                  stdout=subprocess.PIPE, text=True) as rx:
                try:
                    if not rx.stdout.readline().startswith('Ожидание'):
                        raise RuntimeError('Приёмник не готов; проверь порт 5001')
                    subprocess.run(['taskset', '-c', txcore, src / 'sender', '127.0.0.1', '5001',
                                    str(rate), str(args.seconds), args.directory / 'tx.csv',
                                    '0', str(args.sleep_us)], check=True)
                    if rx.wait(timeout=15):
                        raise RuntimeError('Ошибка приёмника')
                    if any(proc.poll() is not None for proc in stress):
                        raise RuntimeError('Нагрузка остановилась: не используй этот прогон')
                finally:
                    if rx.poll() is None:
                        rx.terminate()
finally:
    for proc in stress:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
        proc.wait()
