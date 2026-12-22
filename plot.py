"""python3 plot.py results/baseline/rx.csv results/rx-cpu/rx.csv --out losses.png"""
import argparse
import csv
from pathlib import Path
import matplotlib.pyplot as plt

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('files', type=Path, nargs='+')
p.add_argument('--out', default='losses.png')
args = p.parse_args()
fig, axes = plt.subplots(3, 1, sharex=True, figsize=(8, 9))
for path in args.files:
    totals = {}
    with path.open() as f:
        for row in csv.DictReader(f):
            if row['status'] != 'complete' or row['lost'] == '':
                continue
            rate = int(row['target_mbps'])
            counts = totals.setdefault(rate, [0, 0, 0, 0, 0., 0.])
            for i, field in enumerate(('planned', 'remaining', 'sent', 'lost')):
                counts[i] += int(row[field])
            counts[4] += int(row['sent']) * int(row['packet_bytes']) * 8 / 1e6
            counts[5] += float(row['actual_seconds'])
    rates = sorted(totals)
    if not rates:
        p.error(f'Нет завершённых опытов: {path}')
    for ax, (n, d) in zip(axes, [(1, 0), (3, 2)]):
        ax.plot(rates, [100 * totals[r][n] / totals[r][d] if totals[r][d] else float('nan')
                        for r in rates], 'o-', label=str(path))
    axes[2].plot(rates, [totals[r][4] / totals[r][5] for r in rates], 'o-', label=str(path))
axes[0].set_ylabel('Без попытки отправки, % плана')
axes[1].set_ylabel('Не получено, % отправленных')
axes[2].set_ylabel('Фактическая отправка, Мбит/с')
axes[2].set_xlabel('Заданная скорость UDP, Мбит/с')
for ax in axes:
    ax.grid(alpha=.3)
    ax.legend()
fig.tight_layout()
fig.savefig(args.out, dpi=150)
