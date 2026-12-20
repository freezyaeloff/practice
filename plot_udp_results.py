#!/usr/bin/env python3
"""Build graphs from a new per-core UDP test series; never invent missing samples."""
import argparse
from collections import defaultdict
import csv
from pathlib import Path
from statistics import mean

LABELS = {
    'baseline': 'Без дополнительной нагрузки',
    'tx-cpu': 'Нагрузка на ядро отправителя',
    'rx-cpu': 'Нагрузка на ядро приёмника',
    'both-cpu': 'Нагрузка на оба ядра',
}
COLORS = {'baseline': '#2563eb', 'tx-cpu': '#d97706',
          'rx-cpu': '#059669', 'both-cpu': '#9333ea'}


def read_csv(path):
    with Path(path).open(newline='') as source:
        return list(csv.DictReader(source))


def aggregate(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[(row['scenario'], int(row['target_mbps']))].append(row)
    result = []
    for scenario in LABELS:
        for (group_scenario, rate), samples in sorted(groups.items()):
            if group_scenario != scenario:
                continue
            sent = sum(int(row['sent']) for row in samples)
            lost = sum(int(row['lost']) for row in samples)
            losses = [float(row['loss_percent']) for row in samples if row['loss_percent']]
            item = dict(scenario=scenario, target_mbps=rate, repeats=len(samples),
                        sent=sent, received=sum(int(r['received']) for r in samples), lost=lost,
                        loss_percent=100 * lost / sent if sent else '',
                        loss_min_percent=min(losses) if losses else '',
                        loss_max_percent=max(losses) if losses else '',
                        unsent_slots=sum(int(row.get('remaining', row.get('unsent_slots', '0')))
                                         for row in samples),
                        invalid_stress_runs=sum(row['stress_saturation_valid'] != '1' for row in samples))
            for field in ('tx_mbps', 'rx_mbps', 'tx_core_busy_mean_percent', 'rx_core_busy_mean_percent'):
                values = [float(row[field]) for row in samples]
                item[field] = mean(values)
                item[field + '_min'] = min(values)
                item[field + '_max'] = max(values)
            result.append(item)
    return result


def generate_report(root):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    root = Path(root).resolve()
    rows = read_csv(root / 'summary.csv')
    required = {'tx_core_busy_mean_percent', 'rx_core_busy_mean_percent',
                'transfer_start_unix_seconds', 'transfer_end_unix_seconds',
                'sender_cpu', 'receiver_cpu', 'stress_saturation_valid'}
    if not rows or not required <= rows[0].keys():
        raise ValueError('This series has no per-core measurements. Run the updated tests first; '
                         'total CPU cannot be converted to per-core CPU.')
    report = root / 'report'
    report.mkdir(exist_ok=True)
    data = aggregate(rows)
    with (report / 'aggregate.csv').open('w', newline='') as target:
        writer = csv.DictWriter(target, fieldnames=list(data[0]))
        writer.writeheader()
        writer.writerows(data)
    plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 10,
                         'axes.spines.top': False, 'axes.spines.right': False,
                         'figure.dpi': 110, 'savefig.dpi': 170})

    fig, axes = plt.subplots(2, 2, figsize=(12, 8), sharex=True, sharey=True, layout='constrained')
    for ax, scenario in zip(axes.flat, LABELS):
        samples = [item for item in data if item['scenario'] == scenario]
        ax.set_title(LABELS[scenario], fontsize=11)
        ax.set_ylim(0, 103)
        ax.axhline(95, color='#94a3b8', ls=':', lw=1, label='Порог проверки стресса: 95%')
        for role, label, color in (('tx', 'CPU отправителя', '#2563eb'),
                                    ('rx', 'CPU приёмника', '#ea580c')):
            field = role + '_core_busy_mean_percent'
            x = [item['target_mbps'] for item in samples]
            y = [item[field] for item in samples]
            bounds = [[item[field] - item[field + '_min'] for item in samples],
                      [item[field + '_max'] - item[field] for item in samples]]
            if samples:
                ax.errorbar(x, y, yerr=bounds, marker='o' if role == 'tx' else 's',
                            linestyle='-' if role == 'tx' else '--',
                            markerfacecolor=color if role == 'tx' else 'none',
                            color=color, label=label, capsize=3)
        if not samples:
            ax.text(.5, .5, 'Нет измерений', ha='center', transform=ax.transAxes)
        ax.grid(alpha=.2)
        ax.set_xlabel('Заданная скорость, Мбит/с')
        ax.set_ylabel('Загрузка логического CPU, %')
    axes[0, 0].legend(fontsize=8, loc='best')
    invalid = sum(r['stress_saturation_valid'] != '1' for r in rows)
    fig.suptitle('Загрузка ядер во время передачи UDP\nСреднее по повторам; усики — минимум и максимум'
                 + (f' | Не прошли проверку нагрузки: {invalid}' if invalid else ''), fontsize=13)
    fig.savefig(report / 'cpu-vs-rate.png')
    plt.close(fig)

    fig, axes = plt.subplots(1, 2, figsize=(13, 5), layout='constrained')
    for scenario in LABELS:
        samples = [item for item in data if item['scenario'] == scenario]
        if not samples:
            continue
        valid_loss = [item for item in samples if item['loss_percent'] != '']
        axes[0].plot([r['target_mbps'] for r in valid_loss],
                     [r['loss_percent'] for r in valid_loss], marker='o',
                     label=LABELS[scenario], color=COLORS[scenario])
        axes[1].plot([r['target_mbps'] for r in samples], [r['tx_mbps'] for r in samples],
                     marker='o', label=LABELS[scenario], color=COLORS[scenario])
    rates = sorted({int(r['target_mbps']) for r in rows})
    axes[1].plot(rates, rates, ls='--', color='#64748b', label='Заданная скорость')
    axes[0].set_title('Потери среди успешно отправленных пакетов')
    axes[0].set_ylabel('Σ lost / Σ sent, %')
    axes[1].set_title('Фактическая скорость отправителя')
    axes[1].set_ylabel('Средняя TX, Мбит/с')
    for ax in axes:
        ax.set_xlabel('Заданная скорость, Мбит/с')
        ax.set_ylim(bottom=0)
        ax.grid(alpha=.2)
        ax.legend(fontsize=8)
    fig.savefig(report / 'loss-and-throughput.png')
    plt.close(fig)

    for row in rows:
        folder = root / Path(row['folder']).name
        start = float(row['transfer_start_unix_seconds'])
        end = float(row['transfer_end_unix_seconds'])
        fig, ax = plt.subplots(figsize=(11, 4), layout='constrained')
        for role, cpu_field, label, color in (
            ('tx', 'sender_cpu', 'отправителя', '#2563eb'),
            ('rx', 'receiver_cpu', 'приёмника', '#ea580c'),
        ):
            samples = read_csv(folder / f'{role}-system.csv')
            if not samples or 'core_cpu_busy_percent' not in samples[0]:
                raise ValueError(f'No per-core samples: {folder}/{role}-system.csv')
            if any(int(r['cpu_id']) != int(row[cpu_field]) for r in samples):
                raise ValueError(f'CPU ID mismatch: {folder}/{role}-system.csv')
            edges = [float(samples[0]['unix_seconds']) - float(samples[0]['interval_seconds']) - start]
            edges.extend(float(r['unix_seconds']) - start for r in samples)
            ax.stairs([float(r['core_cpu_busy_percent']) for r in samples], edges,
                      label=f"Ядро {label} (CPU {row[cpu_field]})", color=color, linewidth=1.6,
                      linestyle='-' if role == 'tx' else '--', baseline=None)
        ax.axvspan(0, end - start, color='#94a3b8', alpha=.1, label='Окно передачи')
        ax.axhline(95, color='#64748b', ls=':', lw=1)
        ax.set(xlabel='Время от начала передачи, с', ylabel='Загрузка логического CPU, %',
               ylim=(0, 103), title=f"{LABELS[row['scenario']]} · {row['target_mbps']} Мбит/с · повтор {row['repeat']}")
        ax.grid(alpha=.2)
        ax.legend(fontsize=9, loc='best')
        fig.savefig(folder / 'cpu-load.png')
        plt.close(fig)
    (report / 'README.md').write_text(
        '# Графики новой серии\n\n'
        '- `cpu-vs-rate.png` — загрузка логических CPU отправителя и приёмника, 0–100%. '
        'В каждом опыте учитывается только окно фактической передачи; затем берётся среднее по повторам. '
        'Усики показывают минимум и максимум средних отдельных опытов.\n'
        '- `loss-and-throughput.png` — доля потерь по объединённым пакетам и фактическая скорость TX. '
        'Неотправленные слоты не включаются в потери доставки.\n'
        '- `aggregate.csv` — агрегированные измерения.\n'
        '- `../<сценарий>-<скорость>-r<повтор>/cpu-load.png` — загрузка обоих CPU во времени.\n\n'
        f'Опытов: {len(rows)}. Не прошли проверку насыщения стрессом: {invalid}. '
        'Такие опыты сохранены для диагностики и включены в графики; '
        'в summary.csv они отмечены stress_saturation_valid=0.\n\n'
        '100% — занятость одного логического CPU всеми задачами на нём, включая stress-ng и ядро ОС. '
        'Это не доля CPU одного процесса. Idle, iowait и steal исключены из busy. '
        'Baseline означает отсутствие добавленного stress-ng; сама передача и фоновые задачи создают нагрузку.\n',
        encoding='utf-8')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path, help='New autotest-* directory containing summary.csv')
    args = parser.parse_args()
    print(generate_report(args.results))


if __name__ == '__main__':
    main()
