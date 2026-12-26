# detection_app/fusion_plots.py
# -*- coding: utf-8 -*-
"""
Génération des figures pour la page fusion_results.html
(reprend les figures de 04_generate_all.py : 4.9 → 4.16)
"""
import io
import base64
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.colors as mcolors
from matplotlib.ticker import PercentFormatter

# Style (identique à 04_generate_all.py)
DPI = 150
plt.rcParams['font.family'] = 'sans-serif'
plt.rcParams['font.sans-serif'] = ['DejaVu Sans', 'Arial']
plt.rcParams['font.size'] = 10
plt.rcParams['axes.labelsize'] = 12
plt.rcParams['axes.titlesize'] = 13
plt.rcParams['font.weight'] = 'bold'
plt.rcParams['axes.labelweight'] = 'bold'
plt.rcParams['axes.titleweight'] = 'bold'
plt.rcParams['text.color'] = 'black'
plt.rcParams['axes.labelcolor'] = 'black'
plt.rcParams['xtick.color'] = 'black'
plt.rcParams['ytick.color'] = 'black'
plt.rcParams['axes.edgecolor'] = 'black'
plt.rcParams['axes.linewidth'] = 1.2

SPLIT_TITLES = {'Train': 'Обучающая', 'Test': 'Тестовая', 'Validation': 'Валидационная'}
COLORS = {'TP': '#1f77b4', 'FP': '#d62728', 'FN': '#ff7f0e', 'TN': '#2ca02c', 'FPFN': '#8e44ad'}


def _fig_to_base64(fig):
    buf = io.BytesIO()
    fig.savefig(buf, format='png', dpi=DPI, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')


def plot_matrix(matrix, title, classes, cmap='Reds',
                xlabel='Предсказанные значения', ylabel='Фактические значения'):
    """Матрица (erreur / comparaison / cohérence) — ordre des classes = `classes`."""
    fig, ax = plt.subplots(figsize=(10, 8), constrained_layout=True)
    mat = np.array(matrix, dtype=float)
    im = ax.imshow(mat, cmap=cmap, aspect='auto')
    vmax = mat.max() if mat.size else 1
    for i in range(len(classes)):
        for j in range(len(classes)):
            val = mat[i, j]
            color = 'white' if val > vmax * 0.5 else 'black'
            ax.text(j, i, str(int(val)), ha='center', va='center',
                    fontsize=8, color=color, fontweight='bold')
    ax.set_xticks(range(len(classes)))
    ax.set_yticks(range(len(classes)))
    ax.set_xticklabels(classes, rotation=90, fontsize=8, fontweight='bold')
    ax.set_yticklabels(classes, fontsize=8, fontweight='bold')
    ax.set_xlabel(xlabel, fontsize=11, fontweight='bold')
    ax.set_ylabel(ylabel, fontsize=11, fontweight='bold')
    ax.set_title(title, fontsize=12, fontweight='bold')
    plt.colorbar(im, ax=ax)
    return _fig_to_base64(fig)


def plot_relation_matrix(matrix, title, classes, ylabel, xlabel):
    """Матрица отношений (значения ∈ [0,1])."""
    fig, ax = plt.subplots(figsize=(11, 9), constrained_layout=True)
    cmap = mcolors.LinearSegmentedColormap.from_list('custom', ['#ffff99', '#2ecc71'], N=256)
    dm = np.zeros((len(classes), len(classes)))
    for i in range(len(classes)):
        for j in range(len(classes)):
            v = matrix[i][j]
            dm[i, j] = 0 if (v is None or (isinstance(v, float) and (np.isnan(v) or np.isinf(v)))) else float(v)
    im = ax.imshow(dm, cmap=cmap, vmin=0, vmax=1, aspect='auto')
    for i in range(len(classes)):
        for j in range(len(classes)):
            v = matrix[i][j]
            if v is None or (isinstance(v, float) and np.isnan(v)):
                text, tc = 'NaN', 'black'
            elif isinstance(v, float) and np.isinf(v):
                text, tc = '∞', 'black'
            else:
                text = '1.000' if v == 1.0 else ('0.000' if v == 0.0 else f'{v:.3f}')
                tc = 'white' if v > 0.5 else 'black'
            ax.text(j, i, text, ha='center', va='center',
                    fontsize=8, fontweight='bold', color=tc)
    ax.set_xticks(range(len(classes)))
    ax.set_yticks(range(len(classes)))
    ax.set_xticklabels(classes, rotation=45, ha='right', fontsize=8, fontweight='bold')
    ax.set_yticklabels(classes, fontsize=8, fontweight='bold')
    ax.set_xlabel(xlabel, fontsize=11, fontweight='bold')
    ax.set_ylabel(ylabel, fontsize=11, fontweight='bold')
    ax.set_title(title, fontsize=12, fontweight='bold', pad=10)
    plt.colorbar(im, ax=ax)
    return _fig_to_base64(fig)


def plot_bar_chart(data_ml, data_zeek, data_expert, title, ylabel, classes, ylim=1.15):
    """Весовые коэффициенты m_nj (3 метода × classes)."""
    fig, ax = plt.subplots(figsize=(14, 7), constrained_layout=True)
    x = np.arange(len(classes))
    w = 0.28
    ax.bar(x - w, data_ml, w, label='ML (Stacking)', color='#2ecc71', edgecolor='black', linewidth=1.5)
    ax.bar(x, data_zeek, w, label='Zeek IDS', color='#ff7f0e', edgecolor='black', linewidth=1.5)
    ax.bar(x + w, data_expert, w, label='Expert Detection', color='#e74c3c', edgecolor='black', linewidth=1.5)
    ax.set_title(title, fontsize=13, fontweight='bold', pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels(classes, rotation=45, ha='right', fontsize=8, fontweight='bold')
    ax.set_xlabel('Тип атаки', fontsize=11, fontweight='bold')
    ax.set_ylabel(ylabel, fontsize=11, fontweight='bold')
    ax.set_ylim(0, ylim)
    ax.legend(loc='lower right', fontsize=9, frameon=True, edgecolor='black', prop={'weight': 'bold'})
    ax.grid(True, alpha=0.5, axis='y', linewidth=1.0)
    return _fig_to_base64(fig)


def plot_curves_T(results, split, classes, T_SEUIL):
    """Кривые порога T."""
    rows = results.get('threshold_curves', {}).get('recall', [])
    if not rows:
        return None
    import pandas as pd
    df_curves = pd.DataFrame(rows)
    SEUILS = df_curves['T'].values
    TP_c = df_curves['TP_pct'].values
    FP_c = df_curves['FP_pct'].values
    FN_c = df_curves['FN_pct'].values
    TN_c = df_curves['TN_pct'].values
    FP_FN = FP_c + FN_c

    fig, ax = plt.subplots(figsize=(11, 6), constrained_layout=True)
    ax.plot(SEUILS, TP_c, 'o-', linewidth=3, markersize=7, color=COLORS['TP'], label='TP', zorder=4)
    ax.plot(SEUILS, FP_c, 's-', linewidth=3, markersize=7, color=COLORS['FP'], label='FP', zorder=3)
    ax.plot(SEUILS, FN_c, '^-', linewidth=3, markersize=7, color=COLORS['FN'], label='FN', zorder=2)
    ax.plot(SEUILS, TN_c, 'D-', linewidth=3, markersize=7, color=COLORS['TN'], label='TN', zorder=1)
    ax.plot(SEUILS, FP_FN, '*-', linewidth=3.5, markersize=12, color=COLORS['FPFN'],
            label='FP + FN', zorder=5)
    SEUIL = T_SEUIL if 0.1 <= T_SEUIL <= 1.0 else 0.3
    ax.axvline(x=SEUIL, color='red', linestyle='--', linewidth=2.5, alpha=0.8)
    ax.annotate(f'T={SEUIL:.2f}', xy=(SEUIL, 95), xytext=(SEUIL + 0.06, 95),
                fontsize=11, color='red', fontweight='bold')
    ax.set_xlabel('Пороговое значение', fontsize=12, fontweight='bold')
    ax.set_ylabel('Доля записей (%)', fontsize=12, fontweight='bold')
    ax.set_title(f'Влияние порога T — {SPLIT_TITLES.get(split, split)} выборка',
                 fontsize=13, fontweight='bold')
    ax.set_xlim(0.05, 1.1)
    ax.set_ylim(-2, 102)
    ax.grid(True, alpha=0.3, linestyle='--')
    ax.legend(loc='upper right', ncol=2, fontsize=10, frameon=True, edgecolor='black', shadow=True)
    ax.yaxis.set_major_formatter(PercentFormatter())
    return _fig_to_base64(fig)


def plot_generalisation(results, split, classes):
    """Обобщение результатов (4.16)."""
    TRUE = results.get('TRUE_VAL', [])
    TP_ML = results.get('TP_ML', [])
    TP_R_recall = results.get('TP_R_recall', [])
    TP_R_precision = results.get('TP_R_precision', [])
    TP_R_f1 = results.get('TP_R_f1', [])
    TP_union = results.get('TP_union', [])
    C3 = results.get('C3', [])
    C2 = results.get('C2', [])
    TP_2sur3 = results.get('TP_2sur3', [])

    fig, ax = plt.subplots(figsize=(14, 7), constrained_layout=True)
    x = np.arange(len(classes))
    w = 0.08
    ax.bar(x - 4.5*w, TRUE, w, label='Истинные', color='#1f77b4', edgecolor='black', linewidth=1.2)
    ax.bar(x - 3.5*w, TP_ML, w, label='ML (Stacking)', color='#2ecc71', edgecolor='black', linewidth=1.2)
    ax.bar(x - 2.5*w, C3, w, label='3 методами', color='#2ecc71', edgecolor='black', linewidth=1.2)
    ax.bar(x - 1.5*w, C2, w, label='2 методами', color='#f39c12', edgecolor='black', linewidth=1.2)
    ax.bar(x - 0.5*w, [TRUE[i] - TP_union[i] for i in range(len(classes))], w,
           label='Не обнаружено', color='#e74c3c', edgecolor='black', linewidth=1.2)
    ax.bar(x + 0.5*w, TP_2sur3, w, label='2 из 3', color='#FFD700', edgecolor='black', linewidth=1.2)
    ax.bar(x + 1.5*w, TP_R_recall, w, label='R (Recall)', color='#8B4513', edgecolor='black', linewidth=1.2)
    ax.bar(x + 2.5*w, TP_R_precision, w, label='R (Precision)', color='#3498db', edgecolor='black', linewidth=1.2)
    ax.bar(x + 3.5*w, TP_R_f1, w, label='R (F1-score)', color='#9b59b6', edgecolor='black', linewidth=1.2)
    ax.set_title(f'Обобщение результатов — {SPLIT_TITLES.get(split, split)} выборка',
                 fontsize=13, fontweight='bold', pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels(classes, rotation=45, ha='right', fontsize=8, fontweight='bold')
    ax.set_xlabel('Тип атаки', fontsize=11, fontweight='bold')
    ax.set_ylabel('Количество записей', fontsize=11, fontweight='bold')
    ax.legend(loc='upper left', fontsize=7, ncol=5, frameon=True, edgecolor='black')
    ax.grid(True, alpha=0.5, axis='y')
    ax.set_yscale('log')
    if TRUE:
        ax.set_ylim(1, max(TRUE) * 2)
    return _fig_to_base64(fig)