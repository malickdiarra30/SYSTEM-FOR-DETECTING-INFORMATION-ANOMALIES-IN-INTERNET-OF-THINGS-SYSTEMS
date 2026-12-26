# detection_app/fusion_engine.py
# -*- coding: utf-8 -*-
"""
Moteur de fusion — implémente les formules exactes de la thèse.
Gère Edge-IIoTset (15 classes) et UNSW-NB15 (10 classes).
"""
import os
import json
import numpy as np
import pandas as pd

# ============================================================================
# CLASSES DES DEUX DATASETS
# ============================================================================
EDGEIOT_CLASSES = [
    'Normal', 'Backdoor', 'DDoS_HTTP', 'DDoS_ICMP', 'DDoS_TCP', 'DDoS_UDP',
    'Fingerprinting', 'MITM', 'Password', 'Port_Scanning', 'Ransomware',
    'SQL_injection', 'Uploading', 'Vulnerability_scanner', 'XSS'
]
UNSWNB_CLASSES = [
    'Normal', 'Generic', 'Exploits', 'Fuzzers', 'DoS',
    'Reconnaissance', 'Analysis', 'Backdoor', 'Shellcode', 'Worms'
]

def get_classes(dataset_type):
    if 'unswnb' in dataset_type.lower():
        return UNSWNB_CLASSES
    return EDGEIOT_CLASSES


# ============================================================================
# NETTOYAGE JSON (NaN / Inf → None)
# ============================================================================
def _clean_json(obj):
    """
    Nettoie récursivement un objet pour le rendre sérialisable en JSON
    (remplace NaN / Inf par None).
    """
    if isinstance(obj, dict):
        return {k: _clean_json(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [_clean_json(v) for v in obj]
    elif isinstance(obj, float):
        if np.isnan(obj) or np.isinf(obj):
            return None
        return obj
    elif isinstance(obj, np.floating):
        v = float(obj)
        if np.isnan(v) or np.isinf(v):
            return None
        return v
    elif isinstance(obj, np.integer):
        return int(obj)
    elif isinstance(obj, np.ndarray):
        return [_clean_json(x) for x in obj.tolist()]
    else:
        return obj


# ============================================================================
# FONCTIONS DE BASE
# ============================================================================
def _iter_classes(classes):
    for i, c in enumerate(classes):
        yield i, c

def _iter_matrix(n):
    for i in range(n):
        for j in range(n):
            yield i, j

def compute_tp_fp(y_pred, y_true, classes):
    tp, fp, total = [], [], []
    for i, c in _iter_classes(classes):
        mp = (y_pred == c); mt = (y_true == c)
        tp.append(int((mp & mt).sum()))
        fp.append(int((mp & ~mt).sum()))
        total.append(tp[-1] + fp[-1])
    return tp, fp, total

def compute_metrics(y_pred, y_true, classes):
    tp, fp, total = compute_tp_fp(y_pred, y_true, classes)
    recall, precision, f1 = [], [], []
    for i, c in _iter_classes(classes):
        n_true = int((y_true == c).sum())
        rec = tp[i] / n_true if n_true > 0 else 0
        prec = tp[i] / total[i] if total[i] > 0 else 0
        f1_val = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0
        recall.append(rec); precision.append(prec); f1.append(f1_val)
    return recall, precision, f1

def error_matrix(y_true, y_pred, classes):
    n = len(classes)
    mat = np.zeros((n, n), dtype=int)
    for i, ct in _iter_classes(classes):
        for j, cp in _iter_classes(classes):
            mat[i, j] = int(((y_true == ct) & (y_pred == cp)).sum())
    return mat

def comparison_matrix(y_a, y_b, y_true, classes):
    n = len(classes)
    mat = np.zeros((n, n), dtype=int)
    for i, c in _iter_classes(classes):
        mask = (y_true == c) & ((y_a == c) | (y_b == c))
        mat[i, i] = int(mask.sum())
    return mat

def coherence_matrix(y_a, y_b, y_true, classes):
    n = len(classes)
    mat = np.zeros((n, n), dtype=int)
    both_correct = (y_a == y_b) & (y_a == y_true)
    for i, c in _iter_classes(classes):
        mat[i, i] = int(np.sum(both_correct & (y_a == c)))
    return mat

def relation_matrix(coh, comp):
    n = coh.shape[0]
    rel = np.full((n, n), np.nan)
    for i, j in _iter_matrix(n):
        if comp[i, j] > 0:
            rel[i, j] = coh[i, j] / comp[i, j]
    return rel

def decision_vote_pondere(y_ml, y_zeek, y_expert, M, classes, seuil, conf_ml):
    y_pred = []
    for k in range(len(y_ml)):
        scores = {c: 0.0 for c in classes}
        w_ml = conf_ml[k] * M['ML'][classes.index(y_ml[k])]
        scores[y_ml[k]]     += w_ml
        scores[y_zeek[k]]   += M['Zeek'][classes.index(y_zeek[k])]
        scores[y_expert[k]] += M['Expert'][classes.index(y_expert[k])]
        best_class = max(scores, key=scores.get)
        y_pred.append(best_class if scores[best_class] >= seuil else 'uncertain')
    return np.array(y_pred)

def compute_union_metrics(y_ml, y_zeek, y_expert, y_true, classes):
    correct_ml   = (y_ml == y_true)
    correct_zeek = (y_zeek == y_true)
    correct_exp  = (y_expert == y_true)
    n_correct = correct_ml.astype(int) + correct_zeek.astype(int) + correct_exp.astype(int)
    C3, C1, C_MZ, C_ME, C_ZE = [], [], [], [], []
    for i, c in _iter_classes(classes):
        mt = (y_true == c)
        C3.append(int((mt & (n_correct == 3)).sum()))
        C1.append(int((mt & (n_correct == 1)).sum()))
        C_MZ.append(int((mt & correct_ml & correct_zeek).sum()))
        C_ME.append(int((mt & correct_ml & correct_exp).sum()))
        C_ZE.append(int((mt & correct_zeek & correct_exp).sum()))
    C2 = [C_MZ[i] + C_ME[i] + C_ZE[i] - 3 * C3[i] for i in range(len(classes))]
    TP_union = [int(((n_correct >= 1) & (y_true == c)).sum()) for c in classes]
    for i, c in _iter_classes(classes):
        assert TP_union[i] == C1[i] + C2[i] + C3[i]
        assert C3[i] <= min(C_MZ[i], C_ME[i], C_ZE[i])
        assert C2[i] >= 0
    return {'C1': C1, 'C2': C2, 'C3': C3, 'TP_union': TP_union,
            'C_MZ': C_MZ, 'C_ME': C_ME, 'C_ZE': C_ZE}

def verify_matrices(name, err, y_true, y_pred, classes):
    N = len(y_true)
    assert int(err.sum()) == N, f"{name} : sum(err) != N"
    for i, c in _iter_classes(classes):
        assert int(err[i, :].sum()) == int((y_true == c).sum()), f"{name} : строка {c}"
        assert int(err[:, i].sum()) == int((y_pred == c).sum()), f"{name} : столбец {c}"
        tp = int(((y_true == c) & (y_pred == c)).sum())
        assert int(err[i, i]) == tp, f"{name} : диагональ {c}"
    assert np.all(err >= 0), f"{name} : отрицательные ячейки"

def verify_comparison_coherence(name, coh, comp, rel, classes):
    n = len(classes)
    for i, j in _iter_matrix(n):
        assert int(coh[i, j]) <= int(comp[i, j]), f"{name} : coh > comp ({i},{j})"
        if i != j:
            assert int(coh[i, j]) == 0, f"{name} : coh != 0 ({i},{j})"
        v = rel[i, j]
        if not (np.isnan(v) or np.isinf(v)):
            assert 0 <= v <= 1 + 1e-9, f"{name} : rel hors [0,1] ({i},{j})"

def threshold_curve(y_ml, y_true, conf_ml, seuils=None):
    if seuils is None:
        seuils = np.arange(0.1, 1.05, 0.1)
    out = []
    correct_ml = (y_ml == y_true)
    n = len(y_true)
    for T in seuils:
        auto = conf_ml >= T
        TP = int(np.sum(auto & correct_ml))
        FP = int(np.sum(auto & ~correct_ml))
        FN = int(np.sum(~auto & ~correct_ml))
        TN = int(np.sum(~auto & correct_ml))
        prec = TP / (TP + FP) if (TP + FP) > 0 else 0
        rec  = TP / (TP + FN) if (TP + FN) > 0 else 0
        f1   = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0
        out.append({
            'T': float(T), 'TP': TP, 'FP': FP, 'FN': FN, 'TN': TN,
            'TP_pct': round(100.0 * TP / n, 4),
            'FP_pct': round(100.0 * FP / n, 4),
            'FN_pct': round(100.0 * FN / n, 4),
            'TN_pct': round(100.0 * TN / n, 4),
            'f1': round(f1, 6), 'f1_pct': round(100.0 * f1, 4),
            'accuracy': round((TP + TN) / n, 6),
        })
    return out

def find_optimal_T(y_ml, y_true, conf_ml, seuils=np.arange(0.1, 1.01, 0.01), alpha=0.05):
    best_T = 0.3
    best_FN = float('inf')
    correct_ml = (y_ml == y_true)
    n = len(y_true)
    for T in seuils:
        auto = conf_ml >= T
        FP = int(np.sum(auto & ~correct_ml))
        FN = int(np.sum(~auto & ~correct_ml))
        if FP / n <= alpha and FN < best_FN:
            best_FN = FN
            best_T = T
    return best_T, best_FN


# ============================================================================
# MOTEUR DE FUSION
# ============================================================================
class FusionEngine:
    """
    Applique les formules de la thèse sur les prédictions réelles.
    """

    def __init__(self, predictions_dir, split='Test', classes=None,
                 threshold=None, metric='f1_score'):
        self.predictions_dir = predictions_dir
        self.split = split
        self.classes = classes or EDGEIOT_CLASSES
        self.threshold = threshold
        self.metric = metric

    def load_predictions(self):
        df_ml     = pd.read_csv(os.path.join(self.predictions_dir, 'predictions_ML.csv'))
        df_zeek   = pd.read_csv(os.path.join(self.predictions_dir, 'predictions_Zeek.csv'))
        df_expert = pd.read_csv(os.path.join(self.predictions_dir, 'predictions_Expert.csv'))
        return df_ml, df_zeek, df_expert

    def run(self, threshold=None):
        df_ml, df_zeek, df_expert = self.load_predictions()

        y_true = df_ml['y_true'].astype(str).values
        y_ml   = df_ml['y_pred'].astype(str).values
        y_zeek = df_zeek['y_pred'].astype(str).values
        y_exp  = df_expert['y_pred'].astype(str).values
        conf_ml = (df_ml['confidence_ml'].values
                   if 'confidence_ml' in df_ml.columns
                   else np.ones(len(y_ml)))

        if threshold is None:
            if self.threshold is not None:
                T_SEUIL = self.threshold
            else:
                T_SEUIL, _ = find_optimal_T(y_ml, y_true, conf_ml)
        else:
            T_SEUIL = threshold

        M_recall    = {'ML': compute_metrics(y_ml,   y_true, self.classes)[0],
                       'Zeek': compute_metrics(y_zeek, y_true, self.classes)[0],
                       'Expert': compute_metrics(y_exp,  y_true, self.classes)[0]}
        M_precision = {'ML': compute_metrics(y_ml,   y_true, self.classes)[1],
                       'Zeek': compute_metrics(y_zeek, y_true, self.classes)[1],
                       'Expert': compute_metrics(y_exp,  y_true, self.classes)[1]}
        M_f1        = {'ML': compute_metrics(y_ml,   y_true, self.classes)[2],
                       'Zeek': compute_metrics(y_zeek, y_true, self.classes)[2],
                       'Expert': compute_metrics(y_exp,  y_true, self.classes)[2]}

        TRUE_VALUES = [int((y_true == c).sum()) for c in self.classes]
        TP_ML, _, TOT_ML = compute_tp_fp(y_ml,   y_true, self.classes)
        TP_ZK, _, TOT_ZK = compute_tp_fp(y_zeek, y_true, self.classes)
        TP_EX, _, TOT_EX = compute_tp_fp(y_exp,  y_true, self.classes)

        um = compute_union_metrics(y_ml, y_zeek, y_exp, y_true, self.classes)
        C1, C2, C3 = um['C1'], um['C2'], um['C3']
        C_MZ, C_ME, C_ZE = um['C_MZ'], um['C_ME'], um['C_ZE']
        TP_union = um['TP_union']

        TP_R_recall = TP_union[:]
        TOT_R_recall = TRUE_VALUES[:]

        # --- Choix de la métrique pour le vote pondéré ---
        if self.metric == 'precision':
            M = M_precision
        elif self.metric == 'recall':
            M = M_recall
        else:
            M = M_f1

        y_R = decision_vote_pondere(y_ml, y_zeek, y_exp, M, self.classes, T_SEUIL, conf_ml)
        TP_R, _, _ = compute_tp_fp(y_R, y_true, self.classes)
        TOT_R = TRUE_VALUES[:]

        TP_2sur3 = [C_MZ[i] + C_ME[i] + C_ZE[i] - 2 * C3[i] for i in range(len(self.classes))]
        TOT_2sur3 = TRUE_VALUES[:]

        union_correct = ((y_ml == y_true) | (y_zeek == y_true) | (y_exp == y_true))
        NOT_DETECTED = [int(((~union_correct) & (y_true == c)).sum()) for c in self.classes]
        bornes_sup = [
            min(TP_ML[i] + TP_ZK[i], TP_ML[i] + TP_EX[i], TP_ZK[i] + TP_EX[i], TRUE_VALUES[i])
            for i in range(len(self.classes))
        ]
        verification = ['верно' if TP_2sur3[i] <= bornes_sup[i] else 'неверно'
                        for i in range(len(self.classes))]

        err_ml     = error_matrix(y_true, y_ml,   self.classes)
        err_zeek   = error_matrix(y_true, y_zeek, self.classes)
        err_expert = error_matrix(y_true, y_exp,  self.classes)
        comp_mz = comparison_matrix(y_ml,   y_zeek, y_true, self.classes)
        comp_me = comparison_matrix(y_ml,   y_exp,  y_true, self.classes)
        comp_ze = comparison_matrix(y_zeek, y_exp,  y_true, self.classes)
        coh_mz = coherence_matrix(y_ml,   y_zeek, y_true, self.classes)
        coh_me = coherence_matrix(y_ml,   y_exp,  y_true, self.classes)
        coh_ze = coherence_matrix(y_zeek, y_exp,  y_true, self.classes)
        rel_mz = relation_matrix(coh_mz, comp_mz)
        rel_me = relation_matrix(coh_me, comp_me)
        rel_ze = relation_matrix(coh_ze, comp_ze)

        verify_matrices('ML',     err_ml,     y_true, y_ml,   self.classes)
        verify_matrices('Zeek',   err_zeek,   y_true, y_zeek, self.classes)
        verify_matrices('Expert', err_expert, y_true, y_exp,  self.classes)
        verify_comparison_coherence('MZ', coh_mz, comp_mz, rel_mz, self.classes)
        verify_comparison_coherence('ME', coh_me, comp_me, rel_me, self.classes)
        verify_comparison_coherence('ZE', coh_ze, comp_ze, rel_ze, self.classes)

        tc = threshold_curve(y_ml, y_true, conf_ml)

        results = {
            'TRUE_VAL': TRUE_VALUES,
            'TP_ML': TP_ML, 'TP_Zeek': TP_ZK, 'TP_Expert': TP_EX,
            'C1': C1, 'C2': C2, 'C3': C3,
            'C_MZ': C_MZ, 'C_ME': C_ME, 'C_ZE': C_ZE,
            'TP_2sur3': TP_2sur3, 'TOT_2sur3': TOT_2sur3,
            'TP_union': TP_union,
            'TP_R_recall': TP_union, 'TP_R_precision': TP_R, 'TP_R_f1': TP_R,
            'TOT_R_recall': TOT_R_recall, 'TOT_R_precision': TOT_R, 'TOT_R_f1': TOT_R,
            'NOT_DETECTED': NOT_DETECTED,
            'bornes_sup': bornes_sup,
            'verification': verification,
            'err_ml': err_ml.tolist(), 'err_zeek': err_zeek.tolist(), 'err_expert': err_expert.tolist(),
            'comp_mz': comp_mz.tolist(), 'comp_me': comp_me.tolist(), 'comp_ze': comp_ze.tolist(),
            'coh_mz': coh_mz.tolist(), 'coh_me': coh_me.tolist(), 'coh_ze': coh_ze.tolist(),
            'rel_mz': rel_mz.tolist(), 'rel_me': rel_me.tolist(), 'rel_ze': rel_ze.tolist(),
            'M_recall': M_recall, 'M_precision': M_precision, 'M_f1': M_f1,
            'T_SEUIL': T_SEUIL,
            'threshold_curves': {'recall': tc},
            'classes': self.classes,
            'split': self.split,
            'metric': self.metric,
        }
        return _clean_json(results)