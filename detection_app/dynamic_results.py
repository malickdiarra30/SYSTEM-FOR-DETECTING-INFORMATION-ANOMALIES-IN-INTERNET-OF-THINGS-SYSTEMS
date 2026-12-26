# detection_app/dynamic_results.py
# -*- coding: utf-8 -*-
"""
Генератор результатов на основе FusionEngine (реальные прогнозы).
"""
import os
import numpy as np
import pandas as pd
from django.conf import settings

from .fusion_engine import (
    FusionEngine, EDGEIOT_CLASSES, UNSWNB_CLASSES, get_classes,
)


class DynamicResultsGenerator:
    """Генерирует результаты из реальных прогнозов (ML, Zeek, Expert)."""

    def __init__(self, session_id, data_type, method):
        self.session_id = session_id
        self.data_type = data_type
        self.method = method
        self.classes = get_classes(data_type)
        self.predictions_dir = getattr(settings, 'PREDICTIONS_DIR', None)

    def _get_predictions_dir(self, split='Test'):
        if self.predictions_dir:
            return os.path.join(self.predictions_dir, split)
        return os.path.join(settings.MEDIA_ROOT, 'predictions', split)

    def _run_fusion(self, split='Test', threshold=None, metric='f1_score'):
        pred_dir = self._get_predictions_dir(split)
        engine = FusionEngine(
            predictions_dir=pred_dir,
            split=split,
            classes=self.classes,
            threshold=threshold,
            metric=metric,
        )
        return engine.run()

    def _build_attack_stats(self, fusion):
        stats = []
        true_val = fusion.get('TRUE_VAL', [])
        tp_ml = fusion.get('TP_ML', [])
        tp_zeek = fusion.get('TP_Zeek', [])
        tp_expert = fusion.get('TP_Expert', [])
        tp_2sur3 = fusion.get('TP_2sur3', [])
        tp_union = fusion.get('TP_union', [])
        tp_r_precision = fusion.get('TP_R_precision', [])
        tp_r_f1 = fusion.get('TP_R_f1', [])
        not_detected = fusion.get('NOT_DETECTED', [])
        bornes_sup = fusion.get('bornes_sup', [])
        verification = fusion.get('verification', [])

        for i, cls in enumerate(self.classes):
            stats.append({
                'attack_type': cls,
                'true_count': true_val[i] if i < len(true_val) else 0,
                'ml_count': tp_ml[i] if i < len(tp_ml) else 0,
                'zeek_count': tp_zeek[i] if i < len(tp_zeek) else 0,
                'expert_count': tp_expert[i] if i < len(tp_expert) else 0,
                'tp_2sur3': tp_2sur3[i] if i < len(tp_2sur3) else 0,
                'tp_union': tp_union[i] if i < len(tp_union) else 0,
                'tp_r_precision': tp_r_precision[i] if i < len(tp_r_precision) else 0,
                'tp_r_f1': tp_r_f1[i] if i < len(tp_r_f1) else 0,
                'not_detected': not_detected[i] if i < len(not_detected) else 0,
                'borne_sup': bornes_sup[i] if i < len(bornes_sup) else 0,
                'verification': verification[i] if i < len(verification) else 'верно',
            })
        return stats

    def _build_detailed_metrics(self, fusion):
        metrics = []
        for method_name, key in [('ML (Stacking)', 'ML'), ('Zeek IDS', 'Zeek'), ('Expert Detection', 'Expert')]:
            metrics.append({
                'model_name': method_name,
                'accuracy': round(np.mean(fusion['M_recall'][key]) * 100, 2),
                'precision': round(np.mean(fusion['M_precision'][key]) * 100, 2),
                'recall': round(np.mean(fusion['M_recall'][key]) * 100, 2),
                'f1_score': round(np.mean(fusion['M_f1'][key]) * 100, 2),
                'training_time': None,
                'prediction_time': None,
            })
        # R (Recall)
        metrics.append({
            'model_name': 'R (Recall)',
            'accuracy': round(np.mean([tp / max(t, 1) for tp, t in zip(fusion['TP_union'], fusion['TRUE_VAL'])]) * 100, 2),
            'precision': round(np.mean([tp / max(t, 1) for tp, t in zip(fusion['TP_R_precision'], fusion['TRUE_VAL'])]) * 100, 2),
            'recall': round(np.mean([tp / max(t, 1) for tp, t in zip(fusion['TP_R_recall'], fusion['TRUE_VAL'])]) * 100, 2),
            'f1_score': round(np.mean([tp / max(t, 1) for tp, t in zip(fusion['TP_R_f1'], fusion['TRUE_VAL'])]) * 100, 2),
            'training_time': None,
            'prediction_time': None,
        })
        return metrics

    def _build_matrix_plots(self, fusion):
        from .matrix_generator import MatrixGenerator
        generator = MatrixGenerator()
        labels = self.classes

        matrices_dict = {
            'ml_error': {'matrix': np.array(fusion.get('err_ml', [])), 'labels': labels},
            'zeek_error': {'matrix': np.array(fusion.get('err_zeek', [])), 'labels': labels},
            'expert_error': {'matrix': np.array(fusion.get('err_expert', [])), 'labels': labels},
            'ml_zeek_comparison': {'matrix': np.array(fusion.get('comp_mz', [])), 'labels': labels},
            'ml_expert_comparison': {'matrix': np.array(fusion.get('comp_me', [])), 'labels': labels},
            'zeek_expert_comparison': {'matrix': np.array(fusion.get('comp_ze', [])), 'labels': labels},
            'ml_zeek_consistency': {'matrix': np.array(fusion.get('coh_mz', [])), 'labels': labels},
            'ml_expert_consistency': {'matrix': np.array(fusion.get('coh_me', [])), 'labels': labels},
            'zeek_expert_consistency': {'matrix': np.array(fusion.get('coh_ze', [])), 'labels': labels},
            'ml_zeek_relation': {'matrix': np.array(fusion.get('rel_mz', []), dtype=float), 'labels': labels},
            'ml_expert_relation': {'matrix': np.array(fusion.get('rel_me', []), dtype=float), 'labels': labels},
            'zeek_expert_relation': {'matrix': np.array(fusion.get('rel_ze', []), dtype=float), 'labels': labels},
        }

        matrix_plots = {}
        for key, matrix_data in matrices_dict.items():
            if 'error' in key:
                name = key.replace('_error', '').upper()
                if name == 'ML':
                    name = 'ML (Stacking)'
                title = f'Матрица ошибок: {name}'
            elif 'comparison' in key:
                m = key.replace('_comparison', '').split('_')
                m1 = 'ML Stacking' if m[0] == 'ml' else m[0].upper()
                m2 = 'Zeek' if m[1] == 'zeek' else 'Эксперт'
                title = f'Матрица сравнения: {m1} vs {m2}'
            elif 'consistency' in key:
                m = key.replace('_consistency', '').split('_')
                m1 = 'ML Stacking' if m[0] == 'ml' else m[0].upper()
                m2 = 'Zeek' if m[1] == 'zeek' else 'Эксперт'
                title = f'Матрица согласованности: {m1} vs {m2}'
            else:
                m = key.replace('_relation', '').split('_')
                m1 = 'ML Stacking' if m[0] == 'ml' else m[0].upper()
                m2 = 'Zeek' if m[1] == 'zeek' else 'Эксперт'
                title = f'Матрица отношений: {m1} vs {m2}'
            try:
                matrix_plots[key] = generator.create_heatmap_figure(matrix_data, title)
            except Exception:
                matrix_plots[key] = ''

        matrix_groups = [
            ([('ML (Stacking)', matrix_plots.get('ml_error', '')),
              ('Zeek IDS', matrix_plots.get('zeek_error', '')),
              ('Экспертное обнаружение', matrix_plots.get('expert_error', ''))],
             'Матрицы ошибок'),
            ([('ML vs Zeek', matrix_plots.get('ml_zeek_comparison', '')),
              ('ML vs Эксперт', matrix_plots.get('ml_expert_comparison', '')),
              ('Zeek vs Эксперт', matrix_plots.get('zeek_expert_comparison', ''))],
             'Матрицы сравнения результатов'),
            ([('ML vs Zeek', matrix_plots.get('ml_zeek_consistency', '')),
              ('ML vs Эксперт', matrix_plots.get('ml_expert_consistency', '')),
              ('Zeek vs Эксперт', matrix_plots.get('zeek_expert_consistency', ''))],
             'Матрицы согласованности результатов'),
            ([('ML vs Zeek', matrix_plots.get('ml_zeek_relation', '')),
              ('ML vs Эксперт', matrix_plots.get('ml_expert_relation', '')),
              ('Zeek vs Эксперт', matrix_plots.get('zeek_expert_relation', ''))],
             'Матрицы отношений'),
        ]
        return matrix_plots, matrix_groups

    def generate_edgeiot_results(self, split='Test', threshold=None, metric='f1_score'):
        fusion = self._run_fusion(split, threshold, metric)
        matrix_plots, matrix_groups = self._build_matrix_plots(fusion)
        return {
            'attack_stats': self._build_attack_stats(fusion),
            'detailed_metrics': self._build_detailed_metrics(fusion),
            'matrix_plots': matrix_plots,
            'matrix_groups': matrix_groups,
            'total_samples': sum(fusion['TRUE_VAL']),
            'labels': self.classes,
            'ml_accuracy': round(np.mean(fusion['M_recall']['ML']) * 100, 2),
            'zeek_accuracy': round(np.mean(fusion['M_recall']['Zeek']) * 100, 2),
            'expert_accuracy': round(np.mean(fusion['M_recall']['Expert']) * 100, 2),
            'T_SEUIL': fusion['T_SEUIL'],
            'fusion': fusion,
            'is_dynamic': False,
            'seed': None,
        }

    def generate_unswnb_results(self, split='Test', threshold=None, metric='f1_score'):
        return self.generate_edgeiot_results(split, threshold, metric)

    def generate_network_results(self, split='Test', threshold=None, metric='f1_score'):
        return self.generate_edgeiot_results(split, threshold, metric)

    def generate_network_results_with_conversion(self, conversion_format='unswnb',
                                                 split='Test', threshold=None, metric='f1_score'):
        if conversion_format == 'unswnb':
            self.classes = UNSWNB_CLASSES
        else:
            self.classes = EDGEIOT_CLASSES
        return self.generate_edgeiot_results(split, threshold, metric)

    def generate_custom_results(self, split='Test', threshold=None, metric='f1_score'):
        return self.generate_edgeiot_results(split, threshold, metric)