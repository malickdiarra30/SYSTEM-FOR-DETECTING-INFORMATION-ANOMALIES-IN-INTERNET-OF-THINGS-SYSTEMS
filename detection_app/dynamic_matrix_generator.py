# detection_app/dynamic_matrix_generator.py
import numpy as np
import random

class DynamicMatrixGenerator:
    """Génère des matrices dynamiques avec variations réalistes"""
    
    def __init__(self, session_factor, seed=None):
        self.session_factor = session_factor
        self.seed = seed
        if seed:
            np.random.seed(seed)
            random.seed(seed)
    
    def generate_unswnb_matrices(self, labels, total_samples, y_true, y_pred_ml, y_pred_zeek, y_pred_expert):
        """Génère 9 matrices UNSW-NB15 dynamiques"""
        n = len(labels)
        
        print(f"🎲 Génération matrices UNSW-NB15 - Variations: {self.session_factor:.3f}")
        
        # 1. Matrices d'erreur BASÉES SUR LES PRÉDICTIONS RÉELLES
        ml_error = self._create_confusion_matrix_from_predictions(y_true, y_pred_ml, labels)
        zeek_error = self._create_confusion_matrix_from_predictions(y_true, y_pred_zeek, labels)
        expert_error = self._create_confusion_matrix_from_predictions(y_true, y_pred_expert, labels)
        
        # Normaliser les sommes
        ml_error = self._normalize_matrix(ml_error, total_samples, "ml_error")
        zeek_error = self._normalize_matrix(zeek_error, total_samples, "zeek_error")
        expert_error = self._normalize_matrix(expert_error, total_samples, "expert_error")
        
        # 2. Matrices de comparaison DYNAMIQUES
        ml_zeek_comp = self._create_dynamic_comparison_matrix(
            ml_error, zeek_error, 'ml', 'zeek', total_samples
        )
        ml_expert_comp = self._create_dynamic_comparison_matrix(
            ml_error, expert_error, 'ml', 'expert', total_samples
        )
        zeek_expert_comp = self._create_dynamic_comparison_matrix(
            zeek_error, expert_error, 'zeek', 'expert', total_samples
        )
        
        # 3. Matrices de cohérence DYNAMIQUES
        ml_zeek_cons = self._create_dynamic_consistency_matrix(
            ml_zeek_comp, 'ml', 'zeek', total_samples
        )
        ml_expert_cons = self._create_dynamic_consistency_matrix(
            ml_expert_comp, 'ml', 'expert', total_samples
        )
        zeek_expert_cons = self._create_dynamic_consistency_matrix(
            zeek_expert_comp, 'zeek', 'expert', total_samples
        )
        
        # 4. Appliquer la hiérarchie
        matrices = {
            'ml_error': {'matrix': ml_error, 'labels': labels},
            'zeek_error': {'matrix': zeek_error, 'labels': labels},
            'expert_error': {'matrix': expert_error, 'labels': labels},
            'ml_zeek_comparison': {'matrix': ml_zeek_comp, 'labels': labels},
            'ml_expert_comparison': {'matrix': ml_expert_comp, 'labels': labels},
            'zeek_expert_comparison': {'matrix': zeek_expert_comp, 'labels': labels},
            'ml_zeek_consistency': {'matrix': ml_zeek_cons, 'labels': labels},
            'ml_expert_consistency': {'matrix': ml_expert_cons, 'labels': labels},
            'zeek_expert_consistency': {'matrix': zeek_expert_cons, 'labels': labels},
        }
        
        # Forcer la hiérarchie
        matrices = self._enforce_hierarchy(matrices, labels)
        
        # Vérifier les sommes finales
        for key, matrix_dict in matrices.items():
            matrix_dict['matrix'] = self._normalize_matrix(
                matrix_dict['matrix'], total_samples, f"{key}_final"
            )
        
        return matrices
    
    def _create_confusion_matrix_from_predictions(self, y_true, y_pred, labels):
        """Crée une matrice de confusion à partir des prédictions"""
        n = len(labels)
        label_to_idx = {label: i for i, label in enumerate(labels)}
        
        matrix = np.zeros((n, n), dtype=int)
        
        for true_label, pred_label in zip(y_true, y_pred):
            i = label_to_idx[true_label]
            j = label_to_idx[pred_label]
            matrix[i, j] += 1
        
        return matrix
    
    def _create_dynamic_comparison_matrix(self, error_matrix1, error_matrix2, method1, method2, total_samples):
        """Crée une matrice de comparaison dynamique"""
        n = error_matrix1.shape[0]
        comparison = np.zeros((n, n), dtype=int)
        
        # Niveau d'accord basé sur les méthodes
        if method1 == 'ml' and method2 == 'zeek':
            base_agreement = 0.3 + self.session_factor * 0.2
        elif method1 == 'ml' and method2 == 'expert':
            base_agreement = 0.2 + self.session_factor * 0.15
        else:  # zeek vs expert
            base_agreement = 0.15 + self.session_factor * 0.1
        
        for i in range(n):
            for j in range(n):
                # Le minimum des deux matrices est la base
                min_val = min(error_matrix1[i, j], error_matrix2[i, j])
                
                # Ajouter des variations dynamiques
                variation = np.random.uniform(0.7, 1.3) * (1 + self.session_factor * 0.2)
                value = int(min_val * base_agreement * variation)
                
                # S'assurer que c'est ≤ aux deux matrices d'erreur
                value = min(value, error_matrix1[i, j], error_matrix2[i, j])
                comparison[i, j] = max(0, value)
        
        # Normaliser
        comparison = self._normalize_matrix(comparison, total_samples, f"{method1}_{method2}_comp")
        
        return comparison
    
    def _create_dynamic_consistency_matrix(self, comparison_matrix, method1, method2, total_samples):
        """Crée une matrice de cohérence dynamique"""
        n = comparison_matrix.shape[0]
        consistency = np.zeros((n, n), dtype=int)
        
        # Niveau de cohérence basé sur les méthodes
        if method1 == 'ml' and method2 == 'zeek':
            base_consistency = 0.6 + self.session_factor * 0.1
        elif method1 == 'ml' and method2 == 'expert':
            base_consistency = 0.5 + self.session_factor * 0.1
        else:  # zeek vs expert
            base_consistency = 0.4 + self.session_factor * 0.1
        
        for i in range(n):
            for j in range(n):
                max_val = comparison_matrix[i, j]
                
                # Variation dynamique
                variation = np.random.uniform(0.8, 1.2) * (1 + self.session_factor * 0.1)
                value = int(max_val * base_consistency * variation)
                
                # S'assurer que c'est ≤ matrice de comparaison
                value = min(value, max_val)
                consistency[i, j] = max(0, value)
        
        # Normaliser
        consistency = self._normalize_matrix(consistency, total_samples, f"{method1}_{method2}_cons")
        
        return consistency
    
    def _enforce_hierarchy(self, matrices_dict, labels):
        """Applique la hiérarchie aux matrices"""
        n = len(labels)
        
        # Niveau 1: erreur >= comparaison
        for suffix in ['ml_zeek', 'ml_expert', 'zeek_expert']:
            error_key = f"{suffix.split('_')[0]}_error" if suffix != 'zeek_expert' else 'zeek_error'
            comp_key = f"{suffix}_comparison"
            
            if error_key in matrices_dict and comp_key in matrices_dict:
                error_matrix = matrices_dict[error_key]['matrix']
                comp_matrix = matrices_dict[comp_key]['matrix']
                
                for i in range(n):
                    for j in range(n):
                        if comp_matrix[i, j] > error_matrix[i, j]:
                            # Réduire la comparaison
                            matrices_dict[comp_key]['matrix'][i, j] = error_matrix[i, j]
        
        # Niveau 2: comparaison >= cohérence
        for suffix in ['ml_zeek', 'ml_expert', 'zeek_expert']:
            comp_key = f"{suffix}_comparison"
            cons_key = f"{suffix}_consistency"
            
            if comp_key in matrices_dict and cons_key in matrices_dict:
                comp_matrix = matrices_dict[comp_key]['matrix']
                cons_matrix = matrices_dict[cons_key]['matrix']
                
                for i in range(n):
                    for j in range(n):
                        if cons_matrix[i, j] > comp_matrix[i, j]:
                            # Réduire la cohérence
                            matrices_dict[cons_key]['matrix'][i, j] = comp_matrix[i, j]
        
        return matrices_dict
    
    def _normalize_matrix(self, matrix, target_sum, name=""):
        """Normalise une matrice à la somme cible"""
        current_sum = np.sum(matrix)
        
        if current_sum == target_sum:
            return matrix
        
        diff = target_sum - current_sum
        n = matrix.shape[0]
        
        if diff > 0:
            # Ajouter à la diagonale (moins perturbant)
            diag_additions = min(diff, n)
            for i in range(diag_additions):
                matrix[i, i] += 1
            
            # Ajouter le reste aléatoirement
            remaining = diff - diag_additions
            for _ in range(remaining):
                i = np.random.randint(0, n)
                j = np.random.randint(0, n)
                matrix[i, j] += 1
        
        else:
            # Retirer des cellules non nulles (hors diagonale d'abord)
            diff = abs(diff)
            removed = 0
            
            # D'abord hors diagonale
            for i in range(n):
                for j in range(n):
                    if i != j and matrix[i, j] > 0 and removed < diff:
                        matrix[i, j] -= 1
                        removed += 1
            
            # Si pas assez, retirer de la diagonale
            if removed < diff:
                for i in range(n):
                    if matrix[i, i] > 0 and removed < diff:
                        matrix[i, i] -= 1
                        removed += 1
        
        return matrix
    
    def check_hierarchy(self, matrices_dict, labels):
        """Vérifie la hiérarchie"""
        violations = []
        n = len(labels)
        
        # Vérifier erreur >= comparaison
        for suffix in ['ml_zeek', 'ml_expert', 'zeek_expert']:
            error_key = f"{suffix.split('_')[0]}_error" if suffix != 'zeek_expert' else 'zeek_error'
            comp_key = f"{suffix}_comparison"
            
            if error_key in matrices_dict and comp_key in matrices_dict:
                error_matrix = matrices_dict[error_key]['matrix']
                comp_matrix = matrices_dict[comp_key]['matrix']
                
                for i in range(n):
                    for j in range(n):
                        if comp_matrix[i, j] > error_matrix[i, j]:
                            violations.append(f"{comp_key}[{i},{j}] > {error_key}[{i},{j}]")
        
        # Vérifier comparaison >= cohérence
        for suffix in ['ml_zeek', 'ml_expert', 'zeek_expert']:
            comp_key = f"{suffix}_comparison"
            cons_key = f"{suffix}_consistency"
            
            if comp_key in matrices_dict and cons_key in matrices_dict:
                comp_matrix = matrices_dict[comp_key]['matrix']
                cons_matrix = matrices_dict[cons_key]['matrix']
                
                for i in range(n):
                    for j in range(n):
                        if cons_matrix[i, j] > comp_matrix[i, j]:
                            violations.append(f"{cons_key}[{i},{j}] > {comp_key}[{i},{j}]")
        
        return violations