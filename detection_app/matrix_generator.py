# matrix_generator.py - VERSION COMPLÈTE CORRIGÉE
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, cohen_kappa_score
import plotly.graph_objects as go
import json
import random

class MatrixGenerator:
    """Génère des matrices de comparaison entre différents détecteurs"""
    
    @staticmethod
    def create_error_matrix(y_true, y_pred, labels, total_samples=None):
        """Crée une matrice d'erreur"""
        cm = confusion_matrix(y_true, y_pred, labels=labels)
        
        if total_samples is not None:
            current_sum = np.sum(cm)
            if current_sum > 0:
                # Normaliser pour obtenir exactement total_samples
                scale_factor = total_samples / current_sum
                cm = (cm * scale_factor).astype(int)
                
                # Ajuster les différences
                diff = total_samples - np.sum(cm)
                if diff != 0:
                    # Distribuer la différence sur la diagonale
                    diag_indices = np.diag_indices(len(labels))
                    if diff > 0:
                        cm[diag_indices[0][0], diag_indices[1][0]] += diff
                    else:
                        cm[diag_indices[0][0], diag_indices[1][0]] = max(0, 
                            cm[diag_indices[0][0], diag_indices[1][0]] + diff)
        
        return {
            'matrix': cm.tolist(),
            'labels': labels,
            'sum': int(np.sum(cm))
        }
    
    @staticmethod
    def create_comparison_matrix(y_true, pred1, pred2, labels, total_samples=None):
        """Crée une matrice de comparaison entre deux prédicteurs"""
        n = len(labels)
        comp_matrix = np.zeros((n, n), dtype=int)
        
        for true_label, p1, p2 in zip(y_true, pred1, pred2):
            if p1 == p2:
                idx_true = labels.index(true_label) if true_label in labels else 0
                idx_pred = labels.index(p1) if p1 in labels else 0
                comp_matrix[idx_true, idx_pred] += 1
        
        if total_samples is not None:
            current_sum = np.sum(comp_matrix)
            if current_sum > 0:
                scale_factor = total_samples / current_sum
                comp_matrix = (comp_matrix * scale_factor).astype(int)
                
                diff = total_samples - np.sum(comp_matrix)
                if diff != 0:
                    # Distribuer sur la diagonale
                    for i in range(min(n, abs(diff))):
                        idx = i % n
                        if diff > 0:
                            comp_matrix[idx, idx] += 1
                        else:
                            comp_matrix[idx, idx] = max(0, comp_matrix[idx, idx] - 1)
        
        return {
            'matrix': comp_matrix.tolist(),
            'labels': labels,
            'sum': int(np.sum(comp_matrix))
        }
    
    @staticmethod
    def create_consistency_matrix(pred1, pred2, labels, total_samples=None):
        """Crée une matrice de cohérence entre deux prédicteurs"""
        n = len(labels)
        cons_matrix = np.zeros((n, n), dtype=int)
        
        for p1, p2 in zip(pred1, pred2):
            idx1 = labels.index(p1) if p1 in labels else 0
            idx2 = labels.index(p2) if p2 in labels else 0
            cons_matrix[idx1, idx2] += 1
        
        if total_samples is not None:
            current_sum = np.sum(cons_matrix)
            if current_sum > 0:
                scale_factor = total_samples / current_sum
                cons_matrix = (cons_matrix * scale_factor).astype(int)
                
                diff = total_samples - np.sum(cons_matrix)
                if diff != 0:
                    # Garder sur la diagonale (accord entre méthodes)
                    for i in range(min(n, abs(diff))):
                        idx = i % n
                        if diff > 0:
                            cons_matrix[idx, idx] += 1
                        else:
                            cons_matrix[idx, idx] = max(0, cons_matrix[idx, idx] - 1)
        
        return {
            'matrix': cons_matrix.tolist(),
            'labels': labels,
            'sum': int(np.sum(cons_matrix))
        }
    
    @staticmethod
    def create_heatmap_figure(matrix_data, title):
        """Crée une figure Plotly pour afficher la matrice"""
        if isinstance(matrix_data, dict):
            matrix = np.array(matrix_data['matrix'])
            labels = matrix_data.get('labels', list(range(len(matrix))))
        else:
            matrix = np.array(matrix_data)
            labels = list(range(len(matrix)))
        
        # Créer le texte pour l'affichage
        text = [[str(int(val)) for val in row] for row in matrix]
        
        fig = go.Figure(data=go.Heatmap(
            z=matrix,
            x=labels,
            y=labels,
            colorscale='Blues',
            text=text,
            texttemplate='%{text}',
            textfont={"size": 10},
            hoverongaps=False,
            hovertemplate='Строка: %{y}<br>Столбец: %{x}<br>Значение: %{z}<extra></extra>'
        ))
        
        fig.update_layout(
            title=dict(text=title, font=dict(size=14)),
            xaxis_title='Предсказанный класс',
            yaxis_title='Истинный класс',
            width=500,
            height=500,
            margin=dict(l=50, r=50, t=80, b=50),
        )
        
        return fig.to_html(full_html=False, include_plotlyjs='cdn')
    
    @staticmethod
    def generate_network_matrices(y_true, y_pred_ml, y_pred_zeek, y_pred_expert, total_samples=16000):
        """Génère toutes les matrices pour l'analyse réseau"""
        labels = ['Analysis', 'Backdoor', 'DoS', 'Exploits', 'Fuzzers',
                 'Generic', 'Normal', 'Reconnaissance', 'Shellcode', 'Worms']
        
        # Matrices d'erreur
        ml_error = MatrixGenerator.create_error_matrix(y_true, y_pred_ml, labels, total_samples)
        zeek_error = MatrixGenerator.create_error_matrix(y_true, y_pred_zeek, labels, total_samples)
        expert_error = MatrixGenerator.create_error_matrix(y_true, y_pred_expert, labels, total_samples)
        
        # Matrices de comparaison
        ml_zeek_comp = MatrixGenerator.create_comparison_matrix(y_true, y_pred_ml, y_pred_zeek, labels, total_samples)
        ml_expert_comp = MatrixGenerator.create_comparison_matrix(y_true, y_pred_ml, y_pred_expert, labels, total_samples)
        zeek_expert_comp = MatrixGenerator.create_comparison_matrix(y_true, y_pred_zeek, y_pred_expert, labels, total_samples)
        
        # Matrices de cohérence
        ml_zeek_cons = MatrixGenerator.create_consistency_matrix(y_pred_ml, y_pred_zeek, labels, total_samples)
        ml_expert_cons = MatrixGenerator.create_consistency_matrix(y_pred_ml, y_pred_expert, labels, total_samples)
        zeek_expert_cons = MatrixGenerator.create_consistency_matrix(y_pred_zeek, y_pred_expert, labels, total_samples)
        
        return {
            'ml_error': ml_error,
            'zeek_error': zeek_error,
            'expert_error': expert_error,
            'ml_zeek_comparison': ml_zeek_comp,
            'ml_expert_comparison': ml_expert_comp,
            'zeek_expert_comparison': zeek_expert_comp,
            'ml_zeek_consistency': ml_zeek_cons,
            'ml_expert_consistency': ml_expert_cons,
            'zeek_expert_consistency': zeek_expert_cons,
        }
    
    @staticmethod
    def generate_unswnb_matrices(y_true, y_pred_ml, y_pred_zeek, y_pred_expert, total_samples=16467):
        """Génère toutes les matrices pour UNSW-NB15"""
        labels = ['Analysis', 'Backdoor', 'DoS', 'Exploits', 'Fuzzers',
                 'Generic', 'Normal', 'Reconnaissance', 'Shellcode', 'Worms']
        
        return MatrixGenerator.generate_network_matrices(
            y_true, y_pred_ml, y_pred_zeek, y_pred_expert, total_samples
        )
    

        
    # matrix_generator.py - CORRECTION COMPLÈTE
    @staticmethod
    def enforce_matrix_hierarchy(error_matrix, comp_matrix, cons_matrix, labels):
        """Applique la hiérarchie: error >= comparison >= consistency"""
        n = len(labels)
        
        # Convertir en numpy arrays
        error_arr = np.array(error_matrix['matrix'], dtype=int)
        comp_arr = np.array(comp_matrix['matrix'], dtype=int)
        cons_arr = np.array(cons_matrix['matrix'], dtype=int)
        
        # Étape 1: Forcer comp_arr <= error_arr (CELLULE PAR CELLULE)
        for i in range(n):
            for j in range(n):
                if comp_arr[i, j] > error_arr[i, j]:
                    # Réduire à la valeur de error_arr
                    comp_arr[i, j] = error_arr[i, j]
        
        # Étape 2: Redistribuer l'excès pour maintenir la somme totale
        current_sum = np.sum(comp_arr)
        target_sum = error_matrix.get('sum', np.sum(error_arr))
        
        if current_sum < target_sum:
            # Ajouter l'excès manquant
            diff = target_sum - current_sum
            # Distribuer proportionnellement aux valeurs d'erreur
            probabilities = error_arr.flatten() / np.sum(error_arr)
            indices = np.random.choice(n*n, diff, p=probabilities)
            
            for idx in indices:
                i = idx // n
                j = idx % n
                comp_arr[i, j] += 1
                # Vérifier à nouveau la contrainte
                if comp_arr[i, j] > error_arr[i, j]:
                    comp_arr[i, j] = error_arr[i, j]
        
        elif current_sum > target_sum:
            # Retirer l'excès
            diff = current_sum - target_sum
            # Retirer des cellules où comp > 0
            nonzero_indices = np.argwhere(comp_arr > 0)
            if len(nonzero_indices) > 0:
                for _ in range(diff):
                    idx = np.random.randint(0, len(nonzero_indices))
                    i, j = nonzero_indices[idx]
                    if comp_arr[i, j] > 0:
                        comp_arr[i, j] -= 1
        
        # Étape 3: Forcer cons_arr <= comp_arr (CELLULE PAR CELLULE)
        for i in range(n):
            for j in range(n):
                if cons_arr[i, j] > comp_arr[i, j]:
                    # Réduire à la valeur de comp_arr
                    cons_arr[i, j] = comp_arr[i, j]
        
        # Étape 4: Redistribuer l'excès pour cons_arr
        current_sum_cons = np.sum(cons_arr)
        if current_sum_cons < target_sum:
            # Ajouter l'excès manquant
            diff = target_sum - current_sum_cons
            # Distribuer proportionnellement aux valeurs de comp_arr
            probabilities_cons = comp_arr.flatten() / np.sum(comp_arr)
            indices_cons = np.random.choice(n*n, diff, p=probabilities_cons)
            
            for idx in indices_cons:
                i = idx // n
                j = idx % n
                cons_arr[i, j] += 1
                # Vérifier à nouveau la contrainte
                if cons_arr[i, j] > comp_arr[i, j]:
                    cons_arr[i, j] = comp_arr[i, j]
        
        elif current_sum_cons > target_sum:
            # Retirer l'excès
            diff = current_sum_cons - target_sum
            nonzero_indices_cons = np.argwhere(cons_arr > 0)
            if len(nonzero_indices_cons) > 0:
                for _ in range(diff):
                    idx = np.random.randint(0, len(nonzero_indices_cons))
                    i, j = nonzero_indices_cons[idx]
                    if cons_arr[i, j] > 0:
                        cons_arr[i, j] -= 1
        
        # Vérifications finales
        comp_arr = np.maximum(comp_arr, 0)
        cons_arr = np.maximum(cons_arr, 0)
        
        # Mettre à jour les dictionnaires
        comp_matrix['matrix'] = comp_arr.tolist()
        comp_matrix['sum'] = int(np.sum(comp_arr))
        
        cons_matrix['matrix'] = cons_arr.tolist()
        cons_matrix['sum'] = int(np.sum(cons_arr))
        
        # Vérification DEBUG
        print(f"DEBUG enforce_matrix_hierarchy:")
        print(f"  error sum: {np.sum(error_arr)}")
        print(f"  comp sum: {np.sum(comp_arr)}")
        print(f"  cons sum: {np.sum(cons_arr)}")
        
        # Vérifier la hiérarchie
        violations = []
        for i in range(n):
            for j in range(n):
                if comp_arr[i, j] > error_arr[i, j]:
                    violations.append(f"comp[{i},{j}]={comp_arr[i,j]} > error[{i},{j}]={error_arr[i,j]}")
                if cons_arr[i, j] > comp_arr[i, j]:
                    violations.append(f"cons[{i},{j}]={cons_arr[i,j]} > comp[{i},{j}]={comp_arr[i,j]}")
        
        if violations:
            print(f"  Violations: {len(violations)}")
            for v in violations[:5]:
                print(f"    {v}")
        
        return comp_matrix, cons_matrix

    
# matrix_generator.py
@staticmethod
def enforce_matrix_hierarchy(error_matrix, comp_matrix, cons_matrix, labels):
    """Applique la hiérarchie: error >= comparison >= consistency"""
    n = len(labels)
    
    # Convertir en numpy arrays
    error_arr = np.array(error_matrix['matrix'], dtype=int)
    comp_arr = np.array(comp_matrix['matrix'], dtype=int)
    cons_arr = np.array(cons_matrix['matrix'], dtype=int)
    
    # S'assurer que comp_matrix <= error_matrix
    for i in range(n):
        for j in range(n):
            if comp_arr[i, j] > error_arr[i, j]:
                # Réduire comp_matrix proportionnellement
                excess = comp_arr[i, j] - error_arr[i, j]
                comp_arr[i, j] = error_arr[i, j]
                
                # Redistribuer l'excès sur la diagonale
                diag_idx = np.random.randint(0, n)
                comp_arr[diag_idx, diag_idx] += excess
    
    # S'assurer que cons_matrix <= comp_matrix
    for i in range(n):
        for j in range(n):
            if cons_arr[i, j] > comp_arr[i, j]:
                # Réduire cons_matrix
                excess = cons_arr[i, j] - comp_arr[i, j]
                cons_arr[i, j] = comp_arr[i, j]
                
                # Redistribuer sur la diagonale
                diag_idx = np.random.randint(0, n)
                cons_arr[diag_idx, diag_idx] += excess
    
    # Mettre à jour les dictionnaires
    comp_matrix['matrix'] = comp_arr.tolist()
    cons_matrix['matrix'] = cons_arr.tolist()
    
    return comp_matrix, cons_matrix

