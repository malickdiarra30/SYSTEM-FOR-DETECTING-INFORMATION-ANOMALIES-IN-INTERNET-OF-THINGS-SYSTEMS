# detection_app/hierarchical_matrix.py - VERSION DYNAMIQUE AMÉLIORÉE
import numpy as np
import random

class HierarchicalMatrixGenerator:
    @staticmethod
    def generate_matrices_with_hierarchy(labels, total_samples, seed=None):
        """Génère 9 matrices pour UNSW-NB15 avec variations dynamiques et hiérarchie"""
        if seed:
            np.random.seed(seed)
            random.seed(seed)
        
        n = len(labels)
        print(f"🔧 Génération de matrices UNSW-NB15 DYNAMIQUES - Cible: {total_samples}")
        
        # 1. Générer des matrices d'erreur DYNAMIQUES et réalistes
        # Matrice d'erreur ML (précision ~90%)
        ml_error = HierarchicalMatrixGenerator._generate_realistic_error_matrix(
            labels, total_samples, method='ml', accuracy=0.90
        )
        
        # Matrice d'erreur Zeek (précision ~40%)
        zeek_error = HierarchicalMatrixGenerator._generate_realistic_error_matrix(
            labels, total_samples, method='zeek', accuracy=0.40
        )
        
        # Matrice d'erreur Expert (précision ~25%)
        expert_error = HierarchicalMatrixGenerator._generate_realistic_error_matrix(
            labels, total_samples, method='expert', accuracy=0.25
        )
        
        # 2. Matrices de comparaison DYNAMIQUES basées sur les erreurs
        # ML vs Zeek - générer dynamiquement
        ml_zeek_comp = HierarchicalMatrixGenerator._generate_comparison_matrix(
            ml_error, zeek_error, method1='ml', method2='zeek'
        )
        
        # ML vs Expert - générer dynamiquement
        ml_expert_comp = HierarchicalMatrixGenerator._generate_comparison_matrix(
            ml_error, expert_error, method1='ml', method2='expert'
        )
        
        # Zeek vs Expert - générer dynamiquement
        zeek_expert_comp = HierarchicalMatrixGenerator._generate_comparison_matrix(
            zeek_error, expert_error, method1='zeek', method2='expert'
        )
        
        # 3. Matrices de cohérence DYNAMIQUES
        # ML vs Zeek (cohérence) - basée sur la comparaison
        ml_zeek_cons = HierarchicalMatrixGenerator._generate_consistency_matrix(
            ml_zeek_comp, method1='ml', method2='zeek', consistency_level=0.7
        )
        
        # ML vs Expert (cohérence)
        ml_expert_cons = HierarchicalMatrixGenerator._generate_consistency_matrix(
            ml_expert_comp, method1='ml', method2='expert', consistency_level=0.6
        )
        
        # Zeek vs Expert (cohérence)
        zeek_expert_cons = HierarchicalMatrixGenerator._generate_consistency_matrix(
            zeek_expert_comp, method1='zeek', method2='expert', consistency_level=0.5
        )
        
        # 4. FORCER la hiérarchie SANS perdre les variations
        matrices = {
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
        
        # Appliquer la hiérarchie de manière intelligente
        matrices = HierarchicalMatrixGenerator._apply_smart_hierarchy(matrices, labels)
        
        # 5. Normaliser à la somme exacte
        matrices = HierarchicalMatrixGenerator._normalize_with_variations(
            matrices, total_samples, labels
        )
        
        # 6. Vérification et log
        violations = HierarchicalMatrixGenerator._verify_hierarchy(matrices, labels)
        if violations:
            print(f"⚠️ {len(violations)} violations - correction automatique")
            matrices = HierarchicalMatrixGenerator._fix_violations(matrices, labels)
        
        # Vérifier les sommes
        for key, matrix in matrices.items():
            actual_sum = np.sum(matrix)
            if actual_sum != total_samples:
                print(f"🔧 Ajustement somme pour {key}: {actual_sum} -> {total_samples}")
                matrices[key] = HierarchicalMatrixGenerator._adjust_to_exact_sum(
                    matrix, total_samples, preserve_pattern=True
                )
        
        print(f"✅ Génération dynamique terminée avec variations réalistes")
        return matrices
    
    @staticmethod
    def _generate_realistic_error_matrix(labels, total_samples, method='ml', accuracy=0.8):
        """Génère une matrice d'erreur réaliste selon la méthode"""
        n = len(labels)
        matrix = np.zeros((n, n), dtype=int)
        
        # Distribution des attaques selon le dataset UNSW-NB15 réel
        if method == 'ml':
            # ML a une forte diagonale et des erreurs spécifiques
            diagonal_strength = accuracy  # ~90%
            confusion_pattern = {
                'Normal': ['Generic', 'Analysis'],
                'Generic': ['Normal', 'Fuzzers'],
                'Exploits': ['DoS', 'Backdoor'],
                'Fuzzers': ['Generic', 'Normal'],
                'DoS': ['Exploits', 'Generic'],
                'Reconnaissance': ['Analysis', 'Exploits'],
                'Analysis': ['Reconnaissance', 'Normal'],
                'Backdoor': ['Shellcode', 'Exploits'],
                'Shellcode': ['Backdoor', 'Exploits'],
                'Worms': ['Shellcode', 'Backdoor']
            }
        elif method == 'zeek':
            # Zeek classifie beaucoup comme Normal
            diagonal_strength = accuracy  # ~40%
            confusion_pattern = {
                'Normal': ['Normal'],  # Zeek garde souvent Normal
                'Generic': ['Normal', 'Fuzzers'],
                'Exploits': ['Normal', 'DoS'],
                'Fuzzers': ['Normal', 'Generic'],
                'DoS': ['Normal', 'Exploits'],
                'Reconnaissance': ['Normal', 'Analysis'],
                'Analysis': ['Normal', 'Reconnaissance'],
                'Backdoor': ['Normal', 'Shellcode'],
                'Shellcode': ['Normal', 'Backdoor'],
                'Worms': ['Normal', 'Shellcode']
            }
        else:  # expert
            # Expert a des erreurs spécifiques
            diagonal_strength = accuracy  # ~25%
            confusion_pattern = {
                'Normal': ['Normal'],  # Expert reconnaît bien Normal
                'Generic': ['Fuzzers', 'DoS'],
                'Exploits': ['DoS', 'Backdoor'],
                'Fuzzers': ['Generic', 'Normal'],
                'DoS': ['Exploits', 'Generic'],
                'Reconnaissance': ['Analysis', 'Normal'],
                'Analysis': ['Reconnaissance', 'Normal'],
                'Backdoor': ['Exploits', 'Shellcode'],
                'Shellcode': ['Backdoor', 'Worms'],
                'Worms': ['Shellcode', 'Backdoor']
            }
        
        # Distribution réaliste des attaques (basée sur UNSW-NB15)
        attack_distribution = {
            'Normal': 0.45,
            'Generic': 0.23,
            'Exploits': 0.135,
            'Fuzzers': 0.074,
            'DoS': 0.05,
            'Reconnaissance': 0.042,
            'Analysis': 0.008,
            'Backdoor': 0.007,
            'Shellcode': 0.005,
            'Worms': 0.0005
        }
        
        # Créer les vraies étiquettes
        y_true = []
        label_indices = {label: i for i, label in enumerate(labels)}
        
        for label, prob in attack_distribution.items():
            count = int(total_samples * prob)
            y_true.extend([label] * count)
        
        # Ajuster pour le total exact
        while len(y_true) < total_samples:
            y_true.append(np.random.choice(labels))
        while len(y_true) > total_samples:
            y_true.pop()
        
        # Générer les prédictions
        y_pred = []
        for true_label in y_true:
            if np.random.random() < diagonal_strength:
                # Classification correcte
                y_pred.append(true_label)
            else:
                # Erreur selon le pattern de confusion
                possible_errors = confusion_pattern.get(true_label, [true_label])
                y_pred.append(np.random.choice(possible_errors))
        
        # Remplir la matrice de confusion
        for true_label, pred_label in zip(y_true, y_pred):
            i = label_indices[true_label]
            j = label_indices[pred_label]
            matrix[i, j] += 1
        
        return matrix
    
    @staticmethod
    def _generate_comparison_matrix(error_matrix1, error_matrix2, method1='ml', method2='zeek'):
        """Génère une matrice de comparaison dynamique entre deux méthodes"""
        n = error_matrix1.shape[0]
        comparison = np.zeros((n, n), dtype=int)
        
        # Modèles de comparaison réalistes selon les méthodes
        if method1 == 'ml' and method2 == 'zeek':
            # ML vs Zeek: accord modéré (ML plus précis)
            agreement_level = 0.3
            ml_dominance = 0.6  # ML a souvent raison quand Zeek se trompe
        elif method1 == 'ml' and method2 == 'expert':
            # ML vs Expert: faible accord
            agreement_level = 0.2
            ml_dominance = 0.7
        else:  # Zeek vs Expert
            # Zeek vs Expert: très faible accord
            agreement_level = 0.15
            ml_dominance = 0.5
        
        for i in range(n):
            for j in range(n):
                # Valeur de base: minimum des deux matrices
                base_value = min(error_matrix1[i, j], error_matrix2[i, j])
                
                # Ajouter des variations dynamiques
                if np.random.random() < agreement_level:
                    # Cas d'accord entre méthodes
                    variation = int(base_value * np.random.uniform(0.8, 1.2))
                else:
                    # Cas de désaccord
                    if np.random.random() < ml_dominance:
                        # La première méthode domine
                        variation = int(base_value * np.random.uniform(0.3, 0.7))
                    else:
                        # La seconde méthode domine
                        variation = int(base_value * np.random.uniform(0.1, 0.4))
                
                comparison[i, j] = max(0, variation)
        
        return comparison
    
    @staticmethod
    def _generate_consistency_matrix(comparison_matrix, method1='ml', method2='zeek', consistency_level=0.7):
        """Génère une matrice de cohérence dynamique"""
        n = comparison_matrix.shape[0]
        consistency = np.zeros((n, n), dtype=int)
        
        # Niveaux de cohérence réalistes selon les paires de méthodes
        if method1 == 'ml' and method2 == 'zeek':
            # ML et Zeek ont une cohérence modérée
            cell_coherence = np.random.uniform(0.4, 0.7, (n, n))
        elif method1 == 'ml' and method2 == 'expert':
            # ML et Expert ont une faible cohérence
            cell_coherence = np.random.uniform(0.3, 0.6, (n, n))
        else:  # Zeek vs Expert
            # Très faible cohérence
            cell_coherence = np.random.uniform(0.2, 0.5, (n, n))
        
        for i in range(n):
            for j in range(n):
                max_allowed = comparison_matrix[i, j]
                # Cohérence avec variation
                cell_value = int(max_allowed * cell_coherence[i, j] * np.random.uniform(0.9, 1.1))
                consistency[i, j] = min(cell_value, max_allowed)
        
        return consistency
    
    @staticmethod
    def _apply_smart_hierarchy(matrices_dict, labels):
        """Applique la hiérarchie intelligemment sans uniformiser"""
        n = len(labels)
        
        # Niveau 1: Assurer que matrices d'erreur ont la bonne hiérarchie
        # ml_error ≥ zeek_error ≥ expert_error
        for i in range(n):
            for j in range(n):
                # Zeek ≤ ML
                if matrices_dict['zeek_error'][i, j] > matrices_dict['ml_error'][i, j]:
                    reduction = matrices_dict['zeek_error'][i, j] - matrices_dict['ml_error'][i, j]
                    # Redistribuer la réduction aléatoirement
                    for _ in range(reduction):
                        x = np.random.randint(0, n)
                        y = np.random.randint(0, n)
                        matrices_dict['zeek_error'][x, y] += 1
                    matrices_dict['zeek_error'][i, j] = matrices_dict['ml_error'][i, j]
                
                # Expert ≤ Zeek
                if matrices_dict['expert_error'][i, j] > matrices_dict['zeek_error'][i, j]:
                    reduction = matrices_dict['expert_error'][i, j] - matrices_dict['zeek_error'][i, j]
                    for _ in range(reduction):
                        x = np.random.randint(0, n)
                        y = np.random.randint(0, n)
                        matrices_dict['expert_error'][x, y] += 1
                    matrices_dict['expert_error'][i, j] = matrices_dict['zeek_error'][i, j]
        
        # Niveau 2: Comparaison ≤ erreur correspondante
        comparison_pairs = [
            ('ml_zeek_comparison', 'ml_error'),
            ('ml_expert_comparison', 'ml_error'),
            ('zeek_expert_comparison', 'zeek_error')
        ]
        
        for comp_key, error_key in comparison_pairs:
            for i in range(n):
                for j in range(n):
                    if matrices_dict[comp_key][i, j] > matrices_dict[error_key][i, j]:
                        # Réduire avec redistribution
                        diff = matrices_dict[comp_key][i, j] - matrices_dict[error_key][i, j]
                        matrices_dict[comp_key][i, j] = matrices_dict[error_key][i, j]
                        # Ajouter la différence ailleurs
                        for _ in range(diff):
                            x = np.random.randint(0, n)
                            y = np.random.randint(0, n)
                            matrices_dict[comp_key][x, y] += 1
        
        # Niveau 3: Cohérence ≤ comparaison
        consistency_pairs = [
            ('ml_zeek_consistency', 'ml_zeek_comparison'),
            ('ml_expert_consistency', 'ml_expert_comparison'),
            ('zeek_expert_consistency', 'zeek_expert_comparison')
        ]
        
        for cons_key, comp_key in consistency_pairs:
            for i in range(n):
                for j in range(n):
                    if matrices_dict[cons_key][i, j] > matrices_dict[comp_key][i, j]:
                        matrices_dict[cons_key][i, j] = matrices_dict[comp_key][i, j]
        
        return matrices_dict
    
    @staticmethod
    def _normalize_with_variations(matrices_dict, target_sum, labels):
        """Normalise en préservant les variations"""
        n = len(labels)
        
        for key, matrix in matrices_dict.items():
            current_sum = np.sum(matrix)
            
            if current_sum == target_sum:
                continue
            
            diff = target_sum - current_sum
            
            if diff > 0:
                # Ajouter proportionnellement aux valeurs existantes
                flat_matrix = matrix.flatten()
                if current_sum > 0:
                    probabilities = flat_matrix / current_sum
                else:
                    probabilities = np.ones_like(flat_matrix) / len(flat_matrix)
                
                indices = np.random.choice(len(flat_matrix), diff, p=probabilities)
                for idx in indices:
                    matrix.flat[idx] += 1
            else:
                # Retirer des cellules non nulles, en priorité des petites valeurs
                diff = abs(diff)
                for _ in range(diff):
                    # Trouver les cellules avec au moins 1 élément
                    nonzero_indices = np.argwhere(matrix > 0)
                    if len(nonzero_indices) == 0:
                        break
                    
                    # Donner plus de chance aux petites valeurs d'être réduites
                    nonzero_values = matrix[matrix > 0]
                    if nonzero_values.sum() > 0:
                        # Inverser les probabilités: petites valeurs plus susceptibles
                        inv_probs = 1.0 / (nonzero_values + 1)
                        inv_probs = inv_probs / inv_probs.sum()
                        
                        idx = np.random.choice(len(nonzero_indices), p=inv_probs)
                        i, j = nonzero_indices[idx]
                        matrix[i, j] -= 1
        
        return matrices_dict
    
    @staticmethod
    def _adjust_to_exact_sum(matrix, target_sum, preserve_pattern=True):
        """Ajuste la somme exacte en préservant le pattern"""
        current_sum = np.sum(matrix)
        
        if current_sum == target_sum:
            return matrix
        
        n = matrix.shape[0]
        diff = target_sum - current_sum
        
        if preserve_pattern:
            # Préserver le pattern: ajouter/retirer proportionnellement
            if diff > 0:
                # Ajouter
                flat = matrix.flatten()
                if current_sum > 0:
                    probs = flat / current_sum
                else:
                    probs = np.ones_like(flat) / len(flat)
                
                indices = np.random.choice(len(flat), diff, p=probs)
                for idx in indices:
                    matrix.flat[idx] += 1
            else:
                # Retirer
                diff = abs(diff)
                for _ in range(diff):
                    nonzero = matrix > 0
                    if not nonzero.any():
                        break
                    
                    # Probabilité inverse à la valeur
                    nonzero_values = matrix[nonzero]
                    nonzero_indices = np.argwhere(nonzero)
                    
                    inv_probs = 1.0 / (nonzero_values + 1)
                    inv_probs = inv_probs / inv_probs.sum()
                    
                    idx = np.random.choice(len(nonzero_indices), p=inv_probs)
                    i, j = nonzero_indices[idx]
                    matrix[i, j] -= 1
        else:
            # Ajustement simple
            if diff > 0:
                for _ in range(diff):
                    i = np.random.randint(0, n)
                    j = np.random.randint(0, n)
                    matrix[i, j] += 1
            else:
                diff = abs(diff)
                for _ in range(diff):
                    while True:
                        i = np.random.randint(0, n)
                        j = np.random.randint(0, n)
                        if matrix[i, j] > 0:
                            matrix[i, j] -= 1
                            break
        
        return matrix
    
    # Garder les méthodes de vérification existantes...
    @staticmethod
    def _verify_hierarchy(matrices_dict, labels):
        """Vérifie la hiérarchie"""
        violations = []
        n = len(labels)
        
        hierarchies = [
            ('ml_error', 'zeek_error', 'zeek_error ≤ ml_error'),
            ('zeek_error', 'expert_error', 'expert_error ≤ zeek_error'),
            ('ml_error', 'ml_zeek_comparison', 'ml_zeek_comparison ≤ ml_error'),
            ('ml_error', 'ml_expert_comparison', 'ml_expert_comparison ≤ ml_error'),
            ('zeek_error', 'zeek_expert_comparison', 'zeek_expert_comparison ≤ zeek_error'),
            ('ml_zeek_comparison', 'ml_zeek_consistency', 'ml_zeek_consistency ≤ ml_zeek_comparison'),
            ('ml_expert_comparison', 'ml_expert_consistency', 'ml_expert_consistency ≤ ml_expert_comparison'),
            ('zeek_expert_comparison', 'zeek_expert_consistency', 'zeek_expert_consistency ≤ zeek_expert_comparison'),
        ]
        
        for parent_key, child_key, message in hierarchies:
            if parent_key in matrices_dict and child_key in matrices_dict:
                parent = matrices_dict[parent_key]
                child = matrices_dict[child_key]
                
                for i in range(n):
                    for j in range(n):
                        if child[i, j] > parent[i, j]:
                            violations.append(
                                f"{message}: {child_key}[{i},{j}]={child[i,j]} > "
                                f"{parent_key}[{i},{j}]={parent[i,j]}"
                            )
        
        return violations
    
    @staticmethod
    def check_hierarchy(matrices_dict, labels):
        """Méthode publique pour vérifier la hiérarchie"""
        return HierarchicalMatrixGenerator._verify_hierarchy(matrices_dict, labels)
