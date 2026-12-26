# detection_app/edgeiot_analyzer.py
import numpy as np
import time
import pandas as pd
import os
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, GradientBoostingClassifier, StackingClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import LabelEncoder, RobustScaler
from sklearn.model_selection import train_test_split
from django.conf import settings
import warnings
warnings.filterwarnings('ignore')

class EdgeIoTAnalyzer:
    """Analyseur pour le dataset Edge-IIoTset avec ML multiclasse"""
    
    def __init__(self):
        self.df = None
        self.X_train = None
        self.X_test = None
        self.y_train = None
        self.y_test = None
        self.label_encoder = None
        self.scaler = None
        self.feature_names = None
        
    def get_dataset_path(self):
        """Retourne le chemin du dataset de manière robuste"""
        # Chemins possibles (ordre de priorité)
        possible_paths = [
            # Chemin relatif depuis le projet
            os.path.join(settings.BASE_DIR, 'data', 'Edge-IIoT', 'DNN-EdgeIIoT-dataset.csv'),
            os.path.join(settings.BASE_DIR, 'data', 'Edge-IloT', 'DNN-EdgelloT-dataset.csv'),
            # Chemin absolu
            r"C:\M_IDS - Copie\data\Edge-IIoT\DNN-EdgeIIoT-dataset.csv",
            r"C:\M_IDS - Copie\data\Edge-IloT\DNN-EdgelloT-dataset.csv",
            # Chemin original
            r"D:/dataset/Edge-IIoTset dataset/Selected dataset for ML and DL/DNN-EdgeIIoT-dataset.csv",
        ]
        
        for path in possible_paths:
            if os.path.exists(path):
                print(f"✅ Dataset trouvé: {path}")
                return path
        
        print("⚠️ Aucun dataset trouvé, utilisation de données synthétiques")
        return None
    
    def load_data(self, data_mode='test', sample_size=None):
        """Charge le dataset Edge-IIoTset"""
        print(f"📂 Chargement des données Edge-IIoTset - Mode: {data_mode}")
        
        file_path = self.get_dataset_path()
        
        if file_path and os.path.exists(file_path):
            self.df = pd.read_csv(file_path, low_memory=False)
            print(f"✅ Fichier chargé: {len(self.df)} échantillons, {len(self.df.columns)} colonnes")
        else:
            print("⚠️ Génération de données synthétiques...")
            self.df = self._generate_synthetic_data(10000)
        
        # Déterminer la colonne des labels
        label_col = None
        for col in ['Attack_type', 'attack_cat', 'Label', 'label']:
            if col in self.df.columns:
                label_col = col
                break
        
        if label_col:
            print(f"✅ Colonne des labels trouvée: '{label_col}'")
            # Renommer pour uniformité
            self.df.rename(columns={label_col: 'Attack_type'}, inplace=True)
        
        # Redimensionner selon le mode
        if data_mode == 'train':
            target_size = 65865
        else:
            target_size = 16467
        
        if sample_size and sample_size < len(self.df):
            target_size = sample_size
        
        if len(self.df) > target_size:
            self.df = self.df.sample(n=target_size, random_state=42)
            print(f"📊 Redimensionné à: {len(self.df)} échantillons")
        
        return self.df
    
    def _generate_synthetic_data(self, n_samples):
        """Génère des données synthétiques (fallback)"""
        np.random.seed(42)
        
        attack_types = [
            'Normal', 'Backdoor', 'DDoS_HTTP', 'DDoS_ICMP', 'DDoS_TCP', 'DDoS_UDP',
            'Fingerprinting', 'MITM', 'Password', 'Port_Scanning', 'Ransomware',
            'SQL_injection', 'Uploading', 'Vulnerability_scanner', 'XSS'
        ]
        
        probabilities = [0.40, 0.03, 0.05, 0.05, 0.05, 0.05, 0.02, 0.03, 0.04, 0.05, 0.02, 0.04, 0.03, 0.04, 0.03]
        probabilities = [p/sum(probabilities) for p in probabilities]
        
        labels = np.random.choice(attack_types, size=n_samples, p=probabilities)
        
        data = []
        for label in labels:
            row = {
                'src_ip': f"192.168.{np.random.randint(1,255)}.{np.random.randint(1,255)}",
                'dst_ip': f"10.0.{np.random.randint(1,255)}.{np.random.randint(1,255)}",
                'src_port': np.random.randint(1024, 65535),
                'dst_port': np.random.randint(1, 65535),
                'protocol': np.random.choice(['tcp', 'udp', 'mqtt', 'modbus']),
                'duration': np.random.uniform(0, 60),
                'packets': np.random.randint(1, 3000),
                'bytes': np.random.randint(64, 100000),
                'Attack_type': label,
                'Attack_label': 0 if label == 'Normal' else 1
            }
            data.append(row)
        
        return pd.DataFrame(data)
    
    def preprocess(self, df=None):
        """Prétraitement des données"""
        if df is None:
            df = self.df
        
        df = df.copy()
        
        # Trouver la colonne des labels
        label_col = None
        for col in ['Attack_type', 'attack_cat', 'Label', 'label']:
            if col in df.columns:
                label_col = col
                break
        
        if label_col:
            y = df[label_col]
        else:
            y = pd.Series(['Normal'] * len(df))
        
        # Colonnes à exclure
        exclude_cols = [label_col] if label_col else []
        exclude_cols += ['Attack_label', 'attack_label', 'Label', 'label', 
                         'src_ip', 'dst_ip', 'timestamp', 'frame.time', 'id']
        
        X = df.drop(columns=[c for c in exclude_cols if c in df.columns], errors='ignore')
        
        # Sauvegarder les noms des colonnes
        self.feature_names = X.columns.tolist()
        print(f"📊 Nombre de features: {len(self.feature_names)}")
        
        # Convertir en numérique
        for col in X.columns:
            try:
                X[col] = pd.to_numeric(X[col], errors='coerce').fillna(0)
            except:
                X[col] = X[col].astype('category').cat.codes.fillna(0)
        
        X = X.replace([np.inf, -np.inf], 0)
        
        # Normalisation
        self.scaler = RobustScaler()
        X_scaled = pd.DataFrame(self.scaler.fit_transform(X), columns=X.columns)
        
        # Encodage des labels
        self.label_encoder = LabelEncoder()
        y_encoded = self.label_encoder.fit_transform(y.astype(str))
        
        print(f"📊 Classes trouvées: {len(self.label_encoder.classes_)}")
        
        return X_scaled, y_encoded
    
    def split_data(self, X, y, test_size=0.2, random_state=42):
        """Divise les données"""
        self.X_train, self.X_test, self.y_train, self.y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )
        print(f"📊 Division: Train={len(self.X_train)}, Test={len(self.X_test)}")
        return self.X_train, self.X_test, self.y_train, self.y_test
    
    def run_analysis(self, session_id, parameters):
        """Exécute l'analyse complète avec les 4 algorithmes"""
        print(f"🚀 Démarrage analyse Edge-IIoTset - Session {session_id}")
        start_time = time.time()
        
        # 1. Chargement des données
        print("📂 Chargement des données...")
        data_mode = parameters.get('data_mode', 'test')
        sample_size = parameters.get('sample_size', None)
        
        df = self.load_data(data_mode=data_mode, sample_size=sample_size)
        
        # 2. Prétraitement
        print("🔧 Prétraitement...")
        X, y = self.preprocess(df)
        
        # 3. Division train/test
        test_size = parameters.get('test_size', 0.2)
        self.split_data(X, y, test_size=test_size, random_state=parameters.get('random_state', 42))
        
        # 4. Entraînement des 4 algorithmes
        print("🌲 Entraînement des 4 algorithmes...")
        
        results = {}
        
        # Random Forest
        print("   - Random Forest...")
        results['Random Forest'] = self._train_random_forest()
        
        # Extra Trees
        print("   - Extra Trees...")
        results['Extra Trees'] = self._train_extra_trees()
        
        # Gradient Boosting
        print("   - Gradient Boosting...")
        results['Gradient Boosting'] = self._train_gradient_boosting()
        
        # Stacking
        print("   - Stacking (GBC+ET)...")
        results['Stacking (GBC+ET)'] = self._train_stacking()
        
        # 5. Calcul des métriques pour l'affichage
        detailed_metrics = []
        for name, res in results.items():
            detailed_metrics.append({
                'model_name': name,
                'accuracy': round(res['accuracy'], 2),
                'precision': round(res['precision'], 2),
                'recall': round(res['recall'], 2),
                'f1_score': round(res['f1_score'], 2),
                'training_time': round(res.get('training_time', 0), 2),
                'prediction_time': round(res.get('prediction_time', 0), 2)
            })
        
        # 6. Statistiques par type d'attaque
        class_labels = self.label_encoder.classes_.tolist() if self.label_encoder else []
        best_model = results.get('Stacking (GBC+ET)', {})
        y_pred_best = best_model.get('predictions', np.zeros(len(self.y_test)))
        
        attack_stats = self._calculate_attack_stats(self.y_test, y_pred_best, class_labels)
        
        total_time = time.time() - start_time
        
        print(f"✅ Analyse terminée en {total_time:.2f} secondes")
        
        return {
            'results': detailed_metrics,
            'attack_stats': attack_stats,
            'total_samples': len(self.X_test),
            'total_time': total_time,
            'class_labels': class_labels
        }
    
    def _train_random_forest(self):
        """Entraîne Random Forest"""
        start = time.time()
        model = RandomForestClassifier(
            n_estimators=100, 
            max_depth=20, 
            random_state=42, 
            n_jobs=-1,
            bootstrap=True
        )
        model.fit(self.X_train, self.y_train)
        train_time = time.time() - start
        
        pred_start = time.time()
        y_pred = model.predict(self.X_test)
        pred_time = time.time() - pred_start
        
        return {
            'model': model,
            'predictions': y_pred,
            'accuracy': accuracy_score(self.y_test, y_pred) * 100,
            'precision': precision_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'recall': recall_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'f1_score': f1_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'training_time': train_time,
            'prediction_time': pred_time
        }
    
    def _train_extra_trees(self):
        """Entraîne Extra Trees"""
        start = time.time()
        model = ExtraTreesClassifier(
            n_estimators=100, 
            random_state=42, 
            n_jobs=-1,
            max_depth=95
        )
        model.fit(self.X_train, self.y_train)
        train_time = time.time() - start
        
        pred_start = time.time()
        y_pred = model.predict(self.X_test)
        pred_time = time.time() - pred_start
        
        return {
            'model': model,
            'predictions': y_pred,
            'accuracy': accuracy_score(self.y_test, y_pred) * 100,
            'precision': precision_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'recall': recall_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'f1_score': f1_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'training_time': train_time,
            'prediction_time': pred_time
        }
    
    def _train_gradient_boosting(self):
        """Entraîne Gradient Boosting"""
        start = time.time()
        model = GradientBoostingClassifier(
            n_estimators=100, 
            learning_rate=0.1, 
            max_depth=3, 
            random_state=42
        )
        model.fit(self.X_train, self.y_train)
        train_time = time.time() - start
        
        pred_start = time.time()
        y_pred = model.predict(self.X_test)
        pred_time = time.time() - pred_start
        
        return {
            'model': model,
            'predictions': y_pred,
            'accuracy': accuracy_score(self.y_test, y_pred) * 100,
            'precision': precision_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'recall': recall_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'f1_score': f1_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'training_time': train_time,
            'prediction_time': pred_time
        }
    
    def _train_stacking(self):
        """Entraîne Stacking (GBC + ET)"""
        start = time.time()
        base_models = [
            ('gbc', GradientBoostingClassifier(n_estimators=100, learning_rate=0.1, max_depth=3, random_state=42)),
            ('et', ExtraTreesClassifier(n_estimators=100, random_state=42, n_jobs=-1, max_depth=95))
        ]
        meta_model = LogisticRegression(max_iter=1000, random_state=42)
        
        model = StackingClassifier(
            estimators=base_models, 
            final_estimator=meta_model, 
            cv=5, 
            n_jobs=-1,
            stack_method='predict_proba'
        )
        model.fit(self.X_train, self.y_train)
        train_time = time.time() - start
        
        pred_start = time.time()
        y_pred = model.predict(self.X_test)
        pred_time = time.time() - pred_start
        
        return {
            'model': model,
            'predictions': y_pred,
            'accuracy': accuracy_score(self.y_test, y_pred) * 100,
            'precision': precision_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'recall': recall_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'f1_score': f1_score(self.y_test, y_pred, average='weighted', zero_division=0) * 100,
            'training_time': train_time,
            'prediction_time': pred_time
        }
    
    def _calculate_attack_stats(self, y_true, y_pred, class_labels):
        """Calcule les statistiques par type d'attaque"""
        attack_stats = []
        
        for idx, attack in enumerate(class_labels):
            true_count = int(np.sum(y_true == idx))
            pred_count = int(np.sum(y_pred == idx))
            correct = int(np.sum((y_true == idx) & (y_pred == idx)))
            
            accuracy = round((correct / max(true_count, 1)) * 100, 2)
            
            attack_stats.append({
                'attack_type': attack,
                'true_count': true_count,
                'ml_count': pred_count,
                'accuracy': accuracy
            })
        
        return attack_stats