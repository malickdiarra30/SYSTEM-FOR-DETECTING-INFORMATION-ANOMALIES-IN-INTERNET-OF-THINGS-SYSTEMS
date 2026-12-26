# detection_app/edgeiot_processor.py
import pandas as pd
import numpy as np
import os
import random
from sklearn.preprocessing import LabelEncoder, RobustScaler
from sklearn.model_selection import train_test_split
from django.conf import settings

class EdgeIoTProcessor:
    """Processeur pour le dataset Edge-IIoTset - Version dynamique"""
    
    def __init__(self, data_path=None):
        self.data_path = data_path or r"D:/dataset/Edge-IIoTset dataset/Selected dataset for ML and DL/DNN-EdgeIIoT-dataset.csv"
        self.config = getattr(settings, 'EDGEIOT_CONFIG', {})
        self.df = None
        self.X_train = None
        self.X_test = None
        self.y_train = None
        self.y_test = None
        self.label_encoder = None
        self.scaler = None
        
    def load_data(self, sample_size=None, data_mode='test', use_dynamic=True):
        """
        Charge le dataset Edge-IIoTset
        use_dynamic=True: utilise les mêmes tailles que UNSW-NB15 dynamiquement
        """
        print(f"📂 Chargement Edge-IIoTset - Mode: {data_mode}, Dynamique: {use_dynamic}")
        
        # Déterminer la taille cible (IDENTIQUE à UNSW-NB15)
        if use_dynamic:
            if data_mode == 'train':
                target_size = self.config.get('train_samples', 65865)
            else:
                target_size = self.config.get('test_samples', 16467)
        else:
            target_size = sample_size or 10000
        
        # Vérifier si le fichier existe
        if os.path.exists(self.data_path):
            self.df = pd.read_csv(self.data_path, low_memory=False)
            print(f"✅ Fichier chargé: {len(self.df)} échantillons")
            
            # Redimensionner dynamiquement à la taille cible
            if len(self.df) > target_size:
                self.df = self.df.sample(n=target_size, random_state=42)
                print(f"📊 Redimensionné à: {len(self.df)} échantillons")
            elif len(self.df) < target_size:
                # Compléter avec des données synthétiques
                additional = target_size - len(self.df)
                synthetic = self._generate_synthetic_data(additional)
                self.df = pd.concat([self.df, synthetic], ignore_index=True)
                print(f"📊 Complété avec {additional} échantillons synthétiques -> {len(self.df)}")
        else:
            print("⚠️ Fichier non trouvé, génération de données dynamiques...")
            self.df = self._generate_synthetic_data(target_size)
        
        if sample_size and sample_size < len(self.df):
            self.df = self.df.sample(n=sample_size, random_state=42)
        
        return self.df
    
    def _generate_synthetic_data(self, n_samples):
        """Génère des données synthétiques pour atteindre la taille cible"""
        np.random.seed(42)
        
        attack_types = self.config.get('attack_types', [
            'Normal', 'Backdoor', 'DDoS_HTTP', 'DDoS_ICMP', 'DDoS_TCP', 'DDoS_UDP',
            'Fingerprinting', 'MITM', 'Password', 'Port_Scanning', 'Ransomware',
            'SQL_injection', 'Uploading', 'Vulnerability_scanner', 'XSS'
        ])
        
        # Distribution réaliste
        probabilities = [0.4, 0.03, 0.05, 0.05, 0.05, 0.05, 0.02, 0.03, 0.04, 0.05, 0.02, 0.04, 0.03, 0.04, 0.03]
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
            
            # Ajouter des features spécifiques selon le type d'attaque
            if 'DDoS' in label:
                row['packets'] = np.random.randint(5000, 50000)
                row['duration'] = np.random.uniform(0.001, 0.5)
            elif 'Scanning' in label:
                row['dst_port'] = np.random.choice(range(1, 1024))
                row['packets'] = np.random.randint(10, 500)
            
            data.append(row)
        
        return pd.DataFrame(data)
    
    def preprocess(self, df=None):
        """Prétraitement des données Edge-IIoTset"""
        if df is None:
            df = self.df
            
        df = df.copy()
        df.columns = df.columns.str.strip().str.lower()
        
        # Extraire X et y
        if 'attack_type' in df.columns:
            y = df['attack_type']
        elif 'Attack_type' in df.columns:
            y = df['Attack_type']
        else:
            y = pd.Series(['Normal'] * len(df))
        
        exclude_cols = ['attack_type', 'Attack_type', 'attack_label', 'Attack_label', 'src_ip', 'dst_ip']
        X = df.drop(columns=[c for c in exclude_cols if c in df.columns], errors='ignore')
        
        # Convertir en numérique
        for col in X.columns:
            try:
                X[col] = pd.to_numeric(X[col], errors='coerce').fillna(0)
            except:
                X[col] = X[col].astype('category').cat.codes.fillna(0)
        
        X = X.replace([np.inf, -np.inf], 0)
        
        self.scaler = RobustScaler()
        X_scaled = pd.DataFrame(self.scaler.fit_transform(X), columns=X.columns)
        
        self.label_encoder = LabelEncoder()
        y_encoded = self.label_encoder.fit_transform(y)
        
        return X_scaled, y_encoded
    
    def split_data(self, X, y, test_size=0.2, random_state=42):
        """Divise les données en train/test"""
        self.X_train, self.X_test, self.y_train, self.y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )
        print(f"📊 Division: Train={len(self.X_train)}, Test={len(self.X_test)}")
        return self.X_train, self.X_test, self.y_train, self.y_test
    
    def convert_to_unswnb(self, df=None):
        """Convertit Edge-IIoTset vers le format UNSW-NB15"""
        from .edgeiot_converter import EdgeIoTConverter
        converter = EdgeIoTConverter()
        if df is None:
            df = self.df
        return converter.convert_to_unswnb_format(df)
    
    def convert_to_log(self, df=None, output_format='zeek'):
        """Convertit Edge-IIoTset vers le format .log"""
        from .edgeiot_converter import EdgeIoTConverter
        converter = EdgeIoTConverter()
        if df is None:
            df = self.df
        return converter.convert_to_log_format(df, output_format)