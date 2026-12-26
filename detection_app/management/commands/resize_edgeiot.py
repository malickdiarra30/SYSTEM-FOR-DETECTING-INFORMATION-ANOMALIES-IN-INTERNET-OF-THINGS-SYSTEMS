# detection_app/management/commands/resize_edgeiot.py
import pandas as pd
from django.core.management.base import BaseCommand
from django.conf import settings

class Command(BaseCommand):
    help = 'Redimensionne Edge-IIoTset aux mêmes tailles que UNSW-NB15'
    
    def handle(self, *args, **options):
        source_path = r"D:/dataset/Edge-IIoTset dataset/Selected dataset for ML and DL/DNN-EdgeIIoT-dataset.csv"
        target_train = 65865
        target_test = 16467
        
        self.stdout.write(f"📂 Chargement du fichier: {source_path}")
        df = pd.read_csv(source_path)
        self.stdout.write(f"✅ Taille originale: {len(df)} échantillons")
        
        # Redimensionner train
        df_train = df.sample(n=min(target_train, len(df)), random_state=42)
        self.stdout.write(f"📊 Train redimensionné: {len(df_train)} échantillons")
        
        # Sauvegarder
        train_path = r"D:/dataset/Edge-IIoTset dataset/EdgeIIoT_train.csv"
        df_train.to_csv(train_path, index=False)
        self.stdout.write(f"✅ Train sauvegardé: {train_path}")
        
        self.stdout.write(self.style.SUCCESS(f"🎉 Edge-IIoTset redimensionné avec succès!"))