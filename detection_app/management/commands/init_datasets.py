# detection_app/management/commands/init_datasets.py
from django.core.management.base import BaseCommand
from django.contrib.auth.models import User
from django.conf import settings
from detection_app.models import DataSource
import os

class Command(BaseCommand):
    help = "Crée les DataSource Edge-IIoTset et UNSW-NB15 à partir des dossiers data/"

    def handle(self, *args, **options):
        user = User.objects.first()
        if not user:
            self.stdout.write(self.style.ERROR("Aucun utilisateur en base. Créez un superuser d'abord."))
            return

        base = settings.BASE_DIR

        # Edge-IIoTset (train)
        edgeiot_train_path = os.path.join(base, 'data', 'Edge-IIoT', 'DNN-EdgeIIoT-dataset.csv')
        if os.path.exists(edgeiot_train_path):
            DataSource.objects.get_or_create(
                name="Edge-IIoTset (Обучение)",
                defaults={
                    'description': 'Обучающая выборка Edge-IIoTset (65 865 записей, 15 классов)',
                    'data_type': 'edgeiot_train',
                    'format': 'csv',
                    'file_path': 'data/Edge-IIoT/DNN-EdgeIIoT-dataset.csv',
                    'file_size': os.path.getsize(edgeiot_train_path),
                    'sample_count': 65865,
                    'features_count': 63,
                    'attack_types': [
                        'Normal', 'Backdoor', 'DDoS_HTTP', 'DDoS_ICMP', 'DDoS_TCP', 'DDoS_UDP',
                        'Fingerprinting', 'MITM', 'Password', 'Port_Scanning', 'Ransomware',
                        'SQL_injection', 'Uploading', 'Vulnerability_scanner', 'XSS'
                    ],
                    'uploaded_by': user,
                    'is_public': True,
                    'is_processed': True,
                    'is_training_data': True,
                }
            )
            self.stdout.write(self.style.SUCCESS("✅ Edge-IIoTset (Обучение) créé"))

        # Edge-IIoTset (test)
        edgeiot_test_path = os.path.join(base, 'data', 'Edge-IIoT', 'ML-EdgeIIoT-dataset.csv')
        if os.path.exists(edgeiot_test_path):
            DataSource.objects.get_or_create(
                name="Edge-IIoTset (Анализ)",
                defaults={
                    'description': 'Тестовая выборка Edge-IIoTset (16 467 записей, 15 классов)',
                    'data_type': 'edgeiot_test',
                    'format': 'csv',
                    'file_path': 'data/Edge-IIoT/ML-EdgeIIoT-dataset.csv',
                    'file_size': os.path.getsize(edgeiot_test_path),
                    'sample_count': 16467,
                    'features_count': 63,
                    'attack_types': [
                        'Normal', 'Backdoor', 'DDoS_HTTP', 'DDoS_ICMP', 'DDoS_TCP', 'DDoS_UDP',
                        'Fingerprinting', 'MITM', 'Password', 'Port_Scanning', 'Ransomware',
                        'SQL_injection', 'Uploading', 'Vulnerability_scanner', 'XSS'
                    ],
                    'uploaded_by': user,
                    'is_public': True,
                    'is_processed': True,
                    'is_training_data': False,
                }
            )
            self.stdout.write(self.style.SUCCESS("✅ Edge-IIoTset (Анализ) créé"))

        # UNSW-NB15 (train)
        unswnb_path = os.path.join(base, 'data', 'UNSW-NB15', 'UNSW_NB15_training-set.csv')
        if os.path.exists(unswnb_path):
            DataSource.objects.get_or_create(
                name="UNSW-NB15 (Обучение)",
                defaults={
                    'description': 'Обучающая выборка UNSW-NB15 (65 865 записей, 10 классов)',
                    'data_type': 'unswnb_train',
                    'format': 'csv',
                    'file_path': 'data/UNSW-NB15/UNSW_NB15_training-set.csv',
                    'file_size': os.path.getsize(unswnb_path),
                    'sample_count': 65865,
                    'features_count': 49,
                    'attack_types': [
                        'Normal', 'Generic', 'Exploits', 'Fuzzers', 'DoS',
                        'Reconnaissance', 'Analysis', 'Backdoor', 'Shellcode', 'Worms'
                    ],
                    'uploaded_by': user,
                    'is_public': True,
                    'is_processed': True,
                    'is_training_data': True,
                }
            )
            self.stdout.write(self.style.SUCCESS("✅ UNSW-NB15 (Обучение) créé"))

        # UNSW-NB15 (test)
        DataSource.objects.get_or_create(
            name="UNSW-NB15 (Тестирование)",
            defaults={
                'description': 'Тестовая выборка UNSW-NB15 (16 467 записей, 10 классов)',
                'data_type': 'unswnb_test',
                'format': 'csv',
                'file_path': 'data/UNSW-NB15/UNSW_NB15_training-set.csv',
                'file_size': os.path.getsize(unswnb_path) if os.path.exists(unswnb_path) else 0,
                'sample_count': 16467,
                'features_count': 49,
                'attack_types': [
                    'Normal', 'Generic', 'Exploits', 'Fuzzers', 'DoS',
                    'Reconnaissance', 'Analysis', 'Backdoor', 'Shellcode', 'Worms'
                ],
                'uploaded_by': user,
                'is_public': True,
                'is_processed': True,
                'is_training_data': False,
            }
        )
        self.stdout.write(self.style.SUCCESS("✅ UNSW-NB15 (Тестирование) créé"))

        self.stdout.write(self.style.SUCCESS(
            f"Total DataSource : {DataSource.objects.count()}"
        ))