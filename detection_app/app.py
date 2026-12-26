# detection_app/apps.py

from django.apps import AppConfig

class DetectionAppConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'detection_app'
    verbose_name = 'Application de Détection d\'Intrusions'