# detection_app/models.py
from django.db import models
from django.contrib.auth.models import User
import json
from django.utils import timezone
import os

class DataSource(models.Model):
    """Modèle pour les sources de données"""
    DATA_TYPES = [
        ('network', 'Сетевой трафик'),
        ('unswnb_train', 'UNSW-NB15 (Обучение)'),
        ('unswnb_test', 'UNSW-NB15 (Тестирование)'),
        ('custom', 'Пользовательский'),
    ]
    
    FORMATS = [
        ('csv', 'CSV'),
        ('json', 'JSON'),
        ('pcap', 'PCAP'),
        ('zeek', 'Zeek Logs'),
    ]
    
    name = models.CharField(max_length=200, verbose_name="Название набора")
    description = models.TextField(blank=True, verbose_name="Описание")
    data_type = models.CharField(max_length=20, choices=DATA_TYPES, verbose_name="Тип данных")
    format = models.CharField(max_length=20, choices=FORMATS, verbose_name="Формат")
    file_path = models.FileField(upload_to='datasets/', verbose_name="Файл данных")
    file_size = models.IntegerField(default=0, verbose_name="Размер файла (байты)")
    sample_count = models.IntegerField(default=0, verbose_name="Количество образцов")
    has_header = models.BooleanField(default=True, verbose_name="Есть заголовки")
    
    features_count = models.IntegerField(default=0, verbose_name="Количество признаков")
    attack_types = models.JSONField(default=list, blank=True, verbose_name="Типы атак")
    
    uploaded_by = models.ForeignKey(User, on_delete=models.CASCADE, verbose_name="Загрузил")
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="Дата загрузки")
    last_accessed = models.DateTimeField(auto_now=True, verbose_name="Последний доступ")
    
    is_processed = models.BooleanField(default=False, verbose_name="Обработан")
    is_public = models.BooleanField(default=False, verbose_name="Публичный доступ")
    is_training_data = models.BooleanField(default=False, verbose_name="Данные для обучения")
    associated_model = models.CharField(max_length=100, blank=True, verbose_name="Связанная модель")
    
    class Meta:
        verbose_name = "Источник данных"
        verbose_name_plural = "Источники данных"
        ordering = ['-created_at']
    
    def __str__(self):
        return f"{self.name} ({self.data_type})"
    
    def get_file_size_mb(self):
        if self.file_size:
            return round(self.file_size / (1024 * 1024), 2)
        return 0
    
    def get_info(self):
        return {
            'id': self.id,
            'name': self.name,
            'type': self.data_type,
            'samples': self.sample_count,
            'features': self.features_count,
            'size_mb': self.get_file_size_mb(),
            'created': self.created_at.strftime('%d.%m.%Y'),
            'processed': self.is_processed,
            'is_training_data': self.is_training_data,
            'associated_model': self.associated_model,
        }


class AnalysisSession(models.Model):
    """Модель для сессий анализа"""
    STATUS_CHOICES = [
        ('pending', 'В ожидании'),
        ('running', 'Выполняется'),
        ('completed', 'Завершено'),
        ('error', 'Ошибка'),
        ('cancelled', 'Отменено'),
    ]
    
    METHOD_CHOICES = [
        ('ml', 'Машинное обучение'),
        ('zeek', 'Zeek IDS'),
        ('expert', 'Экспертное обнаружение'),
    ]
    
    DATA_SOURCE_CHOICES = [
        ('network', 'Сетевые данные'),
        ('unswnb_train', 'UNSW-NB15 (Обучение)'),
        ('unswnb_test', 'UNSW-NB15 (Тестирование)'),
        ('custom', 'Пользовательские данные'),
    ]
    
    analysis_name = models.CharField(max_length=200, verbose_name="Название анализа")
    description = models.TextField(blank=True, verbose_name="Описание")
    method = models.CharField(max_length=20, choices=METHOD_CHOICES, verbose_name="Метод")
    data_source = models.CharField(max_length=20, choices=DATA_SOURCE_CHOICES, verbose_name="Источник данных")
    
    dataset = models.ForeignKey(DataSource, on_delete=models.SET_NULL, 
                               null=True, blank=True, verbose_name="Набор данных")
    user = models.ForeignKey(User, on_delete=models.CASCADE, verbose_name="Пользователь")
    
    parameters = models.JSONField(default=dict, verbose_name="Параметры анализа")
    
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending', verbose_name="Статус")
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="Дата создания")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="Начало выполнения")
    completed_at = models.DateTimeField(null=True, blank=True, verbose_name="Завершение выполнения")
    
    progress = models.FloatField(default=0.0, verbose_name="Прогресс (%)")
    current_step = models.CharField(max_length=100, blank=True, verbose_name="Текущий шаг")
    
    results = models.JSONField(default=dict, blank=True, verbose_name="Результаты анализа")
    metrics = models.JSONField(default=dict, blank=True, verbose_name="Метрики")
    
    result_file = models.FileField(upload_to='results/', null=True, blank=True, verbose_name="Файл результатов")
    report_file = models.FileField(upload_to='reports/', null=True, blank=True, verbose_name="Файл отчета")
    
    # ============================================================
    # NOUVEAUX CHAMPS POUR L'AGRÉGATION DES RÉSULTATS
    # ============================================================
    confidence_metric = models.CharField(
        max_length=20,
        choices=[
            ('recall', 'Recall (Rappel)'),
            ('precision', 'Precision (Précision)'),
            ('f1_score', 'F1-score (Recommandé)')
        ],
        default='f1_score',
        verbose_name="Метрика для доверия"
    )
    
    threshold = models.FloatField(
        default=0.3,
        verbose_name="Пороговое значение",
        help_text="Seuil de décision (0.0 à 1.0)"
    )
    
    class Meta:
        verbose_name = "Сессия анализа"
        verbose_name_plural = "Сессии анализа"
        ordering = ['-created_at']
    
    def __str__(self):
        return f"{self.analysis_name} ({self.get_method_display()})"
    
    def get_duration(self):
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None
    
    def get_progress_percentage(self):
        return min(100, max(0, int(self.progress * 100)))
    
    def get_results_summary(self):
        if self.results:
            return {
                'accuracy': self.results.get('accuracy', 0),
                'precision': self.results.get('precision', 0),
                'recall': self.results.get('recall', 0),
                'f1_score': self.results.get('f1_score', 0),
            }
        return {}
    
    def get_method_display(self):
        method_map = {
            'ml': 'ML Классификация',
            'zeek': 'Zeek IDS',
            'expert': 'Экспертное обнаружение',
        }
        return method_map.get(self.method, self.method)
    
    def get_data_source_display(self):
        source_map = {
            'network': 'Сетевые данные',
            'unswnb_train': 'UNSW-NB15 (Обучение)',
            'unswnb_test': 'UNSW-NB15 (Тестирование)',
            'custom': 'Пользовательские данные',
        }
        return source_map.get(self.data_source, self.data_source)


class AnalysisResult(models.Model):
    """Модель для хранения результатов анализа"""
    session = models.ForeignKey(AnalysisSession, on_delete=models.CASCADE, verbose_name="Сессия")
    
    accuracy = models.FloatField(verbose_name="Точность")
    precision = models.FloatField(verbose_name="Precision")
    recall = models.FloatField(verbose_name="Recall")
    f1_score = models.FloatField(verbose_name="F1-Score")
    
    false_positives = models.IntegerField(default=0, verbose_name="Ложные срабатывания")
    false_negatives = models.IntegerField(default=0, verbose_name="Пропущенные атаки")
    true_positives = models.IntegerField(default=0, verbose_name="Истинные срабатывания")
    true_negatives = models.IntegerField(default=0, verbose_name="Истинные негативы")
    
    training_time = models.FloatField(null=True, blank=True, verbose_name="Время обучения (с)")
    prediction_time = models.FloatField(null=True, blank=True, verbose_name="Время предсказания (с)")
    total_time = models.FloatField(verbose_name="Общее время (с)")
    
    model_name = models.CharField(max_length=100, verbose_name="Название модели")
    model_parameters = models.JSONField(default=dict, verbose_name="Параметры модели")
    classification_type = models.CharField(max_length=50, verbose_name="Тип классификации")
    
    detected_attacks = models.JSONField(default=dict, verbose_name="Обнаруженные атаки")
    attack_stats = models.JSONField(default=dict, verbose_name="Статистика атак")
    
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="Дата создания")
    
    class Meta:
        verbose_name = "Результат анализа"
        verbose_name_plural = "Результаты анализа"
        ordering = ['-created_at']
    
    def __str__(self):
        return f"Результат {self.session.analysis_name} ({self.model_name})"
    
    def get_metrics_dict(self):
        return {
            'accuracy': self.accuracy,
            'precision': self.precision,
            'recall': self.recall,
            'f1_score': self.f1_score,
            'training_time': self.training_time,
            'prediction_time': self.prediction_time,
            'total_time': self.total_time,
        }


class ActivityLog(models.Model):
    """Модель для журнала активности"""
    ACTIVITY_TYPES = [
        ('data_upload', 'Загрузка данных'),
        ('analysis_start', 'Запуск анализа'),
        ('analysis_complete', 'Завершение анализа'),
        ('result_view', 'Просмотр результатов'),
        ('export', 'Экспорт данных'),
        ('system', 'Системное событие'),
    ]
    
    STATUS_CHOICES = [
        ('success', 'Успешно'),
        ('error', 'Ошибка'),
        ('running', 'Выполняется'),
        ('pending', 'В ожидании'),
    ]
    
    user = models.ForeignKey(User, on_delete=models.CASCADE, verbose_name="Пользователь")
    activity_type = models.CharField(max_length=50, choices=ACTIVITY_TYPES, verbose_name="Тип активности")
    description = models.TextField(verbose_name="Описание")
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, verbose_name="Статус")
    
    session = models.ForeignKey(AnalysisSession, on_delete=models.SET_NULL,
                               null=True, blank=True, verbose_name="Сессия анализа")
    dataset = models.ForeignKey(DataSource, on_delete=models.SET_NULL,
                               null=True, blank=True, verbose_name="Набор данных")
    
    ip_address = models.GenericIPAddressField(null=True, blank=True, verbose_name="IP адрес")
    user_agent = models.TextField(blank=True, verbose_name="User Agent")
    
    timestamp = models.DateTimeField(auto_now_add=True, verbose_name="Время события")
    duration = models.FloatField(null=True, blank=True, verbose_name="Длительность (с)")
    
    error_message = models.TextField(blank=True, verbose_name="Сообщение об ошибке")
    error_traceback = models.TextField(blank=True, verbose_name="Трассировка ошибки")
    
    class Meta:
        verbose_name = "Запись активности"
        verbose_name_plural = "Журнал активности"
        ordering = ['-timestamp']
    
    def __str__(self):
        return f"{self.get_activity_type_display()}: {self.description[:50]}"

# ============================================================================
# MODÈLES POUR LA FUSION
# ============================================================================

class TrainedModel(models.Model):
    """Modèle ML entraîné (ou pré-entraîné)."""
    ALGORITHMS = [
        ('stacking', 'Stacking (GBC+ET)'),
        ('random_forest', 'Random Forest'),
        ('extra_trees', 'Extra Trees'),
        ('gradient_boosting', 'Gradient Boosting'),
    ]
    name = models.CharField(max_length=200)
    algorithm = models.CharField(max_length=50, choices=ALGORITHMS)
    dataset = models.ForeignKey(DataSource, on_delete=models.CASCADE)
    file_path = models.FileField(upload_to='trained_models/', null=True, blank=True)
    is_pretrained = models.BooleanField(default=False)
    metrics = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.name} ({self.algorithm})"


class PredictionSet(models.Model):
    """Ensemble de prédictions ML/Zeek/Expert pour un split."""
    SPLITS = [('Train', 'Train'), ('Test', 'Test'), ('Validation', 'Validation')]
    dataset = models.ForeignKey(DataSource, on_delete=models.CASCADE)
    split = models.CharField(max_length=20, choices=SPLITS)
    file_ml = models.FileField(upload_to='predictions/')
    file_zeek = models.FileField(upload_to='predictions/')
    file_expert = models.FileField(upload_to='predictions/')
    is_pretrained = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.dataset.name} — {self.split}"


class FusionSession(models.Model):
    """Session de fusion ML + Zeek + Expert."""
    analysis_session = models.OneToOneField(AnalysisSession, on_delete=models.CASCADE)
    dataset = models.ForeignKey(DataSource, on_delete=models.CASCADE)
    split = models.CharField(max_length=20)
    threshold = models.FloatField(default=0.31)
    metric = models.CharField(max_length=20, default='f1_score')
    results = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Fusion {self.analysis_session.analysis_name}"