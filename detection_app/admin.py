# detection_app/admin.py

from django.contrib import admin
from django.utils.html import format_html
from .models import DataSource, AnalysisSession, AnalysisResult, ActivityLog

@admin.register(DataSource)
class DataSourceAdmin(admin.ModelAdmin):
    """Admin pour les sources de données"""
    list_display = ['name', 'data_type', 'uploaded_by', 'sample_count', 'created_at']
    list_filter = ['data_type', 'format', 'is_processed', 'created_at']
    search_fields = ['name', 'description', 'uploaded_by__username']
    readonly_fields = ['file_size', 'sample_count', 'created_at', 'last_accessed']
    
    fieldsets = (
        ('Основная информация', {
            'fields': ('name', 'description', 'data_type', 'format')
        }),
        ('Файл данных', {
            'fields': ('file_path', 'file_size', 'has_header')
        }),
        ('Метрики', {
            'fields': ('sample_count', 'features_count', 'attack_types')
        }),
        ('Статус и доступ', {
            'fields': ('is_processed', 'is_public', 'uploaded_by')
        }),
        ('Даты', {
            'fields': ('created_at', 'last_accessed')
        }),
    )


@admin.register(AnalysisSession)
class AnalysisSessionAdmin(admin.ModelAdmin):
    """Admin pour les sessions d'analyse"""
    list_display = ['analysis_name', 'method', 'data_source', 'user', 'status', 'progress_display', 'created_at']
    list_filter = ['method', 'data_source', 'status', 'created_at']
    search_fields = ['analysis_name', 'user__username', 'description']
    readonly_fields = ['created_at', 'started_at', 'completed_at', 'progress']
    
    def progress_display(self, obj):
        """Afficher la progression en pourcentage"""
        return f"{obj.get_progress_percentage()}%"
    progress_display.short_description = 'Прогресс'
    
    fieldsets = (
        ('Основная информация', {
            'fields': ('analysis_name', 'description', 'method', 'data_source', 'user')
        }),
        ('Данные', {
            'fields': ('dataset',)
        }),
        ('Параметры', {
            'fields': ('parameters',)
        }),
        ('Статус и прогресс', {
            'fields': ('status', 'progress', 'current_step')
        }),
        ('Результаты', {
            'fields': ('results', 'metrics')
        }),
        ('Файлы', {
            'fields': ('result_file', 'report_file')
        }),
        ('Даты', {
            'fields': ('created_at', 'started_at', 'completed_at')
        }),
    )


@admin.register(AnalysisResult)
class AnalysisResultAdmin(admin.ModelAdmin):
    """Admin pour les résultats d'analyse"""
    list_display = ['model_name', 'session', 'accuracy_display', 'f1_score_display', 'total_time', 'created_at']
    list_filter = ['classification_type', 'created_at']
    search_fields = ['model_name', 'session__analysis_name']
    readonly_fields = ['created_at']
    
    def accuracy_display(self, obj):
        """Afficher la précision en pourcentage"""
        return f"{obj.accuracy:.1%}"
    accuracy_display.short_description = 'Точность'
    
    def f1_score_display(self, obj):
        """Afficher le F1-Score"""
        return f"{obj.f1_score:.3f}"
    f1_score_display.short_description = 'F1-Score'
    
    fieldsets = (
        ('Информация о сессии', {
            'fields': ('session',)
        }),
        ('Основные метрики', {
            'fields': ('accuracy', 'precision', 'recall', 'f1_score')
        }),
        ('Матрица ошибок', {
            'fields': ('true_positives', 'true_negatives', 'false_positives', 'false_negatives')
        }),
        ('Время выполнения', {
            'fields': ('training_time', 'prediction_time', 'total_time')
        }),
        ('Детали модели', {
            'fields': ('model_name', 'model_parameters', 'classification_type')
        }),
        ('Статистика атак', {
            'fields': ('detected_attacks', 'attack_stats')
        }),
        ('Дата', {
            'fields': ('created_at',)
        }),
    )


@admin.register(ActivityLog)
class ActivityLogAdmin(admin.ModelAdmin):
    """Admin pour le journal d'activité"""
    list_display = ['activity_type_display', 'user', 'description_short', 'status_display', 'timestamp']
    list_filter = ['activity_type', 'status', 'timestamp']
    search_fields = ['description', 'user__username', 'ip_address']
    readonly_fields = ['timestamp']
    
    def activity_type_display(self, obj):
        """Afficher le type d'activité"""
        return obj.get_activity_type_display()
    activity_type_display.short_description = 'Тип активности'
    
    def description_short(self, obj):
        """Description courte"""
        return obj.description[:50] + '...' if len(obj.description) > 50 else obj.description
    description_short.short_description = 'Описание'
    
    def status_display(self, obj):
        """Afficher le statut avec couleur"""
        colors = {
            'success': 'green',
            'error': 'red',
            'running': 'orange',
            'pending': 'gray',
        }
        color = colors.get(obj.status, 'black')
        return format_html(
            '<span style="color: {};">{}</span>',
            color,
            obj.get_status_display()
        )
    status_display.short_description = 'Статус'
    
    fieldsets = (
        ('Основная информация', {
            'fields': ('user', 'activity_type', 'description', 'status')
        }),
        ('Связанные объекты', {
            'fields': ('session', 'dataset')
        }),
        ('Дополнительная информация', {
            'fields': ('ip_address', 'user_agent', 'duration')
        }),
        ('Ошибки (если есть)', {
            'fields': ('error_message', 'error_traceback'),
            'classes': ('collapse',)
        }),
        ('Время', {
            'fields': ('timestamp',)
        }),
    )
    
    def has_add_permission(self, request):
        """Interdire l'ajout via l'admin"""
        return False
    
    def has_change_permission(self, request, obj=None):
        """Interdire la modification via l'admin"""
        return False


# Personnaliser l'interface d'admin
admin.site.site_header = "IDS System Administration"
admin.site.site_title = "IDS System Admin"
admin.site.index_title = "Welcome to IDS System Administration"