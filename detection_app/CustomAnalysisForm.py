# detection_app/forms.py

from django import forms

class CustomAnalysisForm(forms.Form):
    """Formulaire pour l'analyse de données personnalisées"""
    analysis_name = forms.CharField(
        label='Название анализа',
        max_length=100,
        initial='Анализ пользовательских данных'
    )
    
    analysis_type = forms.ChoiceField(
        label='Тип анализа',
        choices=[
            ('signature', 'Сигнатурный анализ'),
            ('statistical', 'Статистический анализ'),
            ('behavioral', 'Поведенческий анализ'),
            ('hybrid', 'Гибридный анализ'),
        ],
        initial='hybrid'
    )
    
    preprocessing = forms.ChoiceField(
        label='Предобработка данных',
        choices=[
            ('none', 'Без предобработки'),
            ('basic', 'Базовая очистка'),
            ('advanced', 'Расширенная обработка'),
            ('unswnb', 'Конвертация в UNSW-NB15 формат'),
        ],
        initial='advanced'
    )
    
    sample_size = forms.IntegerField(
        label='Размер выборки',
        min_value=100,
        max_value=1000000,
        initial=5000,
        help_text='Количество записей для анализа'
    )
    
    custom_file = forms.FileField(
        label='Файл данных',
        required=False,
        help_text='Загрузите файл для анализа'
    )