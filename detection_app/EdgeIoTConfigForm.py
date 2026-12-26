# detection_app/forms.py - Ajouter/modifier cette classe

class EdgeIoTConfigForm(forms.Form):
    """Formulaire dynamique pour l'analyse Edge-IIoTset"""
    
    ALGORITHMS = [
        ('random_forest', 'Random Forest'),
        ('extra_trees', 'Extra Trees (Рекомендуется)'),
        ('gradient_boosting', 'Gradient Boosting'),
        ('stacking', 'Stacking (GBC + ET) - Лучшая точность'),
    ]
    
    CLASSIFICATION_TYPES = [
        ('multiclass', 'Многоклассовая (15 типов атак)'),
        ('binary', 'Бинарная (Normal/Attack)'),
    ]
    
    analysis_name = forms.CharField(
        label='Название анализа',
        max_length=200,
        initial='Анализ Edge-IIoTset',
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Введите название анализа'
        })
    )
    
    data_mode = forms.ChoiceField(
        label='Режим данных',
        choices=[
            ('train', 'Обучение (65,865 записей)'),
            ('test', 'Тестирование (16,467 записей)')
        ],
        initial='test',
        widget=forms.Select(attrs={
            'class': 'form-select',
            'id': 'data_mode_select'
        })
    )
    
    algorithm = forms.ChoiceField(
        label='Алгоритм ML',
        choices=ALGORITHMS,
        initial='stacking',
        widget=forms.Select(attrs={
            'class': 'form-select',
            'id': 'algorithm_select'
        })
    )
    
    classification_type = forms.ChoiceField(
        label='Тип классификации',
        choices=CLASSIFICATION_TYPES,
        initial='multiclass',
        widget=forms.Select(attrs={
            'class': 'form-select',
            'id': 'classification_select'
        })
    )
    
    sample_size = forms.IntegerField(
        label='Размер выборки',
        min_value=1000,
        max_value=65865,
        initial=10000,
        help_text='Максимум: 65,865 для обучения, 16,467 для тестирования',
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'sample_size_input'
        })
    )
    
    test_size = forms.FloatField(
        label='Размер тестовой выборки (%)',
        min_value=0.1,
        max_value=0.5,
        initial=0.2,
        help_text='От 10% до 50%',
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'step': '0.05',
            'id': 'test_size_input'
        })
    )
    
    random_state = forms.IntegerField(
        label='Random State',
        min_value=0,
        max_value=100,
        initial=42,
        widget=forms.NumberInput(attrs={
            'class': 'form-control'
        })
    )
    
    # Options de conversion
    convert_to_log = forms.BooleanField(
        label='Конвертировать в .log формат (Zeek-like)',
        required=False,
        initial=False,
        widget=forms.CheckboxInput(attrs={
            'class': 'form-check-input'
        })
    )
    
    convert_to_unswnb = forms.BooleanField(
        label='Конвертировать в формат UNSW-NB15',
        required=False,
        initial=False,
        widget=forms.CheckboxInput(attrs={
            'class': 'form-check-input'
        })
    )
    
    # Paramètres avancés pour Random Forest
    rf_n_estimators = forms.IntegerField(
        label='Количество деревьев (Random Forest)',
        min_value=10,
        max_value=500,
        initial=100,
        required=False,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'rf_n_estimators'
        })
    )
    
    rf_max_depth = forms.IntegerField(
        label='Макс. глубина (Random Forest)',
        min_value=1,
        max_value=50,
        initial=10,
        required=False,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'rf_max_depth'
        })
    )
    
    # Paramètres avancés pour Extra Trees
    et_n_estimators = forms.IntegerField(
        label='Количество деревьев (Extra Trees)',
        min_value=10,
        max_value=500,
        initial=100,
        required=False,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'et_n_estimators'
        })
    )
    
    # Paramètres avancés pour Gradient Boosting
    gb_n_estimators = forms.IntegerField(
        label='Количество деревьев (Gradient Boosting)',
        min_value=10,
        max_value=500,
        initial=100,
        required=False,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'gb_n_estimators'
        })
    )
    
    gb_learning_rate = forms.FloatField(
        label='Скорость обучения (Gradient Boosting)',
        min_value=0.01,
        max_value=1.0,
        initial=0.1,
        required=False,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'step': '0.01',
            'id': 'gb_learning_rate'
        })
    )
    
    def clean_sample_size(self):
        sample_size = self.cleaned_data.get('sample_size')
        data_mode = self.cleaned_data.get('data_mode')
        
        if data_mode == 'train' and sample_size > 65865:
            raise forms.ValidationError(f'Размер выборки не может превышать 65,865 для режима обучения')
        if data_mode == 'test' and sample_size > 16467:
            raise forms.ValidationError(f'Размер выборки не может превышать 16,467 для режима тестирования')
        return sample_size