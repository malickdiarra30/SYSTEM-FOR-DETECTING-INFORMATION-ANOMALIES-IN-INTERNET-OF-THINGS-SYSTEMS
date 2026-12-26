from .models import AnalysisSession, TrainedModel   # ← AJOUTER Train
# detection_app/forms.py
from django import forms
from .models import AnalysisSession, TrainedModel   # ← AJOUTER TrainedModel

# ============================================================================
# FORMULAIRES SPÉCIFIQUES POUR CHAQUE TYPE DE DONNÉES
# ============================================================================

class UNSWTrainForm(forms.Form):
    """Formulaire pour entraîner un nouveau modèle sur UNSW-NB15"""
    
    ALGORITHMS = [
        ('stacking', 'Stacking (GBC + ExtraTrees) - Рекомендуется'),
        ('gbc', 'Gradient Boosting Classifier'),
        ('et', 'Extra Trees Classifier'),
        ('rf', 'Random Forest'),
        ('xgb', 'XGBoost'),
    ]
    
    analysis_name = forms.CharField(
        label='Название анализа',
        max_length=200,
        initial='Обучение ML модели на UNSW-NB15',
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Например: Обучение модели на UNSW-NB15'
        })
    )
    
    train_size = forms.IntegerField(
        label='Размер обучающих данных (%)',
        min_value=50,
        max_value=90,
        initial=70,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'train_size_input'
        })
    )
    
    test_size = forms.IntegerField(
        label='Размер тестовых данных (%)',
        min_value=10,
        max_value=50,
        initial=30,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'test_size_input'
        })
    )
    
    algorithm = forms.ChoiceField(
        label='Алгоритм ML',
        choices=ALGORITHMS,
        initial='stacking',
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    random_state = forms.IntegerField(
        label='Случайное начальное число',
        min_value=0,
        max_value=100,
        initial=42,
        required=False,
        widget=forms.NumberInput(attrs={'class': 'form-control'})
    )
    
    cross_validation = forms.BooleanField(
        label='Использовать кросс-валидацию',
        initial=True,
        required=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    save_model = forms.BooleanField(
        label='Сохранить модель после обучения',
        initial=True,
        required=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )


class UNSWTestForm(forms.Form):
    """Formulaire pour tester un modèle pré-entraîné sur UNSW-NB15"""
    
    PRETRAINED_MODELS = [
        ('stacking_unsw', 'Stacking - Модель UNSW-NB15 (точность: 95.2%)'),
        ('gbc_unsw', 'Gradient Boosting - Модель UNSW-NB15 (точность: 93.8%)'),
        ('et_unsw', 'Extra Trees - Модель UNSW-NB15 (точность: 94.5%)'),
        ('combined', 'Комбинированная модель (точность: 92.1%)'),
    ]
    
    analysis_name = forms.CharField(
        label='Название теста',
        max_length=200,
        initial='Тестирование предобученной модели UNSW-NB15',
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Например: Тест модели на данных UNSW-NB15'
        })
    )
    
    test_dataset = forms.ChoiceField(
        label='Тестовый набор данных',
        choices=[
            ('unsw_test', 'UNSW-NB15 Test Set (16,467 записей)'),
            ('unsw_full', 'UNSW-NB15 Полный набор (82,332 записей)'),
            ('custom_test', 'Пользовательский тестовый набор'),
        ],
        initial='unsw_test',
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    model_selection = forms.ChoiceField(
        label='Предобученная модель',
        choices=PRETRAINED_MODELS,
        initial='stacking_unsw',
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    generate_report = forms.BooleanField(
        label='Сгенерировать детальный отчет',
        initial=True,
        required=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    include_matrices = forms.BooleanField(
        label='Включить матрицы ошибок',
        initial=True,
        required=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    include_histograms = forms.BooleanField(
        label='Включить гистограммы',
        initial=True,
        required=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )


class NetworkAnalysisForm(forms.Form):
    """Formulaire pour l'analyse réseau"""
    
    INTERFACE_CHOICES = [
        ('eth0', 'eth0 (Ethernet)'),
        ('wlan0', 'wlan0 (Wi-Fi)'),
        ('any', 'Любой доступный интерфейс'),
        ('loopback', 'Loopback'),
    ]
    
    PROTOCOLS = [
        ('tcp', 'TCP'),
        ('udp', 'UDP'),
        ('icmp', 'ICMP'),
        ('all', 'Все протоколы'),
    ]
    
    analysis_name = forms.CharField(
        label='Название анализа',
        max_length=200,
        initial='Анализ сетевых данных',
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Например: Анализ сетевого трафика от 12 декабря'
        })
    )
    
    data_source = forms.ChoiceField(
        label='Источник данных',
        choices=[
            ('capture', 'Захват в реальном времени'),
            ('pcap', 'Файл PCAP'),
            ('log', 'Файл лога (Zeek, Suricata)'),
            ('netflow', 'Поток NetFlow'),
        ],
        initial='capture',
        widget=forms.Select(attrs={
            'class': 'form-control',
            'id': 'data_source_select'
        })
    )
    
    # Для захвата в реальном времени
    interface = forms.ChoiceField(
        label='Сетевой интерфейс',
        choices=INTERFACE_CHOICES,
        initial='eth0',
        required=False,
        widget=forms.Select(attrs={
            'class': 'form-control',
            'id': 'interface_select'
        })
    )
    
    duration = forms.IntegerField(
        label='Длительность захвата (секунд)',
        min_value=10,
        max_value=3600,
        initial=60,
        required=False,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'duration_input'
        })
    )
    
    # Для файла PCAP
    pcap_file = forms.FileField(
        label='Файл PCAP',
        required=False,
        widget=forms.FileInput(attrs={
            'class': 'form-control',
            'id': 'pcap_file_input',
            'accept': '.pcap,.pcapng,.cap'
        })
    )
    
    # Для файла лога
    log_file = forms.FileField(
        label='Файл лога',
        required=False,
        widget=forms.FileInput(attrs={
            'class': 'form-control',
            'id': 'log_file_input',
            'accept': '.log,.txt,.json'
        })
    )
    
    packet_limit = forms.IntegerField(
        label='Лимит пакетов',
        min_value=100,
        max_value=1000000,
        initial=10000,
        required=False,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'packet_limit_input'
        })
    )
    
    protocols = forms.MultipleChoiceField(
        label='Протоколы для анализа',
        choices=PROTOCOLS,
        initial=['tcp', 'udp'],
        widget=forms.SelectMultiple(attrs={
            'class': 'form-control',
            'id': 'protocols_select'
        })
    )
    
    filter_expression = forms.CharField(
        label='Фильтр BPF',
        max_length=200,
        required=False,
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'id': 'filter_input',
            'placeholder': 'Пример: port 80 или host 192.168.1.1'
        })
    )
    
    detect_anomalies = forms.BooleanField(
        label='Обнаружение аномалий в реальном времени',
        initial=True,
        required=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    save_packets = forms.BooleanField(
        label='Сохранить захваченные пакеты',
        initial=False,
        required=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )


class CustomDataForm(forms.Form):
    """Formulaire pour données personnalisées"""
    
    analysis_name = forms.CharField(
        label='Название анализа',
        max_length=200,
        initial='Анализ пользовательских данных',
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Мой анализ пользовательских данных'
        })
    )
    
    data_file = forms.FileField(
        label='Файл данных',
        required=True,
        widget=forms.FileInput(attrs={
            'class': 'form-control',
            'accept': '.csv,.xlsx,.xls,.json,.parquet'
        })
    )
    
    file_type = forms.ChoiceField(
        label='Тип файла',
        choices=[
            ('csv', 'CSV'),
            ('excel', 'Excel'),
            ('json', 'JSON'),
            ('parquet', 'Parquet'),
        ],
        initial='csv',
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    delimiter = forms.CharField(
        label='Разделитель (только для CSV)',
        max_length=5,
        initial=',',
        required=False,
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': ','
        })
    )
    
    has_labels = forms.BooleanField(
        label='Данные имеют метки классов',
        initial=True,
        required=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    label_column = forms.CharField(
        label='Столбец меток',
        max_length=100,
        required=False,
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'attack_cat или label'
        })
    )
    
    sample_size = forms.IntegerField(
        label='Размер выборки',
        min_value=100,
        max_value=1000000,
        initial=10000,
        required=False,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'placeholder': 'Оставьте пустым для использования всех данных'
        })
    )
    
    train_test_split = forms.IntegerField(
        label='Разделение обучение/тест (%)',
        min_value=50,
        max_value=90,
        initial=70,
        widget=forms.NumberInput(attrs={'class': 'form-control'})
    )
    
    preprocessing = forms.MultipleChoiceField(
        label='Предобработка',
        choices=[
            ('normalize', 'Нормализация'),
            ('scale', 'Масштабирование'),
            ('encode', 'Кодирование категориальных данных'),
            ('impute', 'Заполнение пропущенных значений'),
            ('select', 'Отбор признаков'),
        ],
        initial=['normalize', 'encode'],
        widget=forms.SelectMultiple(attrs={'class': 'form-control'})
    )


# ============================================================================
# FORMULAIRES EXISTANTS (NE PAS MODIFIER)
# ============================================================================

class MLAnalysisForm(forms.Form):
    """Formulaire pour l'analyse ML avec sélection de modèles pré-entraînés"""
    
    DATA_SOURCES = [
        ('network', 'Сетевые данные (16,000)'),
        ('unswnb_train', 'UNSW-NB15 Обучение (65,865)'),
        ('unswnb_test', 'UNSW-NB15 Тестирование (16,467)'),
        ('custom', 'Пользовательские данные'),
    ]
    
    CLASSIFICATION_TYPES = [
        ('multiclass', 'Многоклассовая классификация'),
        ('binary', 'Бинарная классификация'),
        ('hierarchical', 'Иерархическая классификация'),
        ('ensemble', 'Ансамблевое обучение'),
    ]
    
    ML_MODELS = [
        ('gbc', 'Gradient Boosting Classifier'),
        ('rf', 'Random Forest'),
        ('et', 'Extra Trees'),
        ('svm', 'Support Vector Machine'),
        ('knn', 'K-Nearest Neighbors'),
        ('mlp', 'Neural Network (MLP)'),
        ('lr', 'Logistic Regression'),
        ('stacking', 'Stacking (GBC+ET)'),
        ('voting', 'Voting Classifier'),
        ('bagging', 'Bagging'),
        ('boosting', 'AdaBoost'),
    ]
    
    PRETRAINED_MODELS = [
        ('pretrained_random_forest', 'Random Forest (Предобученная)'),
        ('pretrained_gradient_boosting', 'Gradient Boosting (Предобученная)'),
        ('pretrained_extra_trees', 'Extra Trees (Предобученная)'),
        ('pretrained_svm', 'SVM (Предобученная)'),
        ('pretrained_stacking', 'Stacking (Предобученная)'),
    ]
    
    analysis_name = forms.CharField(
        max_length=100,
        required=True,
        label="Название анализа",
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Пример: ML анализ сетевых данных'
        })
    )
    
    data_source = forms.ChoiceField(
        choices=DATA_SOURCES,
        initial='network',
        label="Источник данных",
        widget=forms.Select(attrs={
            'class': 'form-control',
            'onchange': 'updateSampleSizeOptions()'
        })
    )
    
    classification_type = forms.ChoiceField(
        choices=CLASSIFICATION_TYPES,
        initial='multiclass',
        label="Тип классификации",
        widget=forms.Select(attrs={
            'class': 'form-control',
            'onchange': 'updateModelOptions()'
        })
    )
    
    model_selection_type = forms.ChoiceField(
        choices=[
            ('new_model', 'Новая модель'),
            ('pretrained_model', 'Предобученная модель')
        ],
        initial='new_model',
        label="Тип модели",
        widget=forms.Select(attrs={
            'class': 'form-control',
            'onchange': 'toggleModelSelection()'
        })
    )
    
    model_type = forms.ChoiceField(
        choices=ML_MODELS,
        initial='gbc',
        label="Алгоритм ML",
        widget=forms.Select(attrs={
            'class': 'form-control',
            'id': 'model_type_select'
        })
    )
    
    pretrained_model = forms.ChoiceField(
        choices=PRETRAINED_MODELS,
        initial='pretrained_random_forest',
        required=False,
        label="Предобученная модель",
        widget=forms.Select(attrs={
            'class': 'form-control',
            'id': 'pretrained_model_select'
        })
    )
    
    sample_size = forms.IntegerField(
        min_value=100,
        max_value=100000,
        initial=16000,
        label="Размер выборки",
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'sample_size_input'
        })
    )
    
    test_size = forms.FloatField(
        min_value=0.1,
        max_value=0.5,
        initial=0.2,
        label="Размер тестовой выборки",
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'step': '0.05',
            'id': 'test_size_input'
        })
    )
    
    random_state = forms.IntegerField(
        min_value=0,
        max_value=100,
        initial=42,
        label="Random State",
        widget=forms.NumberInput(attrs={
            'class': 'form-control'
        })
    )
    
    n_estimators = forms.IntegerField(
        min_value=10,
        max_value=1000,
        initial=100,
        required=False,
        label="Количество оценщиков (для ансамблевых методов)",
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'n_estimators_input'
        })
    )
    
    max_depth = forms.IntegerField(
        min_value=1,
        max_value=50,
        initial=3,
        required=False,
        label="Максимальная глубина дерева",
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'max_depth_input'
        })
    )
    
    learning_rate = forms.FloatField(
        min_value=0.01,
        max_value=1.0,
        initial=0.1,
        required=False,
        label="Скорость обучения",
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'step': '0.01',
            'id': 'learning_rate_input'
        })
    )
    
    cross_validation = forms.ChoiceField(
        choices=[(3, '3-fold'), (5, '5-fold'), (10, '10-fold')],
        initial=10,
        label="Кросс-валидация",
        widget=forms.Select(attrs={
            'class': 'form-control'
        })
    )
    
    use_pretrained = forms.BooleanField(
        initial=False,
        required=False,
        label="Использовать предобученную модель",
        widget=forms.CheckboxInput(attrs={
            'class': 'form-check-input',
            'id': 'use_pretrained_checkbox',
            'onchange': 'togglePretrainedOptions()'
        })
    )
    
    selected_model = forms.CharField(
        max_length=100,
        required=False,
        label="Выбранная модель",
        widget=forms.HiddenInput(attrs={
            'id': 'selected_model_input'
        })
    )
    
    custom_file = forms.FileField(
        required=False,
        label="CSV файл с данными",
        widget=forms.FileInput(attrs={
            'class': 'form-control',
            'accept': '.csv',
            'id': 'custom_file_input'
        })
    )


class ExpertAnalysisForm(forms.Form):
    """Formulaire pour l'analyse experte"""
    
    analysis_name = forms.CharField(
        max_length=100,
        required=True,
        label="Название анализа",
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Пример: Экспертный анализ сетевых данных'
        })
    )
    
    data_source = forms.ChoiceField(
        choices=MLAnalysisForm.DATA_SOURCES,
        initial='network',
        label="Источник данных",
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    classification_type = forms.ChoiceField(
        choices=MLAnalysisForm.CLASSIFICATION_TYPES,
        initial='binary',
        label="Тип классификации",
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    sample_size = forms.IntegerField(
        min_value=100,
        max_value=100000,
        initial=16000,
        label="Размер выборки",
        widget=forms.NumberInput(attrs={'class': 'form-control'})
    )
    
    strictness = forms.ChoiceField(
        choices=[
            ('low', 'Низкая'),
            ('medium', 'Средняя'),
            ('high', 'Высокая')
        ],
        initial='medium',
        label="Строгость правил",
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    ruleset = forms.ChoiceField(
        choices=[
            ('default', 'Стандартная'),
            ('comprehensive', 'Расширенная'),
            ('custom', 'Пользовательская')
        ],
        initial='default',
        label="База правил",
        widget=forms.Select(attrs={'class': 'form-control'})
    )


class ZeekAnalysisForm(forms.Form):
    """Formulaire pour l'analyse Zeek"""
    
    # ... autres champs existants ...
    
    # Nouveaux champs pour les fichiers
    file_source = forms.ChoiceField(
        choices=[
            ('capture', 'Захват в реальном времени'),
            ('pcap', 'PCAP файл'),
            ('log', 'Лог файл'),
        ],
        initial='capture',
        label="Источник данных",
        widget=forms.RadioSelect(attrs={'class': 'form-check-input'})
    )
    
    pcap_file = forms.FileField(
        required=False,
        label="PCAP файл",
        widget=forms.FileInput(attrs={
            'class': 'form-control',
            'accept': '.pcap,.pcapng,.cap'
        })
    )
    
    log_file = forms.FileField(
        required=False,
        label="Лог файл",
        widget=forms.FileInput(attrs={
            'class': 'form-control',
            'accept': '.log,.txt,.json'
        })
    )
    
    file_packet_limit = forms.IntegerField(
        min_value=100,
        max_value=1000000,
        initial=10000,
        required=False,
        label="Лимит пакетов для файла",
        widget=forms.NumberInput(attrs={'class': 'form-control'})
    )
    
    parse_metadata = forms.BooleanField(
        initial=True,
        required=False,
        label="Извлечь метаданные из файла",
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    analysis_name = forms.CharField(
        max_length=100,
        required=True,
        label="Название анализа",
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Пример: Zeek анализ сетевого трафика'
        })
    )
    
    classification_type = forms.ChoiceField(
        choices=MLAnalysisForm.CLASSIFICATION_TYPES,
        initial='binary',
        label="Тип классификации",
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    interface = forms.ChoiceField(
        choices=[
            ('eth0', 'eth0 (Ethernet)'),
            ('wlan0', 'wlan0 (Wi-Fi)'),
            ('any', 'Любой доступный'),
        ],
        initial='any',
        label="Сетевой интерфейс",
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    duration = forms.IntegerField(
        min_value=10,
        max_value=3600,
        initial=60,
        label="Длительность захвата (секунды)",
        widget=forms.NumberInput(attrs={'class': 'form-control'})
    )
    
    convert_to_unswnb = forms.BooleanField(
        initial=True,
        required=False,
        label="Конвертировать в формат UNSW-NB15 для ML анализа",
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    filter = forms.CharField(
        required=False,
        label="Фильтр трафика",
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Например: tcp port 80'
        })
    )
    
    zeek_scripts = forms.MultipleChoiceField(
        choices=[
            ('default', 'Стандартные'),
            ('http', 'HTTP анализ'),
            ('dns', 'DNS анализ'),
            ('ssl', 'SSL/TLS анализ'),
            ('ssh', 'SSH анализ'),
            ('files', 'Анализ файлов'),
        ],
        initial=['default'],
        required=False,
        label="Скрипты Zeek",
        widget=forms.SelectMultiple(attrs={
            'class': 'form-control',
            'size': '4'
        })
    )
    
    log_level = forms.ChoiceField(
        choices=[
            ('minimal', 'Минимальный'),
            ('normal', 'Нормальный'),
            ('detailed', 'Детальный'),
        ],
        initial='normal',
        label="Уровень детализации логов",
        widget=forms.Select(attrs={'class': 'form-control'})
    )


class UNSWNBAnalysisForm(forms.Form):
    ANALYSIS_TYPES = [
        ('unswnb_train', 'Данные обучения (65,865 записей)'),
        ('unswnb_test', 'Данные тестирования (16,467 записей)'),
    ]
    
    analysis_name = forms.CharField(
        max_length=100,
        required=True,
        label="Название анализа",
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Пример: Анализ UNSW-NB15'
        })
    )
    
    data_source = forms.ChoiceField(
        choices=ANALYSIS_TYPES,
        initial='unswnb_train',
        label="Тип данных",
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    use_preprocessing = forms.BooleanField(
        initial=True,
        required=False,
        label="Применить предобработку данных",
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )


class CustomAnalysisForm(forms.Form):
    """Formulaire pour l'analyse des données personnalisées"""
    
    ANALYSIS_TYPES = [
        ('ml', 'ML Классификация'),
        ('expert', 'Экспертное обнаружение'),
        ('combined', 'Комбинированный анализ'),
    ]
    
    PREPROCESSING_OPTIONS = [
        ('auto', 'Автоматическая'),
        ('standard', 'Стандартная нормализация'),
        ('robust', 'RobustScaler'),
        ('none', 'Без обработки'),
    ]
    
    analysis_name = forms.CharField(
        label='Название анализа',
        max_length=200,
        required=True,
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Мой анализ пользовательских данных'
        })
    )
    
    analysis_type = forms.ChoiceField(
        label='Тип анализа',
        choices=ANALYSIS_TYPES,
        initial='ml',
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    preprocessing = forms.ChoiceField(
        label='Предобработка данных',
        choices=PREPROCESSING_OPTIONS,
        initial='auto',
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    sample_size = forms.IntegerField(
        label='Размер выборки',
        min_value=100,
        max_value=100000,
        initial=5000,
        required=False,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'placeholder': 'Оставьте пустым для использования всех данных'
        })
    )
    
    custom_file = forms.FileField(
        label='Файл данных (CSV)',
        required=True,
        widget=forms.FileInput(attrs={
            'class': 'form-control',
            'accept': '.csv'
        })
    )
    
    has_labels = forms.BooleanField(
        label='Данные имеют метки классов',
        required=False,
        initial=True,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    delimiter = forms.CharField(
        label='Разделитель',
        max_length=5,
        initial=',',
        required=False,
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': ','
        })
    )

class UNSWTestForm(forms.Form):
    """Formulaire pour le test UNSW-NB15 avec vos champs personnalisés"""
    
    analysis_name = forms.CharField(
        label='Название анализа',
        max_length=200,
        initial='Тестирование предобученной модели UNSW-NB15',
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'required': True
        })
    )
    
    test_size_count = forms.IntegerField(
        label='Размер тестовых данных',
        min_value=1000,
        max_value=16467,
        initial=16467,
        widget=forms.NumberInput(attrs={
            'class': 'form-control',
            'id': 'testSizeInput'
        })
    )
    
    test_dataset = forms.ChoiceField(
        label='Тип тестовых данных',
        choices=[
            ('unswnb_test_full', 'Полный набор UNSW-NB15 (16,467 записей)'),
            ('unswnb_test_balanced', 'Сбалансированный набор'),
        ],
        initial='unswnb_test_full',
        widget=forms.Select(attrs={'class': 'form-select'})
    )
    
    model_selection = forms.ChoiceField(
        label='Предобученная модель',
        choices=[
            ('stacking', 'Stacking (95.2% точность)'),
            ('gradient_boosting', 'Gradient Boosting (93.8%)'),
            ('random_forest', 'Random Forest (92.5%)'),
            ('extra_trees', 'Extra Trees (91.3%)'),
        ],
        initial='stacking',
        widget=forms.Select(attrs={'class': 'form-select'})
    )
    
    # Champs booléens pour les options
    generate_report = forms.BooleanField(
        label='Сгенерировать детальный отчет',
        required=False,
        initial=True,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    include_matrices = forms.BooleanField(
        label='Включить матрицы ошибок',
        required=False,
        initial=True,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    include_histograms = forms.BooleanField(
        label='Включить гистограммы',
        required=False,
        initial=False,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    save_results = forms.BooleanField(
        label='Сохранить результаты',
        required=False,
        initial=True,
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )

    # ============================================================================
# FORMULAIRES POUR EDGE-IOTSET
# ============================================================================

class EdgeIoTConfigForm(forms.Form):
    """Formulaire pour l'analyse Edge-IIoTset"""
    
    analysis_name = forms.CharField(
        label='Название анализа',
        max_length=200,
        initial='Analyse Edge-IIoTset',
        widget=forms.TextInput(attrs={'class': 'form-control'})
    )
    
    data_mode = forms.ChoiceField(
        choices=[('train', 'Обучение (36,265 записей)'), ('test', 'Тестирование (9,067 записей)')],
        initial='test',
        label="Режим данных",
        widget=forms.Select(attrs={'class': 'form-select'})
    )
    
    algorithm = forms.ChoiceField(
        choices=[
            ('random_forest', 'Random Forest'),
            ('extra_trees', 'Extra Trees'),
            ('gradient_boosting', 'Gradient Boosting'),
            ('stacking', 'Stacking (GBC + ET)')
        ],
        initial='stacking',
        label="Алгоритм ML",
        widget=forms.Select(attrs={'class': 'form-select'})
    )
    
    classification_type = forms.ChoiceField(
        choices=[('multiclass', 'Многоклассовая (15 типов)'), ('binary', 'Бинарная (Normal/Attack)')],
        initial='multiclass',
        label="Тип классификации",
        widget=forms.Select(attrs={'class': 'form-select'})
    )
    
    sample_size = forms.IntegerField(
        initial=10000, min_value=1000, max_value=36265,
        label="Размер выборки",
        widget=forms.NumberInput(attrs={'class': 'form-control'})
    )
    
    test_size = forms.FloatField(
        initial=0.2, min_value=0.1, max_value=0.5,
        label="Размер тестовой выборки",
        widget=forms.NumberInput(attrs={'class': 'form-control', 'step': 0.05})
    )
    
    random_state = forms.IntegerField(
        initial=42, label="Random state",
        widget=forms.NumberInput(attrs={'class': 'form-control'})
    )
    
    convert_to_log = forms.BooleanField(
        required=False, initial=False,
        label="Конвертировать в .log формат (Zeek-like)",
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )
    
    convert_to_unswnb = forms.BooleanField(
        required=False, initial=False,
        label="Конвертировать в формат UNSW-NB15",
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )


class EdgeIoTConvertForm(forms.Form):
    """Formulaire pour la conversion Edge-IIoTset"""
    
    source_file = forms.FileField(
        label="Fichier Edge-IIoTset (CSV)",
        widget=forms.FileInput(attrs={'class': 'form-control', 'accept': '.csv'})
    )
    
    target_format = forms.ChoiceField(
        choices=[
            ('unswnb', 'Format UNSW-NB15'),
            ('log_zeek', 'Format .log (Zeek-like)'),
            ('log_json', 'Format .json (Zeek-like)'),
            ('both', 'Les deux formats')
        ],
        label="Format de conversion",
        widget=forms.Select(attrs={'class': 'form-select'})
    )
    
    include_mapping = forms.BooleanField(
        required=False, initial=True,
        label="Inclure le mapping des attaques",
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'})
    )

# ============================================================================
# FORMULAIRES DE FUSION
# ============================================================================

class FusionPretrainedForm(forms.Form):
    dataset_id = forms.IntegerField(widget=forms.HiddenInput())
    split = forms.ChoiceField(choices=[('Train', 'Train'), ('Test', 'Test'), ('Validation', 'Validation')],
                              initial='Test', widget=forms.Select(attrs={'class': 'form-select'}))
    threshold = forms.FloatField(min_value=0.01, max_value=1.0, initial=0.31,
                                 widget=forms.NumberInput(attrs={'class': 'form-control', 'step': '0.01'}))
    metric = forms.ChoiceField(choices=[('recall', 'Recall'), ('precision', 'Precision'), ('f1_score', 'F1-score')],
                               initial='f1_score', widget=forms.Select(attrs={'class': 'form-select'}))


class FusionCustomForm(forms.Form):
    dataset_id = forms.IntegerField(widget=forms.HiddenInput())
    algorithm = forms.ChoiceField(choices=TrainedModel.ALGORITHMS,
                                  initial='stacking', widget=forms.Select(attrs={'class': 'form-select'}))
    threshold = forms.FloatField(min_value=0.01, max_value=1.0, initial=0.31,
                                 widget=forms.NumberInput(attrs={'class': 'form-control', 'step': '0.01'}))
    metric = forms.ChoiceField(choices=[('recall', 'Recall'), ('precision', 'Precision'), ('f1_score', 'F1-score')],
                               initial='f1_score', widget=forms.Select(attrs={'class': 'form-select'}))