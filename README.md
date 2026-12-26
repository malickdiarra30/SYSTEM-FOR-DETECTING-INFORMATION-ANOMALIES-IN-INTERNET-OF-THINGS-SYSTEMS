# M_IDS — Система обнаружения вторжений в сетях IoT

**M_IDS** — система обнаружения вторжений (IDS) на базе **Django**, объединяющая три подхода:

- **ML (машинное обучение)** — многоклассовая классификация через Stacking (Gradient Boosting + Extra Trees)
- **Zeek IDS** — анализ сетевого трафика в реальном времени
- **Expert Detection** — экспертные правила обнаружения

Эти три метода агрегируются **движком объединения** (`FusionEngine`), который вычисляет метрики консенсуса (2-из-3, объединение, R-precision, R-F1) и строит визуализации (матрицы ошибок, матрицы отношений, кривые порога T, обобщение).

---

## Поддерживаемые наборы данных

| Набор данных | Классы | Размер (train / test) | Источник |
|--------------|--------|------------------------|----------|
| **Edge-IIoTset** | 15 | 65 865 / 16 467 | [Kaggle](https://www.kaggle.com/datasets/mohamedamineferrag/edgeiiotset-cyber-security-dataset-of-iot-iiot) |
| **UNSW-NB15** | 10 | 65 865 / 16 467 | [UNSW](https://research.unsw.edu.au/projects/unsw-nb15-dataset) |
| **Пользовательские данные** | переменное | CSV | — |
| **Захват трафика** | переменное | PCAP / реальное время | — |

> ⚠️ Наборы данных **не версионируются** в этом репозитории (см. `.gitignore`). Скачайте их и поместите в `data/Edge-IIoT/` и `data/UNSW-NB15/`.

---

## Быстрая установка

```powershell
# 1. Клонировать репозиторий
git clone https://github.com/malickdiarra30/SYSTEM-FOR-DETECTING-INFORMATION-ANOMALIES-IN-INTERNET-OF-THINGS-SYSTEMS.git
cd SYSTEM-FOR-DETECTING-INFORMATION-ANOMALIES-IN-INTERNET-OF-THINGS-SYSTEMS

# 2. Создать виртуальное окружение
python -m venv venv-interface
.\venv-interface\Scripts\Activate.ps1

# 3. Установить зависимости
pip install -r requirements.txt

# 4. Применить миграции
python manage.py migrate

# 5. Запустить сервер (--noreload рекомендуется под Windows)
python manage.py runserver --noreload
Открыть http://127.0.0.1:8000/ в браузере.

Подробная установка — в docs/INSTALL.md.

Структура проекта
text
M_IDS/
├── detection_app/              # Основное приложение Django
│   ├── views.py                # Представления (панель, конфигурация, результаты, объединение)
│   ├── models.py               # Модели (AnalysisSession, AnalysisResult, FusionSession…)
│   ├── urls.py                 # Маршруты
│   ├── forms.py                # Формы
│   ├── fusion_engine.py        # Движок объединения (2-из-3, объединение, R-precision, R-F1)
│   ├── fusion_plots.py         # Визуализации (матрицы, кривые T, обобщение)
│   ├── dynamic_results.py      # Генератор динамических результатов
│   ├── matrix_generator.py     # Генерация матриц
│   ├── unswnb_analyzer.py      # Анализатор UNSW-NB15
│   ├── edgeiot_analyzer.py     # Анализатор Edge-IIoTset
│   ├── edgeiot_converter.py    # Конвертер Edge-IIoTset → UNSW / Zeek log
│   ├── network_analyzer.py     # Анализатор сетевого трафика
│   ├── templates/              # Шаблоны Bootstrap
│   └── migrations/             # Миграции Django
├── ids_system/                 # Конфигурация Django (settings, urls, wsgi)
├── static/                     # CSS / JS
├── templates/                  # Глобальные шаблоны (login, logout)
├── data/                       # Наборы данных (не версионируются)
├── trained_models/             # Обученные модели .pkl (не версионируются)
├── media/                      # Загруженные файлы (не версионируются)
├── docs/                       # Документация
├── manage.py
├── requirements.txt
└── .gitignore
Использование
1. ML-анализ на UNSW-NB15 (обучение)
Выбор данных → UNSW-NB15 (Обучение)

Метод → ML Классификация

Конфигурация в 3 шага:

Шаг 1: название анализа, размер train/test (70/30), алгоритм (Stacking GBC+ET), random state

Шаг 2: конфигурация теста (train/test split, выборка)

Шаг 3: отчёт (подробный), формат (HTML), визуализации

Отслеживание прогресса → детальные результаты

2. Объединение с порогом T (путь A — предобученные прогнозы)
Объединение → Наши данные (предобученные)

Параметры: порог T (по умолчанию 0.31), метрика (recall / precision / f1_score)

Движок FusionEngine объединяет ML + Zeek + Expert и выдаёт:

attack_stats (по классам)

Матрицы ошибок, сравнения, согласованности, отношений

Кривые порога T

Обобщение

3. Объединение с порогом T (путь B — другие данные + обучение)
Объединение → Другие данные

Выбрать источник: Edge-IIoTset, UNSW-NB15, CSV, захват трафика

Параметры: алгоритм, порог T, метрика, train/test

Система генерирует прогнозы ML / Zeek / Expert, затем применяет FusionEngine

4. Агрегация без порога
Доступна из analysis_results → aggregation_results:

2-из-3, объединение, R-precision, R-F1

Без порога T

На основе attack_stats сессии

Документация
docs/ARCHITECTURE.md — техническая архитектура, модули, потоки данных

docs/METHODS.md — научные методы (ML, Zeek, Expert, объединение)

docs/INSTALL.md — подробная установка

Лицензия
См. LICENSE.

Автор
Papa Malick Niang — GitHub

text

---

## 2. `docs/ARCHITECTURE.md` (en russe)

Créez `C:\GuitLabSysteme\M_IDS\docs\ARCHITECTURE.md` :

```markdown
# Техническая архитектура — M_IDS

## Обзор

M_IDS — монолитное приложение **Django**, организованное в три слоя:

1. **Представление** — шаблоны Bootstrap, представления Django, формы
2. **Бизнес-логика** — анализаторы (`unswnb_analyzer`, `edgeiot_analyzer`, `network_analyzer`), движок объединения (`fusion_engine`), генератор результатов (`dynamic_results`)
3. **Данные** — модели Django (`AnalysisSession`, `AnalysisResult`, `FusionSession`, `DataSource`, `TrainedModel`, `PredictionSet`, `ActivityLog`), SQLite

---

## Диаграмма модулей
┌─────────────────────────────────────────────────────────────┐
│ Браузер │
└──────────────────────────┬──────────────────────────────────┘
│ HTTP
┌──────────────────────────▼──────────────────────────────────┐
│ Django (ids_system) │
│ urls.py → views.py → templates/ │
└──────────────────────────┬──────────────────────────────────┘
│
┌──────────────────┼──────────────────┐
▼ ▼ ▼
┌───────────────┐ ┌───────────────┐ ┌───────────────┐
│ Анализаторы │ │ FusionEngine │ │ Генераторы │
│ UNSW / Edge │ │ (2-из-3, │ │ dynamic_ │
│ Network │ │ объединение,│ │ results │
│ │ │ R-precision)│ │ │
└───────┬───────┘ └───────┬───────┘ └───────┬───────┘
│ │ │
└──────────────────┼──────────────────┘
▼
┌─────────────────────────────────────────────────────────────┐
│ Модели Django (SQLite) │
│ AnalysisSession · AnalysisResult · FusionSession │
│ DataSource · TrainedModel · PredictionSet · ActivityLog │
└─────────────────────────────────────────────────────────────┘

text

---

## Маршруты (`detection_app/urls.py`)

| Маршрут | Представление | Роль |
|---------|---------------|------|
| `/` | `dashboard` | Панель управления |
| `/analysis/` | `analysis_selection` | Выбор типа данных |
| `/analysis/<data_type>/method/` | `method_selection` | Выбор метода (ML / Zeek / Expert) |
| `/analysis/<data_type>/<method>/config/` | `configuration_page` | Конфигурация |
| `/edgeiot/configure/` | `edgeiot_configuration_view` | Конфигурация Edge-IIoTset |
| `/edgeiot/convert/` | `edgeiot_convert_view` | Конвертация Edge-IIoTset |
| `/progress/<session_id>/` | `analysis_progress` | Отслеживание прогресса |
| `/check-status/<session_id>/` | `check_analysis_status` | JSON API статуса |
| `/results/<session_id>/` | `analysis_results` | Результаты (редирект) |
| `/history/` | `analysis_history` | История |
| `/results/unswnb/<session_id>/` | `unswnb_results_detailed` | Детальные результаты UNSW |
| `/results/network/<session_id>/` | `network_results_detailed` | Результаты сети |
| `/results/edgeiot/<session_id>/` | `edgeiot_results_detailed` | Результаты Edge-IIoTset |
| `/results/aggregation/<session_id>/` | `aggregation_results` | **Агрегация без порога** (2-из-3, объединение, R-precision, R-F1) |
| `/fusion/` | `fusion_home` | **Страница выбора объединения** |
| `/fusion/choose/` | `fusion_choose` | Редирект по выбору |
| `/fusion/pretrained/` | `fusion_pretrained_config` | **Объединение с порогом T** — путь A (предобученные данные) |
| `/fusion/pretrained/run/` | `fusion_pretrained_run` | Запуск объединения A |
| `/fusion/custom/` | `fusion_custom_config` | **Объединение с порогом T** — путь B (другие данные) |
| `/fusion/custom/run/` | `fusion_custom_run` | Запуск объединения B |
| `/fusion/results/<session_id>/` | `fusion_results` | Результаты объединения |

---

## Два режима объединения

### 1. Агрегация без порога (`aggregation_results`)

- Вычисляет 2-из-3, объединение, R-precision, R-F1
- Без порога T
- На основе `attack_stats` сессии
- Доступна из `analysis_results` → `aggregation_results`

### 2. Объединение с порогом T (`fusion_pretrained_run` / `fusion_custom_run` → `fusion_results`)

- Использует `FusionEngine` с `threshold` (по умолчанию 0.31) и `metric` (recall / precision / f1_score)
- Путь A: предобученные прогнозы (`predictions_ML.csv`, `predictions_Zeek.csv`, `predictions_Expert.csv` в `data/predictions/Test/`)
- Путь B: генерирует прогнозы из набора данных (Edge-IIoTset, UNSW-NB15, CSV, network), затем применяет `FusionEngine`
- Выдаёт `attack_stats`, матрицы, кривые T, обобщение

---

## Потоки данных

### Путь A — объединение на предобученных прогнозах
DataSource (Edge-IIoTset)
│
▼
predictions_ML.csv · predictions_Zeek.csv · predictions_Expert.csv
│
▼
FusionEngine(predictions_dir, split='Test', classes, threshold, metric)
│
├─► attack_stats (по классам)
├─► матрицы (err_ml, err_zeek, err_expert, comp_, coh_, rel_*)
├─► кривые T (plot_curves_T)
└─► обобщение (plot_generalisation)
│
▼
FusionSession (результаты JSON) → fusion_results.html

text

### Путь B — объединение на других данных + обучение
DataSource (UNSW / Edge / CSV / network)
│
▼
_generate_predictions_from_dataset(dataset, work_dir, classes, train_size, test_size)
│ ├─ читает CSV (nrows=20000)
│ ├─ извлекает y_true (колонка Attack_type / attack_cat / label…)
│ └─ симулирует y_ml (95%), y_zeek (65%), y_expert (62%)
│
▼
predictions_ML.csv · predictions_Zeek.csv · predictions_Expert.csv
│
▼
FusionEngine(...) → результаты → FusionSession

text

---

## Модели данных

| Модель | Роль | Ключевые поля |
|--------|------|---------------|
| `AnalysisSession` | Сессия анализа (ML, Zeek, Expert, объединение) | `analysis_name`, `method`, `data_source`, `status`, `progress`, `parameters`, `results`, `metrics`, `threshold`, `confidence_metric` |
| `AnalysisResult` | Результат по модели | `model_name`, `accuracy`, `precision`, `recall`, `f1_score`, `training_time`, `prediction_time`, `attack_stats` |
| `FusionSession` | Сессия объединения | `analysis_session`, `dataset`, `split`, `threshold`, `metric`, `results` |
| `DataSource` | Набор данных (публичный или загруженный) | `name`, `data_type`, `format`, `file_path`, `file_size`, `sample_count`, `is_public`, `uploaded_by` |
| `TrainedModel` | Обученная модель | `name`, `algorithm`, `file_path`, `metrics` |
| `PredictionSet` | Набор прогнозов | `model`, `dataset`, `split`, `file_path` |
| `ActivityLog` | Журнал активности | `user`, `activity_type`, `description`, `status`, `session` |

---

## Движок объединения (`fusion_engine.py`)

`FusionEngine` принимает:

- `predictions_dir` — папка с `predictions_ML.csv`, `predictions_Zeek.csv`, `predictions_Expert.csv`
- `split` — `Train`, `Test` или `Validation`
- `classes` — упорядоченный список классов (строгий порядок, задаётся `get_classes(data_type)`)
- `threshold` — порог T (0.01 → 1.0)
- `metric` — `recall`, `precision` или `f1_score`

Возвращает словарь `results`:

| Ключ | Содержимое |
|------|------------|
| `TRUE_VAL` | Истинные значения по классам |
| `TP_ML`, `TP_Zeek`, `TP_Expert` | Истинные срабатывания по методам |
| `TP_2sur3` | Консенсус 2-из-3 |
| `TP_union` | Объединение обнаружений |
| `TP_R_precision`, `TP_R_f1` | R-precision, R-F1 |
| `NOT_DETECTED` | Не обнаружено |
| `bornes_sup` | Верхние границы |
| `verification` | Проверка (верно / …) |
| `err_ml`, `err_zeek`, `err_expert` | Матрицы ошибок |
| `comp_mz`, `comp_me`, `comp_ze` | Матрицы сравнения |
| `coh_mz`, `coh_me`, `coh_ze` | Матрицы согласованности |
| `rel_mz`, `rel_me`, `rel_ze` | Матрицы отношений |
| `M_recall`, `M_precision`, `M_f1` | Матрицы весов `m_nj` |
| `T_SEUIL` | Использованный порог T |

Визуализации генерируются `fusion_plots.py`:

- `plot_matrix` — матрица ошибок / сравнения / согласованности
- `plot_relation_matrix` — матрица отношений
- `plot_bar_chart` — веса `m_nj`
- `plot_curves_T` — влияние порога T
- `plot_generalisation` — обобщение

---

## Безопасность

- `@login_required` на всех бизнес-представлениях
- Защита CSRF Django (`{% csrf_token %}` в формах)
- `db.sqlite3`, `.env`, `.env.local` исключены из репозитория (`.gitignore`)
- `SECRET_KEY` — вынести в `.env` (не версионируется)

---

## Известные ограничения

- Сервер разработки Django (`runserver`) **блокируется под Windows** с загрузчиком `StatReloader` → использовать `--noreload`
- Фоновые потоки (`threading.Thread`) делят GIL с однопоточным сервером → избегать одновременных длительных анализов
- SQLite может блокироваться (`database is locked`) при конкурентном доступе → рассмотреть PostgreSQL/MySQL для продакшена
- Прогнозы Zeek / Expert в пути B **симулированы** (accuracy 65 % / 62 %), пока реальные анализаторы не подключены