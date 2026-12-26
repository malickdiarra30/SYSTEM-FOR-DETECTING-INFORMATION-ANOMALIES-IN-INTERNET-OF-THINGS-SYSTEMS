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
```
Подробная установка — в docs/INSTALL.md.

Структура проекта
```text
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
```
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