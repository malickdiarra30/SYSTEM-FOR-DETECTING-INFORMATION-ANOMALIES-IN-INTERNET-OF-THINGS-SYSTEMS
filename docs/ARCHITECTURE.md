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

```text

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
```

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

```text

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
```

```text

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
```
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