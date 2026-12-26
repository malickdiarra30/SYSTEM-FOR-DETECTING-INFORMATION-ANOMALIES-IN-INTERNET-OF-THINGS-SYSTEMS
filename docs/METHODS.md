# Научные методы — M_IDS

## 1. Классификация ML

### Алгоритмы

| Алгоритм | Описание | Время обучения (Edge-IIoTset) |
|----------|----------|--------------------------------|
| **Random Forest** | Случайный лес, 100 деревьев | 70,31 с |
| **Extra Trees** | Чрезвычайно рандомизированный лес | 1,40 с |
| **Gradient Boosting** | Бустинг по градиенту | 159,14 с |
| **Stacking (GBC+ET)** | Мета-модель, объединяющая GBC и Extra Trees | 814,01 с |

### Метрики

Для каждого класса \(c\):

- **Accuracy** = \((TP + TN) / (TP + TN + FP + FN)\)
- **Precision** = \(TP / (TP + FP)\)
- **Recall** = \(TP / (TP + FN)\)
- **F1-score** = \(2 \cdot \frac{Precision \cdot Recall}{Precision + Recall}\)

### Эталонные результаты (Edge-IIoTset, 15 классов)

| Модель | Accuracy | Precision | Recall | F1 |
|--------|----------|-----------|--------|-----|
| Random Forest | 99,98 | 99,98 | 99,98 | 99,98 |
| Extra Trees | 99,97 | 99,97 | 99,97 | 99,97 |
| Gradient Boosting | 99,96 | 99,96 | 99,96 | 99,96 |
| **Stacking (GBC+ET)** | **99,99** | **99,99** | **99,99** | **99,99** |

---

## 2. Zeek IDS

Zeek (ранее Bro) — пассивный анализатор сетевого трафика, создающий **логи** (conn, http, dns, ssl, files…). В M_IDS Zeek используется для:

- Извлечения сетевых признаков (соединения, протоколы, объёмы)
- Обнаружения сигнатур известных атак
- Выдачи прогноза по классам (`predictions_Zeek.csv`)

Эталонная accuracy: **~65 %** (симулируется в пути B, пока реальный анализатор не подключён).

---

## 3. Expert Detection

Система **эвристических правил** (например, пороги по числу соединений, подозрительные порты, аномальные объёмы). Выдаёт `predictions_Expert.csv`.

Эталонная accuracy: **~62 %** (симулируется в пути B).

---

## 4. Движок объединения

### 4.1 Консенсус 2-из-3

Для каждого образца \(i\) и каждого класса \(c\):

\[
TP_{2sur3}(i, c) = 1 \iff \sum_{m \in \{ML, Zeek, Expert\}} \mathbb{1}[y_{m}(i) = c] \ge 2
\]

Образец считается обнаруженным, если **как минимум два метода из трёх** согласны.

### 4.2 Объединение

\[
TP_{union}(i, c) = 1 \iff \exists m \in \{ML, Zeek, Expert\},\ y_m(i) = c
\]

### 4.3 R-precision и R-F1

Для каждого класса \(c\):

\[
R_{precision}(c) = \frac{TP_{2sur3}(c)}{TP_{2sur3}(c) + FP_{2sur3}(c)}
\]

\[
R_{F1}(c) = 2 \cdot \frac{R_{precision}(c) \cdot R_{recall}(c)}{R_{precision}(c) + R_{recall}(c)}
\]

### 4.4 Веса \(m_{nj}\)

Для каждого класса \(c\) и каждого метода \(m\):

\[
m_{nj}(c, m) = \text{метрика}(c, m) \in \{Recall, Precision, F1\}
\]

Эти веса используются для **взвешенного порогового отбора**:

\[
\text{обнаружено}(c) \iff \sum_{m} m_{nj}(c, m) \cdot \mathbb{1}[\text{метрика}(c,m) \ge T] \ge 3T
\]

где \(T\) — **порог** (по умолчанию 0,31).

### 4.5 Матрицы

| Матрица | Содержимое |
|---------|------------|
| `err_ml`, `err_zeek`, `err_expert` | Матрицы ошибок (истинный класс × предсказанный класс) |
| `comp_mz`, `comp_me`, `comp_ze` | Сравнение попарно (ML vs Zeek, ML vs Expert, Zeek vs Expert) |
| `coh_mz`, `coh_me`, `coh_ze` | Согласованность попарно |
| `rel_mz`, `rel_me`, `rel_ze` | Отношения попарно |

---

## 5. Порог T

Порог \(T\) контролирует компромисс **обнаружение / ложные тревоги**:

- Низкий \(T\) → больше обнаружений, больше ложных срабатываний
- Высокий \(T\) → меньше ложных срабатываний, но пропущенные атаки

Кривая `plot_curves_T` показывает изменение accuracy в зависимости от \(T \in [0.01, 1.0]\).

Значение по умолчанию: **0,31** (эмпирический компромисс).

---

## 6. Обобщение

`plot_generalisation` сравнивает производительность на разбиениях `Train`, `Test` и `Validation` для оценки **переобучения**:

- Малый разрыв Train/Test → хорошее обобщение
- Большой разрыв Train/Test → переобучение

---

## 7. Два режима объединения

### 7.1 Агрегация без порога (`aggregation_results`)

- 2-из-3, объединение, R-precision, R-F1
- Без порога T
- На основе `attack_stats` сессии

### 7.2 Объединение с порогом T (`fusion_results`)

- Использует `FusionEngine` с `threshold` и `metric`
- Путь A: предобученные прогнозы
- Путь B: генерация прогнозов из набора данных, затем `FusionEngine`

---

## 8. Ссылки

- Ferrag, M. A., et al. *Edge-IIoTset: A New Comprehensive Realistic Cyber Security Dataset of IoT and IIoT Applications*. IEEE Access, 2022.
- Moustafa, N., & Slay, J. *UNSW-NB15: a comprehensive data set for network intrusion detection systems*. MilCIS, 2015.
- Zeek Network Security Monitor — https://zeek.org/