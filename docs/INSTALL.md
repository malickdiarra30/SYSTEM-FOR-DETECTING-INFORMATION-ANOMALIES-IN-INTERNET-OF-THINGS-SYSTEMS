# Подробная установка — M_IDS

## Предварительные требования

- **Python** 3.10+ (3.14 использовался в разработке)
- **Git**
- **Windows** 10/11 (протестировано), Linux/macOS поддерживаются
- **PowerShell** (рекомендуется под Windows)

## 1. Клонировать репозиторий

```powershell
git clone https://github.com/malickdiarra30/SYSTEM-FOR-DETECTING-INFORMATION-ANOMALIES-IN-INTERNET-OF-THINGS-SYSTEMS.git
cd SYSTEM-FOR-DETECTING-INFORMATION-ANOMALIES-IN-INTERNET-OF-THINGS-SYSTEMS
2. Создать виртуальное окружение
powershell
python -m venv venv-interface
.\venv-interface\Scripts\Activate.ps1
Если PowerShell блокирует выполнение скриптов:

powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
3. Установить зависимости
powershell
pip install --upgrade pip
pip install -r requirements.txt
4. Скачать наборы данных
Наборы данных не версионируются. Скачайте их и разместите так:

text
data/
├── Edge-IIoT/
│   ├── DNN-EdgeIIoT-dataset.csv
│   └── ML-EdgeIIoT-dataset.csv
├── UNSW-NB15/
│   └── UNSW_NB15_training-set.csv
└── network/
    └── network_data.csv
Edge-IIoTset: https://www.kaggle.com/datasets/mohamedamineferrag/edgeiiotset-cyber-security-dataset-of-iot-iiot

UNSW-NB15: https://research.unsw.edu.au/projects/unsw-nb15-dataset

5. Применить миграции
powershell
python manage.py migrate
6. Инициализировать наборы данных в базе (опционально)
powershell
python manage.py init_datasets
7. Запустить сервер
powershell
python manage.py runserver --noreload
⚠️ --noreload настоятельно рекомендуется под Windows: загрузчик StatReloader Django блокируется, и все страницы зависают. С --noreload перезапускайте сервер вручную после каждого изменения кода.

Открыть http://127.0.0.1:8000/ в браузере.

8. Создать администратора
powershell
python manage.py createsuperuser
Затем войти на http://127.0.0.1:8000/admin/ или http://127.0.0.1:8000/.

Диагностика
Симптом	Причина	Решение
Все страницы зависают	StatReloader под Windows	python manage.py runserver --noreload
database is locked	SQLite заблокирован	Убить остаточные процессы Python или перейти на PostgreSQL
Порт 8000 занят	Конфликт порта	python manage.py runserver 8001 --noreload
FieldFile — path should be string	Объект FieldFile передан в os.path.exists	Использовать file_path.path (уже исправлено в views.py)
No such file or directory: 'C:\\GuitLabSysteme\\M_IDS\\'	dataset.file_path пуст	Проверить data_source (уже исправлено в _generate_predictions_from_dataset)
Структура папок после установки
text
M_IDS/
├── detection_app/
├── ids_system/
├── static/
├── templates/
├── data/                  # наборы данных (не версионируются)
│   ├── Edge-IIoT/
│   ├── UNSW-NB15/
│   └── network/
├── trained_models/        # модели .pkl (не версионируются)
├── media/                 # загруженные файлы (не версионируются)
├── db.sqlite3             # база SQLite (не версионируется)
├── manage.py
├── requirements.txt
└── .gitignore