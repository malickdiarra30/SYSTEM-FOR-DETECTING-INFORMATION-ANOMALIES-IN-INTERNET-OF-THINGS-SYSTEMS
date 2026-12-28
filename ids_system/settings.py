"""
Django settings for ids_system project.
"""

import os
import dj_database_url
from pathlib import Path

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent

# ============================================
# PRODUCTION / LOCAL
# ============================================
# Render injecte automatiquement la variable RENDER (ou RENDER_EXTERNAL_HOSTNAME).
# En local, elle n'existe pas → DEBUG=True.
DEBUG = os.environ.get("DEBUG", "True").lower() == "true"

# SECRET_KEY : utiliser la variable d'environnement en production.
# En local, la clé de développement par défaut est conservée.
SECRET_KEY = os.environ.get(
    "SECRET_KEY",
    "django-insecure-!*v!-(c#b5i!!u^%k#*)laa41mhzn%u7zgq+0j)04p+r7d40l#",
)

ALLOWED_HOSTS = [
    "localhost",
    "127.0.0.1",
    "[::1]",
    "0.0.0.0",
    "127.0.0.1:8000",
    "testserver",
]

CSRF_TRUSTED_ORIGINS = []

RENDER_EXTERNAL_HOSTNAME = os.environ.get("RENDER_EXTERNAL_HOSTNAME")
if RENDER_EXTERNAL_HOSTNAME:
    ALLOWED_HOSTS.append(RENDER_EXTERNAL_HOSTNAME)
    CSRF_TRUSTED_ORIGINS.append(f"https://{RENDER_EXTERNAL_HOSTNAME}")

# ============================================
# APPLICATIONS
# ============================================
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",

    # Apps tierces
    "crispy_forms",
    "crispy_bootstrap5",

    # Applications locales
    "detection_app",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",  # ← AJOUTÉ (après SecurityMiddleware)
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "ids_system.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [os.path.join(BASE_DIR, "templates")],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "detection_app.context_processors.workflow_context",
            ],
        },
    },
]

WSGI_APPLICATION = "ids_system.wsgi.application"

# ============================================
# DATABASE
# ============================================
DATABASE_URL = os.environ.get("DATABASE_URL")

if DATABASE_URL:
    # Production : Neon Postgres (chaîne pooled)
    DATABASES = {
        "default": dj_database_url.config(
            default=DATABASE_URL,
            conn_max_age=300,
            conn_health_checks=True,
        )
    }
    # La connexion pooled (PgBouncer transaction mode) ne supporte pas
    # les curseurs côté serveur → désactivation obligatoire.
    DATABASES["default"]["DISABLE_SERVER_SIDE_CURSORS"] = True
else:
    # Développement local : SQLite
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
        }
    }

# ============================================
# PASSWORD VALIDATION
# ============================================
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# ============================================
# INTERNATIONALIZATION
# ============================================
LANGUAGE_CODE = "ru-ru"
TIME_ZONE = "Europe/Moscow"
USE_I18N = True
USE_TZ = True

# ============================================
# STATIC FILES
# ============================================
STATIC_URL = "static/"
STATIC_ROOT = os.path.join(BASE_DIR, "staticfiles")
STATICFILES_DIRS = [os.path.join(BASE_DIR, "static")]

# WhiteNoise : stockage compressé + hash pour la prod
STORAGES = {
    "default": {
        "BACKEND": "django.core.files.storage.FileSystemStorage",
    },
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage",
    },
}

# ============================================
# MEDIA FILES
# ============================================
MEDIA_URL = "/media/"
MEDIA_ROOT = os.path.join(BASE_DIR, "media")

# ============================================
# DEFAULT PRIMARY KEY
# ============================================
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ============================================
# CRISPY FORMS
# ============================================
CRISPY_ALLOWED_TEMPLATE_PACKS = "bootstrap5"
CRISPY_TEMPLATE_PACK = "bootstrap5"

# ============================================
# LOGIN / LOGOUT
# ============================================
LOGIN_REDIRECT_URL = "/detection/"
LOGOUT_REDIRECT_URL = "/accounts/login/"
LOGIN_URL = "/accounts/login/"

# ============================================
# SESSION
# ============================================
SESSION_COOKIE_AGE = 86400
SESSION_SAVE_EVERY_REQUEST = True
SESSION_EXPIRE_AT_BROWSER_CLOSE = False

# ============================================
# FILE UPLOAD
# ============================================
FILE_UPLOAD_MAX_MEMORY_SIZE = 52428800  # 50MB
DATA_UPLOAD_MAX_MEMORY_SIZE = 52428800  # 50MB
FILE_UPLOAD_PERMISSIONS = 0o644
FILE_UPLOAD_DIRECTORY_PERMISSIONS = 0o755

# ============================================
# ANALYSIS
# ============================================
ANALYSIS_TIMEOUT = 300
ANALYSIS_MAX_SAMPLES = 100000
ANALYSIS_DEFAULT_SAMPLE_SIZE = 16000

# ============================================
# ML MODELS
# ============================================
MODELS_DIR = os.path.join(BASE_DIR, "trained_models")
TRAINING_DATA_DIR = os.path.join(MEDIA_ROOT, "training_data")
RESULTS_DIR = os.path.join(MEDIA_ROOT, "results")
REPORTS_DIR = os.path.join(MEDIA_ROOT, "reports")
FIGURES_DIR = os.path.join(MEDIA_ROOT, "figures")

# ============================================
# PREDICTIONS DIRECTORY
# ============================================
PREDICTIONS_DIR = os.path.join(BASE_DIR, "data", "predictions")

# ============================================
# ALLOWED UPLOAD EXTENSIONS
# ============================================
ALLOWED_UPLOAD_EXTENSIONS = {
    "datasets": [".csv", ".json", ".txt", ".pcap"],
    "models": [".pkl", ".joblib", ".h5"],
    "results": [".csv", ".json", ".xlsx"],
}

MAX_FILE_SIZES = {
    "datasets": 500 * 1024 * 1024,
    "models": 100 * 1024 * 1024,
    "results": 50 * 1024 * 1024,
}

# ============================================
# REQUIRED DIRECTORIES
# ============================================
REQUIRED_DIRECTORIES = [
    MEDIA_ROOT,
    MODELS_DIR,
    TRAINING_DATA_DIR,
    RESULTS_DIR,
    REPORTS_DIR,
    FIGURES_DIR,
    PREDICTIONS_DIR,
    os.path.join(MEDIA_ROOT, "datasets"),
    os.path.join(MEDIA_ROOT, "uploads"),
    os.path.join(BASE_DIR, "static"),
    os.path.join(BASE_DIR, "templates"),
    os.path.join(BASE_DIR, "backups"),
]

for directory in REQUIRED_DIRECTORIES:
    try:
        os.makedirs(directory, exist_ok=True)
    except Exception as e:
        print(f"Warning: Could not create directory {directory}: {e}")

# ============================================
# DEFAULT ML PARAMETERS
# ============================================
DEFAULT_ML_PARAMETERS = {
    "random_forest": {
        "n_estimators": 100,
        "max_depth": None,
        "min_samples_split": 2,
        "min_samples_leaf": 1,
        "random_state": 42,
    },
    "gradient_boosting": {
        "n_estimators": 100,
        "learning_rate": 0.1,
        "max_depth": 3,
        "random_state": 42,
    },
    "extra_trees": {
        "n_estimators": 100,
        "max_depth": None,
        "min_samples_split": 2,
        "random_state": 42,
    },
    "svm": {"C": 1.0, "kernel": "rbf", "gamma": "scale"},
}

# ============================================
# UNSW-NB15 CONFIGURATION
# ============================================
UNSWNB_CONFIG = {
    "train_samples": 65865,
    "test_samples": 16467,
    "total_samples": 82332,
    "features_count": 49,
    "attack_types": [
        "Analysis", "Backdoor", "DoS", "Exploits", "Fuzzers",
        "Generic", "Normal", "Reconnaissance", "Shellcode", "Worms",
    ],
    "data_columns": [
        "srcip", "sport", "dstip", "dsport", "proto", "state",
        "dur", "sbytes", "dbytes", "sttl", "dttl", "sloss", "dloss",
        "service", "sload", "dload", "spkts", "dpkts", "swin", "dwin",
        "stcpb", "dtcpb", "smeansz", "dmeansz", "trans_depth",
        "res_bdy_len", "sjit", "djit", "stime", "ltime", "sintpkt",
        "dintpkt", "tcprtt", "synack", "ackdat", "is_sm_ips_ports",
        "ct_state_ttl", "ct_flw_http_mthd", "is_ftp_login",
        "ct_ftp_cmd", "ct_srv_src", "ct_srv_dst", "ct_dst_ltm",
        "ct_src_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm",
        "ct_dst_src_ltm", "attack_cat", "label",
    ],
}

# ============================================
# EDGE-IOTSET CONFIGURATION
# ============================================
EDGEIOT_CONFIG = {
    "train_samples": 65865,
    "test_samples": 16467,
    "total_samples": 82332,
    "features_count": 63,
    "attack_types": [
        "Normal", "Backdoor", "DDoS_HTTP", "DDoS_ICMP", "DDoS_TCP", "DDoS_UDP",
        "Fingerprinting", "MITM", "Password", "Port_Scanning", "Ransomware",
        "SQL_injection", "Uploading", "Vulnerability_scanner", "XSS",
    ],
    "protocols": ["MQTT", "Modbus", "HTTP", "TCP", "UDP", "DNS", "ARP", "ICMP"],
    "attack_mapping": {
        "Normal": "Normal", "Backdoor": "Backdoor",
        "DDoS_HTTP": "DoS", "DDoS_ICMP": "DoS", "DDoS_TCP": "DoS", "DDoS_UDP": "DoS",
        "Fingerprinting": "Reconnaissance", "MITM": "Generic", "Password": "Generic",
        "Port_Scanning": "Reconnaissance", "Ransomware": "Generic",
        "SQL_injection": "Exploits", "Uploading": "Generic",
        "Vulnerability_scanner": "Reconnaissance", "XSS": "Exploits",
    },
    "reverse_mapping": {
        "Normal": ["Normal"],
        "DoS": ["DDoS_HTTP", "DDoS_ICMP", "DDoS_TCP", "DDoS_UDP"],
        "Backdoor": ["Backdoor"],
        "Exploits": ["SQL_injection", "XSS"],
        "Generic": ["MITM", "Password", "Ransomware", "Uploading"],
        "Reconnaissance": ["Fingerprinting", "Port_Scanning", "Vulnerability_scanner"],
        "Analysis": [], "Fuzzers": [], "Shellcode": [], "Worms": [],
    },
    # Chemin local Windows retiré (ne fonctionne pas sur Render) → voir get_edgeiot_dataset_path()
    "dataset_path": "",
}

# ============================================
# DATASET OPTIONS
# ============================================
DATASET_OPTIONS = {
    "unswnb_train": {"name": "UNSW-NB15 (Обучение)", "samples": 65865, "color": "primary", "icon": "bi-database"},
    "unswnb_test": {"name": "UNSW-NB15 (Тестирование)", "samples": 16467, "color": "success", "icon": "bi-database"},
    "edgeiot_train": {"name": "Edge-IIoTset (Обучение)", "samples": 65865, "color": "info", "icon": "bi-wifi"},
    "edgeiot_test": {"name": "Edge-IIoTset (Тестирование)", "samples": 16467, "color": "warning", "icon": "bi-wifi"},
}

# ============================================
# EXPERT RULES
# ============================================
EXPERT_RULES = {
    "dos": {
        "name": "DoS/DDoS Detection",
        "rules": [
            {"condition": "sbytes > 1000000", "weight": 0.9},
            {"condition": "spkts > 10000", "weight": 0.8},
            {"condition": "dur < 0.1", "weight": 0.7},
        ],
        "threshold": 0.7,
    },
    "portscan": {
        "name": "Port Scan Detection",
        "rules": [
            {"condition": "dpkts > 100 AND dur < 10", "weight": 0.8},
            {"condition": "service == \"unknown\"", "weight": 0.6},
        ],
        "threshold": 0.6,
    },
    "bruteforce": {
        "name": "Brute Force Detection",
        "rules": [
            {"condition": "is_ftp_login > 5", "weight": 0.8},
            {"condition": "dur > 30 AND spkts < 50", "weight": 0.6},
        ],
        "threshold": 0.6,
    },
}

# ============================================
# PERFORMANCE / BACKUP
# ============================================
PERFORMANCE_CONFIG = {
    "enable_monitoring": False,
    "max_concurrent_analyses": 2,
    "memory_limit_mb": 1024,
}

BACKUP_CONFIG = {
    "enabled": False,
    "backup_dir": os.path.join(BASE_DIR, "backups"),
}

# ============================================
# CACHE
# ============================================
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "unique-snowflake",
    }
}

# ============================================
# LOGGING
# ============================================
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {
        "console": {"class": "logging.StreamHandler"},
        # En production (Render), le système de fichiers est éphémère et
        # l'écriture dans debug.log peut échouer → on ne l'active qu'en local.
        "file": {
            "class": "logging.FileHandler",
            "filename": os.path.join(BASE_DIR, "debug.log"),
        },
    },
    "root": {
        "handlers": ["console"] + (["file"] if DEBUG else []),
        "level": "INFO",
    },
    "loggers": {
        "django": {
            "handlers": ["console"] + (["file"] if DEBUG else []),
            "level": "INFO",
            "propagate": False,
        },
        "detection_app": {
            "handlers": ["console"] + (["file"] if DEBUG else []),
            "level": "DEBUG" if DEBUG else "INFO",
            "propagate": False,
        },
    },
}

# ============================================
# CONFIGURATION DE DÉVELOPPEMENT (DEBUG=True)
# ============================================
if DEBUG:
    PASSWORD_HASHERS = [
        "django.contrib.auth.hashers.MD5PasswordHasher",
    ]
    SECURE_SSL_REDIRECT = False
    SESSION_COOKIE_SECURE = False
    CSRF_COOKIE_SECURE = False
    ANALYSIS_TIMEOUT = 600
    FILE_UPLOAD_MAX_MEMORY_SIZE = 104857600
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.dummy.DummyCache",
        }
    }

# ============================================
# CONFIGURATION DE PRODUCTION (DEBUG=False)
# ============================================
if not DEBUG:
    SECURE_SSL_REDIRECT = True
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_HSTS_SECONDS = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True
    SECURE_CONTENT_TYPE_NOSNIFF = True
    X_FRAME_OPTIONS = "DENY"
    # Render fournit HTTPS en amont ; on laisse Django gérer les redirections.
    SECURE_SSL_REDIRECT = True

# ============================================
# IDS_SYSTEM_CONFIG (export pour scripts externes)
# ============================================
IDS_SYSTEM_CONFIG = {
    "base_dir": str(BASE_DIR),
    "models_dir": MODELS_DIR,
    "media_dir": MEDIA_ROOT,
    "analysis_timeout": ANALYSIS_TIMEOUT,
    "default_ml_parameters": DEFAULT_ML_PARAMETERS,
    "unswnb_config": UNSWNB_CONFIG,
    "edgeiot_config": EDGEIOT_CONFIG,
    "expert_rules": EXPERT_RULES,
    "predictions_dir": PREDICTIONS_DIR,
}

# ============================================
# DÉTECTION AUTOMATIQUE DU DATASET EDGE-IOTSET
# ============================================
def get_edgeiot_dataset_path():
    """Retourne le chemin du dataset Edge-IIoTset."""
    base_dir = BASE_DIR
    possible_paths = [
        os.path.join(base_dir, "data", "Edge-IIoT", "DNN-EdgeIIoT-dataset.csv"),
        os.path.join(base_dir, "data", "Edge-IloT", "DNN-EdgelloT-dataset.csv"),
    ]
    # Ancien chemin Windows local — uniquement en DEBUG
    if DEBUG:
        possible_paths.append(r"C:\M_IDS - Copie\data\Edge-IIoT\DNN-EdgeIIoT-dataset.csv")
    for path in possible_paths:
        if os.path.exists(path):
            return path
    return None

EDGEIOT_DATASET_PATH = get_edgeiot_dataset_path()

# ============================================
# RÉSUMÉ AU DÉMARRAGE (uniquement en DEBUG pour ne pas polluer les logs Render)
# ============================================
if DEBUG:
    print("=" * 60)
    print("IDS System Configuration Summary:")
    print("=" * 60)
    print(f"DEBUG: {DEBUG}")
    print(f"BASE_DIR: {BASE_DIR}")
    print(f"MEDIA_ROOT: {MEDIA_ROOT}")
    print(f"MODELS_DIR: {MODELS_DIR}")
    print(f"STATIC_ROOT: {STATIC_ROOT}")
    print(f"ALLOWED_HOSTS: {ALLOWED_HOSTS}")
    print(f"CSRF_TRUSTED_ORIGINS: {CSRF_TRUSTED_ORIGINS}")
    print(f"DATABASE: {'Postgres (Neon)' if DATABASE_URL else 'SQLite (local)'}")
    print("=" * 60)

if EDGEIOT_DATASET_PATH:
    print(f"✅ Edge-IIoTset dataset trouvé: {EDGEIOT_DATASET_PATH}")
else:
    print("⚠️ Edge-IIoTset dataset non trouvé, utilisation de données synthétiques")

if os.path.exists(PREDICTIONS_DIR):
    print(f"✅ PREDICTIONS_DIR trouvé: {PREDICTIONS_DIR}")
    for split in ["Train", "Test", "Validation"]:
        split_dir = os.path.join(PREDICTIONS_DIR, split)
        if os.path.exists(split_dir):
            print(f"   - {split}: {len(os.listdir(split_dir))} fichiers")
else:
    print(f"⚠️ PREDICTIONS_DIR non trouvé: {PREDICTIONS_DIR}")