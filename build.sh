#!/usr/bin/env bash
set -o errexit

pip install -r requirements.txt
python manage.py collectstatic --no-input
DATABASE_URL="${DATABASE_URL/-pooler/}" python manage.py migrate --no-input