#!/usr/bin/env bash
set -o errexit

pip install -r requirements.txt
python manage.py collectstatic --no-input
DATABASE_URL="${DATABASE_URL/-pooler/}" python manage.py migrate --no-input

python manage.py shell -c "
import os
from django.contrib.auth import get_user_model
User = get_user_model()
username = os.environ.get('DEMO_USERNAME', 'demo')
password = os.environ.get('DEMO_PASSWORD')
if password and not User.objects.filter(username=username).exists():
    User.objects.create_superuser(username, 'demo@example.com', password)
"
