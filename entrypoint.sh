#!/bin/bash

# Entrypoint script for unified JamboHub + Plane container
# Handles database setup, migrations, and service startup

set -e

echo "=========================================="
echo "JamboHub + Plane Unified Startup"
echo "=========================================="

# ===== DATABASE SETUP =====

echo "Waiting for PostgreSQL to be ready..."
RETRIES=30
until PGPASSWORD=$DATABASE_URL python -c "
import psycopg2
import os
try:
    conn = psycopg2.connect(os.environ['DATABASE_URL'])
    conn.close()
    print('PostgreSQL is ready!')
except Exception as e:
    print(f'PostgreSQL not ready: {e}')
    exit(1)
" 2>/dev/null || [ $RETRIES -eq 0 ]; do
    RETRIES=$((RETRIES - 1))
    echo "Retrying... ($RETRIES left)"
    sleep 1
done

if [ $RETRIES -eq 0 ]; then
    echo "ERROR: Could not connect to PostgreSQL"
    exit 1
fi

# ===== JAMBOHUB SETUP =====

echo ""
echo "Setting up JamboHub..."

cd /app/jambohub

# Create SQLite directory if needed (fallback)
mkdir -p /app/jambohub/instance

# Initialize Flask DB if needed
if [ ! -f /app/jambohub/instance/app.db ]; then
    echo "Initializing JamboHub database..."
    python -c "from app import create_app, db; app = create_app(); app.app_context().push(); db.create_all()" || echo "DB may already exist"
fi

# ===== PLANE SETUP =====

echo ""
echo "Setting up Plane..."

cd /app/plane

# Run migrations
echo "Running Plane database migrations..."
python manage.py migrate --noinput || echo "Migrations may have already been run"

# Collect static files
echo "Collecting Plane static files..."
python manage.py collectstatic --noinput || echo "Static files may have already been collected"

# Create cache table
python manage.py createcachetable || echo "Cache table may already exist"

# ===== CREATE ADMIN USER (Optional) =====

if [ ! -z "$PLANE_ADMIN_EMAIL" ] && [ ! -z "$PLANE_ADMIN_PASSWORD" ]; then
    echo ""
    echo "Creating Plane admin user if needed..."
    python manage.py shell << EOF
from django.contrib.auth import get_user_model
User = get_user_model()
if not User.objects.filter(email='$PLANE_ADMIN_EMAIL').exists():
    User.objects.create_superuser('$PLANE_ADMIN_EMAIL', '$PLANE_ADMIN_EMAIL', '$PLANE_ADMIN_PASSWORD')
    print(f"Created admin user: $PLANE_ADMIN_EMAIL")
else:
    print(f"Admin user already exists: $PLANE_ADMIN_EMAIL")
EOF
fi

# ===== CREATE LOGS DIRECTORY =====

echo ""
echo "Creating logs directory..."
mkdir -p /app/logs
mkdir -p /data/logs
chmod -R 777 /app/logs /data/logs

# ===== STARTUP COMPLETE =====

echo ""
echo "=========================================="
echo "✅ Startup complete! Starting services..."
echo "=========================================="
echo ""
echo "Services:"
echo "  - JamboHub (Flask)  → http://localhost:5000"
echo "  - Plane (Django)    → http://localhost:8001"
echo "  - Nginx (Proxy)     → http://localhost:8000"
echo ""
echo "Access via reverse proxy:"
echo "  - JamboHub  → http://localhost:8000/"
echo "  - Plane     → http://localhost:8000/admin/plane/"
echo "  - Health    → http://localhost:8000/health"
echo ""
echo "=========================================="

# Start supervisord with the provided command
exec "$@"
