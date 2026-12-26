#!/bin/bash
cd "$(dirname "$0")"

echo "=========================================="
echo "  JURISDI - Sistema de Gestión Jurídica"
echo "=========================================="

if [ ! -d ".venv" ]; then
  echo "Creando entorno virtual de Python..."
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install -q --upgrade pip
pip install -q -r requirements_central.txt

if [ -f ".env" ]; then
  set -a
  source .env
  set +a
fi

export ADMIN_GOOGLE_EMAIL="${ADMIN_GOOGLE_EMAIL:-jarm9478@gmail.com}"
export JURISDI_HTTPS="${JURISDI_HTTPS:-1}"
export JURISDI_COOKIE_SAMESITE="${JURISDI_COOKIE_SAMESITE:-None}"

if [ -z "$GOOGLE_CLIENT_ID" ] || [ -z "$GOOGLE_CLIENT_SECRET" ]; then
  echo ""
  echo "Faltan tus credenciales de Google OAuth (solo la primera vez)."
  read -p "Pega tu GOOGLE_CLIENT_ID: " GOOGLE_CLIENT_ID
  read -p "Pega tu GOOGLE_CLIENT_SECRET: " GOOGLE_CLIENT_SECRET
  cat > .env <<EOF
GOOGLE_CLIENT_ID="$GOOGLE_CLIENT_ID"
GOOGLE_CLIENT_SECRET="$GOOGLE_CLIENT_SECRET"
ADMIN_GOOGLE_EMAIL="$ADMIN_GOOGLE_EMAIL"
EOF
  export GOOGLE_CLIENT_ID
  export GOOGLE_CLIENT_SECRET
  echo "Credenciales guardadas en .env"
fi

echo ""
echo "Iniciando servidor en http://localhost:5000 ..."
lsof -ti :5000 | xargs kill -9 2>/dev/null || true
sleep 1
(sleep 2 && open "http://localhost:5000") &
python3 jurisdi_server_central.py
