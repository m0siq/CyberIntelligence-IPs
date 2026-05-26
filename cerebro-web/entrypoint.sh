#!/bin/bash
# entrypoint.sh - Script de arranque del contenedor cerebro-web
# CyberIntelligence IPS

set -e

echo ""
echo "╔══════════════════════════════════════════════════╗"
echo "║     🛡️  CyberIntelligence IPS - Iniciando...     ║"
echo "╚══════════════════════════════════════════════════╝"
echo ""

# Esperar a que MongoDB esté disponible
echo "⏳ Esperando conexión con MongoDB..."
MAX_RETRIES=30
RETRY=0
until python -c "from pymongo import MongoClient; MongoClient('${MONGO_URI:-mongodb://db:27017/}', serverSelectionTimeoutMS=2000).admin.command('ping')" 2>/dev/null; do
    RETRY=$((RETRY + 1))
    if [ $RETRY -ge $MAX_RETRIES ]; then
        echo "⚠️  MongoDB no disponible. Continuando en modo sin BD..."
        break
    fi
    echo "   Intento $RETRY/$MAX_RETRIES - MongoDB no listo, reintentando en 3s..."
    sleep 3
done
echo "✅ MongoDB conectado."

# Entrenar el modelo si no existe
if [ ! -f "/app/model/ips_model.pkl" ]; then
    echo ""
    echo "🧠 Modelo de IA no encontrado. Iniciando entrenamiento..."
    python /app/train.py
    echo "✅ Modelo entrenado y guardado."
else
    echo "✅ Modelo de IA cargado desde: /app/model/ips_model.pkl"
fi

echo ""
echo "🚀 Iniciando Dashboard Streamlit en puerto 8501..."
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

exec streamlit run /app/app.py \
    --server.port=8501 \
    --server.address=0.0.0.0 \
    --server.headless=true \
    --server.fileWatcherType=none \
    --browser.gatherUsageStats=false
