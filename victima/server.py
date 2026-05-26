"""
server.py - Servidor de Producción Simulado (Contenedor Víctima)
CyberIntelligence IPS - Objetivo del sistema de detección
"""

from flask import Flask, jsonify, request
import logging
import time
import random

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format='%(asctime)s [VICTIMA] %(message)s')


@app.route('/')
def index():
    """Página principal simulando un servidor web de producción."""
    return """
    <html>
    <head><title>Production Server - CyberIntelligence IPS</title></head>
    <body style="background:#111;color:#0f0;font-family:monospace;padding:2rem">
        <h1>🖥️ Servidor de Producción</h1>
        <p>Contenedor: <strong>cyberips_victima</strong></p>
        <p>IP: <strong>172.20.0.10</strong></p>
        <p>Estado: <strong style="color:#00ff41">OPERATIVO</strong></p>
        <hr>
        <p style="color:#666">CyberIntelligence IPS - Objetivo de monitoreo activo</p>
    </body>
    </html>
    """, 200


@app.route('/health')
def health():
    """Endpoint de health check para Docker."""
    return jsonify({
        "status": "ok",
        "container": "cyberips_victima",
        "timestamp": time.time()
    }), 200


@app.route('/api/data')
def api_data():
    """Endpoint de API simulado para generar tráfico de red."""
    return jsonify({
        "data": [random.randint(1, 1000) for _ in range(10)],
        "timestamp": time.time()
    }), 200


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Endpoint de login simulado - objetivo típico de brute force."""
    if request.method == 'POST':
        logging.info(f"Intento de login desde: {request.remote_addr}")
        return jsonify({"error": "Credenciales incorrectas"}), 401
    return """
    <form method="POST">
        <input name="user" placeholder="Usuario">
        <input type="password" name="pass" placeholder="Contraseña">
        <button type="submit">Login</button>
    </form>
    """, 200


if __name__ == '__main__':
    logging.info("🖥️ Servidor víctima iniciando en puerto 80...")
    app.run(host='0.0.0.0', port=80, debug=False, threaded=True)
