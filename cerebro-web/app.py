"""
app.py - CyberIntelligence IPS
Sistema de Prevención de Intrusiones en Tiempo Real
============================================================
Arquitectura del módulo:
  - Hilo de fondo: Scapy sniff() → captura paquete a paquete
  - Estado compartido: deque(maxlen=1000) como ventana deslizante
  - Motor de IA: IsolationForest → predict() por cada paquete IP
  - Dashboard: Streamlit con auto-refresco cada 1.5s
  - Mitigación: subprocess → docker exec iptables -A INPUT -s <IP> -j DROP
  - Persistencia: MongoDB Atlas-compatible para alertas e IPs bloqueadas
"""

# pyrefly: ignore [missing-import]
import streamlit as st

st.set_page_config(
    page_title="CyberIntelligence IPS",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)
import threading
import time
import subprocess
import os
import joblib
import numpy as np
import pandas as pd
# pyrefly: ignore [missing-import]
import plotly.graph_objects as go
from collections import deque
from datetime import datetime
from typing import Tuple
import logging
import sys as _sys

# MongoDB
try:
    # pyrefly: ignore [missing-import]
    from pymongo import MongoClient
    MONGO_AVAILABLE = True
except ImportError:
    MONGO_AVAILABLE = False

# ============================================================
# CONFIGURACIÓN DEL ENTORNO
# ============================================================
MONGO_URI         = os.getenv("MONGO_URI", "mongodb://db:27017/")
VICTIMA_CONTAINER = os.getenv("VICTIMA_CONTAINER", "cyberips_victima")
NET_INTERFACE     = os.getenv("NETWORK_INTERFACE", "eth0")
DEMO_MODE         = os.getenv("DEMO_MODE", "false").lower() == "true"
MODEL_PATH        = "/app/model/ips_model.pkl"
SCALER_PATH       = "/app/model/scaler.pkl"

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [IPS] %(levelname)s - %(message)s',
    datefmt='%H:%M:%S'
)

# ============================================================
# ESTADO GLOBAL COMPARTIDO ENTRE HILOS (st.cache_resource)
# ============================================================
# Usamos st.cache_resource para tener un único objeto persistente que
# sobrevive a los reruns de Streamlit y se comparte de forma segura
# entre el hilo de ejecución principal y los hilos de fondo.

class GlobalState:
    def __init__(self):
        self.lock = threading.Lock()
        self.packet_window = deque(maxlen=1000)
        self.active_alerts = []
        self.packets_per_second = deque(maxlen=90)
        self.total_packets = 0
        self.sniffer_running = False
        self.model = None
        self.scaler = None
        self.mongo_client = None

def load_model():
    """Carga el Isolation Forest y el scaler desde disco."""
    model, scaler = None, None
    try:
        if os.path.exists(MODEL_PATH):
            model = joblib.load(MODEL_PATH)
            logging.info("✅ [RESOURCE] Modelo IsolationForest cargado.")
        if os.path.exists(SCALER_PATH):
            scaler = joblib.load(SCALER_PATH)
            logging.info("✅ [RESOURCE] Scaler cargado.")
    except Exception as e:
        logging.error(f"Error cargando modelo: {e}")
    return model, scaler

@st.cache_resource
def get_state():
    state = GlobalState()
    # Cargar modelo y scaler una única vez
    state.model, state.scaler = load_model()
    # Inicializar cliente MongoDB una única vez
    if MONGO_AVAILABLE:
        try:
            state.mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2000)
            logging.info("✅ [RESOURCE] MongoDB Client inicializado.")
        except Exception as e:
            logging.error(f"❌ Error al inicializar MongoDB Client: {e}")
    return state

# Instancia global única
state = get_state()


# ============================================================
# MÓDULO DE MÉTRICAS DE VENTANA DESLIZANTE
# ============================================================

def compute_window_metrics(src_ip: str, pkt_size: int) -> Tuple[float, float]:
    """
    Calcula métricas dinámicas de contexto para el paquete recibido.

    Este es el núcleo del procesamiento en tiempo real puro:
    NO usamos ventanas de tiempo fijas (time-windows). En su lugar,
    iteramos sobre la deque circular en memoria para obtener el contexto
    EXACTO de los últimos N paquetes, sin importar cuándo llegaron.

    Args:
        src_ip:   IP origen del paquete actual
        pkt_size: Tamaño en bytes del paquete actual

    Returns:
        (ip_freq, ip_bytes):
            ip_freq  → cuántos paquetes de esta IP hay en la ventana
            ip_bytes → suma de bytes de esta IP en la ventana
    """
    with state.lock:
        # Convertir la deque a lista local para iteración rápida.
        # La deque es thread-safe para lectura snapshot.
        window_snapshot = list(state.packet_window)

    # Calcular métricas sobre el snapshot (fuera del lock para minimizar contención)
    ip_freq  = 0
    ip_bytes = 0
    for record in window_snapshot:
        if record['src_ip'] == src_ip:
            ip_freq  += 1
            ip_bytes += record['size']

    return float(ip_freq), float(ip_bytes)


# ============================================================
# CLASIFICADOR DE TIPO DE ATAQUE
# ============================================================

def classify_attack_type(ip_freq: float, dst_port: int, pkt_size: float,
                          ip_bytes: float) -> str:
    """
    Clasifica el tipo de amenaza basándose en heurísticas de ciberseguridad
    combinadas con la anomalía detectada por el modelo de IA.

    Los umbrales están calibrados para la ventana de 1000 paquetes:
    """
    if ip_freq >= 500:
        if pkt_size > 900:
            return "🔴 DDoS - Flood de Alta Frecuencia y Volumen"
        else:
            return "🔴 DDoS - SYN Flood / Amplificación"
    elif dst_port in [22, 23, 3389, 5900, 5901, 2222]:
        return "🟠 Brute Force - Acceso Remoto (SSH/RDP/Telnet/VNC)"
    elif dst_port in [1433, 3306, 5432, 1521, 27017]:
        return "🟠 Ataque a Base de Datos - Posible SQLi / Acceso No Autorizado"
    elif pkt_size < 80 and ip_freq > 80:
        return "🟡 Escaneo de Puertos - SYN Scan / TCP Probe"
    elif pkt_size > 1400 and dst_port not in [80, 443]:
        return "🔴 Posible Buffer Overflow / Payload Malicioso"
    elif ip_bytes > 10_000_000 and ip_freq < 100:
        return "🟠 Exfiltración de Datos - Alto Volumen, Baja Frecuencia"
    elif dst_port in [4444, 31337, 1337, 9999, 6666]:
        return "🔴 Tráfico C2 - Posible Backdoor / Reverse Shell"
    else:
        return "🟠 Anomalía de Comportamiento - Perfil de Tráfico Irregular"


# ============================================================
# PROCESADOR DE PAQUETES - CALLBACK DE SCAPY
# ============================================================

def process_packet(pkt) -> None:
    """
    Función de callback invocada por Scapy para CADA paquete capturado.

    Este es el corazón del IPS: procesamiento paquete a paquete.
    Se ejecuta en el hilo del sniffer, NO en el hilo de Streamlit.

    Flujo de ejecución por paquete:
        1. Filtrar solo paquetes con capa IP
        2. Extraer: IP origen, puerto destino, tamaño
        3. Añadir a la ventana deslizante (deque)
        4. Calcular métricas contextuales desde la ventana
        5. Construir vector de features → normalizar → IsolationForest.predict()
        6. Si predict() == -1: generar alerta crítica + guardar en MongoDB
    """
    # PASO 1: Filtro de capa - solo procesamos paquetes IP
    # Los ARP, ICMP sin IP, 802.11, etc. se descartan aquí.
    if not pkt.haslayer('IP'):
        return

    # PASO 2: Extracción de características del encabezado del paquete
    src_ip   = pkt['IP'].src       # IP origen
    dst_port = 0
    if pkt.haslayer('TCP'):
        dst_port = pkt['TCP'].dport
    elif pkt.haslayer('UDP'):
        dst_port = pkt['UDP'].dport

    pkt_size  = len(pkt)           # Tamaño total del paquete en bytes
    timestamp = time.time()

    # PASO 3: Registrar el paquete en la ventana deslizante (deque thread-safe)
    # maxlen=1000 garantiza que los paquetes más antiguos se eliminan automáticamente.
    # Coste: O(1) amortizado - ideal para tiempo real.
    with state.lock:
        state.packet_window.append({
            'src_ip'   : src_ip,
            'dst_port' : dst_port,
            'size'     : pkt_size,
            'timestamp': timestamp,
        })
        state.total_packets += 1

    # PASO 4: Calcular métricas dinámicas sobre la ventana actual
    # ip_freq  → frecuencia de esta IP en los últimos 1000 paquetes
    # ip_bytes → tasa de bytes acumulados de esta IP en la cola
    ip_freq, ip_bytes = compute_window_metrics(src_ip, pkt_size)

    # PASO 5: Inferencia del modelo de IA
    if state.model is None:
        return

    # Construir el vector de 4 características
    features_raw = np.array([[ip_freq, ip_bytes, float(dst_port), float(pkt_size)]])

    # Aplicar el mismo scaler usado durante el entrenamiento
    if state.scaler is not None:
        features = state.scaler.transform(features_raw)
    else:
        features = features_raw

    # Inferencia Isolation Forest: -1 = Anomalía, +1 = Normal
    prediction = state.model.predict(features)[0]

    # PASO 6: Si es anomalía, generar alerta crítica
    if prediction == -1:
        attack_type = classify_attack_type(ip_freq, dst_port, pkt_size, ip_bytes)
        _generate_alert(src_ip, dst_port, pkt_size, ip_freq, ip_bytes, attack_type)


def _generate_alert(src_ip, dst_port, pkt_size, ip_freq, ip_bytes, attack_type):
    """
    Registra una alerta crítica en el estado global y en MongoDB.
    Evita duplicados: no genera nueva alerta si la IP ya está activa.
    """
    with state.lock:
        # Evitar duplicados de la misma IP atacante en ventana activa
        active_ips = {a['src_ip'] for a in state.active_alerts if not a['blocked']}
        if src_ip in active_ips:
            return  # Ya hay una alerta activa para esta IP

        alert = {
            'src_ip'    : src_ip,
            'dst_port'  : dst_port,
            'pkt_size'  : pkt_size,
            'ip_freq'   : ip_freq,
            'ip_bytes'  : ip_bytes,
            'type'      : attack_type,
            'timestamp' : datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'blocked'   : False,
        }
        state.active_alerts.append(alert)
        logging.warning(f"🚨 ANOMALÍA DETECTADA: {src_ip} → {attack_type}")

    # Guardar en MongoDB (fuera del lock para no bloquear el sniffer)
    _save_alert_to_mongo(alert)


# ============================================================
# CAPA DE DATOS - MONGODB
# ============================================================

def _get_mongo_db():
    """Obtiene la conexión a MongoDB. Singleton: reutiliza el cliente entre reruns."""
    # El cliente de MongoDB se guarda e inicializa en 'state' gestionado por st.cache_resource
    if state.mongo_client is None:
        if MONGO_AVAILABLE:
            try:
                state.mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2000)
                logging.info("✅ [RESOURCE] MongoDB Client reinicializado.")
            except Exception as e:
                logging.error(f"❌ Error al reconectar MongoDB Client: {e}")
    return state.mongo_client['cyberips']


def _save_alert_to_mongo(alert: dict) -> None:
    """Persiste una alerta en la colección 'alerts' de MongoDB."""
    if not MONGO_AVAILABLE:
        return
    try:
        db = _get_mongo_db()
        db['alerts'].insert_one({**alert, 'saved_at': datetime.utcnow()})
    except Exception as e:
        logging.warning(f"MongoDB no disponible para alertas: {e}")


def _save_blocked_ip_to_mongo(src_ip: str) -> None:
    """Persiste una IP bloqueada en la colección 'blocked_ips'."""
    if not MONGO_AVAILABLE:
        return
    try:
        db = _get_mongo_db()
        db['blocked_ips'].insert_one({
            'ip'        : src_ip,
            'blocked_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'method'    : 'iptables -A INPUT -s {ip} -j DROP',
            'saved_at'  : datetime.utcnow(),
        })
        # Marcar como bloqueada en la colección de alertas
        db['alerts'].update_many(
            {'src_ip': src_ip},
            {'$set': {'blocked': True}}
        )
    except Exception as e:
        logging.warning(f"MongoDB no disponible para bloqueo: {e}")


def get_blocked_ips_from_mongo() -> list:
    """Recupera la lista de IPs bloqueadas de MongoDB para el dashboard."""
    if not MONGO_AVAILABLE:
        return []
    try:
        db = _get_mongo_db()
        return list(db['blocked_ips'].find(
            {},
            {'_id': 0, 'ip': 1, 'blocked_at': 1, 'method': 1}
        ).sort('saved_at', -1).limit(50))
    except Exception:
        return []


# ============================================================
# MÓDULO DE MITIGACIÓN ACTIVA - RESPUESTA ANTE INCIDENTES
# ============================================================

def block_ip_with_iptables(src_ip: str) -> Tuple[bool, str]:
    """
    Aplica una regla de firewall DROP en el contenedor víctima.

    Ejecuta en segundo plano:
        docker exec cyberips_victima iptables -A INPUT -s <IP> -j DROP

    La comunicación con el contenedor víctima se hace a través del
    Docker socket montado como volumen (/var/run/docker.sock).

    Args:
        src_ip: Dirección IP a bloquear

    Returns:
        (success: bool, message: str)
    """
    cmd = [
        "docker", "exec",
        VICTIMA_CONTAINER,
        "iptables", "-A", "INPUT",
        "-s", src_ip,
        "-j", "DROP"
    ]

    logging.info(f"🛑 Ejecutando bloqueo iptables: {' '.join(cmd)}")

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode == 0:
            logging.info(f"✅ IP {src_ip} bloqueada exitosamente en iptables.")

            # Actualizar estado local: marcar alerta como bloqueada
            with state.lock:
                for alert in state.active_alerts:
                    if alert['src_ip'] == src_ip:
                        alert['blocked'] = True

            # Persistir en MongoDB
            _save_blocked_ip_to_mongo(src_ip)

            return True, f"IP {src_ip} bloqueada con iptables DROP."
        else:
            error_msg = result.stderr.strip()
            logging.error(f"Error en iptables: {error_msg}")
            return False, f"Error iptables: {error_msg}"

    except subprocess.TimeoutExpired:
        return False, "Timeout al ejecutar docker exec (15s)"
    except FileNotFoundError:
        # Docker no disponible (modo dev en Windows, por ejemplo)
        logging.warning("Docker CLI no encontrado. Registrando bloqueo en BD...")
        with state.lock:
            for alert in state.active_alerts:
                if alert['src_ip'] == src_ip:
                    alert['blocked'] = True
        _save_blocked_ip_to_mongo(src_ip)
        return True, f"IP {src_ip} bloqueada (registrada en BD - Docker no disponible)."
    except Exception as e:
        return False, f"Excepción: {str(e)}"


# ============================================================
# HILO DEL SNIFFER DE PAQUETES (Scapy)
# ============================================================

def _packet_sniffer_thread() -> None:
    """
    Hilo de fondo dedicado a la captura de paquetes con Scapy.

    Scapy.sniff() es una función BLOQUEANTE que llama a process_packet()
    por cada paquete que llega a la interfaz de red.

    Parámetros de sniff():
        iface  → interfaz de red del contenedor (eth0 en Docker)
        prn    → callback por paquete (process_packet)
        store  → False: NO guardar en RAM (crucial para eficiencia)
        filter → Filtro BPF en el nivel del kernel: solo tráfico IP
    """
    try:
        # pyrefly: ignore [missing-import]
        from scapy.all import sniff, conf
        conf.verb = 0  # Silenciar output de Scapy en la consola

        state.sniffer_running = True
        logging.info(f"📡 Sniffer activo en interfaz: {NET_INTERFACE}")

        # sniff() bloquea este hilo indefinidamente, llamando a process_packet
        # por cada paquete. Al usar store=False, Scapy descarta el paquete
        # de memoria inmediatamente después del callback → consumo de RAM mínimo.
        sniff(
            iface=NET_INTERFACE,
            prn=process_packet,
            store=False,
            filter="ip and not port 8501 and not port 27017",  # Ignorar tráfico de Streamlit y MongoDB
        )

    except PermissionError:
        logging.error("❌ Sin permisos para capturar paquetes. ¿Está el contenedor en modo privilegiado?")
        state.sniffer_running = False
    except Exception as e:
        logging.error(f"❌ Error en el sniffer: {e}")
        state.sniffer_running = False


def _demo_sniffer_thread() -> None:
    """
    Modo Demo: simula tráfico de red sin necesidad de Scapy ni privilegios.
    Útil para presentaciones en entornos sin Docker.
    Genera tráfico normal con ráfagas de ataques aleatorios.
    """
    import random
    rng = np.random.default_rng(42)

    state.sniffer_running = True
    logging.info("🎭 MODO DEMO ACTIVO - Simulando tráfico de red...")

    common_ports   = [80, 443, 53, 22, 8080, 8443, 25, 3306]
    attack_ports   = [4444, 31337, 22, 3389, 1337]
    normal_src_ips = [f"192.168.1.{i}" for i in range(10, 50)]
    attack_ips     = np.array(["10.10.10.99", "185.220.101.45", "91.108.4.0", "45.33.32.156"])

    step = 0
    while True:
        step += 1
        time.sleep(0.05)  # ~20 paquetes/segundo en modo demo

        # Cada 15 segundos, lanzar un "ataque" simulado
        is_attack_phase = (step % 300) < 60  # 3s de ataque cada 15s

        if is_attack_phase and rng.random() < 0.6:
            src_ip   = rng.choice(attack_ips)
            dst_port = int(rng.choice(attack_ports))
            pkt_size = int(rng.uniform(40, 1500))
            # Simular alta frecuencia de ataque
            for _ in range(int(rng.integers(5, 15))):
                with state.lock:
                    state.packet_window.append({
                        'src_ip'   : src_ip,
                        'dst_port' : dst_port,
                        'size'     : pkt_size,
                        'timestamp': time.time(),
                    })
                    state.total_packets += 1
        else:
            src_ip   = str(rng.choice(normal_src_ips))
            dst_port = int(rng.choice(common_ports))
            pkt_size = int(rng.normal(512, 150))
            pkt_size = max(64, min(1500, pkt_size))

            with state.lock:
                state.packet_window.append({
                    'src_ip'   : src_ip,
                    'dst_port' : dst_port,
                    'size'     : pkt_size,
                    'timestamp': time.time(),
                })
                state.total_packets += 1

        # Ejecutar inferencia sobre el último paquete añadido
        if state.model is not None:
            ip_freq, ip_bytes = compute_window_metrics(src_ip, pkt_size)
            features_raw = np.array([[ip_freq, ip_bytes, float(dst_port), float(pkt_size)]])
            features = state.scaler.transform(features_raw) if state.scaler else features_raw
            prediction = state.model.predict(features)[0]
            if prediction == -1:
                attack_type = classify_attack_type(ip_freq, dst_port, pkt_size, ip_bytes)
                _generate_alert(src_ip, dst_port, pkt_size, ip_freq, ip_bytes, attack_type)


def _pps_counter_thread() -> None:
    """
    Hilo auxiliar que mide los paquetes procesados por segundo
    para alimentar el gráfico ECG del dashboard.
    """
    last_total = 0
    while True:
        time.sleep(1)
        with state.lock:
            current = state.total_packets
        pps = current - last_total
        last_total = current
        with state.lock:
            state.packets_per_second.append(max(0, pps))


# ============================================================
# INICIALIZACIÓN DE HILOS (una sola vez por sesión Streamlit)
# ============================================================

def initialize_background_threads():
    """
    Inicia los hilos de fondo la primera vez que Streamlit carga la app.
    Se usa st.session_state para garantizar que solo se inician UNA VEZ.
    """
    if st.session_state.get('threads_started'):
        return

    st.session_state['threads_started'] = True

    # Hilo del contador PPS (siempre activo)
    t_counter = threading.Thread(target=_pps_counter_thread, daemon=True)
    t_counter.start()

    # Elegir el sniffer según el modo
    if DEMO_MODE:
        t_sniffer = threading.Thread(target=_demo_sniffer_thread, daemon=True)
    else:
        t_sniffer = threading.Thread(target=_packet_sniffer_thread, daemon=True)

    t_sniffer.start()
    logging.info("✅ Hilos de fondo iniciados.")


# ============================================================
# CONSTRUCCIÓN DEL DASHBOARD STREAMLIT
# ============================================================

# ---- CSS PERSONALIZADO (Estética Hacker / Cyberpunk) ----
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono:wght@400&family=Inter:wght@300;400;600&display=swap');

/* Base */
html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}
.stApp {
    background: radial-gradient(ellipse at top left, #0d1b2a 0%, #050a0f 60%, #020508 100%);
    color: #c9d1d9;
}
/* Eliminar padding por defecto */
.block-container { padding-top: 1.5rem; padding-bottom: 1rem; }

/* HEADER */
.ips-header {
    text-align: center;
    padding: 1.2rem 0 0.8rem 0;
    border-bottom: 1px solid rgba(0,255,65,0.15);
    margin-bottom: 1.5rem;
}
.ips-title {
    font-family: 'Orbitron', monospace;
    font-size: 2.6rem;
    font-weight: 900;
    background: linear-gradient(90deg, #00ff41 0%, #00e5ff 50%, #7c3aed 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
    letter-spacing: 0.08em;
    margin: 0;
}
.ips-subtitle {
    font-family: 'Share Tech Mono', monospace;
    color: #4a5568;
    font-size: 0.78rem;
    letter-spacing: 0.25em;
    margin-top: 0.3rem;
}
.ips-version {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.65rem;
    color: #00ff4166;
    margin-top: 0.2rem;
}

/* BADGES DE ESTADO */
.status-online {
    display:inline-flex; align-items:center; gap:6px;
    background: rgba(0,255,65,0.08);
    border: 1px solid rgba(0,255,65,0.3);
    border-radius: 20px;
    padding: 3px 12px;
    font-family: 'Share Tech Mono', monospace;
    font-size:0.75rem;
    color: #00ff41;
}
.status-offline {
    display:inline-flex; align-items:center; gap:6px;
    background: rgba(255,50,50,0.08);
    border: 1px solid rgba(255,50,50,0.3);
    border-radius: 20px;
    padding: 3px 12px;
    font-family: 'Share Tech Mono', monospace;
    font-size:0.75rem;
    color: #ff3232;
}
.dot-blink {
    width:8px; height:8px; border-radius:50%;
    background:#00ff41;
    display:inline-block;
    animation: dotBlink 1s step-end infinite;
}
.dot-red {
    background: #ff3232;
    animation: none;
}
@keyframes dotBlink { 0%,100%{opacity:1} 50%{opacity:0} }

/* MÉTRICAS */
div[data-testid="metric-container"] {
    background: linear-gradient(135deg, rgba(13,27,42,0.9) 0%, rgba(5,10,15,0.9) 100%);
    border: 1px solid rgba(0,180,255,0.15);
    border-radius: 10px;
    padding: 1rem;
    backdrop-filter: blur(10px);
    transition: border-color 0.3s ease;
}
div[data-testid="metric-container"]:hover {
    border-color: rgba(0,180,255,0.4);
    box-shadow: 0 0 15px rgba(0,180,255,0.1);
}
div[data-testid="metric-container"] label {
    font-family: 'Share Tech Mono', monospace !important;
    font-size: 0.7rem !important;
    letter-spacing: 0.1em;
    color: #4a90d9 !important;
    text-transform: uppercase;
}
div[data-testid="metric-container"] div[data-testid="stMetricValue"] {
    font-family: 'Orbitron', monospace !important;
    font-size: 1.8rem !important;
    color: #00e5ff !important;
}

/* SECCIÓN HEADERS */
.section-header {
    font-family: 'Orbitron', monospace;
    font-size: 0.9rem;
    font-weight: 700;
    color: #4a90d9;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    border-bottom: 1px solid rgba(74,144,217,0.2);
    padding-bottom: 0.5rem;
    margin: 1.5rem 0 1rem 0;
}
.section-header-alert {
    font-family: 'Orbitron', monospace;
    font-size: 0.9rem;
    font-weight: 700;
    color: #ff5555;
    letter-spacing: 0.12em;
    border-bottom: 1px solid rgba(255,85,85,0.3);
    padding-bottom: 0.5rem;
    margin: 1.5rem 0 1rem 0;
    animation: headerPulse 2s ease-in-out infinite;
}
@keyframes headerPulse {
    0%,100% { color: #ff5555; }
    50% { color: #ff9999; text-shadow: 0 0 10px rgba(255,85,85,0.5); }
}

/* TARJETAS DE ALERTA */
.alert-card {
    background: linear-gradient(135deg, rgba(255,30,30,0.08) 0%, rgba(100,0,0,0.12) 100%);
    border: 1px solid rgba(255,85,85,0.5);
    border-left: 4px solid #ff3232;
    border-radius: 8px;
    padding: 1rem 1.2rem;
    margin: 0.6rem 0;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.82rem;
    line-height: 1.8;
    animation: alertPulse 2s ease-in-out infinite;
}
@keyframes alertPulse {
    0%,100% {
        border-color: rgba(255,85,85,0.5);
        box-shadow: 0 0 8px rgba(255,50,50,0.15), inset 0 0 20px rgba(255,0,0,0.03);
    }
    50% {
        border-color: rgba(255,85,85,0.9);
        box-shadow: 0 0 25px rgba(255,50,50,0.4), inset 0 0 30px rgba(255,0,0,0.07);
    }
}
.alert-type    { color: #ff7070; font-size: 1rem; font-weight: bold; }
.alert-ip      { color: #00e5ff; }
.alert-detail  { color: #8899aa; }
.alert-ts      { color: #556677; font-size: 0.75rem; }

/* TABLA */
div[data-testid="stDataFrame"] {
    border: 1px solid rgba(0,180,255,0.15) !important;
    border-radius: 8px !important;
    background: rgba(5,10,15,0.8) !important;
}

/* BOTÓN DE BLOQUEO */
div[data-testid="stButton"] > button {
    background: linear-gradient(135deg, #7f0000 0%, #cc0000 100%);
    color: #ffffff;
    border: 1px solid rgba(255,80,80,0.5);
    border-radius: 6px;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.78rem;
    font-weight: bold;
    letter-spacing: 0.05em;
    padding: 0.5rem 0.8rem;
    width: 100%;
    transition: all 0.2s ease;
    cursor: pointer;
}
div[data-testid="stButton"] > button:hover {
    background: linear-gradient(135deg, #cc0000 0%, #ff3232 100%);
    box-shadow: 0 0 20px rgba(255,50,50,0.5), 0 4px 15px rgba(255,0,0,0.3);
    transform: translateY(-1px);
    border-color: rgba(255,100,100,0.8);
}

/* SIDEBAR */
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #050a0f 0%, #0d1b2a 100%);
    border-right: 1px solid rgba(0,180,255,0.1);
}

/* INFO BOXES */
div[data-testid="stInfo"] {
    background: rgba(0,180,255,0.05);
    border: 1px solid rgba(0,180,255,0.2);
    border-radius: 8px;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.82rem;
}

/* PLOTLY CHART */
.js-plotly-plot .plotly .modebar {
    display: none !important;
}

/* STATUS FOOTER */
.status-footer {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.68rem;
    color: #2d3748;
    text-align: center;
    margin-top: 2rem;
    padding-top: 1rem;
    border-top: 1px solid rgba(255,255,255,0.05);
}

/* Demo mode badge */
.demo-badge {
    display:inline-block;
    background: rgba(124,58,237,0.2);
    border: 1px solid rgba(124,58,237,0.5);
    color: #a78bfa;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.7rem;
    padding: 2px 10px;
    border-radius: 20px;
    margin-left: 10px;
}
</style>
""", unsafe_allow_html=True)


# ============================================================
# ARRANQUE DE HILOS
# ============================================================
initialize_background_threads()


# ============================================================
# ENCABEZADO DEL DASHBOARD
# ============================================================
demo_badge = '<span class="demo-badge">🎭 MODO DEMO</span>' if DEMO_MODE else ''

st.markdown(f"""
<div class="ips-header">
    <p class="ips-title">🛡️ CYBERINTELLIGENCE IPS</p>
    <p class="ips-subtitle">SISTEMA DE PREVENCIÓN DE INTRUSIONES EN TIEMPO REAL | AI-POWERED {demo_badge}</p>
    <p class="ips-version">v1.0.0 · Isolation Forest · MongoDB · Scapy · Docker</p>
</div>
""", unsafe_allow_html=True)


# ============================================================
# PANEL DE MÉTRICAS PRINCIPALES
# ============================================================
with state.lock:
    total_pkts    = state.total_packets
    active_alerts = [a for a in state.active_alerts if not a['blocked']]
    window_size   = len(state.packet_window)
    pps_snapshot  = list(state.packets_per_second)
    is_running    = state.sniffer_running

blocked_count = len(get_blocked_ips_from_mongo())
current_pps   = pps_snapshot[-1] if pps_snapshot else 0

col_m1, col_m2, col_m3, col_m4, col_m5 = st.columns(5)
with col_m1:
    st.metric("📦 Paquetes Analizados",  f"{total_pkts:,}")
with col_m2:
    st.metric("⚡ Paquetes/Segundo",     f"{current_pps:,}")
with col_m3:
    st.metric("🚨 Alertas Activas",      len(active_alerts),
              delta="AMENAZA" if active_alerts else None,
              delta_color="inverse" if active_alerts else "normal")
with col_m4:
    st.metric("🛑 IPs Bloqueadas",       blocked_count)
with col_m5:
    if is_running:
        st.metric("Motor IPS", "🟢 ACTIVO")
    else:
        st.metric("Motor IPS", "🔴 INACTIVO")


# ============================================================
# GRÁFICO ECG - MONITOR DE TRÁFICO EN TIEMPO REAL
# ============================================================
st.markdown('<div class="section-header">📈 Monitor de Tráfico en Tiempo Real</div>',
            unsafe_allow_html=True)

# Preparar datos del gráfico (rellenar con ceros si no hay suficientes)
ecg_data = list(pps_snapshot) if pps_snapshot else [0]
while len(ecg_data) < 60:
    ecg_data.insert(0, 0)

x_vals = list(range(-len(ecg_data) + 1, 1))  # Eje X: -N segundos hasta 0

# Detectar picos de ataque para marcadores visuales
attack_threshold = np.mean(ecg_data) + 2 * np.std(ecg_data) if len(ecg_data) > 5 else 999
peak_x = [x for x, y in zip(x_vals, ecg_data) if y > attack_threshold]
peak_y = [y for y in ecg_data if y > attack_threshold]

fig_ecg = go.Figure()

# Área bajo la curva (relleno)
fig_ecg.add_trace(go.Scatter(
    x=x_vals, y=ecg_data,
    mode='lines',
    fill='tozeroy',
    line=dict(color='#00ff41', width=2, shape='spline', smoothing=0.8),
    fillcolor='rgba(0, 255, 65, 0.06)',
    name='Paquetes/s',
    hovertemplate='<b>T%{x}s</b>: %{y} pkt/s<extra></extra>',
))

# Marcadores de picos (ataques)
if peak_x:
    fig_ecg.add_trace(go.Scatter(
        x=peak_x, y=peak_y,
        mode='markers',
        marker=dict(color='#ff3232', size=8, symbol='triangle-up',
                    line=dict(color='#ff7070', width=1)),
        name='⚠️ Pico Anómalo',
        hovertemplate='<b>PICO:</b> %{y} pkt/s<extra></extra>',
    ))

fig_ecg.update_layout(
    paper_bgcolor='rgba(0,0,0,0)',
    plot_bgcolor='rgba(0,0,0,0)',
    font=dict(color='#4a90d9', family='Share Tech Mono, monospace', size=11),
    xaxis=dict(
        showgrid=True, gridcolor='rgba(74,144,217,0.08)',
        gridwidth=1, zeroline=False,
        title=dict(text='segundos atrás', font=dict(size=10, color='#2d4a6a')),
        tickfont=dict(color='#2d4a6a', size=9),
    ),
    yaxis=dict(
        showgrid=True, gridcolor='rgba(74,144,217,0.08)',
        gridwidth=1, zeroline=True, zerolinecolor='rgba(0,255,65,0.1)',
        title=dict(text='pkt/s', font=dict(size=10, color='#2d4a6a')),
        tickfont=dict(color='#2d4a6a', size=9),
        rangemode='tozero',
    ),
    margin=dict(l=5, r=5, t=10, b=30),
    height=230,
    showlegend=False,
    hovermode='x unified',
)

# Línea de umbral de anomalía (si hay suficientes datos)
if len(ecg_data) > 5 and attack_threshold < 10000:
    fig_ecg.add_hline(
        y=attack_threshold,
        line=dict(color='rgba(255,50,50,0.4)', width=1, dash='dot'),
        annotation_text="Umbral IA",
        annotation_font=dict(color='rgba(255,100,100,0.6)', size=9),
    )

st.plotly_chart(fig_ecg, use_container_width=True, config={'displayModeBar': False})


# ============================================================
# PANEL DE ALERTAS CRÍTICAS
# ============================================================
alert_header_class = "section-header-alert" if active_alerts else "section-header"
alert_count_badge  = f"({len(active_alerts)} ACTIVAS)" if active_alerts else "(Sin amenazas)"
st.markdown(
    f'<div class="{alert_header_class}">🚨 Alertas Críticas — Detección IA en Tiempo Real {alert_count_badge}</div>',
    unsafe_allow_html=True
)

if not active_alerts:
    st.info("✅ Sin amenazas activas. El motor IPS monitorea el tráfico en tiempo real.")
else:
    for idx, alert in enumerate(reversed(active_alerts)):  # Más reciente primero
        col_alert, col_btn = st.columns([5, 1], gap="small")

        with col_alert:
            st.markdown(f"""
            <div class="alert-card">
                <div class="alert-type">{alert['type']}</div>
                <div>
                    <span class="alert-ip">🌐 {alert['src_ip']}</span>
                    <span class="alert-detail"> → Puerto: <strong>{alert['dst_port']}</strong>
                    · Tamaño pkt: <strong>{alert['pkt_size']} B</strong></span>
                </div>
                <div class="alert-detail">
                    📊 Frecuencia en ventana: <strong>{int(alert['ip_freq'])}</strong> paquetes
                    · Bytes acumulados: <strong>{int(alert['ip_bytes']):,}</strong> B
                </div>
                <div class="alert-ts">🕐 {alert['timestamp']}</div>
            </div>
            """, unsafe_allow_html=True)

        with col_btn:
            st.markdown("<br>", unsafe_allow_html=True)
            btn_key = f"block_{idx}_{alert['src_ip'].replace('.','_')}"
            if st.button("🛑 Bloquear IP\nAtacante", key=btn_key):
                with st.spinner(f"Aplicando regla iptables para {alert['src_ip']}..."):
                    success, msg = block_ip_with_iptables(alert['src_ip'])

                if success:
                    st.toast(f"✅ {alert['src_ip']} BLOQUEADA", icon="🛑")
                    time.sleep(0.5)
                    st.rerun()
                else:
                    st.error(f"❌ {msg}")


# ============================================================
# TABLA HISTÓRICA DE AMENAZAS MITIGADAS (MongoDB)
# ============================================================
st.markdown('<div class="section-header">📋 Amenazas Mitigadas con Éxito — Registro Histórico</div>',
            unsafe_allow_html=True)

blocked_records = get_blocked_ips_from_mongo()

if not blocked_records:
    st.info("📭 No hay IPs bloqueadas registradas en la base de datos.")
else:
    df_blocked = pd.DataFrame(blocked_records)
    df_blocked = df_blocked.rename(columns={
        'ip'        : '🌐 IP Bloqueada',
        'blocked_at': '🕐 Fecha de Bloqueo',
        'method'    : '⚙️ Método',
    })
    st.dataframe(
        df_blocked,
        use_container_width=True,
        hide_index=True,
        column_config={
            '🌐 IP Bloqueada' : st.column_config.TextColumn(width="medium"),
            '🕐 Fecha de Bloqueo': st.column_config.TextColumn(width="medium"),
            '⚙️ Método'      : st.column_config.TextColumn(width="large"),
        }
    )
    st.caption(f"📊 Total de IPs mitigadas: **{len(blocked_records)}**")


# ============================================================
# SIDEBAR - CONTROLES Y CONFIGURACIÓN
# ============================================================
with st.sidebar:
    st.markdown("""
    <div style='font-family:Orbitron,monospace;font-size:0.9rem;color:#00e5ff;
                border-bottom:1px solid rgba(0,180,255,0.2);padding-bottom:0.5rem;
                margin-bottom:1rem'>
        ⚙️ CONFIGURACIÓN
    </div>
    """, unsafe_allow_html=True)

    st.markdown(f"""
    <div style='font-family:Share Tech Mono,monospace;font-size:0.75rem;color:#4a90d9'>
        <strong>Interfaz:</strong> {NET_INTERFACE}<br>
        <strong>Contenedor Víctima:</strong> {VICTIMA_CONTAINER}<br>
        <strong>MongoDB:</strong> {MONGO_URI}<br>
        <strong>Modelo:</strong> IsolationForest (200 árboles)<br>
        <strong>Ventana:</strong> 1000 paquetes (deque)<br>
        <strong>Modo:</strong> {'🎭 Demo' if DEMO_MODE else '📡 Captura Real'}<br>
    </div>
    """, unsafe_allow_html=True)

    st.divider()

    st.markdown("**🛡️ Acciones de Mantenimiento**")
    if st.button("🗑️ Limpiar Alertas Activas"):
        with state.lock:
            state.active_alerts.clear()
        st.rerun()

    if st.button("🔄 Reentrenar Modelo"):
        with st.spinner("Reentrenando Isolation Forest..."):
            try:
                from train import train_model as _train_model
                result = _train_model()
                # Actualizar las referencias globales al modelo y scaler
                state.model  = result[0]
                state.scaler = result[1]
                st.success("✅ Modelo reentrenado.")
            except Exception as e:
                st.error(f"Error: {e}")

    st.divider()
    st.markdown("""
    <div style='font-family:Share Tech Mono,monospace;font-size:0.68rem;color:#2d3748;
                line-height:1.6'>
        <strong style='color:#4a90d9'>CyberIntelligence IPS</strong><br>
        MVP · TFM Ciberseguridad<br>
        Isolation Forest · Scapy · Streamlit<br>
        © 2026
    </div>
    """, unsafe_allow_html=True)


# ============================================================
# FOOTER DE ESTADO
# ============================================================
mode_label = "🎭 MODO DEMO" if DEMO_MODE else "📡 CAPTURA EN VIVO"
st.markdown(f"""
<div class="status-footer">
    {mode_label} · Ventana deslizante: {window_size}/1000 paquetes ·
    Última actualización: {datetime.now().strftime('%H:%M:%S')}
</div>
""", unsafe_allow_html=True)


# ============================================================
# AUTO-REFRESCO (1.5 segundos)
# ============================================================
# Este sleep + rerun crea el ciclo de actualización en tiempo real.
# Streamlit re-ejecuta TODO el script cada 1.5s, actualizando el dashboard.
time.sleep(1.5)
st.rerun()
