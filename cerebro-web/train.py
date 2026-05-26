"""
train.py - Script de Entrenamiento del Modelo de IA
CyberIntelligence IPS - Isolation Forest para Detección de Anomalías

Basado en la estructura de datasets: NSL-KDD y CICIDS2019
Genera tráfico normal sintético y entrena el modelo IsolationForest.

Características del vector de entrada [4 dimensiones]:
    [0] ip_freq   - Frecuencia de la IP en la ventana deslizante (último 1000 paquetes)
    [1] ip_bytes  - Bytes acumulados por esa IP en la ventana
    [2] dst_port  - Puerto de destino del paquete
    [3] pkt_size  - Tamaño del paquete en bytes

Tráfico NORMAL (lo que el modelo aprende):
    - Baja frecuencia de peticiones por IP (distribución exponencial, media ~5 pps)
    - Bytes acumulados moderados y coherentes con la frecuencia
    - Puertos comunes de internet: 80, 443, 53, 22, 8080, etc.
    - Tamaños de paquete estables (distribución normal alrededor de 512 bytes)
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import os
import logging
import time

# Configuración de logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [TRAIN] %(levelname)s - %(message)s',
    datefmt='%H:%M:%S'
)

# Rutas del modelo
MODEL_DIR = "/app/model"
MODEL_PATH = f"{MODEL_DIR}/ips_model.pkl"
SCALER_PATH = f"{MODEL_DIR}/scaler.pkl"


# ============================================================
# GENERACIÓN DE DATOS SINTÉTICOS DE TRÁFICO NORMAL
# Basado en distribuciones estadísticas de NSL-KDD y CICIDS2019
# ============================================================

def generate_normal_traffic(n_samples: int = 60_000) -> np.ndarray:
    """
    Genera un dataset sintético de tráfico de red NORMAL/BENIGNO.

    Parámetros estadísticos basados en el análisis del dataset NSL-KDD:
      - 'normal' class: ~53% del tráfico en NSL-KDD
      - Frecuencia de peticiones por IP: distribución exponencial (λ ≈ 0.2)
      - Bytes por sesión: distribución log-normal (mu=8, sigma=1.5)
      - Puertos de destino: distribución categórica sobre puertos conocidos
      - Tamaño de paquete: distribución normal (μ=512, σ=180) truncada en [64, 1500]

    Returns:
        np.ndarray shape (n_samples, 4): [ip_freq, ip_bytes, dst_port, pkt_size]
    """
    rng = np.random.default_rng(seed=42)

    # ----------------------------------------------------------
    # Característica 1: Frecuencia de la IP en la ventana deslizante
    # Tráfico normal → pocas peticiones por IP
    # Distribución exponencial: mayoría entre 1-15, raramente >50
    # ----------------------------------------------------------
    ip_freq = rng.exponential(scale=5.0, size=n_samples).clip(1, 50)
    # Añadir algo de varianza natural (ráfagas legítimas de navegación)
    burst_mask = rng.random(n_samples) < 0.05  # 5% son ráfagas legítimas
    ip_freq[burst_mask] = rng.uniform(20, 60, burst_mask.sum())

    # ----------------------------------------------------------
    # Característica 2: Bytes acumulados por IP en la ventana
    # Proporcional a la frecuencia pero con varianza por tipo de contenido
    # ----------------------------------------------------------
    bytes_per_packet = rng.uniform(150, 1200, n_samples)  # Tamaño medio por paquete
    ip_bytes = ip_freq * bytes_per_packet
    # Tráfico streaming/descarga: puede tener más bytes con baja frecuencia
    streaming_mask = rng.random(n_samples) < 0.08
    ip_bytes[streaming_mask] *= rng.uniform(3, 8, streaming_mask.sum())
    ip_bytes = ip_bytes.clip(64, 2_000_000)

    # ----------------------------------------------------------
    # Característica 3: Puerto de destino
    # Distribución realista de puertos web y servicios comunes
    # Basado en estadísticas de tráfico CICIDS2019 - Monday normal traffic
    # ----------------------------------------------------------
    port_distribution = {
        80:   0.30,   # HTTP
        443:  0.35,   # HTTPS (mayor volumen hoy en día)
        53:   0.12,   # DNS
        8080: 0.05,   # HTTP alternativo
        8443: 0.03,   # HTTPS alternativo
        22:   0.04,   # SSH (administración legítima)
        25:   0.02,   # SMTP
        110:  0.02,   # POP3
        993:  0.02,   # IMAPS
        143:  0.02,   # IMAP
        3306: 0.01,   # MySQL (interno)
        5432: 0.01,   # PostgreSQL (interno)
        6379: 0.005,  # Redis (interno)
        9200: 0.005,  # Elasticsearch
    }
    ports = list(port_distribution.keys())
    weights = list(port_distribution.values())
    # Normalizar con numpy para evitar errores de precisión flotante.
    # Los pesos suman exactamente 1.0, pero np.float64 puede acumular
    # pequeñas diferencias; dividiendo por la suma lo garantizamos.
    weights_arr = np.array(weights, dtype=np.float64)
    weights_arr /= weights_arr.sum()          # len(ports) == len(weights_arr) siempre
    dst_port = rng.choice(ports, size=n_samples, p=weights_arr)

    # ----------------------------------------------------------
    # Característica 4: Tamaño del paquete
    # Distribución normal truncada: paquetes de navegación web
    # Media en 512 bytes, con colas para ACKs (64B) y MTU completo (1500B)
    # ----------------------------------------------------------
    pkt_size = rng.normal(loc=512, scale=200, size=n_samples).clip(64, 1500)
    # Pequeños paquetes ACK (muy frecuentes en TCP)
    ack_mask = rng.random(n_samples) < 0.20
    pkt_size[ack_mask] = rng.uniform(40, 80, ack_mask.sum())

    return np.column_stack([ip_freq, ip_bytes, dst_port, pkt_size])


def generate_attack_samples() -> np.ndarray:
    """
    Genera muestras de ATAQUES conocidos para validar el modelo.
    Estas NO se usan en entrenamiento - solo para verificación.

    Tipos de ataque simulados:
        - DDoS HTTP Flood (CICIDS2019: alta frecuencia, puerto 80)
        - Port Scan SYN (NSL-KDD: ipsweep/portsweep)
        - SSH Brute Force (alta frecuencia puerto 22, paquetes pequeños)
        - Buffer Overflow (paquetes anómalos de 1500B en puertos raros)
    """
    attack_samples = np.array([
        # [ip_freq, ip_bytes,    dst_port, pkt_size]
        [850, 1_280_000,   80,    1500],   # DDoS HTTP Flood
        [920, 2_100_000,   443,   1500],   # DDoS HTTPS Flood
        [650, 65_000,      4444,  60],     # Reverse shell / C2
        [700, 70_000,      31337, 55],     # Port scan hackers' port
        [580, 58_000,      1,     45],     # SYN scan barrido inicial
        [490, 49_000,      22,    52],     # SSH Brute Force (Hydra-like)
        [200, 300_000_000, 3389,  1500],   # RDP exfiltración
        [30,  45_000_000,  80,    1500],   # Exfiltración HTTP lenta (bajo-lento)
        [5,   12_000_000,  443,   1490],   # Exfiltración HTTPS "normal" bypasseando freq
    ])
    return attack_samples


# ============================================================
# ENTRENAMIENTO DEL MODELO ISOLATION FOREST
# ============================================================

def train_model() -> IsolationForest:
    """
    Entrena el modelo Isolation Forest sobre tráfico normal sintético.

    IsolationForest funciona aislando observaciones:
      - Puntos anómalos requieren MENOS particiones para ser aislados
      - Un score negativo → anomalía (predict = -1)
      - Un score positivo → normal   (predict =  1)

    Hiperparámetros elegidos:
      - n_estimators=200: Más árboles → decisión de frontera más estable
      - contamination=0.01: Esperamos <1% de ruido en tráfico "normal" de entrenamiento
      - max_samples='auto': sqrt(n_samples) - buen balance velocidad/calidad
    """
    logging.info("=" * 55)
    logging.info("  CyberIntelligence IPS - Entrenamiento del Modelo")
    logging.info("=" * 55)

    # Generar datos de entrenamiento
    logging.info("📊 Generando dataset de tráfico normal (NSL-KDD / CICIDS2019)...")
    t0 = time.time()
    X_train = generate_normal_traffic(n_samples=60_000)
    logging.info(f"   Dataset generado: {X_train.shape} | Tiempo: {time.time()-t0:.2f}s")

    # Estadísticas del dataset
    logging.info("📈 Estadísticas del dataset de entrenamiento:")
    feature_names = ['ip_freq', 'ip_bytes', 'dst_port', 'pkt_size']
    df_stats = pd.DataFrame(X_train, columns=feature_names).describe().round(2)
    logging.info(f"\n{df_stats.to_string()}")

    # Normalización de características (mejora convergencia del IsolationForest)
    logging.info("\n⚙️  Aplicando normalización StandardScaler...")
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_train)

    # Entrenamiento del modelo
    logging.info("🧠 Entrenando Isolation Forest...")
    logging.info("   Parámetros: n_estimators=200, contamination=0.01, n_jobs=-1")
    t1 = time.time()

    model = IsolationForest(
        n_estimators=200,        # 200 árboles de aislamiento
        max_samples='auto',      # Submuestreo automático (eficiencia)
        contamination=0.01,      # 1% de contaminación esperada en datos limpios
        max_features=1.0,        # Usar todas las features en cada árbol
        bootstrap=False,         # Sin reemplazo (más diversidad entre árboles)
        n_jobs=-1,               # Paralelizar en todos los núcleos disponibles
        random_state=42,
        verbose=0
    )
    model.fit(X_scaled)

    train_time = time.time() - t1
    logging.info(f"   ✅ Entrenamiento completado en {train_time:.2f}s")

    # ============================================================
    # VALIDACIÓN DEL MODELO
    # ============================================================
    logging.info("\n🔍 Validando modelo con ataques simulados...")
    X_attack = generate_attack_samples()
    X_attack_scaled = scaler.transform(X_attack)
    predictions = model.predict(X_attack_scaled)

    detected = sum(1 for p in predictions if p == -1)
    scores = model.score_samples(X_attack_scaled)

    attack_types = [
        "DDoS HTTP Flood", "DDoS HTTPS Flood", "Reverse Shell C2",
        "Port Scan (31337)", "SYN Scan Barrido", "SSH Brute Force",
        "RDP Exfiltración", "HTTP Exfil Bajo-Lento", "HTTPS Exfil Evasiva"
    ]
    logging.info(f"{'Tipo de Ataque':<28} {'Score':>8} {'Resultado':>12}")
    logging.info("-" * 52)
    for name, score, pred in zip(attack_types, scores, predictions):
        result = "🚨 ANOMALÍA" if pred == -1 else "⚠️  PERDIDO"
        logging.info(f"  {name:<26} {score:>8.4f} {result:>12}")

    logging.info(f"\n   Detección: {detected}/{len(X_attack)} ataques "
                 f"({detected/len(X_attack)*100:.0f}% de recall)")

    # Validar que no hay falsos positivos excesivos en tráfico normal
    X_val_normal = generate_normal_traffic(n_samples=10_000)
    X_val_scaled = scaler.transform(X_val_normal)
    normal_preds = model.predict(X_val_scaled)
    fp_rate = sum(1 for p in normal_preds if p == -1) / len(normal_preds)
    logging.info(f"   Tasa de falsos positivos en tráfico normal: {fp_rate:.3%}")

    # ============================================================
    # GUARDADO DEL MODELO
    # ============================================================
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)

    logging.info(f"\n💾 Modelo guardado en:  {MODEL_PATH}")
    logging.info(f"💾 Scaler guardado en:  {SCALER_PATH}")
    logging.info("=" * 55)

    return model, scaler


if __name__ == "__main__":
    train_model()
    logging.info("✅ Script de entrenamiento finalizado correctamente.")
