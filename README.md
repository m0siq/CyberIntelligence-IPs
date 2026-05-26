# 🛡️ CyberIntelligence IPS

> **Sistema de Prevención de Intrusiones en Tiempo Real — MVP**  
> Arquitectura: Docker · Python · Scapy · IsolationForest · Streamlit · MongoDB

---

## 🏗️ Arquitectura del Sistema

```
┌─────────────────────────────────────────────────────────┐
│                   Red Docker: 172.20.0.0/24             │
│                                                         │
│  ┌─────────────┐    tráfico     ┌──────────────────┐   │
│  │   VÍCTIMA   │ ◄──────────── │   CEREBRO-WEB    │   │
│  │ 172.20.0.10 │    Scapy       │  172.20.0.20     │   │
│  │   Flask     │               │  Streamlit+AI    │   │
│  │  iptables   │ ◄── DROP ───  │  IsolationForest │   │
│  └─────────────┘   (iptables)  └────────┬─────────┘   │
│                                          │ pymongo      │
│                                ┌─────────▼─────────┐   │
│                                │       DB           │   │
│                                │  172.20.0.30      │   │
│                                │  MongoDB 6.0       │   │
│                                └───────────────────┘   │
└─────────────────────────────────────────────────────────┘
```

## 📁 Estructura del Proyecto

```
proyectoCharla/
├── docker-compose.yml          # Orquestación de los 3 servicios
├── .gitignore
├── README.md
├── cerebro-web/
│   ├── Dockerfile              # Imagen: Python + Scapy + Streamlit
│   ├── entrypoint.sh           # Arranque: espera MongoDB → entrena → lanza Streamlit
│   ├── requirements.txt        # Dependencias Python
│   ├── app.py                  # 🎯 APLICACIÓN PRINCIPAL
│   ├── train.py                # Entrenamiento IsolationForest
│   ├── simulate_attack.py      # Generador de ataques para testing
│   └── model/                  # Modelo serializado (gitignored)
│       ├── ips_model.pkl
│       └── scaler.pkl
├── victima/
│   ├── Dockerfile              # Alpine + iptables + Flask
│   └── server.py               # Servidor web de producción simulado
└── mongo/
    └── init.js                 # Inicialización de colecciones e índices
```

## 🚀 Puesta en Marcha

### Prerrequisitos
- Docker Desktop instalado y en ejecución
- Docker Compose v2+

### 1. Construir y levantar el entorno

```bash
# Desde el directorio proyectoCharla/
docker compose up --build
```

> ⏳ El primer arranque tarda ~3-5 minutos mientras:
> 1. Construye las imágenes Docker
> 2. Entrena el modelo IsolationForest (60.000 muestras)
> 3. Inicializa MongoDB

### 2. Acceder al Dashboard

Abre en tu navegador: **http://localhost:8501**

### 3. Verificar que los contenedores están activos

```bash
docker compose ps
```

Deberías ver los 3 contenedores en estado `Up`:
- `cyberips_victima`   → 172.20.0.10
- `cyberips_cerebro`   → 172.20.0.20 · Puerto 8501
- `cyberips_mongo`     → 172.20.0.30 · Puerto 27017

---

## 🔥 Simular un Ataque

Ejecuta el simulador desde dentro del contenedor `cerebro-web`:

```bash
# Entrar al contenedor
docker exec -it cyberips_cerebro bash

# Simular Port Scan
python simulate_attack.py --attack portscan --duration 30

# Simular DDoS
python simulate_attack.py --attack ddos --duration 20

# Simular Brute Force SSH
python simulate_attack.py --attack bruteforce --duration 15

# Simular Exfiltración de Datos
python simulate_attack.py --attack exfiltration --duration 20

# Ejecutar TODOS los ataques en secuencia
python simulate_attack.py --attack all
```

Observa en tiempo real cómo el dashboard detecta y muestra las anomalías.

---

## 🧠 Modelo de IA - Isolation Forest

| Parámetro | Valor | Justificación |
|-----------|-------|---------------|
| `n_estimators` | 200 | Frontera de decisión estable |
| `contamination` | 0.01 | 1% de ruido esperado en datos limpios |
| `max_features` | 1.0 | Todas las features en cada árbol |
| `n_jobs` | -1 | Paralelismo total |

### Vector de Características (4D)

| Feature | Descripción | Rango Normal |
|---------|-------------|--------------|
| `ip_freq` | Frecuencia de la IP en ventana de 1000 pkts | 1 – 50 |
| `ip_bytes` | Bytes acumulados por IP en ventana | 64 – 2M |
| `dst_port` | Puerto de destino | 53, 80, 443... |
| `pkt_size` | Tamaño del paquete (bytes) | 64 – 1500 |

---

## 🛑 Módulo de Mitigación

Al pulsar **"🛑 Bloquear IP Atacante"**, el sistema ejecuta:

```bash
docker exec cyberips_victima iptables -A INPUT -s <IP_ATACANTE> -j DROP
```

Y registra la acción en MongoDB (`cyberips.blocked_ips`).

---

## ⚙️ Variables de Entorno

| Variable | Default | Descripción |
|----------|---------|-------------|
| `MONGO_URI` | `mongodb://db:27017/` | URI de conexión a MongoDB |
| `VICTIMA_CONTAINER` | `cyberips_victima` | Nombre del contenedor víctima |
| `NETWORK_INTERFACE` | `eth0` | Interfaz de red para captura |
| `DEMO_MODE` | `false` | `true` = simular tráfico sin Scapy |

### Activar Modo Demo (sin Docker real)

```bash
# En docker-compose.yml, bajo cerebro-web > environment:
DEMO_MODE=true
```

---

## 📊 Base de Datos MongoDB

| Colección | Contenido |
|-----------|-----------|
| `alerts` | Anomalías detectadas por la IA |
| `blocked_ips` | IPs bloqueadas con iptables |
| `system_metrics` | Métricas de rendimiento (TTL: 24h) |

---

## 🔧 Comandos Útiles

```bash
# Ver logs en tiempo real
docker compose logs -f cerebro-web

# Reentrenar el modelo manualmente
docker exec cyberips_cerebro python train.py

# Inspeccionar MongoDB
docker exec -it cyberips_mongo mongosh cyberips

# Detener el entorno
docker compose down

# Detener y eliminar volúmenes (reset completo)
docker compose down -v
```

---

*CyberIntelligence IPS — MVP de Ciberseguridad con IA · TFM*
