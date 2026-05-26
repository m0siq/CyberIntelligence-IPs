# 🛡️ CyberIntelligence IPS — Guía de Demo Completa

> **Guía paso a paso para presentar el Sistema de Prevención de Intrusiones en tiempo real.**  
> Tiempo estimado de demo: **15-20 minutos**

---

## 📋 Requisitos Previos

Antes de empezar, verifica que tienes instalado:

- ✅ **Docker Desktop** (en ejecución — ver icono en la barra de tareas)
- ✅ **Terminal** (PowerShell, CMD o Windows Terminal)
- ✅ **Navegador web** (Chrome o Firefox recomendado)

Comprueba que Docker funciona:
```powershell
docker --version
docker compose version
```

---

## 🚀 FASE 1 — Arrancar el Entorno (5 min)

### Paso 1 · Navegar al directorio del proyecto

```powershell
cd d:\proyectoCharla
```

### Paso 2 · Construir y levantar todos los contenedores

```powershell
docker compose up --build
```

> ⏳ **La primera vez tarda entre 3 y 8 minutos** porque:
> 1. Descarga las imágenes base (Python, MongoDB, Alpine)
> 2. Instala las dependencias Python (`scapy`, `streamlit`, `scikit-learn`...)
> 3. **Entrena el modelo Isolation Forest** con 60.000 muestras de tráfico normal

Verás en la consola mensajes como estos — es completamente normal:

```
cyberips_cerebro  | ⏳ Esperando conexión con MongoDB...
cyberips_cerebro  | ✅ MongoDB conectado.
cyberips_cerebro  | 🧠 Modelo de IA no encontrado. Iniciando entrenamiento...
cyberips_cerebro  | [TRAIN] Generando dataset de tráfico normal...
cyberips_cerebro  | [TRAIN] ✅ Entrenamiento completado en 12.4s
cyberips_cerebro  | 🚀 Iniciando Dashboard Streamlit en puerto 8501...
```

### Paso 3 · Verificar que los 3 contenedores están activos

Abre **otra terminal** (sin cerrar la primera) y ejecuta:

```powershell
docker compose ps
```

Deberías ver exactamente esto:

```
NAME                  STATUS          PORTS
cyberips_cerebro      Up (healthy)    0.0.0.0:8501->8501/tcp
cyberips_victima      Up (healthy)    0.0.0.0:8080->80/tcp
cyberips_mongo        Up (healthy)    0.0.0.0:27017->27017/tcp
```

> ❌ **Si algún contenedor no aparece:** espera 1 minuto más y vuelve a ejecutar `docker compose ps`.

---

## 🌐 FASE 2 — Abrir el Dashboard (1 min)

### Paso 4 · Abrir la interfaz web

Abre tu navegador y ve a:

```
http://localhost:8501
```

Deberías ver el dashboard **CyberIntelligence IPS** con fondo oscuro y el gráfico ECG moviéndose.

**¿Qué estás viendo?**

| Elemento | Descripción |
|----------|-------------|
| **Métricas superiores** | Paquetes analizados, alertas activas, IPs bloqueadas, estado del motor |
| **Gráfico ECG** | Paquetes capturados por segundo en tiempo real (se actualiza cada 1.5s) |
| **Panel de Alertas** | Vacío al inicio — aquí aparecerán las anomalías detectadas por la IA |
| **Tabla histórica** | Registro de IPs bloqueadas en MongoDB |

---

## ⚡ FASE 3 — Generar Tráfico Normal (2 min)

Antes de lanzar el ataque, genera tráfico normal para que la demo sea más visual.

### Paso 5 · Abrir una segunda terminal

Abre una **nueva ventana de terminal** (mantén las anteriores abiertas).

### Paso 6 · Entrar al contenedor cerebro-web

```powershell
docker exec -it cyberips_cerebro bash
```

### Paso 7 · Lanzar tráfico normal

```bash
python simulate_attack.py --attack normal --target 172.20.0.10 --duration 30
```

Observa en el dashboard cómo el **gráfico ECG** empieza a moverse suavemente.  
Las métricas de paquetes analizados comienzan a subir.  
**No aparecen alertas** — el modelo reconoce este tráfico como normal. ✅

---

## 🔥 FASE 4 — Simular un Ataque (Demo Principal)

Esta es la parte más impresionante de la demo. Tienes **4 tipos de ataque** disponibles.

### 🔍 Opción A — Port Scan (recomendado para empezar)

```bash
python simulate_attack.py --attack portscan --target 172.20.0.10 --duration 40
```

**¿Qué ocurre?**
- El simulador envía paquetes SYN a cientos de puertos diferentes
- La IP atacante aparece en la `deque` con **altísima frecuencia** (500+ paquetes en ventana)
- El `IsolationForest.predict()` devuelve `-1` → ¡ANOMALÍA!
- En el dashboard aparece la alerta parpadeando en rojo 🚨

---

### 💣 Opción B — DDoS Flood

```bash
python simulate_attack.py --attack ddos --target 172.20.0.10 --duration 25
```

El gráfico ECG mostrará un **pico masivo** (línea roja de umbral superada).

---

### 🔑 Opción C — Brute Force SSH

```bash
python simulate_attack.py --attack bruteforce --target 172.20.0.10 --duration 20
```

La alerta identificará el ataque como: *"Brute Force - Acceso Remoto (SSH/RDP/Telnet/VNC)"*

---

### 📤 Opción D — Exfiltración de Datos (el más sutil)

```bash
python simulate_attack.py --attack exfiltration --target 172.20.0.10 --duration 30
```

Pocos paquetes pero con payloads enormes hacia el puerto 4444.  
Muestra que el modelo detecta ataques **low & slow** que escapan a los firewalls tradicionales.

---

### 🔁 Opción COMPLETA — Todos los ataques en secuencia (para demo completa)

```bash
python simulate_attack.py --attack all
```

> ⏱️ Tarda ~2 minutos. Ideal si tienes tiempo suficiente para la presentación.

---

## 🛑 FASE 5 — Bloquear la IP Atacante (El Momento WOW)

Cuando aparezca una alerta en rojo en el dashboard:

### Paso 8 · Pulsar el botón de bloqueo

1. Localiza la tarjeta de alerta parpadeante en rojo
2. Pulsa el botón **`🛑 Bloquear IP Atacante`** que aparece a la derecha
3. Aparecerá un spinner: *"Aplicando regla iptables..."*

**Lo que ocurre en segundo plano:**

```bash
# El sistema ejecuta automáticamente esto dentro del contenedor víctima:
docker exec cyberips_victima iptables -A INPUT -s <IP_ATACANTE> -j DROP
```

4. Mensaje de confirmación: ✅ **IP BLOQUEADA**
5. La alerta desaparece del panel de amenazas activas
6. La IP aparece en la **tabla histórica inferior** (registrada en MongoDB)

---

## 📊 FASE 6 — Mostrar la Persistencia en MongoDB (Opcional)

Para mostrar que los registros se guardan en la base de datos:

### Paso 9 · Inspeccionar MongoDB directamente

Abre una nueva terminal:

```powershell
docker exec -it cyberips_mongo mongosh cyberips
```

```javascript
// Ver todas las IPs bloqueadas
db.blocked_ips.find().pretty()

// Ver todas las alertas detectadas
db.alerts.find().sort({ saved_at: -1 }).limit(5).pretty()

// Contar total de anomalías detectadas
db.alerts.countDocuments()
```

---

## 🧹 FASE 7 — Limpiar el Entorno

### Paso 10 · Detener los contenedores al finalizar la demo

```powershell
# Volver a la terminal principal (la que tiene docker compose up)
# Pulsar Ctrl+C para detenerlo, luego:

docker compose down
```

Para un **reset completo** (borrando también la base de datos):

```powershell
docker compose down -v
```

---

## 🎯 Guión Sugerido para la Demo (15 min)

```
00:00 - 05:00  →  Arrancar entorno (docker compose up --build)
                   Explicar la arquitectura mientras compila

05:00 - 06:00  →  Abrir dashboard en localhost:8501
                   Mostrar y explicar cada panel

06:00 - 08:00  →  Lanzar tráfico normal
                   "El modelo conoce cómo es el tráfico legítimo..."

08:00 - 11:00  →  Lanzar Port Scan + DDoS
                   "La IA detecta el comportamiento anómalo en milisegundos..."

11:00 - 13:00  →  Pulsar botón 🛑 Bloquear IP
                   "Con un clic, aplicamos una regla de firewall real en el contenedor"

13:00 - 14:00  →  Mostrar tabla histórica y MongoDB
                   "Todo queda registrado para auditoría forense..."

14:00 - 15:00  →  Preguntas y respuestas
```

---

## 🐛 Solución de Problemas Comunes

### El dashboard no carga en localhost:8501

```powershell
# Verificar que el contenedor está corriendo
docker compose ps

# Ver logs de error
docker compose logs cerebro-web --tail 30
```

### Los ataques no generan alertas

La causa más común es que el modelo aún no está entrenado o que la interfaz de red es incorrecta.

```powershell
# Verificar que el modelo existe
docker exec cyberips_cerebro ls -la /app/model/

# Reentrenar manualmente si no existe
docker exec cyberips_cerebro python train.py
```

### Error "Permission denied" en Scapy

El contenedor necesita modo privilegiado. Verifica en `docker-compose.yml`:

```yaml
cerebro-web:
  privileged: true
  cap_add:
    - NET_ADMIN
    - NET_RAW
```

### Para una presentación sin Docker (Modo Demo)

Si Docker no está disponible, activa el modo simulación en `docker-compose.yml`:

```yaml
environment:
  - DEMO_MODE=true
```

Con `DEMO_MODE=true`, la app genera tráfico simulado internamente sin necesidad de Scapy ni privilegios de red. El dashboard funciona igual visualmente.

---

## 📐 Referencia Rápida — Comandos de la Demo

```powershell
# === ARRANQUE ===
cd d:\proyectoCharla
docker compose up --build          # Primera vez (lento)
docker compose up                  # Veces siguientes (rápido)

# === ACCESO ===
# Dashboard:   http://localhost:8501
# Víctima:     http://localhost:8080
# MongoDB:     localhost:27017

# === SIMULACIÓN (desde otra terminal) ===
docker exec -it cyberips_cerebro bash
python simulate_attack.py --attack portscan    --duration 40
python simulate_attack.py --attack ddos        --duration 25
python simulate_attack.py --attack bruteforce  --duration 20
python simulate_attack.py --attack exfiltration --duration 30
python simulate_attack.py --attack normal      --duration 60
python simulate_attack.py --attack all          # Secuencia completa

# === INSPECCIÓN ===
docker compose ps                              # Estado de contenedores
docker compose logs -f cerebro-web            # Logs en tiempo real
docker exec -it cyberips_mongo mongosh cyberips  # MongoDB shell

# === LIMPIEZA ===
docker compose down                            # Parar contenedores
docker compose down -v                         # Parar + borrar datos
```

---

*CyberIntelligence IPS · MVP de Ciberseguridad con IA · TFM 2026*
