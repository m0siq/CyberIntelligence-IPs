FROM python:3.11-slim

LABEL maintainer="CyberIntelligence IPS"
LABEL description="Cerebro Web - Motor IA + Captura de paquetes + Dashboard Streamlit"

# Dependencias del sistema para Scapy (libpcap) e iptables
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    libpcap0.8 \
    tcpdump \
    iptables \
    net-tools \
    iproute2 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Descargar e instalar el cliente Docker CLI estático
RUN curl -fsSL https://download.docker.com/linux/static/stable/x86_64/docker-24.0.7.tgz | tar -xz -C /tmp \
    && mv /tmp/docker/docker /usr/bin/docker \
    && rm -rf /tmp/docker

WORKDIR /app

# Instalar dependencias Python primero (aprovecha caché de Docker)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiar el código de la aplicación
COPY . .

# Crear directorio para el modelo (persistido como volumen)
RUN mkdir -p /app/model

# Script de arranque
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8501

ENTRYPOINT ["/entrypoint.sh"]
