FROM python:3.11-alpine

LABEL maintainer="CyberIntelligence IPS"
LABEL description="Contenedor Víctima - Servidor de producción simulado"

# Instalar herramientas de red necesarias para ser un objetivo realista
RUN apk add --no-cache \
    iptables \
    ip6tables \
    net-tools \
    iproute2 \
    tcpdump \
    curl \
    bash \
    nftables

# Instalar Flask para simular un servidor web de producción
RUN pip install --no-cache-dir flask==3.0.3

# Copiar el servidor simulado
WORKDIR /app
COPY server.py .

EXPOSE 80
EXPOSE 443
EXPOSE 22

CMD ["python", "server.py"]
