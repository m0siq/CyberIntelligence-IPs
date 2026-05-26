"""
simulate_attack.py - Simulador de Ataques de Red
CyberIntelligence IPS - Generador de Tráfico Malicioso para Testing

Este script se ejecuta desde el contenedor cerebro-web o cualquier
contenedor en la misma red ips_network para enviar tráfico de ataque
hacia el contenedor víctima (172.20.0.10).

Uso:
    python simulate_attack.py --attack portscan --duration 30
    python simulate_attack.py --attack ddos --duration 20
    python simulate_attack.py --attack bruteforce --duration 15
    python simulate_attack.py --attack all

Requisitos:
    - Ejecutar como root (o en contenedor con cap NET_RAW)
    - Scapy instalado
"""

import argparse
import random
import time
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [SIMULATOR] %(levelname)s - %(message)s',
    datefmt='%H:%M:%S'
)

VICTIM_IP = "172.20.0.10"  # IP del contenedor víctima


def check_scapy():
    """Verificar que Scapy está disponible y el script corre como root."""
    try:
        from scapy.all import conf
        conf.verb = 0
        return True
    except ImportError:
        logging.error("❌ Scapy no instalado. Ejecuta: pip install scapy")
        sys.exit(1)


def simulate_port_scan(target_ip: str, duration: int = 30) -> None:
    """
    Simula un escaneo de puertos SYN tipo Nmap (-sS).

    Características en la ventana deslizante:
        - Alta frecuencia de la misma IP atacante
        - Paquetes pequeños (solo cabecera TCP SYN, ~54 bytes)
        - Muchos puertos de destino distintos
    → El IsolationForest detectará ip_freq anómalamente alta
    """
    from scapy.all import IP, TCP, send

    logging.info(f"🔍 [PORT SCAN] Iniciando contra {target_ip} por {duration}s")
    logging.info("   Técnica: SYN Scan (stealth) - Nmap -sS equivalente")

    start   = time.time()
    src_ip  = f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
    sent    = 0
    ports   = list(range(1, 10001))
    random.shuffle(ports)

    while time.time() - start < duration and ports:
        port = ports.pop()
        pkt  = IP(src=src_ip, dst=target_ip) / TCP(dport=port, flags="S", sport=random.randint(1024, 65535))
        send(pkt, verbose=0)
        sent += 1
        time.sleep(0.005)  # 200 paquetes/segundo → alta frecuencia

    logging.info(f"   ✅ Port scan completado. Paquetes enviados: {sent}")


def simulate_ddos(target_ip: str, duration: int = 20) -> None:
    """
    Simula un ataque DDoS de tipo HTTP Flood / SYN Flood.

    Características en la ventana deslizante:
        - Extremadamente alta frecuencia (500-1000 pps por IP)
        - Paquetes grandes (1500 bytes - MTU completo)
        - IPs origen falsificadas (IP spoofing)
    → IsolationForest detectará ip_freq + ip_bytes extremos
    """
    from scapy.all import IP, TCP, Raw, send

    logging.info(f"💣 [DDoS] Iniciando HTTP Flood contra {target_ip} por {duration}s")

    start   = time.time()
    sent    = 0
    payload = b"GET / HTTP/1.1\r\nHost: victim\r\n\r\n" * 30  # Payload de ~1KB

    while time.time() - start < duration:
        # IPs origen aleatorias (spoofing)
        src_ip = f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        pkt    = IP(src=src_ip, dst=target_ip) / TCP(dport=80, flags="PA",
                    sport=random.randint(1024, 65535)) / Raw(load=payload[:1400])
        send(pkt, verbose=0)
        sent += 1
        # Sin sleep → máxima velocidad de envío

    logging.info(f"   ✅ DDoS completado. Paquetes enviados: {sent}")


def simulate_bruteforce(target_ip: str, duration: int = 15) -> None:
    """
    Simula un ataque de fuerza bruta SSH (tipo Hydra/Medusa).

    Características:
        - Alta frecuencia hacia el puerto 22
        - Paquetes pequeños con carga útil de autenticación (~52-80 bytes)
        - Siempre la misma IP origen (atacante fijo)
    → IsolationForest detectará ip_freq en puerto 22 como anómalo
    """
    from scapy.all import IP, TCP, send

    attacker_ip = "10.0.0.99"
    logging.info(f"🔑 [BRUTE FORCE] SSH Brute Force desde {attacker_ip} → {target_ip}:22 por {duration}s")

    start = time.time()
    sent  = 0

    while time.time() - start < duration:
        pkt = IP(src=attacker_ip, dst=target_ip) / TCP(
            dport=22, flags="PA", sport=random.randint(1024, 65535), seq=random.randint(0, 2**32)
        )
        send(pkt, verbose=0)
        sent += 1
        time.sleep(0.02)  # 50 paquetes/segundo hacia SSH

    logging.info(f"   ✅ Brute force completado. Paquetes enviados: {sent}")


def simulate_exfiltration(target_ip: str, duration: int = 20) -> None:
    """
    Simula exfiltración de datos lenta (Low & Slow).

    Características:
        - Baja frecuencia (burla los sistemas basados en rate limiting)
        - Paquetes MUY grandes (1490 bytes, cerca del MTU)
        - Puertos inusuales (4444 - Metasploit default)
    → IsolationForest detectará la combinación de ip_bytes alto + puerto raro
    """
    from scapy.all import IP, TCP, Raw, send

    attacker_ip = "192.168.100.50"
    logging.info(f"📤 [EXFILTRATION] Data exfil desde {attacker_ip} → puerto 4444 por {duration}s")

    start   = time.time()
    sent    = 0
    payload = bytes(random.getrandbits(8) for _ in range(1400))

    while time.time() - start < duration:
        pkt = IP(src=attacker_ip, dst=target_ip) / TCP(
            dport=4444, flags="PA", sport=random.randint(1024, 65535)
        ) / Raw(load=payload)
        send(pkt, verbose=0)
        sent += 1
        time.sleep(0.3)  # Lento pero con payloads enormes

    logging.info(f"   ✅ Exfiltración completada. Paquetes enviados: {sent}")


def simulate_normal_traffic(target_ip: str, duration: int = 60) -> None:
    """
    Simula tráfico web normal para establecer una línea base.
    Útil para verificar que el IPS NO genera falsos positivos.
    """
    from scapy.all import IP, TCP, send

    logging.info(f"🌐 [NORMAL] Simulando tráfico web normal hacia {target_ip} por {duration}s")

    normal_ips  = [f"192.168.1.{i}" for i in range(10, 50)]
    normal_ports = [80, 443, 8080, 8443]
    start = time.time()
    sent  = 0

    while time.time() - start < duration:
        src_ip = random.choice(normal_ips)
        port   = random.choice(normal_ports)
        pkt    = IP(src=src_ip, dst=target_ip) / TCP(
            dport=port, flags="S", sport=random.randint(1024, 65535)
        )
        send(pkt, verbose=0)
        sent += 1
        time.sleep(random.uniform(0.5, 2.0))  # Tráfico espaciado = normal

    logging.info(f"   ✅ Tráfico normal completado. Paquetes enviados: {sent}")


# ============================================================
# MAIN
# ============================================================
if __name__ == "__main__":
    check_scapy()

    parser = argparse.ArgumentParser(
        description="CyberIntelligence IPS - Simulador de Ataques",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  python simulate_attack.py --attack portscan --duration 30 --target 172.20.0.10
  python simulate_attack.py --attack ddos --duration 20
  python simulate_attack.py --attack bruteforce --duration 15
  python simulate_attack.py --attack all
        """
    )
    parser.add_argument(
        "--attack",
        choices=["portscan", "ddos", "bruteforce", "exfiltration", "normal", "all"],
        default="portscan",
        help="Tipo de ataque a simular (default: portscan)"
    )
    parser.add_argument(
        "--target",
        default=VICTIM_IP,
        help=f"IP del objetivo (default: {VICTIM_IP})"
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=30,
        help="Duración del ataque en segundos (default: 30)"
    )
    args = parser.parse_args()

    logging.info("=" * 55)
    logging.info("  CyberIntelligence IPS - Simulador de Ataques")
    logging.info(f"  Objetivo: {args.target}  |  Ataque: {args.attack}")
    logging.info("=" * 55)

    if args.attack == "portscan":
        simulate_port_scan(args.target, args.duration)
    elif args.attack == "ddos":
        simulate_ddos(args.target, args.duration)
    elif args.attack == "bruteforce":
        simulate_bruteforce(args.target, args.duration)
    elif args.attack == "exfiltration":
        simulate_exfiltration(args.target, args.duration)
    elif args.attack == "normal":
        simulate_normal_traffic(args.target, args.duration)
    elif args.attack == "all":
        logging.info("🔁 Ejecutando secuencia completa de ataques...")
        simulate_normal_traffic(args.target, 20)
        simulate_port_scan(args.target, 25)
        simulate_bruteforce(args.target, 15)
        simulate_ddos(args.target, 20)
        simulate_exfiltration(args.target, 20)
        logging.info("✅ Secuencia completa de ataques finalizada.")
