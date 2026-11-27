# Atacante: lança os ataques das aulas (TP1 e TP2) contra o servidor, através da firewall.
# Base: imagem SEED das aulas.
FROM handsonsecurity/seed-ubuntu:large

# Ferramentas dos ataques:
#   scapy      -> SYN flood, RST, hijacking, spoofing, sniff-and-spoof (scripts em Python)
#   tcpdump    -> sniffing (ver a sessão telnet do cliente, graças ao modo hub)
#   netcat     -> "nc -lvp 9090" para receber a reverse shell
#   traceroute -> reconhecimento (UDP, -I ICMP, -T TCP)
#   telnet/curl-> testes manuais
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      tcpdump netcat-openbsd traceroute telnet curl python3-pip \
 && pip3 install --no-cache-dir scapy==2.5.0 \
 && rm -rf /var/lib/apt/lists/*

# Os scripts de ataque ficam em ./atacante/ataques (montado em /opt/ataques).
WORKDIR /opt/ataques
CMD ["tail", "-f", "/dev/null"]
