# Atacante: lança os ataques das aulas (TP1 e TP2) contra o servidor, através da firewall.
# Base: imagem SEED das aulas.
# Escolhe a imagem SEED certa para o processador de quem constrói:
#   Intel/AMD (amd64) -> :large      |  ARM, ex. Mac M1/M2/M3 (arm64) -> :large-arm
# O Docker (BuildKit) preenche TARGETARCH sozinho; a etapa não usada é ignorada.
# Sem BuildKit (builder antigo do docker-compose 1.27) fica vazio: usa amd64, como antes.
ARG TARGETARCH
FROM handsonsecurity/seed-ubuntu:large     AS base-amd64
FROM handsonsecurity/seed-ubuntu:large-arm AS base-arm64
FROM base-${TARGETARCH:-amd64}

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
