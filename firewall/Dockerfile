# Firewall: Python + Scapy + NFQUEUE
# Base: a mesma imagem SEED das aulas (Ubuntu 20.04, Python 3.8, ferramentas de rede).
FROM handsonsecurity/seed-ubuntu:large

# iptables: para enviar os pacotes para a NFQUEUE
# libnetfilter-queue-dev + build-essential + python3-dev: para compilar o módulo NetfilterQueue
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      iptables iproute2 python3-pip python3-dev build-essential \
      libnetfilter-queue-dev libnfnetlink-dev \
 && pip3 install --no-cache-dir NetfilterQueue==1.1.0 scapy==2.5.0 \
 && rm -rf /var/lib/apt/lists/*

# Script de arranque: nomes das interfaces, rota default e regras iptables.
COPY start.sh /usr/local/bin/start.sh
RUN chmod +x /usr/local/bin/start.sh

# O código Python (src/) NÃO é copiado: é montado como volume no compose,
# para podermos editá-lo sem reconstruir a imagem (basta reiniciar o container).
CMD ["/usr/local/bin/start.sh"]
