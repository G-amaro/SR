#!/bin/bash
# Pós-arranque do lab TP4: corre no HOST (VM), depois de cada "docker-compose up".
# Faz o que os containers não conseguem fazer sozinhos (o /proc/sys deles é só de leitura,
# e o servidor não tem NET_ADMIN).
#
# Uso (na raiz do repositório):  sudo ./scripts/pos_arranque.sh
set -euo pipefail

pid_de() { docker inspect -f '{{.State.Pid}}' "$1"; }

# --- Host: deixar passar o tráfego DENTRO de cada bridge interna ---------------
# Nas redes "internal", o Docker põe no iptables do HOST regras que descartam
# qualquer pacote com origem/destino fora da subnet da bridge (DOCKER-ISOLATION).
# Como as bridges passam pelo iptables do host (br_netfilter), o pacote
# 10.9.0.5 -> 192.168.60.5 era descartado na br-ext antes de chegar à firewall.
# A chain DOCKER-USER é avaliada antes das regras do Docker. Aceitamos só o que
# entra e sai pela MESMA bridge (comutação L2 entre containers do lab): nada passa
# de uma bridge para outra através do host, e o NAT continua desligado.
for br in br-ext br-int; do
    iptables -C DOCKER-USER -i "$br" -o "$br" -j ACCEPT 2>/dev/null \
        || iptables -I DOCKER-USER -i "$br" -o "$br" -j ACCEPT
done
echo "[pos_arranque] host: DOCKER-USER aceita tráfego dentro da br-ext e da br-int"

# --- Firewall: rp_filter = 0 em todas as interfaces -------------------------
# O Docker cria as interfaces antes de aplicar os sysctls do compose, e elas herdam
# o valor do host (2, no Ubuntu). O kernel usa o maior entre "all" e a interface.
FW_PID=$(pid_de firewall)
for i in eth-ext eth-int eth-mon lo; do
    nsenter -t "$FW_PID" -n sysctl -q -w "net.ipv4.conf.$i.rp_filter=0"
done
echo "[pos_arranque] firewall: rp_filter=0 em eth-ext, eth-int, eth-mon, lo"

# --- Servidor: rota default via firewall -------------------------------------
# A rede interna é "internal", por isso o Docker não lhe dá rota default.
# Sem isto o servidor não sabe responder ao cliente (10.9.0.0/24) nem ao probe (172.20.0.0/24).
nsenter -t "$(pid_de servidor)" -n ip route replace default via 192.168.60.11
echo "[pos_arranque] servidor: default via 192.168.60.11"

# --- Cliente: rota para a rede interna via firewall ---------------------------
nsenter -t "$(pid_de cliente)" -n ip route replace 192.168.60.0/24 via 10.9.0.11
echo "[pos_arranque] cliente: 192.168.60.0/24 via 10.9.0.11"

# --- Atacante: rota para a rede interna via firewall --------------------------
nsenter -t "$(pid_de atacante)" -n ip route replace 192.168.60.0/24 via 10.9.0.11
echo "[pos_arranque] atacante: 192.168.60.0/24 via 10.9.0.11"

# --- Probe: rota para a rede interna via firewall (eth-mon) --------------------
nsenter -t "$(pid_de probe)" -n ip route replace 192.168.60.0/24 via 172.20.0.11
echo "[pos_arranque] probe: 192.168.60.0/24 via 172.20.0.11"

# --- br-ext em modo hub ---------------------------------------------------------
# ageing_time 0: a bridge não memoriza em que porta está cada MAC e envia todas as
# tramas para todas as portas (como um hub). Assim o atacante vê o tráfego do cliente
# (sniffing, RST, hijacking, sniff-and-spoof), como numa LAN partilhada das aulas.
ip link set dev br-ext type bridge ageing_time 0
echo "[pos_arranque] br-ext: ageing_time=$(cat /sys/class/net/br-ext/bridge/ageing_time) (modo hub)"
