#!/bin/bash
# Arranque da firewall: prepara a rede e depois lança o programa Python.
set -euo pipefail

EXT_IP=${EXT_IP:-10.9.0.11}
INT_IP=${INT_IP:-192.168.60.11}
MON_IP=${MON_IP:-172.20.0.11}
SERVER_IP=${SERVER_IP:-192.168.60.5}
PROBE_IP=${PROBE_IP:-172.20.0.7}
QUEUE_NUM=${QUEUE_NUM:-0}

# ---------------------------------------------------------------------------
# 1. Dar nomes fixos às interfaces (eth-ext, eth-int, eth-mon)
#    O Docker não garante a ordem eth0/eth1/eth2, por isso procuramos pelo IP.
# ---------------------------------------------------------------------------
renomear() {
    local ip="$1" novo="$2" atual
    atual=$(ip -o -4 addr show | awk -v ip="$ip" '$4 ~ "^"ip"/" {print $2}')
    if [ -z "$atual" ]; then
        echo "[start] ERRO: nenhuma interface com o IP $ip" >&2; exit 1
    fi
    if [ "$atual" != "$novo" ]; then
        ip link set dev "$atual" down
        ip link set dev "$atual" name "$novo"
        ip link set dev "$novo" up
    fi
    echo "[start] $atual ($ip) -> $novo"
}
renomear "$EXT_IP" eth-ext
renomear "$INT_IP" eth-int
renomear "$MON_IP" eth-mon

# ---------------------------------------------------------------------------
# 2. Rota default via 10.9.0.1 (next hop falso do ping 1.2.3.4; br-ext sem NAT)
#    Sem isto, o Docker podia usar a rede de monitorização (que tem NAT) como saída.
# ---------------------------------------------------------------------------
ip route replace default via 10.9.0.1 dev eth-ext
ip neigh replace 10.9.0.1 lladdr "${NEXTHOP_MAC:-02:00:00:00:00:01}" dev eth-ext nud permanent
echo "[start] next hop 10.9.0.1 -> ${NEXTHOP_MAC:-02:00:00:00:00:01} (fixo)"
echo "[start] rotas:"; ip route

# ---------------------------------------------------------------------------
# 3. Regras iptables (só encaminham para a NFQUEUE; a decisão é do Python)
# ---------------------------------------------------------------------------
iptables -F; iptables -X
iptables -t mangle -F; iptables -t mangle -X

# Por omissão, nada é encaminhado (se as regras abaixo falharem, falha fechado).
iptables -P FORWARD DROP

# 3a. PREROUTING: pacotes com TTL <= 1 (traceroute). O kernel gera o
#     "Time Exceeded" antes do FORWARD, por isso têm de ser apanhados aqui.
iptables -t mangle -A PREROUTING -i eth-ext -m ttl --ttl-lt 2 -j NFQUEUE --queue-num "$QUEUE_NUM"
iptables -t mangle -A PREROUTING -i eth-int -m ttl --ttl-lt 2 -j NFQUEUE --queue-num "$QUEUE_NUM"

# 3b. Exceção do probe: só 172.20.0.7 -> servidor :80/:23 (e as respostas).
iptables -A FORWARD -i eth-mon -o eth-int -s "$PROBE_IP" -d "$SERVER_IP" \
         -p tcp -m multiport --dports 80,23 -j ACCEPT
iptables -A FORWARD -i eth-int -o eth-mon -s "$SERVER_IP" -d "$PROBE_IP" \
         -p tcp -m multiport --sports 80,23 -m conntrack --ctstate ESTABLISHED -j ACCEPT

# 3c. A rede de monitorização nunca é alcançável a partir das outras (nem o contrário).
iptables -A FORWARD -i eth-mon -j DROP
iptables -A FORWARD -o eth-mon -j DROP

# 3d. Todo o resto do tráfego externo <-> interno vai para o nosso programa.
#     Sem --queue-bypass: se o Python não estiver a correr, os pacotes são descartados.
iptables -A FORWARD -j NFQUEUE --queue-num "$QUEUE_NUM"

echo "[start] iptables:"; iptables -S; iptables -t mangle -S

# ---------------------------------------------------------------------------
# 4. Lançar a firewall (exec: o Python passa a ser o processo principal)
# ---------------------------------------------------------------------------
exec python3 -u /opt/firewall/firewall.py
