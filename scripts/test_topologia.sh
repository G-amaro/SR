#!/bin/bash
# Testa se o lab TP4 está operacional: containers, configuração, rotas,
# conectividade que TEM de existir e isolamento que TEM de bloquear.
#
# Corre no HOST (VM), depois de "docker-compose up -d" e do script pós-arranque:
#   sudo ./scripts/test_topologia.sh
#
# Termina com código 0 se todos os testes passarem, ou com o número de falhas.
# Nota: os testes de conectividade assumem a firewall na versão 0 (aceita tudo o que
# vai para a NFQUEUE). Com a política final, o ping do cliente pode passar a ser bloqueado.

SERVIDOR=192.168.60.5
LOKI=172.20.0.5
VERDE='\033[32m'; VERMELHO='\033[31m'; NEGRITO='\033[1m'; FIM='\033[0m'
OK=0; FALHAS=0

if [ "$EUID" -ne 0 ]; then
    echo "Corre com sudo: sudo ./scripts/test_topologia.sh" >&2; exit 1
fi

secao() { echo -e "\n${NEGRITO}== $1 ==${FIM}"; }

# testar "descrição" comando...   -> passa se o comando devolver 0
testar() {
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then
        echo -e "  ${VERDE}✔${FIM} $desc"; OK=$((OK+1))
    else
        echo -e "  ${VERMELHO}✘${FIM} $desc"; FALHAS=$((FALHAS+1))
    fi
}

# bloqueado "descrição" comando... -> passa se o comando FALHAR (isolamento)
bloqueado() {
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then
        echo -e "  ${VERMELHO}✘${FIM} $desc (devia estar bloqueado e passou)"; FALHAS=$((FALHAS+1))
    else
        echo -e "  ${VERDE}✔${FIM} $desc"; OK=$((OK+1))
    fi
}

# executa num container e procura um texto na saída
contem() { local c="$1" txt="$2"; shift 2; docker exec "$c" "$@" 2>/dev/null | grep -q -- "$txt"; }

# abre uma ligação TCP a partir de um container (bash /dev/tcp, existe nas imagens SEED)
tcp() { docker exec "$1" timeout 3 bash -c "</dev/tcp/$2/$3"; }

# ---------------------------------------------------------------------------
secao "1. Containers a correr"
for c in servidor firewall cliente atacante loki grafana probe enviador; do
    testar "$c" test "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = "true"
done

# ---------------------------------------------------------------------------
secao "2. Firewall: interfaces, sysctls, rota e NFQUEUE"
testar "eth-ext = 10.9.0.11"       contem firewall "10.9.0.11/24"     ip -br addr show eth-ext
testar "eth-int = 192.168.60.11"   contem firewall "192.168.60.11/24" ip -br addr show eth-int
testar "eth-mon = 172.20.0.11"     contem firewall "172.20.0.11/24"   ip -br addr show eth-mon
testar "ip_forward = 1"            contem firewall "= 1" sysctl net.ipv4.ip_forward
for i in all eth-ext eth-int eth-mon; do
    testar "rp_filter = 0 ($i)"    contem firewall "= 0" sysctl "net.ipv4.conf.$i.rp_filter"
done
testar "default via 10.9.0.1"      contem firewall "default via 10.9.0.1 dev eth-ext" ip route
testar "regra FORWARD -> NFQUEUE"  contem firewall "NFQUEUE --queue-num 0" iptables -S FORWARD
testar "programa ligado à fila 0"  contem firewall "^ *0 " cat /proc/net/netfilter/nfnetlink_queue

# ---------------------------------------------------------------------------
secao "3. Rotas e host (script pós-arranque)"
testar "servidor: default via 192.168.60.11"    contem servidor "default via 192.168.60.11" ip route
testar "cliente: 192.168.60.0/24 via 10.9.0.11" contem cliente  "192.168.60.0/24 via 10.9.0.11" ip route
testar "atacante: 192.168.60.0/24 via 10.9.0.11" contem atacante "192.168.60.0/24 via 10.9.0.11" ip route
testar "probe: 192.168.60.0/24 via 172.20.0.11" contem probe    "192.168.60.0/24 via 172.20.0.11" ip route
testar "br-ext em modo hub (ageing_time 0)"     test "$(cat /sys/class/net/br-ext/bridge/ageing_time)" = "0"
testar "DOCKER-USER aceita dentro da br-ext"    iptables -C DOCKER-USER -i br-ext -o br-ext -j ACCEPT
testar "DOCKER-USER aceita dentro da br-int"    iptables -C DOCKER-USER -i br-int -o br-int -j ACCEPT

# ---------------------------------------------------------------------------
secao "4. Conectividade que tem de existir"
EVENTOS_ANTES=$(docker exec firewall sh -c 'wc -l < /var/log/firewall/eventos.jsonl' 2>/dev/null)
testar "cliente  -> servidor HTTP :80 (página TP4)" contem cliente "TP4" curl -s --max-time 5 "http://$SERVIDOR/"
testar "cliente  -> servidor telnet :23 (TCP)"      tcp cliente "$SERVIDOR" 23
testar "cliente  -> servidor ping"                  docker exec cliente ping -c 1 -W 2 "$SERVIDOR"
testar "atacante -> servidor HTTP :80"              contem atacante "TP4" curl -s --max-time 5 "http://$SERVIDOR/"
testar "probe    -> servidor HTTP :80 (exceção)"    contem probe "TP4" wget -q -T 3 -O - "http://$SERVIDOR/"
testar "firewall -> Loki :3100 (pela eth-mon)"      tcp firewall "$LOKI" 3100
testar "host     -> Loki /ready"                    sh -c "curl -s --max-time 3 http://$LOKI:3100/ready | grep -q ready"
testar "host     -> Grafana 127.0.0.1:3000"         sh -c "curl -s --max-time 3 http://127.0.0.1:3000/api/health | grep -q ok"
sleep 1
EVENTOS_DEPOIS=$(docker exec firewall sh -c 'wc -l < /var/log/firewall/eventos.jsonl' 2>/dev/null)
testar "firewall registou os pacotes do cliente (eventos JSON)" test "${EVENTOS_DEPOIS:-0}" -gt "${EVENTOS_ANTES:-0}"

# o enviador manda de 1 em 1 s; dar-lhe uns segundos antes de perguntar ao Loki
sleep 3
loki_tem() {
    curl -s -G --max-time 5 "http://$LOKI:3100/loki/api/v1/query_range" \
        --data-urlencode "query=$1" --data-urlencode "since=10m" --data-urlencode "limit=1" \
        | grep -q '"values":\[\['
}
testar "Loki recebeu eventos da firewall (enviador)" loki_tem '{job="firewall"}'
testar "Loki recebeu estado dos serviços (probe)"    loki_tem '{job="probe"}'

# ---------------------------------------------------------------------------
secao "5. Modo hub: o atacante vê o tráfego do cliente"
docker exec atacante timeout 8 tcpdump -c 1 -ni eth0 "src 10.9.0.5 and dst port 80" >/dev/null 2>&1 &
TCPDUMP=$!
sleep 2
docker exec cliente curl -s --max-time 5 "http://$SERVIDOR/" >/dev/null 2>&1
testar "tcpdump do atacante capturou o HTTP do cliente" wait $TCPDUMP

# ---------------------------------------------------------------------------
secao "6. Isolamento que tem de bloquear"
bloqueado "servidor -> Internet (8.8.8.8)"              docker exec servidor ping -c 1 -W 2 8.8.8.8
bloqueado "cliente  -> Internet (8.8.8.8)"              docker exec cliente  ping -c 1 -W 2 8.8.8.8
bloqueado "atacante -> Internet (8.8.8.8)"              docker exec atacante ping -c 1 -W 2 8.8.8.8
bloqueado "servidor -> Loki :3100 (FORWARD eth-mon)"    tcp servidor "$LOKI" 3100
bloqueado "atacante -> Loki :3100"                      tcp atacante "$LOKI" 3100
bloqueado "atacante -> Grafana :3000"                   tcp atacante 172.20.0.6 3000
bloqueado "probe    -> servidor ping (fora da exceção)"  docker exec probe ping -c 1 -W 2 "$SERVIDOR"

# ---------------------------------------------------------------------------
echo -e "\n${NEGRITO}Resultado:${FIM} ${VERDE}$OK passaram${FIM}, ${VERMELHO}$FALHAS falharam${FIM}"
exit "$FALHAS"
