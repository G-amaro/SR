#!/bin/bash

# Validação da terminação bilateral TCP Session Hijacking.

set -eo pipefail

cd "$(dirname "$0")/.."

CLIENTE="10.9.0.5"
SERVIDOR="192.168.60.5"
LOG="/var/log/firewall/eventos.jsonl"
FW="firewall"   # nome do serviço da firewall no docker-compose

read -rp "Porta TCP do cliente: " PORTA

verificar() {
    docker-compose exec -T "$1" ss -tnH |
        awk -v cliente="$CLIENTE:$PORTA" \
            -v servidor="$SERVIDOR:23" \
            '$1 == "ESTAB" &&
            (($4 == cliente && $5 == servidor) ||
             ($4 == servidor && $5 == cliente))' || true
}

# Os serviços têm de responder (evita falsos OK por erro do docker-compose).
for s in cliente servidor "$FW"; do
    docker-compose exec -T "$s" true ||
        { echo "[FALHOU] Serviço '$s' inacessível."; exit 1; }
done

contar_eventos() {
    docker-compose exec -T "$FW" sh -c \
        "grep -c 'sessão terminada' $LOG 2>/dev/null || true"
}

echo "=== Antes da defesa ==="

C=$(verificar cliente)
S=$(verificar servidor)

if [[ -z "$C" || -z "$S" ]]; then
    echo "[FALHOU] Sessão inicial não estabelecida."
    exit 1
fi

echo "[OK] Sessão estabelecida no cliente."
echo "[OK] Sessão estabelecida no servidor."

EV_ANTES=$(contar_eventos)

echo
read -rp "Executa o ensaio defensivo (sem escrever 'exit' no telnet) e prime Enter..."
sleep 2

echo
echo "=== Depois da defesa ==="

C=$(verificar cliente)
S=$(verificar servidor)
EV_DEPOIS=$(contar_eventos)

FALHAS=0

if [[ -z "$C" ]]; then
    echo "[OK] Cliente deixou de estar ESTAB."
else
    echo "[FALHOU] Cliente continua ESTAB."; FALHAS=1
fi

if [[ -z "$S" ]]; then
    echo "[OK] Servidor deixou de estar ESTAB."
else
    echo "[FALHOU] Servidor continua ESTAB."; FALHAS=1
fi

if (( EV_DEPOIS > EV_ANTES )); then
    echo "[OK] A firewall registou a terminação da sessão."
else
    echo "[FALHOU] Sem evento 'sessão terminada': a queda não foi (provada como) obra da firewall."
    FALHAS=1
fi

echo
if (( FALHAS == 0 )); then
    echo "[OK] Terminação bilateral confirmada nos dois extremos e no log."
else
    echo "[FALHOU] Terminação bilateral não confirmada."
    exit 1
fi