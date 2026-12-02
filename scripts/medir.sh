#!/bin/bash
# Mede o serviço do ponto de vista do cliente legítimo (passo 11 e testes de cada ataque).
#
#   ./scripts/medir.sh <rotulo> [repeticoes] [duracao_s]
#   ./scripts/medir.sh baseline              # 3 x 300 s (a baseline)
#   ./scripts/medir.sh syn_sem_defesa 3 120  # ex.: durante um ataque
#
# Corre o gerador no cliente (HTTP a cada 1 s, login telnet a cada 30 s), uma repetição
# de cada vez, e no fim junta as repetições. Resultados em resultados/<rotulo>_*.jsonl e
# resultados/<rotulo>_resumo.json. Não precisa de sudo.
set -euo pipefail

ROTULO=${1:?uso: ./scripts/medir.sh <rotulo> [repeticoes] [duracao_s]}
REPETICOES=${2:-3}
DURACAO=${3:-300}

# Apagar resultados antigos com o mesmo rótulo (senão o resumo juntava medições de dias diferentes).
# Os ficheiros são criados pelo container (root): apaga-se lá dentro.
docker exec cliente sh -c "rm -f /opt/resultados/${ROTULO}_[0-9]*.jsonl /opt/resultados/${ROTULO}_resumo.json"

for i in $(seq 1 "$REPETICOES"); do
    docker exec cliente python3 /opt/gerador/trafego_legitimo.py \
        --rotulo "$ROTULO" --repeticao "$i" --duracao "$DURACAO"
done

docker exec cliente python3 /opt/gerador/trafego_legitimo.py --rotulo "$ROTULO" --resumir
echo "Resultados em resultados/${ROTULO}_*.jsonl e resultados/${ROTULO}_resumo.json"
