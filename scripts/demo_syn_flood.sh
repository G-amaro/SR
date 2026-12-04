#!/bin/bash
# Demonstração completa do SYN Flooding Attack (TP2 Task 1), de uma só vez.
#
#   sudo ./scripts/demo_syn_flood.sh [duracao_s]      # omissão: 60 s por fase
#
# Corre três fases, cada uma com o cliente legítimo a medir o serviço (M1 sucesso HTTP,
# M2 latência) e a amostrar a ocupação SYN_RECV no servidor (M3):
#   1. baseline   — sem ataque (referência);
#   2. sem defesa — ataque a decorrer, firewall só a detetar (SYN_DEFESA=0);
#   3. com defesa — ataque a decorrer, firewall a defender (SYN_DEFESA=1).
# No fim mostra uma tabela com os três e dá o veredicto (Stopped / Reduced / Not stopped).
#
# Precisa de sudo (o pos_arranque.sh mexe no iptables do host e nas rotas via nsenter).
# Alternar a defesa é feito recriando só a firewall (SYN_DEFESA=... docker-compose up -d
# firewall), por isso o pos_arranque corre depois de cada troca.
set -euo pipefail

DUR=${1:-60}
INSTANCIAS=${INSTANCIAS:-15}   # processos de ataque em paralelo (o send() do Scapy é lento)
cd "$(dirname "$0")/.."                      # raiz do repositório
RES=resultados
ATACANTE_MAC=""                              # preenchido mais à frente (para o relatório)

echo "=== Demonstração do SYN Flooding Attack (${DUR}s por fase) ==="

# --- Preparação: confirmar que os SYN cookies estão desligados no servidor ------
# Não se mexe aqui: o servidor não tem privilégio para escrever no /proc/sys em runtime.
# O valor 0 é posto na criação do container (sysctls do docker-compose.yml, como no TP2).
sc=$(docker exec servidor cat /proc/sys/net/ipv4/tcp_syncookies 2>/dev/null || echo "?")
if [ "$sc" != "0" ]; then
    echo "AVISO: tcp_syncookies=$sc no servidor (esperado 0). O ataque pode não ter efeito."
    echo "       Confirma 'net.ipv4.tcp_syncookies=0' no docker-compose.yml e recria o servidor."
fi

# --- Funções auxiliares --------------------------------------------------------

recriar_firewall() {   # $1 = SYN_DEFESA (0 ou 1)
    SYN_DEFESA="$1" docker-compose up -d firewall >/dev/null
    ./scripts/pos_arranque.sh >/dev/null
    # Esperar que o loop da firewall esteja mesmo a correr antes de medir.
    for _ in $(seq 1 20); do
        docker logs firewall 2>&1 | grep -qa "à escuta na NFQUEUE" && break
        sleep 0.5
    done
    sleep 1
}

# Mede o cliente durante DUR s; se $1="ataque", lança o SYN flood e amostra o SYN_RECV.
medir_fase() {   # $1 = rotulo, $2 = "ataque" ou "limpo"
    local rotulo="$1" modo="$2" pico=0 n atacante_pid="" amostra_pid=""
    local ssfile; ssfile=$(mktemp)

    if [ "$modo" = "ataque" ]; then
        # Atacante: SYN flood com IPs de 10.9.0.x (passam o uRPF e obrigam todas as linhas
        # de defesa a atuar). Corre um pouco mais do que a medição.
        docker exec atacante python3 /opt/ataques/syn_flood.py --subnet \
            --instancias "$INSTANCIAS" --dur $((DUR + 5)) >/dev/null 2>&1 &
        atacante_pid=$!
        # Amostrar a ocupação SYN_RECV no servidor, 1 em 1 s, para o ficheiro temporário.
        ( while kill -0 "$atacante_pid" 2>/dev/null; do
              # netstat existe sempre na imagem SEED; conta as ligações em SYN_RECV no servidor.
              docker exec servidor sh -c "netstat -ant 2>/dev/null | grep -c SYN_RECV" >>"$ssfile" || true
              sleep 1
          done ) &
        amostra_pid=$!
        sleep 2   # deixar o ataque arrancar antes de começar a medir
    fi

    ./scripts/medir.sh "$rotulo" 1 "$DUR" >/dev/null

    if [ "$modo" = "ataque" ]; then
        wait "$atacante_pid" 2>/dev/null || true
        kill "$amostra_pid" 2>/dev/null || true
        while read -r n; do [ "$n" -gt "$pico" ] && pico="$n"; done <"$ssfile"
    fi
    rm -f "$ssfile"
    echo "$pico" >"$RES/${rotulo}_synrecv_pico.txt"
}

# --- Fase 1: baseline (sem ataque) ---------------------------------------------
echo; echo "--- Fase 1/3: baseline (sem ataque, defesa ligada) ---"
recriar_firewall 1
medir_fase demo_baseline limpo

# --- Fase 2: ataque sem defesa -------------------------------------------------
echo; echo "--- Fase 2/3: ataque SEM defesa (SYN_DEFESA=0) ---"
recriar_firewall 0
medir_fase demo_sem_defesa ataque

# --- Fase 3: ataque com defesa -------------------------------------------------
echo; echo "--- Fase 3/3: ataque COM defesa (SYN_DEFESA=1) ---"
recriar_firewall 1
medir_fase demo_com_defesa ataque

# Repor a firewall no estado normal (defesa ligada).
recriar_firewall 1

# --- Resultado -----------------------------------------------------------------
echo; echo "=== RESULTADO: SYN Flooding Attack ==="
python3 - "$RES" <<'PY'
import json, os, sys
res = sys.argv[1]

def carregar(rotulo):
    with open(os.path.join(res, f"{rotulo}_resumo.json")) as f:
        r = json.load(f)
    pico = None
    p = os.path.join(res, f"{rotulo}_synrecv_pico.txt")
    if os.path.exists(p):
        pico = int(open(p).read().strip() or 0)
    return r, pico

base, _ = carregar("demo_baseline")
sem, sem_ss = carregar("demo_sem_defesa")
com, com_ss = carregar("demo_com_defesa")

def linha(nome, r, ss):
    m1 = r["M1_http_sucesso_pct"]
    m2 = r["M2_http_latencia_ms"]["media"]
    ss = "-" if ss is None else ss
    print(f"  {nome:<14} M1 sucesso {str(m1)+'%':>7} | M2 latência média {str(m2)+' ms':>10} | M3 pico SYN_RECV {ss}")

print(f"  {'':14} (M1: maior é melhor; M2: menor é melhor; M3: ocupação da fila no servidor)")
linha("baseline", base, None)
linha("sem defesa", sem, sem_ss)
linha("com defesa", com, com_ss)

# Veredicto. Primeiro: o ataque SEM defesa chegou a degradar o serviço? Se não, a demo
# não prova nada (o ataque foi fraco de mais), e é preciso dizer isso em vez de "Stopped".
b1, b2 = base["M1_http_sucesso_pct"], base["M2_http_latencia_ms"]["media"]
c1, c2 = com["M1_http_sucesso_pct"], com["M2_http_latencia_ms"]["media"]
s1, s2 = sem["M1_http_sucesso_pct"], sem["M2_http_latencia_ms"]["media"]
print()
degradou = (s1 is not None and b1 and s1 < 0.9 * b1) or \
           (s2 and b2 and s2 > 2 * b2)
if not degradou:
    print(f"  Veredicto: INCONCLUSIVO — sem defesa o serviço NÃO caiu "
          f"(M1 {s1}% vs baseline {b1}%, M2 {s2} vs {b2} ms). O ataque foi fraco de mais "
          f"para encher a fila: aumenta INSTANCIAS ou a duração, ou baixa o "
          f"tcp_max_syn_backlog do servidor. Sem queda sem defesa, não dá para provar 'Stopped'.")
elif b1 and c1 is not None and c1 >= 0.9 * b1 and (not b2 or not c2 or c2 <= 2 * b2):
    print(f"  Veredicto: STOPPED — sem defesa o cliente caiu para {s1}% de sucesso; "
          f"com defesa mantém {c1}% (baseline {b1}%).")
elif s1 is not None and c1 is not None and c1 > s1 + 5:
    print(f"  Veredicto: REDUCED — com defesa o sucesso sobe de {s1}% (sem defesa) "
          f"para {c1}% (baseline {b1}%), mas ainda abaixo de 90% da baseline.")
else:
    print(f"  Veredicto: NOT STOPPED — com defesa o serviço continua em baixo "
          f"(sem {s1}% / com {c1}% / baseline {b1}%); rever limiares da defesa.")
print()
print("  Eventos da firewall durante o ataque (deteção, temp_block do MAC, fim):")
PY
docker exec firewall grep -a '"SYN Flooding Attack"' /var/log/firewall/eventos.jsonl \
    | grep -aE '"event_type": "(detection|action)"' | tail -n 6 \
    | python3 -c 'import sys,json
for l in sys.stdin:
    e=json.loads(l); print("   ", e["event_type"], e.get("decision") or "", "|", e["reason"])' || true

echo
echo "Resumos guardados em $RES/demo_{baseline,sem_defesa,com_defesa}_resumo.json"
echo "A firewall ficou com a defesa LIGADA (SYN_DEFESA=1)."
