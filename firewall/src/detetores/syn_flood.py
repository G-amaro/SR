"""Detetor de SYN Flooding Attack (TP2 Task 1).

O ataque: o atacante envia muitos SYN para o servidor com IPs de origem forjados e
aleatórios. O servidor responde SYN-ACK para IPs que não existem (ou que não pediram nada)
e fica com a ligação meio aberta (SYN_RECV) à espera de um ACK que nunca chega. Com a fila
de meio abertas cheia, deixa de aceitar ligações novas, incluindo as do cliente legítimo.
O rate limit por IP da política base não chega: cada IP forjado envia poucos SYNs.

Três linhas de defesa, por esta ordem:
  1. uRPF (antispoofing.py): um SYN com IP de origem impossível para a interface leva drop.
     Com URPF_MODO="estrito" isto apanha quase todo o synflood das aulas (IPs aleatórios
     de toda a Internet); só passam os IPs forjados dentro da rede externa (10.9.0.0/24).
  2. Modo "sob ataque": a firewall conta as ligações meio abertas (SYN sem ACK final, na
     tabela de ligacoes.py). Com SR_OPEN ou mais durante SR_DUR s seguidos, entra no modo
     e regista uma deteção. No modo:
       - os SYN de quem já completou um handshake (IP+MAC "provado") seguem normalmente;
       - os SYN de origens sem histórico partilham um único balde de SYN_NOVOS_TAXA/s
         (rate limit global): o atacante deixa de conseguir encher a fila do servidor,
         e um cliente novo ainda consegue entrar, só mais devagar;
       - um MAC com SP_SAME_MAC ou mais meio abertas leva temp block (o IP é forjado e pode
         ser o do cliente, mas os pacotes saem todos da placa de rede do atacante).
  3. Sai do modo com histerese: quando a taxa de SYNs à entrada da firewall fica abaixo de
     SAFE_SR_OPEN/s (e as meio abertas abaixo de SR_OPEN) durante SAFE_SR_DUR s. Limiares diferentes para entrar e sair evitam
     ligar e desligar o modo a cada segundo (flapping).

Nunca reject: o IP de origem é forjado e o RST iria para uma vítima inocente (backscatter).
SYN_DEFESA=0 só deteta (para a medição sem defesa).
"""
import threading
import time

from scapy.all import TCP

from acoes import bloquear, dentro_da_taxa
from antispoofing import ip_impossivel
from config import (PORTAS_SERVICO, SAFE_SR_DUR, SAFE_SR_OPEN, SERVIDOR, SP_SAME_MAC,
                    SR_DUR, SR_OPEN, SYN_BLOCK_DUR, SYN_DEFESA, SYN_NOVOS_RAJADA,
                    SYN_NOVOS_TAXA)
from eventos import lock, registar
from ligacoes import meio_abertas, provado

ATAQUE = "SYN Flooding Attack"
OUTCOME = "Reduced" if SYN_DEFESA else "Detected only"   # a confirmar com as medições

estado = {
    "sob_ataque": False,
    "inicio": None,         # monotonic em que entrou no modo
    "acima_desde": None,    # monotonic desde quando as meio abertas estão >= SR_OPEN
    "calmo_desde": None,    # monotonic desde quando a taxa de SYN está < SAFE_SR_OPEN
    "syns": 0,              # SYNs para o servidor desde a última avaliação (1 s)
    "max_meio_abertas": 0,  # para o evento de fim
    "max_syn_por_s": 0,
}


def e_syn_de_fora(ip, t):
    """SYN (sem ACK) vindo da eth-ext para o servidor: um pedido de ligação nova."""
    flags = t["tcp_flags"] or ""
    return (ip.dst == SERVIDOR and t["in_iface"] == "eth-ext"
            and "S" in flags and "A" not in flags)


def contar_syn(ip, t):
    """Chamada em firewall.decidir() ANTES do temp block: a taxa de SYN à entrada tem de
    contar também os pacotes de MACs bloqueados, senão o modo acabava com o ataque a decorrer."""
    if e_syn_de_fora(ip, t):
        estado["syns"] += 1


def analisar(pkt, ip, t):
    if not e_syn_de_fora(ip, t):
        return None   # só interessam pedidos de ligação nova vindos de fora

    if not SYN_DEFESA:
        return None   # medição sem defesa: só a contagem (e a deteção, no _vigiar)

    # 1. uRPF: IP de origem que não pode ter vindo pela eth-ext.
    motivo = ip_impossivel(ip.src, t["in_iface"])
    if motivo:
        return ("drop", f"SYN com IP de origem forjado ({motivo})", "médio", ATAQUE)

    # 2. Sob ataque: origens sem histórico partilham um único balde (rate limit global).
    if estado["sob_ataque"] and tcp_para_servico(ip) and not provado(ip.src, t["src_mac"]):
        if not dentro_da_taxa("syn_novos", "todas", SYN_NOVOS_TAXA, SYN_NOVOS_RAJADA):
            return ("rate_limit", "SYN de origem sem histórico durante um SYN flood", "médio", ATAQUE)

    return None   # segue para a política (rate limit por IP e tabela de ligações)


def tcp_para_servico(ip):
    return ip[TCP].dport in PORTAS_SERVICO


def _avaliar():
    """Uma vez por segundo: atualiza o modo "sob ataque" e procura MACs a bloquear."""
    agora_m = time.monotonic()
    total, por_mac = meio_abertas()
    syn_por_s, estado["syns"] = estado["syns"], 0

    if not estado["sob_ataque"]:
        if total < SR_OPEN:
            estado["acima_desde"] = None
            return
        estado["acima_desde"] = estado["acima_desde"] or agora_m
        if agora_m - estado["acima_desde"] < SR_DUR:
            return
        estado.update(sob_ataque=True, inicio=agora_m, calmo_desde=None,
                      max_meio_abertas=total, max_syn_por_s=syn_por_s)
        registar("detection", "possível ataque de SYN flood", attack=ATAQUE, severity="alto",
                 outcome=OUTCOME,
                 counters={"meio_abertas": total, "limiar": SR_OPEN, "janela_s": SR_DUR,
                           "syn_por_s": syn_por_s, "defesa": SYN_DEFESA})

    estado["max_meio_abertas"] = max(estado["max_meio_abertas"], total)
    estado["max_syn_por_s"] = max(estado["max_syn_por_s"], syn_por_s)

    # MACs com demasiadas meio abertas: é daí que vêm os SYN forjados.
    if SYN_DEFESA:
        for mac, n in por_mac.items():
            if mac and n >= SP_SAME_MAC:
                bloquear("mac", mac, SYN_BLOCK_DUR, "MAC com demasiadas ligações meio abertas",
                         attack=ATAQUE, severity="alto",
                         counters={"meio_abertas": n, "limiar": SP_SAME_MAC})

    # Histerese: sair só com a taxa de SYN baixa E as meio abertas abaixo de SR_OPEN durante
    # SAFE_SR_DUR s seguidos (as meio abertas do ataque demoram TCP_TIMEOUT_SYN a expirar;
    # sair antes disso fazia o modo voltar a ligar logo a seguir).
    if syn_por_s >= SAFE_SR_OPEN or total >= SR_OPEN:
        estado["calmo_desde"] = None
        return
    estado["calmo_desde"] = estado["calmo_desde"] or agora_m
    if agora_m - estado["calmo_desde"] >= SAFE_SR_DUR:
        registar("detection", "fim do ataque de SYN flood", attack=ATAQUE, severity="info",
                 outcome=OUTCOME,
                 counters={"duracao_s": round(agora_m - estado["inicio"]),
                           "max_meio_abertas": estado["max_meio_abertas"],
                           "max_syn_por_s": estado["max_syn_por_s"],
                           "limiar": SAFE_SR_OPEN, "janela_s": SAFE_SR_DUR})
        estado.update(sob_ataque=False, inicio=None, acima_desde=None, calmo_desde=None)


def _vigiar():
    """Thread própria, de 1 em 1 s: o modo tem de poder acabar mesmo sem chegarem pacotes."""
    while True:
        time.sleep(1)
        try:
            with lock:
                _avaliar()
        except Exception as e:
            print(f"[firewall] erro no detetor de SYN flood: {e!r}", flush=True)


threading.Thread(target=_vigiar, daemon=True).start()
