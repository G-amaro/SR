"""Eventos: cada decisão, deteção e ação vira uma linha JSON em FICHEIRO_EVENTOS.

O enviador lê esse ficheiro e manda as linhas ao Loki; o Grafana mostra-as.
Campos (secção 6.2 do enunciado): time, event_type, attack, traffic, decision, reason,
severity, counters, outcome.

Volume: bloqueios, deteções e ações geram um evento cada (até LOG_BLOQ_MAX iguais por
janela; o resto sai agregado). O tráfego permitido só gera um resumo por janela.
"""
import ipaddress
import json
import socket
import threading
from datetime import datetime, timezone

from scapy.all import TCP, UDP

from config import (DECISOES, EVENT_TYPES, FICHEIRO_EVENTOS, LOG_BLOQ_MAX, OUTCOMES,
                    PORTAS_SERVICO, PROTOS, REDE_EXT, REDE_INT, RESUMO_INTERVALO, SEVERIDADES)

# O loop dos pacotes e o ciclo periódico (firewall.py) correm ao mesmo tempo e mexem
# nas mesmas tabelas e neste ficheiro: um só cadeado para tudo, usado por todos os módulos.
# RLock: a mesma thread pode fechá-lo outra vez (ex.: bloquear() chama registar()).
lock = threading.RLock()
_ficheiro = open(FICHEIRO_EVENTOS, "a", buffering=1)  # buffering=1: escreve linha a linha


def agora():
    """Timestamp ISO 8601 em UTC, com microssegundos (fuso explícito: +00:00)."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def nome_interface(indice):
    try:
        return socket.if_indextoname(indice) if indice else None
    except OSError:
        return None


def direcao(src, dst):
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if s in REDE_EXT and d in REDE_INT:
        return "entrada"   # externa -> interna
    if s in REDE_INT and d not in REDE_INT:
        return "saida"     # interna -> fora
    return "outra"


def trafego(pkt, ip):
    """Campo traffic do evento. Nunca inclui o payload (secção 9: nada de passwords nos logs)."""
    sport = dport = flags = None
    if ip.haslayer(TCP):
        sport, dport, flags = ip[TCP].sport, ip[TCP].dport, str(ip[TCP].flags)
    elif ip.haslayer(UDP):
        sport, dport = ip[UDP].sport, ip[UDP].dport
    mac = pkt.get_hw()
    return {
        "src": ip.src, "dst": ip.dst,
        "proto": PROTOS.get(ip.proto, str(ip.proto)),
        "sport": sport, "dport": dport, "tcp_flags": flags,
        "ttl": ip.ttl,
        "src_mac": mac[:6].hex(":") if mac else None,
        "in_iface": nome_interface(getattr(pkt, "indev", 0)),
        "out_iface": nome_interface(getattr(pkt, "outdev", 0)),
        "direction": direcao(ip.src, ip.dst),
    }


def _validar(campo, valor, permitidos):
    """Um valor fora da lista é um erro de programação: avisa nos logs do container
    em vez de partir o loop (a firewall não pode parar por isto)."""
    if valor is not None and valor not in permitidos:
        print(f"[firewall] AVISO: {campo}={valor!r} fora de {permitidos}", flush=True)


def registar(event_type, reason, *, attack="none", traffic=None, decision=None,
             severity="info", counters=None, outcome="benign"):
    """Escreve um evento (uma linha JSON). Todos os eventos passam por aqui.

    reason:   frase curta e legível, ex. "possível ataque de SYN flood".
    counters: só os números que levaram à decisão, mais o limiar e a janela,
              ex. {"syn_abertos": 230, "limiar": 100, "janela_s": 5}.
              Nos eventos "decision", counters.pacotes = quantos pacotes o evento representa
              (1 num bloqueio, N num resumo ou num bloqueio agregado): os gráficos do Grafana
              somam este campo, por isso o nome "pacotes" fica reservado.
    """
    _validar("event_type", event_type, EVENT_TYPES)
    _validar("decision", decision, DECISOES)
    _validar("severity", severity, SEVERIDADES)
    _validar("outcome", outcome, OUTCOMES)
    linha = json.dumps({
        "time": agora(),
        "event_type": event_type,
        "attack": attack,
        "traffic": traffic,
        "decision": decision,
        "reason": reason,
        "severity": severity,
        "counters": counters or {},
        "outcome": outcome,
    }, ensure_ascii=False)
    with lock:
        _ficheiro.write(linha + "\n")


def fechar():
    _ficheiro.close()


# --- Resumo do tráfego permitido ---------------------------------------------

def _resumo_vazio():
    return {
        "pacotes": 0, "bytes": 0,
        "por_protocolo": {}, "por_direcao": {}, "por_porta": {},
        "ligacoes_tcp_novas": 0,   # SYN sem ACK: inícios de ligação
        "_origens": set(),         # só para contar IPs distintos; não vai para o evento
    }


_resumo = _resumo_vazio()


def contar_permitido(t, tamanho):
    """Junta um pacote permitido ao resumo da janela atual."""
    with lock:
        r = _resumo
        r["pacotes"] += 1
        r["bytes"] += tamanho
        r["por_protocolo"][t["proto"]] = r["por_protocolo"].get(t["proto"], 0) + 1
        r["por_direcao"][t["direction"]] = r["por_direcao"].get(t["direction"], 0) + 1
        portas = (t["dport"], t["sport"])  # sport apanha as respostas do servidor
        porta = next((str(p) for p in portas if p in PORTAS_SERVICO), "outras")
        r["por_porta"][porta] = r["por_porta"].get(porta, 0) + 1
        if t["tcp_flags"] and "S" in t["tcp_flags"] and "A" not in t["tcp_flags"]:
            r["ligacoes_tcp_novas"] += 1
        r["_origens"].add(t["src"])


def emitir_resumo():
    """Fecha a janela e escreve o resumo. Escreve mesmo com zero pacotes,
    para o Grafana mostrar 0 em vez de um buraco no gráfico."""
    global _resumo
    with lock:
        r, _resumo = _resumo, _resumo_vazio()
    origens = r.pop("_origens")
    registar("decision", f"resumo do tráfego permitido ({RESUMO_INTERVALO:g} s)",
             decision="allow",
             counters={"janela_s": RESUMO_INTERVALO, "ips_origem_distintos": len(origens), **r})


# --- Eventos de bloqueio, com limite por janela ---------------------------------

_bloq_janela = {}   # (src, decision, reason) -> {"n": pacotes, "modelo": dados do último pacote}


def registar_bloqueio(t, decision, reason, *, attack="none", severity="baixo", counters=None):
    """Um evento por pacote bloqueado, até LOG_BLOQ_MAX iguais por janela; o resto é contado."""
    chave = (t["src"], decision, reason)
    with lock:
        e = _bloq_janela.setdefault(chave, {"n": 0})
        e["n"] += 1
        e["modelo"] = (t, attack, severity, counters)
        if e["n"] > LOG_BLOQ_MAX:
            return
    registar("decision", reason, attack=attack, traffic=t, decision=decision,
             severity=severity, counters={**(counters or {}), "pacotes": 1})


def emitir_bloqueios_agregados():
    """No fim da janela, um evento por grupo que passou de LOG_BLOQ_MAX, com o total."""
    global _bloq_janela
    with lock:
        janela, _bloq_janela = _bloq_janela, {}
    for (src, decision, reason), e in janela.items():
        extra = e["n"] - LOG_BLOQ_MAX
        if extra <= 0:
            continue
        t, attack, severity, counters = e["modelo"]
        registar("decision", f"{reason} (+{extra} pacotes iguais nesta janela)",
                 attack=attack, traffic=t, decision=decision, severity=severity,
                 counters={**(counters or {}), "pacotes": extra,
                           "pacotes_na_janela": e["n"], "janela_s": RESUMO_INTERVALO})
