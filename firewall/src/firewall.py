#!/usr/bin/env python3
"""Firewall TP4 - versão 0: aceita tudo e regista cada pacote como evento JSON.

Serve para testar o encaminhamento (passo 7) e o caminho dos eventos até ao Grafana
(firewall -> ficheiro JSON -> Alloy -> Loki -> Grafana).
A lógica de decisão (drop, reject, rate limit, temp block) vem nos passos seguintes.

Formato do evento: uma linha JSON por evento (JSON lines), com os campos da secção 6.2
do enunciado: time, attack, traffic, decision, reason, counters, outcome.
"""
import ipaddress
import json
import os
import socket
from datetime import datetime, timezone

from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP, UDP, ICMP

QUEUE_NUM = int(os.environ.get("QUEUE_NUM", "0"))
FICHEIRO_EVENTOS = os.environ.get("EVENTOS", "/var/log/firewall/eventos.jsonl")

REDE_EXT = ipaddress.ip_network("10.9.0.0/24")
REDE_INT = ipaddress.ip_network("192.168.60.0/24")
PROTOS = {1: "icmp", 6: "tcp", 17: "udp"}

contadores = {"pacotes": 0, "bytes": 0}
eventos = open(FICHEIRO_EVENTOS, "a", buffering=1)  # buffering=1: escreve linha a linha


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


def registar(evento):
    eventos.write(json.dumps(evento, ensure_ascii=False) + "\n")


def tratar(pkt):
    ip = IP(pkt.get_payload())
    contadores["pacotes"] += 1
    contadores["bytes"] += len(ip)

    mac = pkt.get_hw()
    sport = dport = None
    flags = None
    if ip.haslayer(TCP):
        sport, dport, flags = ip[TCP].sport, ip[TCP].dport, str(ip[TCP].flags)
    elif ip.haslayer(UDP):
        sport, dport = ip[UDP].sport, ip[UDP].dport

    registar({
        "time": agora(),
        "event_type": "decision",            # decision | detection | action | service_status
        "attack": "none",                    # rótulo do ataque/ensaio (ainda não há detetores)
        "traffic": {
            "src": ip.src, "dst": ip.dst,
            "proto": PROTOS.get(ip.proto, str(ip.proto)),
            "sport": sport, "dport": dport, "tcp_flags": flags,
            "ttl": ip.ttl,
            "src_mac": mac[:6].hex(":") if mac else None,
            "in_iface": nome_interface(getattr(pkt, "indev", 0)),
            "out_iface": nome_interface(getattr(pkt, "outdev", 0)),
            "direction": direcao(ip.src, ip.dst),
        },
        "decision": "allow",
        "reason": "v0: aceitar tudo",
        "severity": "info",
        "counters": dict(contadores),
        "outcome": "benign",
    })
    pkt.accept()


def main():
    nfq = NetfilterQueue()
    nfq.bind(QUEUE_NUM, tratar)
    print(f"[firewall] à escuta na NFQUEUE {QUEUE_NUM} (modo: aceitar tudo)", flush=True)
    print(f"[firewall] eventos em {FICHEIRO_EVENTOS}", flush=True)
    try:
        nfq.run()
    finally:
        nfq.unbind()
        eventos.close()


if __name__ == "__main__":
    main()
