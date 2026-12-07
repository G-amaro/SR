"""Detetor de Sniff-and-then-Spoof (TP1 Task 1.4 / 2.3).

O ataque: o servidor faz ping para fora (ex.: 1.2.3.4); o atacante, na LAN externa (hub),
vê o echo request e responde com um echo reply forjado. O servidor acha que o destino
está vivo.

Só trata echo replies que entram pela eth-ext para a rede interna, ou seja, respostas a
pings que o SERVIDOR fez. O caso "cliente faz ping ao servidor e o atacante responde"
passa-se todo na rede externa e é invisível à firewall (limitacoes_e_duvidas.md).

Três linhas, por esta ordem:
  B. O MAC de origem da resposta é diferente do MAC do next hop a quem a firewall entregou
     o pedido (tabela ARP da firewall: o próprio host se estiver na rede externa, senão o
     next hop fictício 10.9.0.1) -> drop, alerta alto; temp block do MAC só se houver um
     pedido pendente e o MAC não for "provado" (completou um handshake TCP): assim um
     atacante não consegue pôr o cliente bloqueado forjando o MAC dele num único pacote.
  A. Não há pedido pendente com o mesmo (IP, id, seq), ou já passou ICMP_TIMEOUT -> drop,
     alerta baixo (pode ser só uma resposta atrasada).
  C. O pedido já teve uma resposta (duplicado) -> drop da segunda, alerta alto. Sem
     bloquear MACs: as duas têm o mesmo MAC e não se sabe qual é a falsa.
Se nenhuma disparar, devolve None e a política aceita a resposta (e conta-a em "respostas").

Limitação: um atacante que forje o MAC do next hop passa a linha B; se o destino não
existir (1.2.3.4), também não há duplicado (C), e a resposta falsa é aceite.
"""
import ipaddress
import time

from scapy.all import ICMP

from acoes import bloquear
from config import (ICMP_TIMEOUT, NEXT_HOP_EXT, REDE_EXT, REDE_INT, SNIFFSPOOF_BLOCK_DUR,
                    SNIFFSPOOF_DEFESA)
from eventos import registar
from ligacoes import mac_provado, pings

ATAQUE = "Sniff-and-then-Spoof"
OUTCOME = "Stopped" if SNIFFSPOOF_DEFESA else "Detected only"


def mac_esperado(ip_remoto):
    """MAC do next hop que a firewall usou para enviar o pedido, lido da tabela ARP.
    No FORWARD a firewall não vê o MAC de destino do pedido (o cabeçalho de saída ainda
    não existe), por isso usa a mesma tabela que o kernel usou para o escolher."""
    proximo = ip_remoto if ipaddress.ip_address(ip_remoto) in REDE_EXT else NEXT_HOP_EXT
    with open("/proc/net/arp") as f:
        next(f)   # cabeçalho
        for linha in f:
            ip_arp, _, flags, mac, _, dev = linha.split()[:6]
            if ip_arp == proximo and dev == "eth-ext" and flags != "0x0":   # 0x0 = incompleta
                return mac
    return None   # sem entrada: não dá para comparar, a linha B não dispara


def alerta(motivo, severidade, t, counters, outcome=None):
    """outcome: por omissão o do detetor (Stopped com defesa); a linha C passa "Detected only",
    porque a primeira resposta (que pode ser a falsa) já foi aceite."""
    registar("detection", motivo, attack=ATAQUE, traffic=t, severity=severidade,
             outcome=outcome or OUTCOME, counters=counters)


def analisar(pkt, ip, t):
    if not ip.haslayer(ICMP) or ip[ICMP].type != 0:
        return None   # só echo replies
    if t["in_iface"] != "eth-ext" or ipaddress.ip_address(ip.dst) not in REDE_INT:
        return None   # só respostas a pings que o servidor fez para fora

    icmp = ip[ICMP]
    pedido = pings.get((ip.dst, ip.src, icmp.id, icmp.seq))
    pendente = pedido is not None and time.monotonic() - pedido["hora"] <= ICMP_TIMEOUT
    esperado = mac_esperado(ip.src)
    counters = {"id": icmp.id, "seq": icmp.seq}

    # B. MAC diferente do next hop: a resposta não veio de quem recebeu o pedido.
    # Drop sempre. O temp block do MAC só se for mesmo um sniff-and-spoof (há um pedido
    # pendente a que a resposta forjada responde) e o MAC não for de um cliente conhecido:
    # senão, um atacante que forjasse o MAC do cliente fazia a firewall bloquear o cliente
    # com um único pacote. O drop já trava a resposta; o bloqueio é um extra.
    if esperado and t["src_mac"] != esperado:
        bloquear_mac = SNIFFSPOOF_DEFESA and pendente and not mac_provado(t["src_mac"])
        alerta(f"echo reply de {ip.src} com MAC diferente do next hop: resposta forjada",
               "alto", t, {**counters, "mac_esperado": esperado, "mac_bloqueado": bloquear_mac})
        if not SNIFFSPOOF_DEFESA:
            return None
        if bloquear_mac:
            bloquear("mac", t["src_mac"], SNIFFSPOOF_BLOCK_DUR, "envio de echo replies forjados",
                     attack=ATAQUE, severity="alto")
        return ("drop", "echo reply com MAC diferente do next hop", "alto", ATAQUE)

    # A. Sem pedido pendente (nunca houve, ou já passou ICMP_TIMEOUT).
    if not pendente:
        alerta(f"echo reply de {ip.src} sem pedido pendente", "baixo", t,
               {**counters, "timeout_s": ICMP_TIMEOUT})
        return ("drop", "echo reply sem pedido pendente", "baixo", ATAQUE) if SNIFFSPOOF_DEFESA else None

    # C. O pedido já teve resposta: esta é um duplicado (uma das duas é falsa).
    if pedido["respostas"] >= 1:
        alerta(f"echo reply duplicado de {ip.src}", "alto", t,
               {**counters, "respostas_anteriores": pedido["respostas"]}, outcome="Detected only")
        return ("drop", "echo reply duplicado", "alto", ATAQUE) if SNIFFSPOOF_DEFESA else None

    return None   # resposta válida: a política aceita-a e conta-a