"""Política base: deny por defeito, com uma lista curta do que é permitido.

Permitido:
  - rede externa -> servidor TCP 80 (nginx) e 23 (telnet), e as respostas;
  - ping ao servidor (com rate limit) e a resposta, só se houve pedido;
  - ping do servidor para os destinos de SAIDA_PERMITIDA (1.2.3.4) e a resposta.
O servidor não pode abrir ligações novas para fora (reject; o detetor de reverse shell
apanha-as antes e regista a deteção). Tudo o resto: drop.

Cada função devolve (decisão, motivo, severidade); a decisão é aplicada em firewall.py.
"""
from scapy.all import ICMP, TCP

from acoes import dentro_da_taxa
from config import (HOOK_PREROUTING, ICMP_RAJADA, ICMP_TAXA, LIG_NOVAS_RAJADA,
                    LIG_NOVAS_TAXA, PORTAS_SERVICO, SAIDA_PERMITIDA, SERVIDOR)
from ligacoes import (ligacao_atualizar, ligacao_existente, ligacao_nova,
                      ping_existente, ping_novo)

PERMITIR = ("allow", None, None)
# Descartes que não contam para o temp block genérico: acontecem a clientes legítimos
# quando a firewall reinicia e perde a tabela de ligações.
MOTIVOS_SEM_CONTAGEM = ("pacote TCP sem ligação conhecida", "echo reply sem pedido conhecido")


def politica_tcp(ip, t):
    tcp = ip[TCP]
    flags = t["tcp_flags"]
    src, dst = ip.src, ip.dst

    # Do exterior para um serviço do servidor.
    if t["direction"] == "entrada" and dst == SERVIDOR and tcp.dport in PORTAS_SERVICO:
        chave = (src, tcp.sport, dst, tcp.dport)
        if "S" in flags and "A" not in flags:   # pedido de ligação nova
            if not dentro_da_taxa("lig_novas", src, LIG_NOVAS_TAXA, LIG_NOVAS_RAJADA):
                return ("rate_limit", "demasiadas ligações novas desta origem", "baixo")
            ligacao_nova(chave, t["src_mac"])
            return PERMITIR
        e = ligacao_existente(chave)
        if e is None:
            return ("drop", "pacote TCP sem ligação conhecida", "baixo")
        ligacao_atualizar(e, flags, do_servidor=False)
        return PERMITIR

    # Resposta do servidor a uma ligação aberta pelo exterior.
    if src == SERVIDOR and tcp.sport in PORTAS_SERVICO:
        e = ligacao_existente((dst, tcp.dport, src, tcp.sport))
        if e is not None:
            ligacao_atualizar(e, flags, do_servidor=True)
            return PERMITIR

    # Ligação nova a partir do servidor. Normalmente o detetor de reverse shell já a
    # apanhou antes (com evento crítico); esta regra fica como rede de segurança se o
    # detetor for desligado. O IP não pode ser forjado de fora: reject, falha logo.
    if t["direction"] == "saida" and "S" in flags and "A" not in flags:
        return ("reject", "ligação nova a partir do servidor não permitida", "médio")

    return ("drop", "tráfego TCP não permitido pela política", "baixo")


def politica_icmp(ip, t):
    icmp = ip[ICMP]
    if t["direction"] == "entrada" and ip.dst == SERVIDOR and icmp.type == 8:   # echo request
        if not dentro_da_taxa("icmp", ip.src, ICMP_TAXA, ICMP_RAJADA):
            return ("rate_limit", "demasiados pings desta origem", "baixo")
        ping_novo(ip.src, ip.dst, icmp.id, icmp.seq)
        return PERMITIR
    # Ping do servidor para fora, só para os destinos da whitelist (o detetor de reverse
    # shell já deixou passar este pacote; aqui guarda-se o pedido para aceitar a resposta).
    if (t["direction"] == "saida" and icmp.type == 8
            and ("icmp", ip.dst, None) in SAIDA_PERMITIDA):
        ping_novo(ip.src, ip.dst, icmp.id, icmp.seq)
        return PERMITIR
    # Echo reply, nos dois sentidos: só passa se a firewall viu o pedido (mesmo par, id e seq)
    # há menos de ICMP_TIMEOUT s. A entrada não é apagada: um 2.º reply é um duplicado (sniff_spoof.py).
    if icmp.type == 0:
        p = ping_existente(ip.dst, ip.src, icmp.id, icmp.seq)
        if p is not None:
            p["respostas"] += 1
            return PERMITIR
        return ("drop", "echo reply sem pedido conhecido", "baixo")
    return ("drop", "tráfego ICMP não permitido pela política", "baixo")


def politica(pkt, ip, t):
    if getattr(pkt, "hook", None) == HOOK_PREROUTING or not t["out_iface"]:
        # Só chegam aqui pacotes com TTL < 2 (regra mangle do start.sh): o TTL acabava
        # na firewall. Detetor de traceroute no passo 17; por agora, descartar.
        return ("drop", "TTL expiraria na firewall", "baixo")
    if ip.haslayer(TCP):
        return politica_tcp(ip, t)
    if ip.haslayer(ICMP):
        return politica_icmp(ip, t)
    return ("drop", "protocolo não permitido pela política", "baixo")   # deny por defeito
