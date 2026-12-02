"""Política base: deny por defeito, com uma lista curta do que é permitido.

Permitido:
  - rede externa -> servidor TCP 80 (nginx) e 23 (telnet), e as respostas;
  - ping ao servidor (com rate limit) e a resposta, só se houve pedido.
O servidor não pode abrir ligações novas para fora (reject). Tudo o resto: drop.

Cada função devolve (decisão, motivo, severidade); a decisão é aplicada em firewall.py.
"""
from scapy.all import ICMP, TCP

from acoes import dentro_da_taxa
from config import (HOOK_PREROUTING, ICMP_RAJADA, ICMP_TAXA, LIG_NOVAS_RAJADA,
                    LIG_NOVAS_TAXA, PORTAS_SERVICO, SERVIDOR)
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
            ligacao_nova(chave)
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

    # Ligação nova a partir do servidor (ex.: reverse shell). O servidor é nosso,
    # o IP não pode ser forjado de fora: reject, para o programa falhar logo.
    if t["direction"] == "saida" and "S" in flags and "A" not in flags:
        return ("reject", "ligação nova a partir do servidor não permitida", "médio")

    return ("drop", "tráfego TCP não permitido pela política", "baixo")


def politica_icmp(ip, t):
    icmp = ip[ICMP]
    if t["direction"] == "entrada" and ip.dst == SERVIDOR and icmp.type == 8:   # echo request
        if not dentro_da_taxa("icmp", ip.src, ICMP_TAXA, ICMP_RAJADA):
            return ("rate_limit", "demasiados pings desta origem", "baixo")
        ping_novo(ip.src, ip.dst, icmp.id)
        return PERMITIR
    if ip.src == SERVIDOR and icmp.type == 0:                                   # echo reply
        if ping_existente(ip.dst, ip.src, icmp.id):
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
