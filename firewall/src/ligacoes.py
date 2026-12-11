"""Seguimento de ligações: a firewall lembra-se das ligações que deixou abrir,
para deixar passar as respostas (e só essas).

Chave de uma ligação TCP: (ip_cliente, porta_cliente, ip_servidor, porta_servidor).
Estados: "syn" (só vimos o SYN), "syn_ack" (o servidor respondeu com SYN-ACK, falta o ACK
final do cliente), "estabelecida" (handshake completo: o cliente enviou o ACK final),
"meio_fechada" (só um lado enviou FIN: o outro ainda pode enviar dados) e "fim" (FIN dos dois
lados, ou RST). O "meio_fechada" existe porque o telnetd demora ~10 s a responder (o atraso do
login): se o cliente fechar logo, os dados do servidor chegam depois e não podem ser descartados.
O "syn_ack" existe por causa do SYN flood: com IPs forjados o servidor responde SYN-ACK,
mas o ACK final nunca chega. Se o SYN-ACK bastasse para "estabelecida", cada SYN forjado
ficava TCP_TIMEOUT_EST (1 h) na tabela; assim fica só TCP_TIMEOUT_SYN e conta como meio aberta.
A tabela vive em memória: se a firewall reiniciar, perde-se (limitação documentada).
"""
import time

from config import (ICMP_TIMEOUT, PROVADO_DUR, TCP_TIMEOUT_EST, TCP_TIMEOUT_FIM, TCP_TIMEOUT_MEIO,
                    TCP_TIMEOUT_SYN)
from eventos import lock

ligacoes = {}   # chave -> {"estado": ..., "visto": monotonic, "criada": monotonic, "mac": MAC do cliente}
pings = {}      # (ip_cliente, ip_servidor, icmp_id, seq) -> {"hora": monotonic do pedido, "respostas": nº de replies aceites}
# Clientes "provados": (ip, mac) que completaram um handshake -> monotonic da última vez.
# Um IP forjado nunca completa o handshake (não recebe o SYN-ACK), por isso não entra aqui.
# Usado pelo detetor de SYN flood para dar prioridade a quem já se sabe que é real.
provados = {}


def _timeout(estado):
    return {"syn": TCP_TIMEOUT_SYN, "syn_ack": TCP_TIMEOUT_SYN, "estabelecida": TCP_TIMEOUT_EST,
            "meio_fechada": TCP_TIMEOUT_MEIO}.get(estado, TCP_TIMEOUT_FIM)


def ligacao_nova(chave, mac=None):
    agora_m = time.monotonic()
    ligacoes[chave] = {"estado": "syn", "visto": agora_m, "criada": agora_m,
                       "cliente": chave[0], "mac": mac}


def ligacao_existente(chave):
    """Devolve a entrada da ligação, se existir e ainda não tiver expirado."""
    e = ligacoes.get(chave)
    if e and time.monotonic() - e["visto"] > _timeout(e["estado"]):
        del ligacoes[chave]
        return None
    return e


def ligacao_atualizar(e, flags, do_servidor):
    e["visto"] = time.monotonic()
    if "R" in flags:
        e["estado"] = "fim"
    elif "F" in flags:
        e["fin_servidor" if do_servidor else "fin_cliente"] = True
        e["estado"] = "fim" if e.get("fin_servidor") and e.get("fin_cliente") else "meio_fechada"
    elif do_servidor and "S" in flags and "A" in flags and e["estado"] == "syn":
        e["estado"] = "syn_ack"
    elif not do_servidor and "A" in flags and "S" not in flags and e["estado"] == "syn_ack":
        e["estado"] = "estabelecida"   # ACK final do cliente: o handshake ficou completo
        provados[(e["cliente"], e["mac"])] = e["visto"]


def ping_novo(cliente, servidor, icmp_id, seq):
    pings[(cliente, servidor, icmp_id, seq)] = {"hora": time.monotonic(), "respostas": 0}


def ping_existente(cliente, servidor, icmp_id, seq):
    p = pings.get((cliente, servidor, icmp_id, seq))
    if p is None or time.monotonic() - p["hora"] > ICMP_TIMEOUT:
        return None
    return p


def meio_abertas():
    """Ligações à espera do handshake ("syn" ou "syn_ack"), já sem as expiradas:
    devolve (total, {mac: n}). Percorre a tabela toda: chamar no máximo uma vez por segundo."""
    agora_m = time.monotonic()
    total, por_mac = 0, {}
    for e in ligacoes.values():
        if e["estado"] in ("syn", "syn_ack") and agora_m - e["visto"] <= TCP_TIMEOUT_SYN:
            total += 1
            por_mac[e["mac"]] = por_mac.get(e["mac"], 0) + 1
    return total, por_mac


def provado(ip, mac):
    """True se este IP, com este MAC, completou um handshake nos últimos PROVADO_DUR s."""
    v = provados.get((ip, mac))
    return v is not None and time.monotonic() - v <= PROVADO_DUR


def mac_provado(mac):
    """True se este MAC completou um handshake (com qualquer IP) nos últimos PROVADO_DUR s.
    Usado para não bloquear o MAC de um cliente conhecido quando um atacante o forja."""
    agora_m = time.monotonic()
    return any(m == mac and agora_m - v <= PROVADO_DUR for (_, m), v in provados.items())


def limpar_expirados():
    """Chamada pelo ciclo periódico: apaga ligações e pings sem pacotes há demasiado tempo."""
    agora_m = time.monotonic()
    with lock:
        for chave in [c for c, e in ligacoes.items() if agora_m - e["visto"] > _timeout(e["estado"])]:
            del ligacoes[chave]
        for chave in [c for c, v in pings.items() if agora_m - v["hora"] > ICMP_TIMEOUT]:
            del pings[chave]
        for chave in [c for c, v in provados.items() if agora_m - v > PROVADO_DUR]:
            del provados[chave]
