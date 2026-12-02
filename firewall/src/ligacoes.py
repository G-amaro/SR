"""Seguimento de ligações: a firewall lembra-se das ligações que deixou abrir,
para deixar passar as respostas (e só essas).

Chave de uma ligação TCP: (ip_cliente, porta_cliente, ip_servidor, porta_servidor).
Estados: "syn" (só vimos o SYN), "estabelecida" (o servidor respondeu),
"meio_fechada" (só um lado enviou FIN: o outro ainda pode enviar dados) e "fim" (FIN dos dois
lados, ou RST). O "meio_fechada" existe porque o telnetd demora ~10 s a responder (o atraso do
login): se o cliente fechar logo, os dados do servidor chegam depois e não podem ser descartados.
A tabela vive em memória: se a firewall reiniciar, perde-se (limitação documentada).
"""
import time

from config import ICMP_TIMEOUT, TCP_TIMEOUT_EST, TCP_TIMEOUT_FIM, TCP_TIMEOUT_MEIO, TCP_TIMEOUT_SYN
from eventos import lock

ligacoes = {}   # chave -> {"estado": ..., "visto": monotonic, "criada": monotonic}
pings = {}      # (ip_cliente, ip_servidor, icmp_id) -> monotonic do último echo request


def _timeout(estado):
    return {"syn": TCP_TIMEOUT_SYN, "estabelecida": TCP_TIMEOUT_EST,
            "meio_fechada": TCP_TIMEOUT_MEIO}.get(estado, TCP_TIMEOUT_FIM)


def ligacao_nova(chave):
    agora_m = time.monotonic()
    ligacoes[chave] = {"estado": "syn", "visto": agora_m, "criada": agora_m}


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
        e["estado"] = "estabelecida"


def ping_novo(cliente, servidor, icmp_id):
    pings[(cliente, servidor, icmp_id)] = time.monotonic()


def ping_existente(cliente, servidor, icmp_id):
    return (cliente, servidor, icmp_id) in pings


def limpar_expirados():
    """Chamada pelo ciclo periódico: apaga ligações e pings sem pacotes há demasiado tempo."""
    agora_m = time.monotonic()
    with lock:
        for chave in [c for c, e in ligacoes.items() if agora_m - e["visto"] > _timeout(e["estado"])]:
            del ligacoes[chave]
        for chave in [c for c, v in pings.items() if agora_m - v > ICMP_TIMEOUT]:
            del pings[chave]
