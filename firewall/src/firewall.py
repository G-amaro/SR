#!/usr/bin/env python3
"""Firewall TP4: lê cada pacote da NFQUEUE, decide e regista o evento.

Caminho de um pacote (função tratar):
  1. temp block: a origem está bloqueada?        -> acoes.py
  2. detetores dos ataques (passos 12 a 17)      -> detetores/
  3. política base: deny por defeito             -> politica.py
  4. aplicar a decisão e registar o evento       -> eventos.py

Em paralelo, o ciclo periódico (de RESUMO_INTERVALO em RESUMO_INTERVALO segundos)
escreve o resumo do tráfego permitido e os bloqueios agregados, e limpa as tabelas
e os contadores.

Caminho dos eventos: firewall -> /var/log/firewall/eventos.jsonl -> enviador -> Loki -> Grafana.
Parâmetros: config.py.
"""
import threading
import time

from netfilterqueue import NetfilterQueue
from scapy.all import IP

import eventos
from acoes import bloqueado, contar_negado, limpar_bloqueios, limpar_contadores, rejeitar
from config import FICHEIRO_EVENTOS, LOG_PERMITIDOS, QUEUE_NUM, RESUMO_INTERVALO
from detetores import DETETORES, syn_flood
from eventos import (contar_permitido, emitir_bloqueios_agregados, emitir_resumo, lock,
                     registar, registar_bloqueio, trafego)
from ligacoes import limpar_expirados
from politica import MOTIVOS_SEM_CONTAGEM, politica


def decidir(pkt, ip, t):
    """Devolve (decisão, motivo, severidade, ataque) para um pacote."""
    # O detetor de SYN flood conta todos os SYN que chegam, mesmo os de origens bloqueadas:
    # é a taxa à entrada que diz quando o ataque acabou.
    syn_flood.contar_syn(ip, t)
    b = bloqueado(t)
    if b:
        return ("temp_block", f"origem bloqueada: {b['motivo']}", "baixo", b["attack"])

    for analisar in DETETORES:
        resultado = analisar(pkt, ip, t)
        if resultado is not None:
            return resultado

    decisao, motivo, sev = politica(pkt, ip, t)
    # Só conta para o temp block o que viola a política (portas, protocolos).
    if decisao == "drop" and motivo not in MOTIVOS_SEM_CONTAGEM:
        contar_negado(t)
    return (decisao, motivo, sev, "none")


def tratar(pkt):
    """Chamada pelo NetfilterQueue para cada pacote da fila."""
    try:
        ip = IP(pkt.get_payload())
        t = trafego(pkt, ip)
        with lock:
            decisao, motivo, sev, ataque = decidir(pkt, ip, t)
    except Exception as e:
        # Fail-closed também no código: um pacote que não conseguimos analisar não passa.
        print(f"[firewall] erro ao tratar pacote: {e!r}", flush=True)
        pkt.drop()
        return

    if decisao == "allow":
        pkt.accept()
        contar_permitido(t, len(ip))
        if LOG_PERMITIDOS:
            registar("decision", "permitido pela política", traffic=t, decision="allow")
        return

    pkt.drop()
    if decisao == "reject":
        rejeitar(ip, t)
    registar_bloqueio(t, decisao, motivo, attack=ataque, severity=sev)


def ciclo_periodico():
    """A cada RESUMO_INTERVALO: resumo do permitido, bloqueios agregados e limpeza das tabelas."""
    proximo = time.monotonic() + RESUMO_INTERVALO
    while True:
        time.sleep(max(0, proximo - time.monotonic()))
        proximo += RESUMO_INTERVALO   # sem deriva: as janelas ficam sempre com a mesma duração
        for passo in (emitir_resumo, emitir_bloqueios_agregados, limpar_expirados,
                      limpar_bloqueios, limpar_contadores):
            try:
                passo()
            except Exception as e:
                print(f"[firewall] erro em {passo.__name__}: {e!r}", flush=True)


def main():
    threading.Thread(target=ciclo_periodico, daemon=True).start()
    nfq = NetfilterQueue()
    nfq.bind(QUEUE_NUM, tratar)
    print(f"[firewall] à escuta na NFQUEUE {QUEUE_NUM} (política base: deny por defeito)", flush=True)
    print(f"[firewall] eventos em {FICHEIRO_EVENTOS}; resumo a cada {RESUMO_INTERVALO:g} s", flush=True)
    try:
        nfq.run()
    finally:
        nfq.unbind()
        emitir_resumo()   # não perder a última janela ao parar
        emitir_bloqueios_agregados()
        eventos.fechar()


if __name__ == "__main__":
    main()
