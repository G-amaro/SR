#!/usr/bin/env python3
"""Enviador de eventos: ficheiro JSON da firewall -> Loki.

Substitui o Grafana Alloy (que não arranca com o Docker da VM SEED: o seccomp antigo
bloqueia a syscall clone3). Corre como sidecar da firewall (network_mode: service:firewall)
e sai pela eth-mon. Só usa a biblioteca padrão do Python.

Funcionamento:
  1. Lê o ficheiro de eventos a partir da última posição enviada (como um "tail -f").
  2. Junta as linhas novas num lote e envia-as ao Loki (POST /loki/api/v1/push).
  3. Só depois de o Loki aceitar é que guarda a nova posição (ficheiro POSICAO, num volume).
     Se o Loki estiver em baixo, volta a tentar o MESMO lote; os eventos nunca se perdem
     (ficam no ficheiro) e, depois de um reinício, o envio continua onde tinha parado.
"""
import json
import os
import time
import urllib.request
from datetime import datetime

EVENTOS = os.environ.get("EVENTOS", "/var/log/firewall/eventos.jsonl")
POSICAO = os.environ.get("POSICAO", "/var/lib/enviador/posicao")
LOKI_URL = os.environ.get("LOKI_URL", "http://172.20.0.5:3100")
INTERVALO = float(os.environ.get("INTERVALO", "1"))       # segundos entre leituras
MAX_LOTE = int(os.environ.get("MAX_LOTE", "1000"))         # máximo de linhas por envio
ESPERA_MAX = 30                                            # segundos máximos entre tentativas

# Campos do evento que passam a labels no Loki (poucos valores possíveis -> índice pequeno).
LABELS = ("event_type", "decision", "attack", "severity")


def ler_posicao():
    try:
        with open(POSICAO) as f:
            return int(f.read().strip() or 0)
    except (FileNotFoundError, ValueError):
        return 0


def guardar_posicao(pos):
    tmp = POSICAO + ".tmp"
    with open(tmp, "w") as f:
        f.write(str(pos))
    os.replace(tmp, POSICAO)   # troca atómica: nunca fica um ficheiro de posição a meio


def ler_linhas(pos):
    """Devolve (linhas completas a partir de pos, nova posição). Ignora uma última linha incompleta."""
    if not os.path.exists(EVENTOS):
        return [], pos
    if os.path.getsize(EVENTOS) < pos:   # ficheiro foi apagado/truncado -> recomeçar do início
        pos = 0
    with open(EVENTOS, "rb") as f:
        f.seek(pos)
        linhas = []
        while len(linhas) < MAX_LOTE:
            linha = f.readline()
            if not linha or not linha.endswith(b"\n"):
                break                    # fim do ficheiro ou linha ainda a ser escrita
            linhas.append(linha)
            pos += len(linha)
    return linhas, pos


def para_streams(linhas):
    """Agrupa as linhas por conjunto de labels, no formato da API de push do Loki."""
    streams = {}
    for bruta in linhas:
        texto = bruta.decode("utf-8", errors="replace").strip()
        if not texto:
            continue
        try:
            evento = json.loads(texto)
            ns = int(datetime.fromisoformat(evento["time"]).timestamp() * 1_000_000) * 1000
            labels = {"job": "firewall"}
            labels.update({k: str(evento[k]) for k in LABELS if evento.get(k) is not None})
        except (ValueError, KeyError, TypeError):
            ns, labels = time.time_ns(), {"job": "firewall", "event_type": "invalido"}
        chave = tuple(sorted(labels.items()))
        streams.setdefault(chave, {"stream": labels, "values": []})["values"].append([str(ns), texto])
    return list(streams.values())


def enviar(streams):
    pedido = urllib.request.Request(
        f"{LOKI_URL}/loki/api/v1/push",
        data=json.dumps({"streams": streams}).encode(),
        headers={"Content-Type": "application/json"},
    )
    urllib.request.urlopen(pedido, timeout=10).close()


def main():
    os.makedirs(os.path.dirname(POSICAO), exist_ok=True)
    pos = ler_posicao()
    print(f"[enviador] {EVENTOS} -> {LOKI_URL} (a partir do byte {pos})", flush=True)
    espera = 1
    while True:
        linhas, nova_pos = ler_linhas(pos)
        if not linhas:
            if nova_pos != pos:            # ficheiro truncado
                pos = nova_pos
                guardar_posicao(pos)
            time.sleep(INTERVALO)
            continue
        try:
            streams = para_streams(linhas)
            if streams:
                enviar(streams)
            pos = nova_pos
            guardar_posicao(pos)
            espera = 1
            print(f"[enviador] enviados {len(linhas)} eventos", flush=True)
        except Exception as e:             # Loki em baixo, timeout, etc.: tentar o mesmo lote outra vez
            print(f"[enviador] falhou ({e}); nova tentativa em {espera}s", flush=True)
            time.sleep(espera)
            espera = min(espera * 2, ESPERA_MAX)


if __name__ == "__main__":
    main()
