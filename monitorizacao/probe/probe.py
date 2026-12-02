#!/usr/bin/env python3
"""Probe de serviços (secção 6 do enunciado: "which services are up or down").

De INTERVALO em INTERVALO segundos testa:
  - nginx    (HTTP GET http://192.168.60.5/, tem de ser 200 e conter "TP4")  -> através da firewall
  - telnet   (ligação TCP a 192.168.60.5:23)                                  -> através da firewall
  - loki     (GET /ready)                                                      -> rede de monitorização
  - grafana  (GET /api/health)                                                 -> rede de monitorização
e envia um evento "service_status" (up/down + latência) diretamente para o Loki.

Só usa a biblioteca padrão do Python (não precisa de instalar nada).
"""
import json
import os
import socket
import time
import urllib.request
from datetime import datetime, timezone

INTERVALO = float(os.environ.get("INTERVALO", "5"))
TIMEOUT = float(os.environ.get("TIMEOUT", "3"))
LOKI_URL = os.environ.get("LOKI_URL", "http://172.20.0.5:3100")
SERVIDOR = os.environ.get("SERVIDOR", "192.168.60.5")
GRAFANA_URL = os.environ.get("GRAFANA_URL", "http://172.20.0.6:3000")


def http_ok(url, texto=None):
    with urllib.request.urlopen(url, timeout=TIMEOUT) as r:
        corpo = r.read().decode(errors="replace")
        return r.status == 200 and (texto is None or texto in corpo)


def tcp_ok(host, porta):
    with socket.create_connection((host, porta), timeout=TIMEOUT):
        return True


TESTES = {
    "nginx":   lambda: http_ok(f"http://{SERVIDOR}/", "TP4"),
    "telnet":  lambda: tcp_ok(SERVIDOR, 23),
    "loki":    lambda: http_ok(f"{LOKI_URL}/ready"),
    "grafana": lambda: http_ok(f"{GRAFANA_URL}/api/health"),
}


def testar(nome, teste):
    inicio = time.monotonic()
    try:
        ok, erro = teste(), None
    except Exception as e:  # timeout, ligação recusada, etc.
        ok, erro = False, f"{type(e).__name__}: {e}"
    return {
        "time": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        "event_type": "service_status",
        "service": nome,
        "status": "up" if ok else "down",
        "up": 1 if ok else 0,           # o mesmo em número, para o Grafana poder fazer contas
        "latency_ms": round((time.monotonic() - inicio) * 1000, 1),
        "error": erro,
    }


def enviar_loki(resultados):
    """Push para o Loki: um stream por serviço (labels: job, event_type, service, status)."""
    streams = []
    for r in resultados:
        ns = str(time.time_ns())
        streams.append({
            "stream": {"job": "probe", "event_type": "service_status",
                       "service": r["service"], "status": r["status"]},
            "values": [[ns, json.dumps(r, ensure_ascii=False)]],
        })
    pedido = urllib.request.Request(
        f"{LOKI_URL}/loki/api/v1/push",
        data=json.dumps({"streams": streams}).encode(),
        headers={"Content-Type": "application/json"},
    )
    urllib.request.urlopen(pedido, timeout=TIMEOUT).close()


def main():
    print(f"[probe] a testar de {INTERVALO}s em {INTERVALO}s", flush=True)
    while True:
        resultados = [testar(n, t) for n, t in TESTES.items()]
        print(" ".join(f"{r['service']}={r['status']}({r['latency_ms']}ms)" for r in resultados), flush=True)
        try:
            enviar_loki(resultados)
        except Exception as e:
            print(f"[probe] não consegui enviar para o Loki: {e}", flush=True)
        time.sleep(INTERVALO)


if __name__ == "__main__":
    main()
