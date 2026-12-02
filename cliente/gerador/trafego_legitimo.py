#!/usr/bin/env python3
"""Gerador de tráfego legítimo e medição (passo 11: baseline; passos 12+: com e sem defesa).

Corre no container do cliente (10.9.0.5), através da firewall, durante --duracao segundos:
  - HTTP: um GET a http://192.168.60.5/ a cada INTERVALO_HTTP segundos.
      M1 = % de pedidos com resposta 200 e a página TP4;  M2 = tempo de resposta (ms).
  - Telnet: um login completo (seed/dees) a cada INTERVALO_TELNET segundos, numa thread à parte.
      O login tem um atraso de ~10 s do lado do servidor; por isso a latência do telnet é
      medida à parte e NUNCA entra no M2 (senão a baseline ficava dominada por esse atraso).

Cada amostra é uma linha JSON em /opt/resultados/<rotulo>_<repeticao>.jsonl; no fim escreve
e mostra o resumo. Com --resumir junta várias repetições (média das 3 medições).
Só usa a biblioteca padrão do Python 3.8 da imagem SEED (telnetlib incluído).
A password do telnet é a do lab (seed/dees) e nunca é escrita nos resultados.
"""
import argparse
import glob
import json
import os
import statistics
import telnetlib
import threading
import time
import urllib.request
from datetime import datetime, timezone

SERVIDOR = os.environ.get("SERVIDOR", "192.168.60.5")
INTERVALO_HTTP = float(os.environ.get("INTERVALO_HTTP", "1"))
INTERVALO_TELNET = float(os.environ.get("INTERVALO_TELNET", "30"))
TIMEOUT_HTTP = float(os.environ.get("TIMEOUT_HTTP", "5"))
TIMEOUT_TELNET = float(os.environ.get("TIMEOUT_TELNET", "30"))
UTILIZADOR, PASSWORD = b"seed", b"dees"
PASTA = os.environ.get("RESULTADOS", "/opt/resultados")

_lock = threading.Lock()


def agora():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def ms(inicio):
    return round((time.monotonic() - inicio) * 1000, 1)


# --- Medições -------------------------------------------------------------------

def pedido_http():
    inicio = time.monotonic()
    try:
        with urllib.request.urlopen(f"http://{SERVIDOR}/", timeout=TIMEOUT_HTTP) as r:
            ok = r.status == 200 and "TP4" in r.read().decode(errors="replace")
            erro = None if ok else f"resposta inesperada (HTTP {r.status})"
    except Exception as e:   # timeout, ligação recusada ou reiniciada, ...
        ok, erro = False, f"{type(e).__name__}: {e}"
    return {"tipo": "http", "ok": ok, "latencia_ms": ms(inicio), "erro": erro}


def login_telnet():
    """Login completo. Mede à parte: ligação TCP, até aparecer "login:" e até à shell."""
    inicio = time.monotonic()
    r = {"tipo": "telnet", "ok": False, "ligacao_ms": None, "ate_login_ms": None,
         "total_ms": None, "erro": None}
    try:
        tn = telnetlib.Telnet(SERVIDOR, 23, timeout=TIMEOUT_TELNET)
        r["ligacao_ms"] = ms(inicio)
        if b"login:" not in tn.read_until(b"login:", timeout=TIMEOUT_TELNET):
            raise TimeoutError("não apareceu o pedido de login")
        r["ate_login_ms"] = ms(inicio)
        tn.write(UTILIZADOR + b"\n")
        tn.read_until(b"Password:", timeout=TIMEOUT_TELNET)
        tn.write(PASSWORD + b"\n")
        if b"$" not in tn.read_until(b"$", timeout=TIMEOUT_TELNET):
            raise TimeoutError("não apareceu a shell depois da password")
        r["total_ms"] = ms(inicio)
        r["ok"] = True
        tn.write(b"exit\n")
        tn.close()
    except Exception as e:
        r["erro"] = f"{type(e).__name__}: {e}"
        if r["total_ms"] is None:
            r["total_ms"] = ms(inicio)
    return r


# --- Execução -------------------------------------------------------------------

def gravar(f, amostra):
    amostra["time"] = agora()
    with _lock:
        f.write(json.dumps(amostra, ensure_ascii=False) + "\n")
        f.flush()


def ciclo(f, funcao, intervalo, fim):
    """Chama funcao() a cada `intervalo` segundos (ritmo fixo, sem deriva) até `fim`."""
    proximo = time.monotonic()
    while proximo < fim:
        gravar(f, funcao())
        proximo += intervalo
        time.sleep(max(0, proximo - time.monotonic()))


def medir(rotulo, repeticao, duracao):
    os.makedirs(PASTA, exist_ok=True)
    caminho = os.path.join(PASTA, f"{rotulo}_{repeticao}.jsonl")
    print(f"[gerador] {rotulo} #{repeticao}: {duracao:g} s, HTTP a cada {INTERVALO_HTTP:g} s, "
          f"telnet a cada {INTERVALO_TELNET:g} s -> {caminho}", flush=True)
    fim = time.monotonic() + duracao
    with open(caminho, "w") as f:
        gravar(f, {"tipo": "inicio", "rotulo": rotulo, "repeticao": repeticao, "duracao_s": duracao})
        telnet = threading.Thread(target=ciclo, args=(f, login_telnet, INTERVALO_TELNET, fim))
        telnet.start()
        ciclo(f, pedido_http, INTERVALO_HTTP, fim)
        telnet.join()   # um login a meio acaba antes de fechar o ficheiro
        resumo = resumir_amostras(ler([caminho]))
        gravar(f, {"tipo": "resumo", "rotulo": rotulo, "repeticao": repeticao, **resumo})
    mostrar(f"{rotulo} #{repeticao}", resumo)


# --- Resumo ---------------------------------------------------------------------

def ler(caminhos):
    amostras = []
    for c in caminhos:
        with open(c) as f:
            amostras += [json.loads(l) for l in f if l.strip()]
    return amostras


def _p95(valores):
    v = sorted(valores)
    return v[min(len(v) - 1, int(round(0.95 * (len(v) - 1))))] if v else None


def _estat(valores):
    if not valores:
        return {"media": None, "mediana": None, "p95": None, "max": None}
    return {"media": round(statistics.mean(valores), 1), "mediana": round(statistics.median(valores), 1),
            "p95": round(_p95(valores), 1), "max": round(max(valores), 1)}


def resumir_amostras(amostras):
    http = [a for a in amostras if a["tipo"] == "http"]
    tel = [a for a in amostras if a["tipo"] == "telnet"]
    http_ok = [a for a in http if a["ok"]]
    tel_ok = [a for a in tel if a["ok"]]
    return {
        "http_pedidos": len(http),
        "M1_http_sucesso_pct": round(100 * len(http_ok) / len(http), 1) if http else None,
        "M2_http_latencia_ms": _estat([a["latencia_ms"] for a in http_ok]),
        "telnet_logins": len(tel),
        "telnet_sucesso_pct": round(100 * len(tel_ok) / len(tel), 1) if tel else None,
        "telnet_ligacao_ms": _estat([a["ligacao_ms"] for a in tel_ok]),
        "telnet_ate_login_ms": _estat([a["ate_login_ms"] for a in tel_ok]),
        "telnet_login_total_ms": _estat([a["total_ms"] for a in tel_ok]),
        "erros": sorted({a["erro"] for a in http + tel if a.get("erro")})[:5],
    }


def mostrar(titulo, r):
    m2, lig, tot = r["M2_http_latencia_ms"], r["telnet_ligacao_ms"], r["telnet_login_total_ms"]
    print(f"\n=== {titulo} ===")
    print(f"HTTP:   {r['http_pedidos']} pedidos | M1 sucesso {r['M1_http_sucesso_pct']}% | "
          f"M2 latência média {m2['media']} ms, mediana {m2['mediana']} ms, p95 {m2['p95']} ms")
    print(f"Telnet: {r['telnet_logins']} logins | sucesso {r['telnet_sucesso_pct']}% | "
          f"ligação TCP média {lig['media']} ms | login completo médio {tot['media']} ms")
    for e in r["erros"]:
        print(f"  erro: {e}")
    print(flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--rotulo", default="baseline", help="nome da medição (ex.: baseline, syn_sem_defesa)")
    p.add_argument("--repeticao", type=int, default=1)
    p.add_argument("--duracao", type=float, default=300, help="segundos (omissão: 300 = 5 min)")
    p.add_argument("--resumir", action="store_true",
                   help="não mede: junta todas as repetições de --rotulo e mostra o resumo")
    a = p.parse_args()
    if a.resumir:
        caminhos = sorted(glob.glob(os.path.join(PASTA, f"{a.rotulo}_[0-9]*.jsonl")))
        if not caminhos:
            raise SystemExit(f"nenhum ficheiro {a.rotulo}_*.jsonl em {PASTA}")
        resumo = resumir_amostras(ler(caminhos))
        with open(os.path.join(PASTA, f"{a.rotulo}_resumo.json"), "w") as f:
            json.dump({"rotulo": a.rotulo, "repeticoes": len(caminhos), **resumo}, f, ensure_ascii=False, indent=2)
        mostrar(f"{a.rotulo}: {len(caminhos)} repetições juntas", resumo)
    else:
        medir(a.rotulo, a.repeticao, a.duracao)


if __name__ == "__main__":
    main()
