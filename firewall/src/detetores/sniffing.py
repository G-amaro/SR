"""Detetor de Sniffing (TP1 Task 2.1C: Sniffing Passwords em telnet).

O ataque: o atacante está na mesma LAN do cliente (hub) e lê o login telnet, que não é
cifrado. O sniffer é passivo: não envia nada, por isso a firewall não o consegue ver.

O que a firewall faz:
  1. Deteção: vê a password a passar em claro (o servidor pede "Password:" e o cliente
     responde). Alerta médio, "Detected only". A password nunca é guardada nem registada.
  2. Mitigação: a password roubada só serve para entrar. Depois do login, o utilizador
     fica associado ao MAC de quem o fez durante SNIFF_EXPOSTA_DUR segundos. Um login com
     o mesmo utilizador a partir de outro MAC (o atacante) leva drop, temp block do MAC
     durante SNIFF_BLOCK_DUR segundos e alerta alto, "Stopped".

Um login telnet visto pela firewall:
  servidor -> cliente  "servidor login:"   a seguir vem o nome do utilizador
  cliente  -> servidor "seed" + Enter
  servidor -> cliente  "Password:"         a seguir vem a password
  cliente  -> servidor "dees" + Enter      (conteúdo ignorado)
O nome pode chegar numa linha ou uma letra por pacote; por isso é juntado até ao Enter.
"""
import time

from scapy.all import TCP

from acoes import bloquear
from config import SERVIDOR, SNIFF_BLOCK_DUR, SNIFF_EXPOSTA_DUR, SNIFF_REUSO_BLOQ
from eventos import registar

ATAQUE = "Sniffing"

# Login em curso por ligação: (ip_cliente, porta_cliente) -> {"espera", "nome", "utilizador"}
#   espera: "utilizador", "password" ou None (não está a fazer login)
sessoes = {}

# Utilizadores cuja password já passou em claro: nome -> {"mac": dono, "visto": monotonic}
expostas = {}


def analisar(pkt, ip, t):
    if not ip.haslayer(TCP):
        return None
    tcp = ip[TCP]
    dados = bytes(tcp.payload)

    # Servidor -> cliente: procurar os pedidos de login e de password no fim do texto
    # (o "Last login: ..." que aparece depois de entrar também tem "login:", mas não no fim).
    if ip.src == SERVIDOR and tcp.sport == 23 and dados:
        s = sessoes.setdefault((ip.dst, tcp.dport), {"espera": None, "nome": "", "utilizador": ""})
        texto = dados.rstrip().lower()
        if texto.endswith(b"password:"):
            s["espera"] = "password"
        elif texto.endswith(b"login:"):
            s["espera"], s["nome"] = "utilizador", ""
        return None

    # Cliente -> servidor: só interessa durante um login.
    if ip.dst != SERVIDOR or tcp.dport != 23:
        return None
    s = sessoes.get((ip.src, tcp.sport))
    if s is None or s["espera"] is None:
        return None
    for c in dados:
        if c in (13, 10):   # Enter (\r ou \n)
            if s["espera"] == "utilizador" and s["nome"]:
                s["utilizador"], s["espera"] = s["nome"], None
                return verificar_login(s["utilizador"], t)
            if s["espera"] == "password":
                s["espera"] = None
                registar_exposicao(s["utilizador"], t)
                return None
        elif s["espera"] == "utilizador" and 32 <= c < 127:
            s["nome"] += chr(c)   # só letras visíveis: os bytes de controlo do telnet ficam de fora
    return None


def registar_exposicao(utilizador, t):
    """A password passou em claro: alerta, e o utilizador fica associado a este MAC."""
    agora_m = time.monotonic()
    e = expostas.get(utilizador)
    if e is None or agora_m - e["visto"] > SNIFF_EXPOSTA_DUR:
        expostas[utilizador] = {"mac": t["src_mac"], "visto": agora_m}
    elif e["mac"] == t["src_mac"]:
        e["visto"] = agora_m   # novo login do dono: prolonga a janela
    registar("detection", f"password telnet de {utilizador} enviada em claro",
             attack=ATAQUE, traffic=t, severity="médio", outcome="Detected only",
             counters={"janela_s": SNIFF_EXPOSTA_DUR})


def verificar_login(utilizador, t):
    """Login com um utilizador exposto a partir de outro MAC: a password foi roubada."""
    e = expostas.get(utilizador)
    if e is None or time.monotonic() - e["visto"] > SNIFF_EXPOSTA_DUR or e["mac"] == t["src_mac"]:
        return None
    registar("detection",
             f"login de {utilizador} a partir de outro MAC: password provavelmente roubada por sniffing",
             attack=ATAQUE, traffic=t, severity="alto",
             outcome="Stopped" if SNIFF_REUSO_BLOQ else "Detected only",
             counters={"janela_s": SNIFF_EXPOSTA_DUR})
    if not SNIFF_REUSO_BLOQ:
        return None   # medição sem defesa: só deteta
    bloquear("mac", t["src_mac"], SNIFF_BLOCK_DUR, "uso de password roubada por sniffing",
             attack=ATAQUE, severity="alto")
    return ("drop", "login com password exposta a partir de outro MAC", "alto", ATAQUE)
