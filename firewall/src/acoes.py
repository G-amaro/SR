"""Ações da firewall além do drop simples: rate limit, temp block e reject.

O drop é só pkt.drop() em firewall.py. Estas funções são usadas pela política base
e vão ser usadas pelos detetores dos ataques (passos 12 a 17).
"""
import time

from scapy.all import ICMP, IP, TCP, conf, send

from config import DENY_BLOCK_DUR, DENY_JANELA, DENY_MAX, IP_FIREWALL
from eventos import agora, lock, registar

conf.verb = 0   # o send() do Scapy não escreve nada no terminal


# --- Rate limit -----------------------------------------------------------------

class Balde:
    """Balde de fichas: enche TAXA fichas por segundo até RAJADA; cada pacote gasta uma.
    Sem fichas, o pacote excede a taxa (rate limit). A origem não fica bloqueada."""
    __slots__ = ("fichas", "ultimo")

    def __init__(self, rajada):
        self.fichas, self.ultimo = rajada, time.monotonic()

    def gastar(self, taxa, rajada):
        agora_m = time.monotonic()
        self.fichas = min(rajada, self.fichas + (agora_m - self.ultimo) * taxa)
        self.ultimo = agora_m
        if self.fichas >= 1:
            self.fichas -= 1
            return True
        return False


baldes = {}   # (nome_do_limite, origem) -> Balde


def dentro_da_taxa(nome, origem, taxa, rajada):
    """True se a origem ainda está dentro do limite `nome`; False se excedeu (rate limit)."""
    b = baldes.get((nome, origem))
    if b is None:
        b = baldes[(nome, origem)] = Balde(rajada)
    return b.gastar(taxa, rajada)


# --- Temp block -----------------------------------------------------------------
# Chave ("ip", "10.9.0.105") ou ("mac", "02:42:..."). Bloquear por MAC quando o IP
# pertence à vítima (RST, hijacking, spoofing): bloquear o IP castigava a vítima.

bloqueios = {}   # chave -> {"ate": monotonic, "motivo": str, "attack": str, "inicio": iso}


def bloquear(tipo, valor, duracao, motivo, *, attack="none", severity="médio", counters=None):
    """Bloqueia uma origem durante `duracao` segundos. Repetir só prolonga (um evento por início)."""
    chave = (tipo, valor)
    with lock:
        novo = chave not in bloqueios
        bloqueios[chave] = {"ate": time.monotonic() + duracao, "motivo": motivo,
                            "attack": attack, "inicio": agora()}
    if novo:
        registar("action", f"bloqueio temporário de {valor} durante {duracao:g} s: {motivo}",
                 attack=attack, decision="temp_block", severity=severity,
                 counters={**(counters or {}), "tipo": tipo, "duracao_s": duracao})


def fim_bloqueio(chave):
    b = bloqueios.pop(chave)
    registar("action", f"fim do bloqueio temporário de {chave[1]}", attack=b["attack"],
             counters={"tipo": chave[0], "desde": b["inicio"]})


def bloqueado(t):
    """Devolve o bloqueio ativo que apanha este pacote (por IP ou por MAC), ou None."""
    for chave in (("ip", t["src"]), ("mac", t["src_mac"])):
        b = bloqueios.get(chave)
        if b:
            if time.monotonic() < b["ate"]:
                return b
            fim_bloqueio(chave)
    return None


def limpar_bloqueios():
    """Chamada pelo ciclo periódico: acaba os bloqueios cujo tempo terminou
    (mesmo que a origem já não envie nada, o fim fica registado)."""
    agora_m = time.monotonic()
    with lock:
        for chave in [c for c, b in bloqueios.items() if agora_m >= b["ate"]]:
            fim_bloqueio(chave)


# Temp block genérico: contagem de pacotes negados por origem (ex.: varrimento de portas).
negados = {}   # origem -> [início da janela, contagem]


def contar_negado(t):
    agora_m = time.monotonic()
    j = negados.get(t["src"])
    if j is None or agora_m - j[0] > DENY_JANELA:
        j = negados[t["src"]] = [agora_m, 0]
    j[1] += 1
    if j[1] >= DENY_MAX and t["direction"] == "entrada":
        bloquear("ip", t["src"], DENY_BLOCK_DUR, "demasiados pacotes negados pela política",
                 counters={"negados": j[1], "limiar": DENY_MAX, "janela_s": DENY_JANELA})


# --- Reject ---------------------------------------------------------------------

def rejeitar(ip, t):
    """Reject: descarta e avisa quem enviou (RST no TCP, ICMP "proibido" no resto).
    NUNCA usar quando o IP de origem pode ser forjado: o aviso ia para a vítima (backscatter)."""
    try:
        if ip.haslayer(TCP):
            tcp = ip[TCP]
            ack = tcp.seq + len(tcp.payload) + (1 if "S" in str(tcp.flags) else 0)
            resposta = IP(src=ip.dst, dst=ip.src) / TCP(sport=tcp.dport, dport=tcp.sport,
                                                         flags="RA", seq=tcp.ack, ack=ack)
        else:
            origem = IP_FIREWALL.get(t["in_iface"], ip.dst)
            # tipo 3, código 13: "communication administratively prohibited"
            resposta = IP(src=origem, dst=ip.src) / ICMP(type=3, code=13) / bytes(ip)[:28]
        send(resposta)
    except Exception as e:   # falhar o aviso não pode impedir o descarte
        print(f"[firewall] erro no reject: {e}", flush=True)


# --- Terminar sessão (RST aos dois lados) ---------------------------------------

def terminar_sessao(chave, e):
    """Envia RST ao servidor (em nome do cliente) e ao cliente (em nome do servidor).
    Precisa do último seq/ack visto em cada sentido (e["hijack_ult"]).
    Devolve True se os dois RST foram enviados."""
    cli_ip, cli_port, srv_ip, srv_port = chave
    ult = e.get("hijack_ult", {})
    c, s = ult.get("cliente"), ult.get("servidor")
    if not c or not s:
        return False
    try:
        # Para o servidor, a fingir ser o cliente: seq = próximo seq que o servidor espera.
        send(IP(src=cli_ip, dst=srv_ip) /
             TCP(sport=cli_port, dport=srv_port, flags="RA",
                 seq=s["ack"], ack=s["prox_seq"]))
        send(IP(src=srv_ip, dst=cli_ip) /
             TCP(sport=srv_port, dport=cli_port, flags="RA",
                 seq=c["ack"], ack=c["prox_seq"]))
    except Exception as ex:   # falhar o RST não pode impedir o descarte
        print(f"[firewall] erro ao terminar sessão: {ex!r}", flush=True)
        return False
    e["estado"] = "fim"       # mesmo estado que ligacao_atualizar usa para um RST
    return True
# --- Limpeza dos contadores -----------------------------------------------------

def limpar_contadores():
    """Chamada pelo ciclo periódico: apaga contadores de origens que já não enviam nada.
    Com IPs forjados aleatórios aparece uma origem nova por pacote; sem esta limpeza
    os dicionários `negados` e `baldes` cresciam sem limite (memória da firewall)."""
    agora_m = time.monotonic()
    with lock:
        for origem in [o for o, j in negados.items() if agora_m - j[0] > DENY_JANELA]:
            del negados[origem]
        # Um balde parado há 60 s já está cheio outra vez: apagá-lo é igual a criá-lo de novo.
        for chave in [c for c, b in baldes.items() if agora_m - b.ultimo > 60]:
            del baldes[chave]
