"""Detetor de TCP Session Hijacking (TP2 Task 3).

Linha A: inconsistências de MAC, TTL e IP ID.
Linha B: conflitos de segmentos e ACK storms.
Linha C: assinaturas de comandos e padrão de escrita.

Reutiliza a tabela de ligações TCP de ligacoes.py.
"""

from hashlib import sha256
from time import monotonic
from scapy.all import TCP

from acoes import bloquear, terminar_sessao
from config import (
    SERVIDOR, HIJACK_BLOCK_DUR, HIJACK_DEFESA,
    HIJACK_IP_ID_DELTA, ACK_STORM_N,
    ACK_STORM_DUR, HIJACK_BLACKLIST
)
from eventos import registar
from ligacoes import ligacao_existente

ATAQUE = "TCP Session Hijacking"

def analisar_fingerprint(ip, t, e):
    """Linha A: inconsistências na origem da sessão TCP."""
    motivos = []
    mac = t.get("src_mac")

    if mac and e.get("mac") and mac != e["mac"]:
        motivos.append("MAC inconsistente")

    ttl = int(ip.ttl)
    ip_id = int(ip.id)
    anterior = e.get("hijack_ip_id")

    if ttl != e.get("hijack_ttl", ttl):
        motivos.append("TTL inconsistente")

    if anterior is not None:
        delta = (ip_id - anterior) % 65536
        if delta > HIJACK_IP_ID_DELTA:
            motivos.append("IP ID inconsistente")

    if ip_id == 1 and anterior not in (None, 0, 1):
        motivos.append("IP ID suspeito")

    if not motivos:
        e["hijack_ttl"] = ttl
        e["hijack_ip_id"] = ip_id

    return motivos

def analisar_seq_ack(ip, e):
    """Deteta conteúdo inconsistente na mesma sequência TCP."""
    tcp = ip[TCP]
    dados = bytes(tcp.payload)

    if not dados:
        return False

    seq = int(tcp.seq)
    segmentos = e.setdefault("hijack_segmentos", {})

    prefixos = [
        sha256(dados[:i]).digest()
        for i in range(1, len(dados) + 1)
    ]

    anterior = segmentos.get(seq)

    if anterior is not None:
        tamanho = min(len(anterior), len(prefixos))

        if anterior[tamanho - 1] != prefixos[tamanho - 1]:
            return True

        if len(anterior) >= len(prefixos):
            return False

    segmentos[seq] = prefixos

    if len(segmentos) > 64:
        del segmentos[next(iter(segmentos))]

    return False

def analisar_ack_storm(ip, e, sentido):
    """Deteta ACK repetidos numa janela temporal."""
    tcp = ip[TCP]

    if str(tcp.flags) != "A" or bytes(tcp.payload):
        return False

    agora = monotonic()
    estados = e.setdefault("hijack_ack_storm", {})
    estado = estados.setdefault(sentido, {})
    assinatura = (int(tcp.seq), int(tcp.ack))

    if (
        estado.get("assinatura") != assinatura
        or agora - estado.get("inicio", agora) > ACK_STORM_DUR
    ):
        estado.update(
            assinatura=assinatura,
            inicio=agora,
            contador=0
        )
        return False

    estado["contador"] += 1

    return estado["contador"] > ACK_STORM_N

def analisar_conteudo(ip, e):
    """Deteta assinaturas e alterações no padrão de escrita."""
    dados = bytes(ip[TCP].payload)

    if not dados:
        return False, False

    teclas = e.get("hijack_teclas", 0)

    comando_completo = (
        teclas >= 5
        and len(dados) > 1
        and (b"\r" in dados or b"\n" in dados)
    )

    assinatura = any(
        padrao in dados.lower()
        for padrao in HIJACK_BLACKLIST
    )

    if len(dados) == 1:
        e["hijack_teclas"] = teclas + 1

    return assinatura, comando_completo

def responder(t, e, motivo, severidade="alto", descartar=False,
              terminar=False, chave=None):
    registar("detection", motivo, attack=ATAQUE, traffic=t,
             severity=severidade, outcome="Detected only")

    if not HIJACK_DEFESA or not descartar:
        return None

    if terminar and chave is not None and terminar_sessao(chave, e):
        registar("action", "sessão terminada: RST ao cliente e ao servidor",
                 attack=ATAQUE, traffic=t, severity=severidade,
                 outcome="Stopped")

    mac = t.get("src_mac")

    if (
        t.get("in_iface") == "eth-ext"
        and mac
        and e.get("mac")
        and mac != e["mac"]
    ):
        bloquear(
            "mac", mac, HIJACK_BLOCK_DUR,
            motivo, attack=ATAQUE, severity=severidade
        )

    return ("drop", motivo, severidade, ATAQUE)

def guardar_estado(ip, e, sentido):
    """Guarda o último seq/ack legítimo de cada sentido, para forjar RST válidos."""
    tcp = ip[TCP]
    flags = str(tcp.flags)
    tam = len(bytes(tcp.payload)) + ("S" in flags) + ("F" in flags)
    e.setdefault("hijack_ult", {})[sentido] = {
        "ack": int(tcp.ack),
        "prox_seq": (int(tcp.seq) + tam) % 2**32,
    }

def analisar(pkt, ip, t):
    """Detetor de TCP Session Hijacking."""
    if not ip.haslayer(TCP):
        return None

    tcp = ip[TCP]

    if "R" in str(tcp.flags):
        return None

    entrada = (
        t["in_iface"] == "eth-ext"
        and t.get("out_iface") == "eth-int"
        and ip.dst == SERVIDOR
        and tcp.dport == 23
    )

    saida = (
        t["in_iface"] == "eth-int"
        and t.get("out_iface") == "eth-ext"
        and ip.src == SERVIDOR
        and tcp.sport == 23
    )

    if not entrada and not saida:
        return None

    if entrada:
        chave = (ip.src, tcp.sport, ip.dst, tcp.dport)
    else:
        chave = (ip.dst, tcp.dport, ip.src, tcp.sport)

    # Reutilizar a tabela de ligações existente.
    e = ligacao_existente(chave)

    if e is None or e["estado"] != "estabelecida":
        return None

    sentido = "cliente" if entrada else "servidor"

    if analisar_ack_storm(ip, e, sentido):
        return responder(t, e, "ACK storm", descartar=True,
                         terminar=True, chave=chave)

    if not entrada:
        guardar_estado(ip, e, "servidor")
        return None

    motivos = analisar_fingerprint(ip, t, e)
    if motivos and bytes(tcp.payload):
        return responder(t, e, "; ".join(motivos), descartar=True)
    assinatura, comando = analisar_conteudo(ip, e)

    if assinatura and comando:
        return responder(t, e, "Comando suspeito e padrão de escrita anómalo",
                         descartar=True)

    if analisar_seq_ack(ip, e):
        return responder(t, e, "Segmentos TCP com conteúdo inconsistente",
                         descartar=True, terminar=True, chave=chave)

    guardar_estado(ip, e, "cliente")   # pacote aceite

    if assinatura:
        return responder(t, e, "Assinatura de comando suspeito",
                         severidade="médio")
    return None
