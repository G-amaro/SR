"""Anti-spoofing (uRPF / ingress filtering): o IP de origem é possível para a interface
por onde o pacote entrou?

A firewall conhece as redes de cada lado (topologia.md), por isso consegue dizer que um
pacote que entra pela eth-ext com origem 192.168.60.5 (o nosso servidor) ou 1.2.3.4 não
pode ser verdadeiro. O rp_filter do kernel está desligado (decisoes.md) para esta
verificação ser feita aqui e ficar registada nos eventos.

Função comum: usada pelo detetor de SYN flood e reutilizável pelo de Spoofing (ICMP).

URPF_MODO (config.py):
  - "estrito": na eth-ext só entram origens da rede externa (10.9.0.0/24) e os destinos
    da whitelist SAIDA_PERMITIDA (a resposta ao ping 1.2.3.4). É o que faz sentido no lab,
    onde a rede externa é conhecida.
  - "solto": na eth-ext só se recusam IPs que nunca podem vir de fora (as nossas redes
    interna e de monitorização, loopback, multicast, reservados). É o que se faria numa
    interface virada para a Internet, onde a rota default aceita qualquer origem.
Na eth-int é sempre estrito: só pode vir de lá a rede interna.

Limitação: um IP forjado DENTRO da rede externa (ex.: 10.9.0.77) passa sempre; para isso
há os outros indicadores (SYN meio abertos, MAC).
"""
import ipaddress

from config import IP_FIREWALL, REDE_EXT, REDE_INT, REDE_MON, SAIDA_PERMITIDA, URPF_MODO

# Hosts de fora com que o servidor pode falar (só 1.2.3.4): as respostas deles entram pela eth-ext.
_PERMITIDOS_FORA = {ipaddress.ip_address(destino) for _, destino, _ in SAIDA_PERMITIDA}


def ip_impossivel(src, in_iface):
    """Devolve o motivo (texto curto) se `src` não pode ter entrado por `in_iface`; senão None."""
    ip = ipaddress.ip_address(src)

    if in_iface == "eth-int":
        return None if ip in REDE_INT else "origem de fora da rede interna a entrar pela eth-int"

    if in_iface != "eth-ext":
        return None   # eth-mon não passa pela NFQUEUE (start.sh); PREROUTING sem interface conhecida

    if ip in REDE_INT or ip in REDE_MON or src in IP_FIREWALL.values():
        return "IP das nossas redes internas a entrar pela eth-ext"
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_link_local:
        return "IP reservado a entrar pela eth-ext"
    if URPF_MODO == "estrito" and ip not in REDE_EXT and ip not in _PERMITIDOS_FORA:
        return "origem fora da rede externa a entrar pela eth-ext"
    return None
