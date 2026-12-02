"""Parâmetros e constantes da firewall.

Cada parâmetro tem um nome único em maiúsculas e é lido do ambiente, com um valor por
omissão. Para mudar um valor sem tocar no código, pô-lo no `environment:` da firewall
no docker-compose.yml. Os valores atuais são provisórios: calibrados depois da baseline.
"""
import ipaddress
import os


def _env(nome, omissao, tipo=float):
    """Lê o parâmetro `nome` do ambiente; se não existir, usa `omissao`."""
    return tipo(os.environ.get(nome, omissao))


# --- Geral --------------------------------------------------------------------
QUEUE_NUM = _env("QUEUE_NUM", "0", int)   # tem de ser igual à do start.sh
FICHEIRO_EVENTOS = os.environ.get("EVENTOS", "/var/log/firewall/eventos.jsonl")
RESUMO_INTERVALO = _env("RESUMO_INTERVALO", "5")   # segundos entre resumos
# Só para depurar: 1 = também um evento por cada pacote permitido (não usar com ataques de débito).
LOG_PERMITIDOS = os.environ.get("LOG_PERMITIDOS", "0") == "1"
# Máximo de eventos iguais (mesma origem, decisão e motivo) por janela de resumo.
# Os restantes são contados e saem num único evento no fim da janela: num flood,
# um evento por pacote descartado enchia o Loki tal como os permitidos.
LOG_BLOQ_MAX = _env("LOG_BLOQ_MAX", "10", int)

# --- Seguimento de ligações: segundos sem pacotes até a entrada ser apagada ----
TCP_TIMEOUT_SYN = _env("TCP_TIMEOUT_SYN", "30")      # à espera do SYN-ACK / ACK
TCP_TIMEOUT_EST = _env("TCP_TIMEOUT_EST", "3600")    # estabelecida (o telnet pode ficar parado)
TCP_TIMEOUT_MEIO = _env("TCP_TIMEOUT_MEIO", "120")   # só um lado enviou FIN: o outro ainda pode enviar dados
TCP_TIMEOUT_FIM = _env("TCP_TIMEOUT_FIM", "10")      # FIN dos dois lados, ou RST
ICMP_TIMEOUT = _env("ICMP_TIMEOUT", "10")            # à espera do echo reply

# --- Rate limit (balde de fichas): TAXA fichas por segundo, no máximo RAJADA ---
LIG_NOVAS_TAXA = _env("LIG_NOVAS_TAXA", "20")        # SYNs por segundo, por origem
LIG_NOVAS_RAJADA = _env("LIG_NOVAS_RAJADA", "40")
ICMP_TAXA = _env("ICMP_TAXA", "5")                   # pings por segundo, por origem
ICMP_RAJADA = _env("ICMP_RAJADA", "10")

# --- Temp block genérico -------------------------------------------------------
# Uma origem com DENY_MAX pacotes negados em DENY_JANELA segundos (ex.: varrimento
# de portas) fica bloqueada durante DENY_BLOCK_DUR segundos.
DENY_MAX = _env("DENY_MAX", "20", int)
DENY_JANELA = _env("DENY_JANELA", "10")
DENY_BLOCK_DUR = _env("DENY_BLOCK_DUR", "60")

# --- Topologia (ver topologia.md) ---------------------------------------------
SERVIDOR = os.environ.get("SERVER_IP", "192.168.60.5")
PORTAS_SERVICO = (80, 23)   # nginx e telnet
REDE_EXT = ipaddress.ip_network("10.9.0.0/24")
REDE_INT = ipaddress.ip_network("192.168.60.0/24")
IP_FIREWALL = {"eth-ext": "10.9.0.11", "eth-int": "192.168.60.11"}  # origem dos ICMP de reject
PROTOS = {1: "icmp", 6: "tcp", 17: "udp"}
HOOK_PREROUTING = 0   # NF_INET_PRE_ROUTING (traceroute, regra mangle do start.sh)

# --- Valores possíveis dos campos dos eventos (passo 8) ------------------------
EVENT_TYPES = ("decision", "detection", "action", "service_status")
DECISOES = ("allow", "drop", "reject", "rate_limit", "temp_block")
SEVERIDADES = ("info", "baixo", "médio", "alto", "crítico")
OUTCOMES = ("benign", "Stopped", "Reduced", "Detected only", "Not detected")
