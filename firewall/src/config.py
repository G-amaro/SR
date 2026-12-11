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
# Máximo de eventos individuais com o mesmo motivo (todas as origens juntas) por janela.
# Sem isto, um flood com IPs forjados aleatórios (uma origem nova por pacote) passava ao
# lado do LOG_BLOQ_MAX e voltava a gerar um evento por pacote.
LOG_BLOQ_MOTIVO_MAX = _env("LOG_BLOQ_MOTIVO_MAX", "50", int)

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

# --- Reverse Shell (detetores/reverse_shell.py) ---------------------------------
# Durante quanto tempo o destino de uma reverse shell fica bloqueado; é também a janela
# em que as tentativas repetidas para o mesmo destino só geram um evento de deteção.
RSHELL_BLOCK_DUR = _env("RSHELL_BLOCK_DUR", "120")
# Whitelist de saída: fluxos que a rede interna pode começar, como (proto, destino, porta).
# Única exceção: o `ping 1.2.3.4` do servidor (cenário Sniff-and-then-Spoof, TP1); no ICMP
# não há porta (None). Tudo o resto que o servidor tente abrir para fora é reverse shell.
SAIDA_PERMITIDA = {("icmp", "1.2.3.4", None), ("icmp", "10.9.0.5", None)}

# --- Sniffing (detetores/sniffing.py) -------------------------------------------
# Depois de uma password passar em claro no telnet, o utilizador fica associado ao MAC que
# fez o login durante SNIFF_EXPOSTA_DUR segundos (cada login desse MAC prolonga a janela).
# Um login com o mesmo utilizador de outro MAC leva drop e temp block do MAC durante
# SNIFF_BLOCK_DUR segundos. SNIFF_REUSO_BLOQ=0 só deteta (medição sem defesa).
SNIFF_EXPOSTA_DUR = _env("SNIFF_EXPOSTA_DUR", "3600")
SNIFF_BLOCK_DUR = _env("SNIFF_BLOCK_DUR", "300")
SNIFF_REUSO_BLOQ = os.environ.get("SNIFF_REUSO_BLOQ", "1") == "1"

# --- TCP Session Hijacking (detetores/hijacking.py) ----------------------------
# Duração do bloqueio temporário do MAC suspeito.
HIJACK_BLOCK_DUR = _env("HIJACK_BLOCK_DUR", "120")
# HIJACK_DEFESA=0 permite medir o ataque sem a mitigação específica.
HIJACK_DEFESA = os.environ.get("HIJACK_DEFESA", "1") == "1"

ACK_STORM_N = _env("ACK_STORM_N", "30", int)
ACK_STORM_DUR = _env("ACK_STORM_DUR", "1")
HIJACK_IP_ID_DELTA = _env("HIJACK_IP_ID_DELTA", "32", int)

HIJACK_BLACKLIST = (
    b"rm ",
    b"/dev/tcp/",
    b"nc ",
    b"bash -i",
    b"wget",
    b"curl",
)

# --- Anti-spoofing / uRPF (antispoofing.py) ---------------------------------------
# "estrito": na eth-ext só a rede externa (e a resposta ao ping 1.2.3.4).
# "solto": na eth-ext só se recusam IPs impossíveis (as nossas redes, reservados).
URPF_MODO = os.environ.get("URPF_MODO", "estrito")

# --- SYN Flooding Attack (detetores/syn_flood.py) --------------------------------
# Entra em modo "sob ataque" quando há pelo menos SR_OPEN ligações meio abertas (SYN sem
# ACK final) durante SR_DUR segundos seguidos. Sai quando a taxa de SYNs à entrada da
# firewall fica abaixo de SAFE_SR_OPEN por segundo (e as meio abertas abaixo de SR_OPEN)
# durante SAFE_SR_DUR segundos. Histerese: só as meio abertas não chegava, porque com a
# defesa ligada elas descem logo, com o ataque ainda a decorrer.
SR_OPEN = _env("SR_OPEN", "100", int)
SR_DUR = _env("SR_DUR", "3")
SAFE_SR_OPEN = _env("SAFE_SR_OPEN", "20")
SAFE_SR_DUR = _env("SAFE_SR_DUR", "10")
# Sob ataque, os SYNs de origens sem histórico (IP+MAC que nunca completou um handshake
# nos últimos PROVADO_DUR s) partilham um único balde de SYN_NOVOS_TAXA por segundo.
# As origens "provadas" seguem só o rate limit normal por IP (LIG_NOVAS_TAXA).
SYN_NOVOS_TAXA = _env("SYN_NOVOS_TAXA", "5")
SYN_NOVOS_RAJADA = _env("SYN_NOVOS_RAJADA", "10")
PROVADO_DUR = _env("PROVADO_DUR", "3600")
# Sob ataque, um MAC com SP_SAME_MAC ou mais ligações meio abertas fica em temp block
# durante SYN_BLOCK_DUR s. Por MAC e não por IP: os IPs são forjados (podem ser o do cliente).
SP_SAME_MAC = _env("SP_SAME_MAC", "30", int)
SYN_BLOCK_DUR = _env("SYN_BLOCK_DUR", "60")
# SYN_DEFESA=0 só deteta (medição sem defesa): não há rate limit global, temp block nem uRPF.
SYN_DEFESA = os.environ.get("SYN_DEFESA", "1") == "1"

# --- Topologia (ver topologia.md) ---------------------------------------------
SERVIDOR = os.environ.get("SERVER_IP", "192.168.60.5")
PORTAS_SERVICO = (80, 23)   # nginx e telnet
REDE_EXT = ipaddress.ip_network("10.9.0.0/24")
REDE_INT = ipaddress.ip_network("192.168.60.0/24")
REDE_MON = ipaddress.ip_network("172.20.0.0/24")
IP_FIREWALL = {"eth-ext": "10.9.0.11", "eth-int": "192.168.60.11"}  # origem dos ICMP de reject
PROTOS = {1: "icmp", 6: "tcp", 17: "udp"}
HOOK_PREROUTING = 0   # NF_INET_PRE_ROUTING (traceroute, regra mangle do start.sh)

# --- Sniff-and-then-Spoof (detetores/sniff_spoof.py) ------------------------------
# Next hop da rota default da firewall (start.sh). Tem uma entrada ARP fixa com um MAC de
# ninguém (NEXTHOP_MAC no docker-compose.yml): é esse o MAC esperado nas respostas de fora.
NEXT_HOP_EXT = "10.9.0.1"
# Um MAC que envie echo replies forjados fica em temp block durante SNIFFSPOOF_BLOCK_DUR s.
SNIFFSPOOF_BLOCK_DUR = _env("SNIFFSPOOF_BLOCK_DUR", "120")
# SNIFFSPOOF_DEFESA=0 só deteta (medição sem defesa): regista os alertas, mas não descarta nem bloqueia.
SNIFFSPOOF_DEFESA = os.environ.get("SNIFFSPOOF_DEFESA", "1") == "1"

# --- Valores possíveis dos campos dos eventos (passo 8) ------------------------
EVENT_TYPES = ("decision", "detection", "action", "service_status")
DECISOES = ("allow", "drop", "reject", "rate_limit", "temp_block")
SEVERIDADES = ("info", "baixo", "médio", "alto", "crítico")
OUTCOMES = ("benign", "Stopped", "Reduced", "Detected only", "Not detected")


