# TP4: decisões tomadas (até 26/11/2026)

## Confirmado com o professor
- **Telnet** no servidor protegido: é o ideal (reproduz o TP2).
- **nginx** pode ser usado como serviço HTTP protegido.
- **Grafana + Loki** para monitorização: aprovado.
- **Dependência do MAC** como indicador: aceitável, desde que a limitação seja explicada.
- **Limitações ficam fora da matriz** (numa secção própria do relatório).

## Stack
- Firewall em **Python**, com **Scapy** para analisar e **NFQUEUE** (`netfilterqueue`) para decidir accept/drop. A lógica de decisão é toda nossa (iptables só encaminha para a fila).
- Containers Docker.

## Topologia
```
Rede externa 10.9.0.0/24 (bridge)
  [Atacante]  [Cliente legítimo]
        \        /
      eth0 [Firewall] eth1 -- Rede interna 192.168.60.0/24 -- [Servidor: nginx :80 + telnet :23]
                |
           eth2 -- rede de monitorização -- [Grafana + Loki]
```
- 5 containers: atacante, cliente legítimo, firewall, servidor, monitorização. (IPs indicativos, a fixar no docker-compose.)
- Atacante e cliente na **mesma rede externa**: necessário para RST/Hijacking (o atacante vê a sessão) e para os indicadores de MAC.
- A firewall está **ligada diretamente** à rede externa, sem routers pelo meio (bridge = switch, não muda o MAC).
- O servidor **não inicia ligações para fora** (egress default deny), exceto a whitelist.

## Ataques cobertos (nomes das aulas)
| # | Ataque | Origem | Estado na matriz |
|---|---|---|---|
| 1 | SYN Flooding Attack | TP2 T1 | fechado |
| 2 | TCP RST Attack | TP2 T2 | fechado |
| 3 | TCP Session Hijacking | TP2 T3 | fechado |
| 4 | Reverse Shell | TP2 T4 | fechado |
| 5 | Spoofing (ICMP) | TP1 1.2 / 2.2 | fechado |
| 6 | Sniff-and-then-Spoof | TP1 1.4 / 2.3 | fechado |
| 7 | Sniffing | TP1 1.1 / 2.1 / 2.1C | fechado |
| 8 | Traceroute | TP1 1.3 | por fazer |

## Decisões de desenho por ataque (resumo da matriz)
### 1. SYN Flooding Attack
- Indicadores: SYN em aberto > SR_OPEN durante SR_DUR s (principal); IP de origem impossível para a interface (uRPF); mais de SP_SAME_IP SYN sem ACK de um IP em SP_SAME_IP_DUR s.
- Respostas: rate limit de SYN de IPs sem histórico (prioridade a IPs com handshake anterior); drop de IPs impossíveis; temp block por IP. **Drop, nunca reject** (backscatter).
- Desligar com **histerese**: taxa de SYN recebidos na firewall abaixo de SAFE_SR_OPEN durante SAFE_SR_DUR s.
- Sucesso: M1 taxa de sucesso HTTP do cliente, M2 tempo de resposta, M3 ocupação SYN_RECV. Stopped: M1 >= 90% do baseline, M2 <= 2x baseline, M3 < X% do backlog.

### 2. TCP RST Attack
- Linha A (impede): RST com MAC / TTL / IP ID / seq que não correspondem à sessão -> drop, temp block do **MAC** (nunca do IP, que é da vítima) durante RST_BLOCK_DUR, alerta alto.
- Linha B (só deteta): dados do cliente depois do RST -> alerta.
- Sucesso: N tentativas; M1 = sessões que sobrevivem. Stopped = todas. Falsos positivos: RST legítimos descartados = 0.

### 3. TCP Session Hijacking
- Linha A (impede): pacote de dados com impressão digital errada -> drop, temp block do MAC (HIJACK_BLOCK_DUR), alerta alto.
- Linha B (só deteta): mesmo seq com conteúdo diferente; ACK storm -> a firewall termina a sessão (RST a ambos), alerta alto.
- Linha C (conteúdo): blacklist de comandos + comando inteiro num só pacote -> drop; só blacklist -> alerta médio.
- Sucesso: N injeções de `touch /tmp/pwned` (inofensivo e fora da blacklist); M1 = ficheiros criados. Stopped = 0.

### 4. Reverse Shell
- Indicador: qualquer fluxo novo (TCP/UDP/ICMP) iniciado pelo servidor para fora, não incluído na whitelist (endereços e portas).
- Resposta: reject, alerta **crítico** (o servidor já está comprometido), temp block do IP de destino (RSHELL_BLOCK_DUR).
- Testado com a defesa de hijacking desligada (defesa em profundidade).
- Sucesso: N tentativas (TCP e UDP) com `nc -lvp`; M1 = "Connection received". Stopped = 0.

### 5. Spoofing (ICMP)
- Linha 1: IP impossível para a interface -> drop, alerta médio.
- Linha 2: MAC diferente do da tabela IP<->MAC -> drop, temp block do MAC (SPOOF_BLOCK_DUR), alerta alto.
- Linha 3 (opcional): mais de ICMP_RATE pings/s da mesma origem -> rate limit; levanta após ICMP_SAFE_DUR s.
- Sucesso: N pings forjados; M1 = respostas recebidas pela vítima (`tcpdump icmp`). Stopped = 0.

### 6. Sniff-and-then-Spoof
- Cenário de teste: o **servidor** faz ping para fora (o pedido e a resposta atravessam a firewall).
- A firewall guarda por pedido: origem, destino, id, seq, hora e MAC de destino.
- Linha A: reply sem pedido pendente ou depois de PING_TIMEOUT -> drop, alerta baixo.
- Linha B: MAC de origem da reply diferente do MAC de destino do pedido -> drop, temp block do MAC (SNIFFSPOOF_BLOCK_DUR), alerta alto.
- Linha C: reply duplicada (mesmo id/seq) -> drop da segunda, alerta alto/crítico (só deteta).
- Sucesso: `ping -c N 1.2.3.4` no servidor; M1 = respostas recebidas. Stopped = 0. Repetir com o MAC forjado.

### 7. Sniffing
- Passivo e invisível: a firewall deteta a **exposição**, não o sniffer.
- Indicador: credenciais em claro (`Password:` do telnet seguido da resposta; `Authorization: Basic` se o nginx usar login).
- Resposta: alerta médio; telnet **não** bloqueado (necessário para os testes); recomendação SSH/HTTPS. Não guardar passwords nos logs.
- Sucesso: Detected only por definição; M1 = % de logins em claro com alerta (100%).

## Regras transversais
- Termos do enunciado: drop / reject / rate limit / temp block. **Reject nunca** quando o IP de origem pode ser forjado.
- Bloqueios por **MAC** quando o IP pertence à vítima.
- Cada parâmetro tem um nome único; valores calibrados depois do baseline.
- Success measure sempre com as categorias Stopped / Reduced / Detected only / Not detected, comparando baseline, ataque sem defesa e ataque com defesa, mais falsos positivos.

## Pendente
- Traceroute (última linha da matriz).
- Confirmar com o professor: TP3 (túnel) como extra ou obrigatório; Traceroute obrigatório; 5.º container (cliente legítimo).
