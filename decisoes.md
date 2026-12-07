# TP4: decisões tomadas (até 26/11/2026, topologia incluída)

## Confirmado com o professor
- **Telnet** no servidor protegido: é o ideal (reproduz o TP2).
- **nginx** pode ser usado como serviço HTTP protegido.
- **Grafana + Loki** para monitorização: aprovado.
- **Dependência do MAC** como indicador: aceitável, desde que a limitação seja explicada.
- **Limitações ficam fora da matriz** (numa secção própria do relatório).
- **5.º container (cliente legítimo)** na mesma rede do atacante: aprovado.

## Stack
- Firewall em **Python**, com **Scapy** para analisar e **NFQUEUE** (`netfilterqueue`) para decidir accept/drop. A lógica de decisão é toda nossa (iptables só encaminha para a fila).
- Containers Docker.

## Topologia
Diagramas: `topologia_simplificada.md` (apresentação) e `topologia.md` (completo, com endereçamento e decisões).

```
Rede externa 10.9.0.0/24 (br-ext, modo hub, internal)
  [Atacante .105]  [Cliente legítimo .5]
            \        /
        eth-ext .11 [Firewall + sidecar enviador] eth-int .11 -- Rede interna 192.168.60.0/24 (br-int, internal) -- [Servidor .5: nginx :80 + telnet :23]
                         |
                    eth-mon .11 -- Rede de monitorização 172.20.0.0/24 (br-mon) -- [Loki] [Grafana :3000] [Probe]
```
- 5 papéis: atacante, cliente legítimo, firewall, servidor, monitorização (Loki + Grafana + probe). (IPs indicativos, a fixar no docker-compose.)
- Atacante e cliente na **mesma rede externa**: necessário para RST/Hijacking (o atacante vê a sessão) e para os indicadores de MAC.
- A firewall está **ligada diretamente** à rede externa, sem routers pelo meio (bridge = switch L2, não muda o MAC).
- **br-ext em modo hub** (`ip link set dev br-ext type bridge ageing_time 0`, no host depois do `docker compose up`): sem isto o atacante não vê o tráfego do cliente. Justificação no threat model: atacante ligado a um hub/porta SPAN na LAN do cliente.
- **Gateways .1 do Docker** (o host tem um IP em cada bridge): mantêm-se. br-int e br-ext com `internal: true` (sem NAT). Rota default do servidor via firewall, configurada a partir do host (`nsenter`), sem `NET_ADMIN` no servidor. Validar com `traceroute`.
- **br-mon não é `internal`** (o Docker não publica portas de redes internas). Grafana publicado só em `127.0.0.1:3000`. A firewall faz DROP ao FORWARD de/para a eth-mon, exceto a exceção do probe.
- **Sniff-and-then-Spoof:** o servidor faz `ping 1.2.3.4` (caso do TP1); a firewall usa `default via 10.9.0.1` (next hop falso, sem NAT); o hub espalha o pedido e o atacante vê-o. Não usar um 10.9.0.x inexistente (sem resposta ARP, o pedido nunca sai).
- **Entrada ARP fixa para o next hop (7/12):** o 10.9.0.1 real é a própria br-ext (o host), e uma bridge Linux entrega ao host as tramas para o MAC dela sem as espalhar, mesmo com `ageing_time 0`: o atacante não via o pedido. O `start.sh` põe `10.9.0.1 -> NEXTHOP_MAC` (`02:00:00:00:00:01`, um MAC de ninguém, definido no `docker-compose.yml`) com `nud permanent`; a bridge espalha estas tramas por todas as portas. Coerente com o diagrama (não há gateway na rede externa: o next hop é fictício). Alternativa estudada e posta de lado: porta SPAN no host (`tc mirred`).
- O servidor **não inicia ligações para fora** (egress default deny), exceto a whitelist `SAIDA_PERMITIDA`: ICMP echo para 1.2.3.4 e, desde 7/12, para o cliente 10.9.0.5 (testes de duplicado e de falsos positivos do Sniff-and-then-Spoof).
- **Firewall:** sysctls `ip_forward=1`, `rp_filter=0` (o uRPF é feito e registado pelo nosso código), `send_redirects=0`; capabilities `NET_ADMIN`, `NET_RAW`. NFQUEUE em PREROUTING (TTL baixo, traceroute) e FORWARD (resto).
- **Telemetria:** a firewall escreve eventos JSON lines num ficheiro; um **enviador próprio em Python**, como sidecar da firewall (`network_mode: service:firewall`), envia-os ao Loki pela eth-mon (o Grafana Alloy foi descartado: não arranca com o Docker da VM SEED, cujo seccomp bloqueia a syscall `clone3`). Se o Loki cair, os eventos ficam no ficheiro e são reenviados.
- **Estado dos serviços:** **probe nosso** na rede de monitorização. Testa nginx :80 e telnet :23 através da firewall (exceção explícita: só o IP do probe, só para 192.168.60.5:80/23), e o Loki/Grafana localmente. Envia o resultado (`service_status`, up/down, latência) diretamente ao Loki. Prometheus + blackbox exporter ficam como extra opcional.
- **Gestão:** host com `docker compose`, scripts de teste e `docker exec` (não passa pela rede).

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
| 8 | Traceroute | TP1 1.3 | fechado |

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
- Sucesso: N tentativas (TCP e UDP) com `nc -lnvp`; M1 = "Connection received". Stopped = 0.

### 5. Spoofing (ICMP)
- Linha 1: IP impossível para a interface -> drop, alerta médio.
- Linha 2: MAC diferente do da tabela IP<->MAC -> drop, temp block do MAC (SPOOF_BLOCK_DUR), alerta alto.
- Linha 3 (opcional): mais de ICMP_RATE pings/s da mesma origem -> rate limit; levanta após ICMP_SAFE_DUR s.
- Sucesso: N pings forjados; M1 = respostas recebidas pela vítima (`tcpdump icmp`). Stopped = 0.

### 6. Sniff-and-then-Spoof
- Cenário de teste: o **servidor** faz ping para fora (o pedido e a resposta atravessam a firewall).
- A firewall guarda por pedido (tabela `pings` em `ligacoes.py`): origem, destino, id, seq, hora e nº de respostas aceites.
- O "MAC de destino do pedido" é o MAC do **next hop** lido da tabela ARP da firewall (`/proc/net/arp`): no FORWARD o cabeçalho L2 de saída ainda não existe. Para o 1.2.3.4 é o MAC fixo do 10.9.0.1; para um host da rede externa é o MAC dele.
- Ordem: B, depois A, depois C (`detetores/sniff_spoof.py`).
- Linha A: reply sem pedido pendente ou depois de ICMP_TIMEOUT (10 s) -> drop, alerta baixo.
- Linha B: MAC de origem da reply diferente do MAC do next hop -> drop, alerta alto; temp block do MAC (SNIFFSPOOF_BLOCK_DUR, 120 s) só com pedido pendente e MAC não "provado" (decidido 7/12: senão um atacante bloqueava o cliente forjando o MAC dele num só pacote).
- Linha C: reply duplicada (mesmo id/seq) -> drop da segunda, alerta alto, outcome "Detected only".
- SNIFFSPOOF_DEFESA=0 só deteta (medição sem defesa).
- Sucesso: `ping -c N 1.2.3.4` no servidor; M1 = respostas recebidas. Stopped = 0. Repetir com o MAC forjado.

### 7. Sniffing
- Passivo e invisível: a firewall deteta a **exposição**, não o sniffer.
- Indicador: credenciais em claro (`Password:` do telnet seguido da resposta; `Authorization: Basic` se o nginx usar login).
- Resposta: alerta médio; telnet **não** bloqueado (necessário para os testes); recomendação SSH/HTTPS. Não guardar passwords nos logs.
- Mitigação (decidida 3/12): as credenciais expostas ficam presas à origem (IP + MAC) que fez o login durante SNIFF_EXPOSTA_DUR s; login com o mesmo utilizador a partir de outra origem (o atacante a usar a password sniffada) -> drop, temp block do MAC (SNIFF_BLOCK_DUR), alerta alto.
- Sucesso: o sniffing em si é Detected only por definição; M1 = % de logins em claro com alerta (100%). Uso da password roubada: N tentativas de login do atacante; M2 = logins com sucesso. Stopped = 0.

### 8. Traceroute
- Linha A (impede): pacote da rede externa com TTL <= TTL_MIN -> drop silencioso, sem Time Exceeded (o salto aparece como `* * *`). Tem de ser apanhado em PREROUTING (ou bloquear o Time Exceeded em OUTPUT), porque o kernel trata o TTL antes do FORWARD.
- Linha B (confirma): TTLs crescentes da mesma origem em TRACE_WIN s, ou UDP 33434-33534 com TTL baixo -> alerta baixo (reconhecimento); opcional temp block / rate limit (TRACE_BLOCK_DUR).
- Sucesso: N traceroutes (UDP, `-I` ICMP, TCP) ao servidor; M1 = nº de vezes em que o IP da firewall aparece. Stopped = 0.

## Baseline (passo 11, medida a 2026-12-02)

`./scripts/medir.sh baseline`: 3 repetições de 300 s, sem ataques, com a política base ativa.
Cliente 10.9.0.5 através da firewall: HTTP a cada 1 s, login telnet completo a cada 30 s.

| Repetição | M1 HTTP sucesso | M2 média | M2 mediana | M2 p95 | Telnet sucesso | Ligação TCP | Login completo |
|---|---|---|---|---|---|---|---|
| 1 | 100% (300) | 9,5 ms | 10,8 ms | 17,0 ms | 100% (10) | 4,9 ms | 10 106 ms |
| 2 | 100% (300) | 12,1 ms | 12,1 ms | 17,8 ms | 100% (10) | 4,3 ms | 10 172 ms |
| 3 | 100% (300) | 13,7 ms | 13,2 ms | 20,4 ms | 100% (10) | 6,0 ms | 10 179 ms |
| **Juntas** | **100% (900)** | **11,8 ms** | **12,1 ms** | **18,9 ms** | **100% (30)** | **5,0 ms** | **10 153 ms** |

- O login telnet demora ~10,1 s do lado do servidor (a ligação TCP só 5 ms): medido à parte, fora do M2.
- Tráfego do cliente: ~1 ligação TCP nova por segundo e ~10 pacotes/s (painéis do Grafana). Os limites
  provisórios ficam muito acima (`LIG_NOVAS_TAXA`=20/s, `DENY_MAX`=20 em 10 s): não foram alterados.
- Referências para a medida de sucesso de cada ataque: **Stopped** se M1 >= 90% (>= 90 pedidos em cada 100)
  e M2 médio <= 2x a baseline (<= 23,6 ms); valores abaixo disto com a defesa melhores do que sem defesa: **Reduced**.
- Resultados brutos em `resultados/baseline_*.jsonl` e `resultados/baseline_resumo.json`.

## Regras transversais
- Termos do enunciado: drop / reject / rate limit / temp block. **Reject nunca** quando o IP de origem pode ser forjado.
- Bloqueios por **MAC** quando o IP pertence à vítima.
- Cada parâmetro tem um nome único; valores calibrados depois do baseline.
- Success measure sempre com as categorias Stopped / Reduced / Detected only / Not detected, comparando baseline, ataque sem defesa e ataque com defesa, mais falsos positivos.

## Pendente
- Confirmar com o professor: TP3 (túnel) como extra ou obrigatório.
- Traceroute: decidido (3/12) tratá-lo como obrigatório (é barato e foi tarefa das aulas).
- Validar no lab: `ageing_time 0` (tcpdump no atacante vê o telnet do cliente); .1 nas redes `internal` e `traceroute` do servidor via firewall; diagramas Mermaid no GitHub.
