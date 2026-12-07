# TP4: ponto da situação (3 de dezembro de 2026, atualizado a 7 dez)

Para quem chega agora: o que já está feito, o que falta e por onde pegar.
Os passos referidos são os do `steps.txt`. Detalhes de desenho em `decisoes.md`, `ataques_a_defender.md` e `limitacoes_e_duvidas.md`; comandos em `README.md`.

## Datas

| O quê | Quando |
|---|---|
| **Checkpoint** (apresentação de ~10 min: arquitetura, estado, próximos passos) | **10 dez 2026, 14h-16h** |
| Entrega do código + relatório (`NS-TP4-PL1x.zip`) | 10 jan 2027, 23h59 |
| Apresentação com demo | 14 jan 2027 |

## Resumo em 30 segundos

- **Feito (passos 1 a 11):** lab Docker completo, firewall base em Python + Scapy + NFQUEUE com política deny por defeito, eventos JSON → Loki → Grafana com dashboard, probe do estado dos serviços, gerador de tráfego legítimo e baseline medida.
- **Detetores feitos:** Reverse Shell (validado no lab), Sniffing (por validar no lab), com o script `atacante/ataques/sniffing.py`, e Sniff-and-then-Spoof (validado no lab a 7 dez, com o script `atacante/ataques/sniff_spoof.py`). O SYN Flooding Attack também tem detetor e `scripts/demo_syn_flood.sh` (4 dez), mas a demo ainda não mostra o serviço a cair sem defesa.
- **Por fazer (passos 12 a 23):** os detetores de TCP RST Attack, TCP Session Hijacking, Spoofing (ICMP) e Traceroute (linha B), os restantes scripts de ataque, não há medições com ataques, e faltam o dashboard final, os testes repetidos, o relatório e a apresentação.

---

## 1. O que está feito

### Lab (docker-compose)

| Container | IP | Papel |
|---|---|---|
| atacante | 10.9.0.105 (rede externa) | Scapy, tcpdump, nc; scripts em `/opt/ataques` |
| cliente | 10.9.0.5 (rede externa) | tráfego legítimo (HTTP + telnet) |
| firewall | 10.9.0.11 / 192.168.60.11 / 172.20.0.11 | router entre as 3 redes |
| servidor | 192.168.60.5 (rede interna) | nginx :80 + telnet :23 (`seed`/`dees`), SYN cookies desligados |
| loki, grafana, probe | 172.20.0.5 / .6 / .7 (monitorização) | guardar e mostrar eventos, estado dos serviços |
| enviador | partilha a rede da firewall | `eventos.jsonl` → Loki |

- A rede externa está em modo hub (`ageing_time 0`), por isso o atacante vê o tráfego do cliente, como nas aulas.
- `scripts/pos_arranque.sh` tem de correr **depois de cada `docker-compose up` ou `docker restart`**. `scripts/test_topologia.sh` confirma que está tudo ligado.

### Como a firewall funciona

1. **`start.sh` (iptables):** o iptables não decide nada, só encaminha os pacotes:
   - política FORWARD DROP;
   - a rede de monitorização fica isolada, com uma única exceção: o probe pode chegar ao servidor :80/:23;
   - todo o resto vai para a NFQUEUE 0, **sem `--queue-bypass`**, por isso se o Python parar nada passa (fail-closed);
   - os pacotes com TTL < 2 são apanhados logo em `mangle PREROUTING`, por causa do traceroute.
2. **`firewall.py`:** para cada pacote cria o dicionário `traffic` e chama `decidir()`, que verifica por esta ordem:
   1. se a origem está em **temp block**;
   2. os **detetores** (`syn_flood`, `reverse_shell`, `sniffing`, `sniff_spoof`);
   3. a **política base**.

   Depois aplica a decisão (accept, drop, ou drop + RST/ICMP no reject). Um erro no Python também descarta o pacote.
3. **`eventos.py`:** cada bloqueio, deteção ou ação gera uma linha JSON com os campos da secção 6.2. O tráfego permitido só gera um resumo a cada 5 s, e bloqueios iguais acima de 10 por janela saem num só evento agregado.
4. **Ciclo periódico (5 s):** escreve o resumo e os bloqueios agregados, e limpa as ligações e os bloqueios que expiraram.

Módulos: `config.py` (parâmetros), `ligacoes.py` (tabela de ligações TCP e pings), `acoes.py` (rate limit com balde de fichas, temp block por IP ou MAC, reject), `politica.py` (política base).

### Política base (`politica.py`)

- **Permitido:** exterior → servidor TCP 80 e 23. O SYN cria a ligação na tabela, e os pacotes seguintes e as respostas do servidor só passam se a ligação existir.
- **Rate limit de SYN por origem:** 20/s, com rajada de 40 (`LIG_NOVAS_TAXA`).
- **Ping ao servidor:** permitido, com rate limit de 5/s (`ICMP_TAXA`). Um echo reply do servidor só passa se houver um pedido conhecido.
- **Ligação TCP nova a partir do servidor:** reject.
- **TTL < 2:** drop (a firewall não responde com Time Exceeded).
- **Temp block genérico:** 20 pacotes negados em 10 s levam a 60 s de bloqueio do IP (`DENY_MAX`, `DENY_JANELA`, `DENY_BLOCK_DUR`).
- **Todo o resto:** drop.

### Monitorização

- Dashboard **TP4 Firewall** provisionado, com estes painéis: estado dos serviços, pacotes por decisão, permitidos vs bloqueados no tempo, top de IPs bloqueados, latência, ligações TCP novas, deteções/ações e últimos bloqueados.
- O probe envia o estado up/down e a latência do nginx, telnet, Loki e Grafana.

### Baseline (passo 11, 2 dez)

- **Medição:** `./scripts/medir.sh baseline`, com 3 repetições de 300 s.
- **Resultados:**
  - M1 (sucesso HTTP) = 100%;
  - M2 (tempo de resposta HTTP) = 11,8 ms em média, p95 18,9 ms;
  - login telnet = 100%, ~10,1 s.
- **Referência para os ataques:** **Stopped** se M1 ≥ 90% e M2 ≤ 23,6 ms; pior do que isso, mas melhor do que sem defesa, é **Reduced**.
- ⚠️ Os ficheiros brutos (`resultados/baseline_*.jsonl`) estão na VM, não na pasta partilhada: convém copiá-los para lá.

---

## 2. O que falta, ataque a ataque

Para **cada** ataque, o procedimento do enunciado (5.1) é sempre o mesmo:
1. escrever o script de ataque em `atacante/ataques/`;
2. correr **sem defesa** e medir (`./scripts/medir.sh <ataque>_sem_defesa 3 120`);
3. implementar o detetor em `firewall/src/detetores/<ataque>.py` e ligá-lo em `__init__.py`;
4. correr **com defesa** e medir;
5. repetir várias vezes e verificar falsos positivos (o cliente continua a funcionar?);
6. dar o resultado: Stopped / Reduced / Detected only / Not detected.

Cada detetor é uma função `analisar(pkt, ip, t)`. Devolve `None` se o pacote não lhe diz respeito, ou `(decisão, motivo, severidade, ataque)` para decidir o pacote ali mesmo. O próprio detetor regista os eventos `detection` e `action` com `eventos.registar()`, usando `attack="<nome das aulas>"`.

Em todos os 8 ataques ainda falta o script de ataque, as medições sem e com defesa e o resultado final. Os pontos abaixo dizem o que falta **na firewall**.

### 1. SYN Flooding Attack (TP2 T1): parcial
**Já existe:**
- rate limit de SYN por IP (só trava floods com um IP real);
- IPs de origem fora de 10.9.0.0/24 já levam drop, mas por acaso: caem na regra genérica, sem serem identificados como spoofing.

**Falta:**
- contar os SYN em aberto (sem ACK final) e disparar quando passam `SR_OPEN` durante `SR_DUR` s;
- quando disparar, rate limit aos SYN de IPs sem histórico, dando prioridade a IPs que já completaram um handshake;
- desligar com histerese (`SAFE_SR_OPEN` durante `SAFE_SR_DUR` s);
- uRPF explícito: IP impossível para a interface → drop com evento de spoofing;
- temp block por IP com mais de `SP_SAME_IP` SYN sem ACK;
- eventos `detection`/`action` com `attack="SYN Flooding Attack"`;
- **nunca usar reject** (backscatter);
- medir M3, a ocupação SYN_RECV no servidor.

### 2. TCP RST Attack (TP2 T2): nada feito
**Hoje:** um RST forjado com os IPs e portas certos passa, e até fecha a ligação na tabela.

**Falta:**
- guardar por ligação o MAC, o TTL e o IP ID de cada lado, e o seq/ack esperados;
- **Linha A:** RST com MAC/TTL/IP ID/seq que não batem com a sessão → drop, temp block **do MAC** (nunca do IP, que é da vítima) durante `RST_BLOCK_DUR`, alerta alto;
- **Linha B:** dados do cliente depois de um RST → alerta (só deteta);
- garantir que os RST legítimos (saída normal do telnet) continuam a passar;
- testar com o MAC verdadeiro **e** com o MAC forjado.

### 3. TCP Session Hijacking (TP2 T3): nada feito
**Hoje:** os dados injetados passam, porque a tabela não verifica seq nem MAC.

**Falta:**
- **Linha A:** pacote de dados com impressão digital errada (MAC/TTL/IP ID) → drop, temp block do MAC (`HIJACK_BLOCK_DUR`), alerta alto (reaproveita o estado do ataque 2);
- **Linha B:** mesmo seq com conteúdo diferente, ou ACK storm → a firewall termina a sessão (RST aos dois lados), alerta alto;
- **Linha C:** blacklist de comandos (`rm `, `/dev/tcp/`, `nc `, `bash -i`):
  - blacklist + comando inteiro num só pacote → drop;
  - só blacklist → alerta médio;
- testar com `touch /tmp/pwned`, que é inofensivo e fica fora da blacklist; a blacklist testa-se à parte, com variações.

### 4. Reverse Shell (TP2 T4): detetor feito e validado no lab (3 dez)
**Feito (3 dez):** `firewall/src/detetores/reverse_shell.py`, ligado em `detetores/__init__.py`.
- apanha **qualquer** fluxo novo da rede interna para fora: TCP SYN, qualquer UDP, ICMP echo request;
- exceção: `SAIDA_PERMITIDA` em `config.py` (só o `ping 1.2.3.4` do Sniff-and-then-Spoof);
- resposta: reject (RST no TCP, ICMP "proibido" no UDP/ICMP), temp block do IP de destino durante `RSHELL_BLOCK_DUR` (120 s);
- eventos com `attack="Reverse Shell"`, severidade crítica: um `detection` por destino e janela, um `action` (temp block) e os `decision` de reject.

**Validado no lab (3 dez):** TCP recusado logo (`Connection refused`), UDP recusado, atacante em temp block durante 120 s, cliente legítimo sem impacto, `ping 1.2.3.4` sem eventos de reverse shell.

**Falta:**
- script de ataque completo (hijacking que injeta a reverse shell) e medições sem/com defesa, em TCP e UDP, com `nc -lnvp`.

### 5. Spoofing ICMP (TP1 1.2/2.2): parcial
**Já existe:**
- rate limit de pings por origem (5/s);
- IPs fora da subnet externa já levam drop, mas sem serem identificados como spoofing.

**Falta:**
- **Linha 1:** uRPF explícito (IP impossível para a interface) → drop, alerta médio, `attack="Spoofing (ICMP)"`;
- **Linha 2:** tabela IP↔MAC (aprendida ou fixa); MAC diferente do esperado → drop, temp block do MAC (`SPOOF_BLOCK_DUR`), alerta alto;
- **Linha 3:** dar nome ao rate limit que já existe (evento com o ataque) e levantá-lo após `ICMP_SAFE_DUR`;
- medir com `tcpdump icmp` na vítima.

### 6. Sniff-and-then-Spoof (TP1 1.4/2.3): detetor feito e validado no lab (7 dez)
**Feito (7 dez):** `firewall/src/detetores/sniff_spoof.py`, ligado em `detetores/__init__.py`; script de ataque `atacante/ataques/sniff_spoof.py` (`--mac-forjado`, `--atraso N`).
- tabela `pings` (`ligacoes.py`) passou a guardar por pedido `(origem, destino, id, seq)` -> `{"hora", "respostas"}`; o `ping_existente()` verifica o `ICMP_TIMEOUT`. **Afeta o Spoofing (ICMP)**, que usa a mesma tabela;
- só trata echo replies que entram pela eth-ext para a rede interna (pings que o servidor fez para fora). Ordem: **B** (MAC diferente do next hop -> drop, temp block do MAC 120 s, alerta alto), **A** (sem pedido pendente ou depois de `ICMP_TIMEOUT` -> drop, alerta baixo), **C** (duplicado -> drop da segunda, alerta alto, "Detected only");
- o MAC esperado é o do next hop na tabela ARP da firewall. O next hop `10.9.0.1` tem agora uma **entrada ARP fixa** com um MAC de ninguém (`NEXTHOP_MAC` no compose, posta pelo `start.sh`): sem ela o pedido ia para o MAC da br-ext e o hub não o espalhava (o atacante não via nada). Ver `decisoes.md`;
- **cliente 10.9.0.5 na `SAIDA_PERMITIDA`** (só ICMP), para os testes de duplicado e de falsos positivos. **Afeta o detetor de Reverse Shell** (sem isto, o ping ao cliente era tratado como reverse shell e bloqueava o IP do cliente);
- `SNIFFSPOOF_DEFESA=0` só deteta.

**Validado no lab (7 dez):** sem defesa 10/10 respostas forjadas aceites; MAC verdadeiro 0/10 (Stopped, linha B); MAC do next hop forjado 10/10 sem alerta (Not detected: limitação); atraso de 12 s 0/5 (Stopped, linha A); ping ao cliente com o MAC dele forjado 5/5 sem DUP (Detected only, linha C); ping ao cliente sem ataque 5/5 sem alertas (0 falsos positivos). Comandos no `README.md`, secção "Sniff-and-then-Spoof".

**Falta:**
- repetir cada teste 3 vezes e guardar os outputs para o relatório;
- (opcional) medição sem defesa com o detetor ligado (`SNIFFSPOOF_DEFESA=0`), para mostrar os alertas sem descarte e os `(DUP!)` no caso do cliente.

### 7. Sniffing (TP1 1.1/2.1/2.1C): detetor feito (3 dez), falta validar no lab
**Feito (3 dez):** `firewall/src/detetores/sniffing.py`, ligado em `detetores/__init__.py`; script de ataque `atacante/ataques/sniffing.py`.
- **deteção (exposição):** segue o login telnet por ligação (`login:` -> nome do utilizador, `Password:` -> linha seguinte); password em claro -> `detection` médio, outcome "Detected only"; a password nunca é guardada nem registada (só o nome do utilizador);
- **mitigação (uso da password roubada):** depois do login, o utilizador fica associado ao MAC que o fez durante `SNIFF_EXPOSTA_DUR` (3600 s); login com o mesmo utilizador a partir de outro MAC -> drop, temp block do MAC durante `SNIFF_BLOCK_DUR` (300 s), `detection` alto, outcome "Stopped";
- o telnet do cliente legítimo continua a funcionar (preciso para RST e hijacking);
- `SNIFF_REUSO_BLOQ=0` só deteta (medição sem defesa);
- simplificado (3 dez) para ser fácil de explicar: ~100 linhas, sem tratar os comandos de controlo do telnet (só se guardam letras visíveis), backspace nem retransmissões;
- não há HTTP Basic: o nginx não pede login, por isso não há credenciais HTTP para expor.

**Testado em simulação** (pacotes Scapy contra `decidir()`): login em linha e letra a letra, retransmissão da password, "Last login:" e comandos na shell sem falsos alertas, atacante bloqueado, cliente sem impacto, a password não aparece nos eventos.

**Falta:**
- validar no lab (comandos no `README.md`, secção "Sniffing");
- medições: sniffing sem/com defesa (o sniffing em si resulta sempre: "Detected only"), uso da password roubada sem defesa (entra) e com defesa (Stopped); gerador a correr para confirmar 0 falsos positivos;
- no relatório: o sniffer é invisível à firewall; a resposta é tornar a password roubada inútil a partir de outra máquina; recomendação: SSH/HTTPS.

### 8. Traceroute (TP1 1.3): metade feita
**Já existe:** Linha A. TTL < 2 → drop em PREROUTING, por isso a firewall não aparece no traceroute.

**Falta:**
- **Linha B:** TTLs crescentes da mesma origem em `TRACE_WIN` s, ou UDP 33434-33534 com TTL baixo → alerta baixo com `attack="Traceroute"`;
- opcional: temp block/rate limit (`TRACE_BLOCK_DUR`);
- hoje os drops de TTL contam para o temp block genérico, por isso o traceroute UDP pode acabar bloqueado sem nome de ataque: decidir se isso fica;
- testar com traceroute UDP, `-I` e TCP.

---

## 3. O que falta fora dos ataques

### Monitorização (passo 18), exigida na secção 6.1 do enunciado
- painel de deteções **por tipo de ataque** com severidade, separado das ações;
- **resultado de cada teste** (Stopped / Reduced / Detected only / Not detected) visível no Grafana; o campo `outcome` existe, mas ninguém o preenche ainda.

### Automação e testes (passos 19 e 21)
- script que corre cada teste completo e regista o início e o fim do ataque (para correlacionar com a deteção no Grafana);
- repetir cada teste várias vezes e analisar falsos positivos e falsos negativos.

### Relatório, README e entrega (passos 22 e 23); secção 8 do enunciado
- **README:**
  - o aviso "Estado" no topo está desatualizado (ainda diz "firewall versão 0, aceita tudo");
  - faltam os comandos de cada ataque.
- **Relatório:**
  - arquitetura e threat model;
  - estrutura do software (módulos, threads, lock, arranque e paragem);
  - deteção e resposta, com a matriz de rastreabilidade;
  - testes e resultados, com evidência (logs, capturas do Grafana);
  - análise crítica (`limitacoes_e_duvidas.md` serve de base);
  - contribuições individuais;
  - **declaração de uso de IA**.
- **Entrega:** `NS-TP4-PL1x.zip` no BlackBoard; ensaiar a demo.

### Checkpoint de 10 dez (passo 20)
Preparar ~10 min com:
- a arquitetura (`topologia_simplificada.md`);
- a matriz (`decisoes.md`);
- uma demo da política base e do dashboard;
- os próximos passos (esta lista).

Seria ótimo levar pelo menos o SYN flood (passos 12-13) feito.

### Dúvidas ainda em aberto com o professor
- O TP3 (túnel VPN) conta como cenário obrigatório ou é extra?

---

## 4. Sugestão de divisão do trabalho

Os ataques 2 e 3 partilham o estado por ligação (MAC/TTL/IP ID/seq) e devem ficar com a mesma pessoa. O 5 e o 6 partilham a lógica de MAC e ICMP.

| Bloco | Ataques | Notas |
|---|---|---|
| A | 1 SYN flood | o mais urgente (checkpoint); precisa das medições M1/M2/M3 |
| B | 2 RST + 3 Hijacking | estado por ligação em `ligacoes.py` |
| C | 5 Spoofing + 6 Sniff-and-Spoof | 6 feito (7 dez); no 5, reaproveitar o uRPF (`antispoofing.py`) e a nova tabela `pings` |
| D | 4 Reverse Shell + 7 Sniffing + 8 Traceroute | os mais curtos; mais o dashboard (passo 18) |

## Como começar a trabalhar

```bash
docker-compose up -d --build
sudo ./scripts/pos_arranque.sh
sudo ./scripts/test_topologia.sh                       # tem de acabar sem falhas
# depois de editar firewall/src/:
docker restart firewall enviador && sudo ./scripts/pos_arranque.sh
docker exec firewall tail -f /var/log/firewall/eventos.jsonl
```

Grafana em `http://127.0.0.1:3000` (na VM). Regras do código em `CLAUDE.md`, na secção "Convenções": tudo em português, parâmetros com nome em maiúsculas lidos do ambiente, nomes dos ataques iguais aos das aulas.
