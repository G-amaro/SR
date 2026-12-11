# CLAUDE.md

Orientações para o Claude Code neste repositório. Responder e escrever sempre em **português de Portugal**.

## O que é

TP4 de Segurança de Redes (NS 2026): firewall programável própria, em **Python + Scapy + NFQUEUE**, num lab Docker.
Tem de detetar e responder a todos os ataques das aulas (TP1 e TP2) e mostrar os eventos no Grafana.
O enunciado está em `enunciado.pdf` (secção 6.2: campos dos eventos; secção 8: relatório; secção 9: não guardar passwords nos logs).

Documentos de referência (ler antes de mudar desenho ou topologia):

| Ficheiro | Conteúdo |
|---|---|
| `README.md` | comandos exatos para arrancar, verificar e resolver problemas |
| `topologia.md` / `topologia_simplificada.md` | redes, IPs, rotas, sysctls, decisões de topologia |
| `decisoes.md` | decisões fechadas (incluindo as confirmadas com o professor) e resumo da matriz por ataque |
| `ataques_a_defender.md` | os 8 ataques obrigatórios, indicadores e respostas |
| `limitacoes_e_duvidas.md` | limitações conhecidas e dúvidas em aberto (vão para uma secção própria do relatório, não para a matriz) |

Se uma alteração contradiz um destes ficheiros, avisar e atualizar o ficheiro na mesma alteração.

## Topologia (resumo)

| Container | Rede | IP | Papel |
|---|---|---|---|
| atacante | externa `10.9.0.0/24` (br-ext, modo hub) | 10.9.0.105 | Scapy, tcpdump, nc; scripts em `atacante/ataques/` (montado em `/opt/ataques`) |
| cliente | externa | 10.9.0.5 | tráfego legítimo (curl, telnet) |
| firewall | as três | 10.9.0.11 · 192.168.60.11 · 172.20.0.11 | router; interfaces renomeadas para `eth-ext`, `eth-int`, `eth-mon` |
| servidor | interna `192.168.60.0/24` (br-int) | 192.168.60.5 | nginx :80 + telnet :23 (login `seed`/`dees`), `tcp_syncookies=0` |
| loki | monitorização `172.20.0.0/24` (br-mon) | 172.20.0.5 | guarda eventos (:3100) |
| grafana | monitorização | 172.20.0.6 | dashboards, publicado só em `127.0.0.1:3000` |
| enviador | partilha a rede da firewall | — | sidecar: `eventos.jsonl` -> Loki |
| probe | monitorização | 172.20.0.7 | estado de nginx, telnet, Loki e Grafana -> Loki |

Invariantes que não se mudam sem discutir:
- Tudo o que vai da rede externa para a interna (e vice-versa) passa pela firewall. Redes externa e interna são `internal: true` (sem NAT).
- A rede de monitorização nunca é alcançável a partir das outras; a única exceção é o probe (172.20.0.7) para 192.168.60.5:80/23.
- `iptables` só encaminha para a NFQUEUE. **A decisão (allow/drop/reject/rate limit/temp block) é toda feita no Python.**
- Fail-closed: `FORWARD` com política DROP e NFQUEUE sem `--queue-bypass`.
- Traceroute tem de ser apanhado em `mangle PREROUTING` (TTL < 2), porque o kernel trata o TTL antes do FORWARD.
- Rota default da firewall `via 10.9.0.1 dev eth-ext` (next hop falso para o cenário Sniff-and-then-Spoof com `ping 1.2.3.4`), com entrada ARP fixa para um MAC de ninguém (`NEXTHOP_MAC`, posta pelo `start.sh`): sem ela o hub não espalha o pedido.

## Ambiente

- Corre numa **VM SEED Ubuntu 20.04**. O comando é `docker-compose` (1.27.x, com hífen), não `docker compose`. Manter o compose em `version: "3.8"`.
- O Firefox da VM é antigo; o Grafana 11 pode precisar de `apt install --only-upgrade firefox`.
- O Grafana Alloy foi descartado (o seccomp do Docker da VM bloqueia `clone3`); por isso existe o enviador próprio.
- Os labs TP1/TP2/TP3 usam as mesmas subnets: têm de estar em baixo (`Pool overlaps ...`).

## Comandos

```bash
docker-compose up -d --build          # na raiz do repositório
sudo ./scripts/pos_arranque.sh        # OBRIGATÓRIO depois de cada up ou docker restart
sudo ./scripts/test_topologia.sh      # ✔/✘ por teste; tem de acabar sem falhas
docker logs -f firewall               # pacotes e decisões
docker exec firewall tail -n 3 /var/log/firewall/eventos.jsonl
```

Depois de editar o código em `firewall/src/` (montado como volume, sem rebuild):

```bash
docker restart firewall enviador && sudo ./scripts/pos_arranque.sh
```

Só é preciso `docker-compose up -d --build firewall` se mudar o `Dockerfile` ou o `start.sh`.
O Claude não tem acesso à VM: quando uma alteração precisa de ser testada no lab, dizer exatamente que comandos correr e o que se espera ver.

## Estrutura do código

- `firewall/start.sh`: renomeia interfaces pelo IP, rota default, regras iptables; depois `exec python3 firewall.py`.
- `firewall/src/` (Python, montado em `/opt/firewall`):
  - `firewall.py`: loop principal. `decidir()` = temp block -> detetores -> política; `tratar()` aplica a decisão; `ciclo_periodico()` corre de `RESUMO_INTERVALO` em `RESUMO_INTERVALO` s (resumo, bloqueios agregados, limpezas).
  - `config.py`: todos os parâmetros (`_env`) e constantes, incluindo os valores permitidos dos campos dos eventos.
  - `eventos.py`: `registar()` (único ponto de escrita), `lock` partilhado por todos os módulos, resumo do permitido, bloqueios agregados.
  - `ligacoes.py`: tabela de ligações TCP e de pings. `acoes.py`: rate limit (`Balde`), temp block (`bloquear`, por IP ou MAC), `rejeitar`. `politica.py`: política base.
  - `detetores/`: um ficheiro por ataque com `analisar(pkt, ip, t)` -> `None` ou `(decisão, motivo, severidade, ataque)`; ligar em `detetores/__init__.py` (lista `DETETORES`).
- `cliente/gerador/trafego_legitimo.py` (montado em `/opt/gerador` no cliente): HTTP a cada 1 s (M1 sucesso, M2 latência) e login telnet a cada 30 s (medido à parte por causa do atraso de ~10 s). `scripts/medir.sh` corre-o N vezes e junta; resultados em `resultados/<rotulo>_*.jsonl` e `<rotulo>_resumo.json`.
- `monitorizacao/enviador/enviador.py`: lê o ficheiro, guarda a posição em `/var/lib/enviador/posicao`, reenvia se o Loki cair.
- `monitorizacao/probe/probe.py`: `service_status` (up/down, latência) diretamente para o Loki.
- `scripts/pos_arranque.sh`: o que os containers não conseguem fazer sozinhos (regras `DOCKER-USER` no host, `rp_filter=0`, rotas via `nsenter`, `ageing_time 0` na br-ext).

## Convenções

- **Eventos** (secção 6.2): uma linha JSON por evento com `time` (ISO 8601 UTC), `event_type` (`decision | detection | action | service_status`), `attack`, `traffic{src,dst,proto,sport,dport,tcp_flags,ttl,src_mac,in_iface,out_iface,direction}`, `decision`, `reason`, `severity`, `counters`, `outcome`. Não mudar nomes de campos sem atualizar o enviador, as queries do README e os dashboards.
  - Valores: `decision` = `allow | drop | reject | rate_limit | temp_block` (rate_limit: o pacote é descartado por exceder a taxa permitida, mas a origem não fica bloqueada); `severity` = `info | baixo | médio | alto | crítico`; `outcome` = `benign | Stopped | Reduced | Detected only | Not detected`. Definidos em `config.py` e validados em `eventos.py` (valor fora da lista só gera um AVISO no log).
  - `counters.pacotes` é reservado: nos eventos `decision` diz quantos pacotes o evento representa (1 num bloqueio, N num resumo ou num bloqueio agregado). Os painéis do Grafana somam este campo.
  - `reason`: frase curta e legível, ex. "possível ataque de SYN flood". `counters`: só os números que levaram à decisão, mais o limiar e a janela, ex. `{"syn_abertos": 230, "limiar": 100, "janela_s": 5}`.
  - **Volume:** bloqueios, deteções e ações geram sempre um evento cada. O tráfego permitido **não** gera um evento por pacote: só um resumo de `RESUMO_INTERVALO` (5 s) com `decision=allow`, `traffic=null` e em `counters`: pacotes, bytes, por protocolo, por direção, por porta (80/23/outras), ligações TCP novas e IPs de origem distintos. `LOG_PERMITIDOS=1` só para depurar.
- **Política base** (`politica.py`): permitido só externa -> 192.168.60.5 TCP 80/23 (SYN cria a ligação na tabela `ligacoes`; os outros pacotes só passam se a ligação existir), as respostas do servidor, e ping ao servidor (com rate limit). Ligações novas a partir do servidor: reject (o detetor de reverse shell apanha-as antes, com evento crítico; exceção: `SAIDA_PERMITIDA`, só ICMP echo para 1.2.3.4 e para o cliente 10.9.0.5). Pacotes com TTL < 2 (mangle PREROUTING): drop. Tudo o resto: drop. Um temp block é verificado antes da política; os detetores dos ataques entram em `decidir()` (`firewall.py`), entre o temp block e a política. Bloqueios repetidos (mesma origem, decisão e motivo) só geram `LOG_BLOQ_MAX` eventos por janela; o resto sai num evento agregado.
- **Nunca** escrever passwords ou payloads de login nos eventos (o detetor de sniffing só regista que houve credenciais em claro e o nome do utilizador; a password não é guardada nem em memória).
- **Vocabulário do enunciado:** drop / reject / rate limit / temp block. Nunca reject quando o IP de origem pode ser forjado (backscatter). Bloquear por **MAC** quando o IP pertence à vítima (RST, hijacking, spoofing).
- **Parâmetros** (limiares, janelas, durações) com nome único em maiúsculas (`SR_OPEN`, `RST_BLOCK_DUR`, `TTL_MIN`, ...), lidos do ambiente com valor por omissão; calibrados depois do baseline.
- **Medida de sucesso** de cada ataque: Stopped / Reduced / Detected only / Not detected, comparando baseline, ataque sem defesa e ataque com defesa, mais falsos positivos.
- **Nomes dos ataques** iguais aos das aulas: SYN Flooding Attack, TCP RST Attack, TCP Session Hijacking, Reverse Shell, Spoofing (ICMP), Sniff-and-then-Spoof, Sniffing, Traceroute.
- Código, comentários, logs e mensagens em português; nomes de funções e variáveis em português, como no código existente.
- Comentários explicam o **porquê** (como no `docker-compose.yml` e no `start.sh`).
- O atacante usa os ataques das aulas; o comando de teste do hijacking é `touch /tmp/pwned` (inofensivo e fora da blacklist).

## Estado e próximos passos

Feito: passos 1 a 7 do `steps.txt` (matriz, topologia, docker-compose, encaminhamento, loop NFQUEUE a aceitar tudo) o passo 8 (formato final dos eventos, com resumo do tráfego permitido) e o passo 10 (política base, já partida em módulos: deny por defeito, seguimento de ligações próprio, drop/reject/rate limit/temp block, validado no lab).
Feito também o passo 9 (dashboard `tp4-firewall.json` provisionado e validado no lab; os painéis "no período" usam queries range com `[$__range]` e o último ponto, porque as instant apareciam como "Value #A").
Passo 11 feito: gerador `cliente/gerador/trafego_legitimo.py` + `scripts/medir.sh <rotulo> [rep] [dur]`; baseline medida (M1 100%, M2 média 11,8 ms / p95 18,9 ms, login telnet ~10,1 s), registada em `decisoes.md`. Corrigido o meio-fecho TCP em `ligacoes.py` (estado `meio_fechada`, `TCP_TIMEOUT_MEIO`=120 s), confirmado no lab com o teste telnet curto.
Reverse Shell (3 dez): detetor `detetores/reverse_shell.py` feito e ligado; whitelist de saída `SAIDA_PERMITIDA` (ping 1.2.3.4) em `config.py`. Validado no lab (3 dez); falta o script de ataque completo e as medições.
Sniff-and-then-Spoof (7 dez): detetor `detetores/sniff_spoof.py` (linhas B, A, C) e script `atacante/ataques/sniff_spoof.py`; tabela `pings` com seq e contagem de respostas; validado no lab (comandos e resultados no README). Falta repetir os testes 3 vezes.
Sniffing (3 dez): detetor `detetores/sniffing.py` feito e ligado (password telnet em claro -> alerta médio; o utilizador fica associado ao MAC do login, login de outro MAC -> drop + temp block do MAC); script `atacante/ataques/sniffing.py`. Testado só em simulação (pacotes Scapy); falta validar no lab e medir.
Seguinte: passos 12 a 17, um ataque de cada vez, medindo com `scripts/medir.sh` sem e com defesa.
Depois: um ataque de cada vez (passos 12 a 17): correr sem defesa, medir, implementar a defesa, voltar a medir.

