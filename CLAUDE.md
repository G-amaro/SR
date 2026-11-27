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
- Rota default da firewall `via 10.9.0.1 dev eth-ext` (next hop falso para o cenário Sniff-and-then-Spoof com `ping 1.2.3.4`).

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

Depois de editar `firewall/src/firewall.py` (montado como volume, sem rebuild):

```bash
docker restart firewall enviador && sudo ./scripts/pos_arranque.sh
```

Só é preciso `docker-compose up -d --build firewall` se mudar o `Dockerfile` ou o `start.sh`.
O Claude não tem acesso à VM: quando uma alteração precisa de ser testada no lab, dizer exatamente que comandos correr e o que se espera ver.

## Estrutura do código

- `firewall/start.sh`: renomeia interfaces pelo IP, rota default, regras iptables; depois `exec python3 firewall.py`.
- `firewall/src/firewall.py`: loop NFQUEUE; cada pacote gera um evento JSON lines em `/var/log/firewall/eventos.jsonl`.
- `monitorizacao/enviador/enviador.py`: lê o ficheiro, guarda a posição em `/var/lib/enviador/posicao`, reenvia se o Loki cair.
- `monitorizacao/probe/probe.py`: `service_status` (up/down, latência) diretamente para o Loki.
- `scripts/pos_arranque.sh`: o que os containers não conseguem fazer sozinhos (regras `DOCKER-USER` no host, `rp_filter=0`, rotas via `nsenter`, `ageing_time 0` na br-ext).

## Convenções

- **Eventos** (secção 6.2): uma linha JSON por evento com `time` (ISO 8601 UTC), `event_type` (`decision | detection | action | service_status`), `attack`, `traffic{src,dst,proto,sport,dport,tcp_flags,ttl,src_mac,in_iface,out_iface,direction}`, `decision`, `reason`, `severity`, `counters`, `outcome`. Não mudar nomes de campos sem atualizar o enviador, as queries do README e os dashboards.
- **Nunca** escrever passwords ou payloads de login nos eventos (o detetor de sniffing só regista que houve credenciais em claro).
- **Vocabulário do enunciado:** drop / reject / rate limit / temp block. Nunca reject quando o IP de origem pode ser forjado (backscatter). Bloquear por **MAC** quando o IP pertence à vítima (RST, hijacking, spoofing).
- **Parâmetros** (limiares, janelas, durações) com nome único em maiúsculas (`SR_OPEN`, `RST_BLOCK_DUR`, `TTL_MIN`, ...), lidos do ambiente com valor por omissão; calibrados depois do baseline.
- **Medida de sucesso** de cada ataque: Stopped / Reduced / Detected only / Not detected, comparando baseline, ataque sem defesa e ataque com defesa, mais falsos positivos.
- **Nomes dos ataques** iguais aos das aulas: SYN Flooding Attack, TCP RST Attack, TCP Session Hijacking, Reverse Shell, Spoofing (ICMP), Sniff-and-then-Spoof, Sniffing, Traceroute.
- Código, comentários, logs e mensagens em português; nomes de funções e variáveis em português, como no código existente.
- Comentários explicam o **porquê** (como no `docker-compose.yml` e no `start.sh`).
- O atacante usa os ataques das aulas; o comando de teste do hijacking é `touch /tmp/pwned` (inofensivo e fora da blacklist).

## Estado e próximos passos

Feito: passos 1 a 7 do `steps.txt` (matriz, topologia, docker-compose, encaminhamento, loop NFQUEUE a aceitar tudo).
Seguinte: passos 8 a 11 (formato dos eventos, dashboard no Grafana com permitido/bloqueado, política base deny-by-default, gerador de tráfego legítimo e baseline).
Depois: um ataque de cada vez (passos 12 a 17): correr sem defesa, medir, implementar a defesa, voltar a medir.

Nota: a docstring de `firewall.py` ainda fala do Alloy; o caminho real é firewall -> ficheiro -> enviador -> Loki -> Grafana.

## graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships.

Rules:
- When graphify-out/graph.json exists, run `graphify query "<question>"` before your first grep, search or source-file read for a codebase question, and put this rule in every subagent prompt that explores code. Read raw files only for lines the graph or an earlier read already located. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. When the answer is under a Markdown heading, `graphify section "<heading>"` prints that section's text, so the .md need not be opened. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).
- A committed graphify-out/graph.json is rewritten whole on every build, so a large diff to it in a pull request is expected. Do not flag it as churn or suggest skipping the graph rebuild or its hooks.
