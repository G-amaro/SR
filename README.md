# TP4 - Firewall programável e monitorização de ataques

Laboratório em containers Docker: atacante, cliente legítimo, firewall (Python + Scapy + NFQUEUE),
servidor protegido (nginx + telnet) e monitorização (Loki + Grafana).
Topologia completa em [`topologia.md`](topologia.md); versão curta em [`topologia_simplificada.md`](topologia_simplificada.md).

> **Estado:** em construção. Já existem as redes, o servidor, a firewall (versão 0, aceita tudo), o cliente, o atacante e a monitorização (Loki, Grafana, enviador e probe).
> Os restantes containers e o script pós-arranque ainda não estão no repositório.

## Estrutura

```
.
├── docker-compose.yml     # todos os containers e redes do lab
├── .env                   # COMPOSE_PROJECT_NAME=tp4 (ficheiro escondido: confirmar com ls -a)
├── monitorizacao/
│   ├── enviador/          # enviador.py (ficheiro de eventos da firewall -> Loki)
│   ├── probe/             # probe.py (estado do nginx, telnet, Loki e Grafana)
│   ├── loki/              # Dockerfile + loki-config.yml
│   └── grafana/           # Dockerfile + provisioning/ (fonte de dados Loki)
├── scripts/
│   ├── pos_arranque.sh    # corre no host depois de cada "up" (sudo)
│   └── test_topologia.sh  # testa containers, rotas, conectividade e isolamento (sudo)
├── atacante/              # atacante (Scapy, tcpdump, nc, traceroute)
│   ├── Dockerfile
│   └── ataques/           # scripts de ataque (montado em /opt/ataques)
├── cliente/               # cliente legítimo (curl, telnet)
│   └── Dockerfile
├── servidor/              # nginx :80 + telnet :23 (imagem SEED)
│   ├── Dockerfile
│   └── html/index.html
└── firewall/              # firewall (Python + Scapy + NFQUEUE)
    ├── Dockerfile
    ├── start.sh           # interfaces, rota default, regras iptables; depois lança o Python
    └── src/firewall.py    # lógica da firewall (montado como volume, não precisa de rebuild)
```

## Requisitos

- VM SEED Ubuntu 20.04 com Docker e **docker-compose 1.27.x** (o comando é `docker-compose`, com hífen).
  Confirmar com `docker-compose --version`.
- Internet **só durante o build** (para descarregar a imagem SEED e instalar nginx, NetfilterQueue e Scapy).
  Em funcionamento, o lab não tem saída para fora (redes `internal`).

## Antes de começar: desligar os labs das aulas

Os labs SEED do TP1, TP2 e TP3 usam as mesmas subnets (10.9.0.0/24 e 192.168.60.0/24).
Se ainda existirem, o compose falha com `Pool overlaps with other one on this address space`.

```bash
docker network ls                          # procurar net-10.9.0.0 e net-192.168.60.0
cd <pasta do lab antigo> && docker-compose down
# ou, se já não houver containers a usá-las:
docker network rm net-10.9.0.0 net-192.168.60.0
```

## Arrancar o lab

Todos os comandos correm na **raiz do repositório** (onde está o `docker-compose.yml`).

```bash
docker-compose up -d --build               # constrói as imagens e arranca todos os containers
docker-compose ps                          # estado dos containers
```

Depois de **cada** `docker-compose up` (ou `docker restart` de um container), correr o script pós-arranque.
Faz, a partir do host, o que os containers não conseguem fazer sozinhos (por exemplo, `rp_filter=0` nas interfaces da firewall):

```bash
sudo ./scripts/pos_arranque.sh
```

### O que o script pós-arranque faz (e porquê)

| # | Onde | O quê | Porquê |
|---|---|---|---|
| 1 | host (iptables da VM) | `iptables -I DOCKER-USER -i br-ext -o br-ext -j ACCEPT` e o mesmo para a `br-int` | Nas redes `internal`, o Docker põe no iptables do **host** regras (chain `DOCKER-ISOLATION-STAGE-1`) que descartam pacotes com origem/destino fora da subnet da bridge. Como a firewall é um container a fazer de router, o pacote `10.9.0.5 -> 192.168.60.5` era descartado na br-ext antes de chegar à firewall. A chain `DOCKER-USER` é avaliada antes das regras do Docker; só aceitamos o que entra e sai pela **mesma** bridge (nada passa de uma bridge para outra através do host, e continua sem NAT). |
| 2 | firewall | `rp_filter=0` em `eth-ext`, `eth-int`, `eth-mon`, `lo` | As interfaces herdam `rp_filter=2` do host; o kernel descartaria pacotes antes da NFQUEUE. O uRPF é feito e registado pelo nosso código. |
| 3 | servidor | `default via 192.168.60.11` | A rede interna é `internal` (sem rota default do Docker); sem isto o servidor não responde ao cliente. |
| 4 | cliente, atacante | `192.168.60.0/24 via 10.9.0.11` | Para chegar ao servidor, passam sempre pela firewall. |
| 4b | probe | `192.168.60.0/24 via 172.20.0.11` | O probe testa o nginx e o telnet através da firewall (exceção só para o 172.20.0.7). |
| 5 | host | `ip link set dev br-ext type bridge ageing_time 0` | Modo hub: o atacante vê o tráfego do cliente (sniffing, RST, hijacking). |

Como confirmar o ponto 1 (se o `curl` do cliente ficar pendurado e a firewall não mostrar pacotes):

```bash
sudo iptables -L DOCKER-ISOLATION-STAGE-1 -v -n    # contadores (pkts) das linhas DROP da br-ext a subir = é este problema
sudo iptables -L DOCKER-USER -v -n                 # depois do script: devem aparecer as 2 regras ACCEPT (br-ext e br-int)
```

As regras da `DOCKER-USER` desaparecem quando a VM ou o serviço Docker reiniciam; o script volta a pô-las
(e não as duplica se já existirem).

Para confirmar que está tudo operacional e ligado como na topologia:

```bash
sudo ./scripts/test_topologia.sh           # ✔/✘ por teste; no fim, "N passaram, M falharam"
```

Para arrancar só um container (útil durante o desenvolvimento):

```bash
docker-compose up -d --build servidor
docker-compose up -d --build firewall
```

Para desligar tudo (apaga containers e redes, mantém as imagens):

```bash
docker-compose down
```

## Verificar o servidor

```bash
docker exec servidor ss -ltn               # deve mostrar 0.0.0.0:80 (nginx) e 0.0.0.0:23 (telnet) em LISTEN
```

## Verificar a firewall

```bash
docker logs firewall                       # saída do start.sh: interfaces renomeadas, rotas, regras iptables
docker logs -f firewall                    # o mesmo, a acompanhar em tempo real (Ctrl+C para sair)
docker exec firewall ip -br addr           # deve mostrar eth-ext 10.9.0.11, eth-int 192.168.60.11, eth-mon 172.20.0.11
docker exec firewall ip route              # deve ter "default via 10.9.0.1 dev eth-ext"
docker exec firewall iptables -S           # regras do FORWARD (política DROP + NFQUEUE)
docker exec firewall sysctl -a 2>/dev/null | grep -E "rp_filter|ip_forward"
                                           # ip_forward = 1; rp_filter = 0 (all, default e cada interface)
```

## Testar o caminho cliente -> firewall -> servidor

Num terminal, acompanhar a firewall:

```bash
docker logs -f firewall                    # cada pacote aparece como "origem -> destino proto ttl mac"
```

Noutro terminal:

```bash
docker exec cliente ip route               # deve ter "192.168.60.0/24 via 10.9.0.11"
docker exec cliente curl -s http://192.168.60.5      # deve devolver a página "TP4 - Servidor protegido"
docker exec -it cliente telnet 192.168.60.5          # login: seed / password: dees (sair com "exit")
```

## Verificar o atacante e o modo hub

```bash
cat /sys/class/net/br-ext/bridge/ageing_time        # deve ser 0 (modo hub)
docker exec -it atacante tcpdump -ni eth0 tcp port 23
# noutro terminal: docker exec -it cliente telnet 192.168.60.5
# o atacante deve ver os pacotes do telnet do cliente (10.9.0.5 <-> 192.168.60.5)
```

## Verificar o Loki e o Grafana

```bash
curl http://172.20.0.5:3100/ready          # no host (VM): deve responder "ready" (pode demorar ~15 s após arrancar)

# enviar um evento de teste diretamente para o Loki
curl -s -H "Content-Type: application/json" -X POST http://172.20.0.5:3100/loki/api/v1/push \
  --data "{\"streams\":[{\"stream\":{\"job\":\"teste\"},\"values\":[[\"$(date +%s%N)\",\"ola loki\"]]}]}"
```

Abrir `http://127.0.0.1:3000` no browser da VM (login `admin` / password do `.env`),
ir a **Explore**, escolher a fonte **Loki** e correr a query `{job="teste"}`: deve aparecer "ola loki".

## Verificar os eventos (firewall -> enviador -> Loki -> Grafana) e o probe

```bash
docker exec firewall tail -n 3 /var/log/firewall/eventos.jsonl   # eventos JSON escritos pela firewall
docker logs enviador | tail -5                                   # "enviados N eventos"
docker logs -f probe                                             # nginx=up telnet=up loki=up grafana=up
```

No Grafana (Explore, fonte Loki, modo Code):

| Query | Mostra |
|---|---|
| `{job="firewall"}` | todos os eventos da firewall |
| `{job="firewall", decision="allow"}` | só os pacotes permitidos |
| `{job="firewall"} \| json \| traffic_src="10.9.0.5"` | filtra por um campo do JSON |
| `sum by (decision) (count_over_time({job="firewall"}[1m]))` | eventos por minuto, por decisão |
| `{job="probe", service="nginx"}` | estado do nginx ao longo do tempo |

**Atenção:** o enviador usa a rede da firewall. Se a firewall for reiniciada, reiniciar também o enviador
(e voltar a correr o script pós-arranque): `docker restart firewall enviador && sudo ./scripts/pos_arranque.sh`.

### Alterar o código da firewall

O código em `firewall/src/` é montado no container (não está dentro da imagem). Depois de o editar:

```bash
docker restart firewall enviador
sudo ./scripts/pos_arranque.sh
```

Só é preciso `docker-compose up -d --build firewall` se mudar o `Dockerfile` ou o `start.sh`.

## Problemas conhecidos

| Sintoma | Causa | Solução |
|---|---|---|
| `unknown shorthand flag: 'd' in -d` | `docker compose` (v2) não existe na VM SEED | usar `docker-compose` (com hífen) |
| `Pool overlaps with other one on this address space` | redes de um lab antigo (TP1/TP2/TP3) | ver "Antes de começar" |
| Redes com nome `projeto_...` em vez de `tp4_...` | falta o ficheiro `.env` na raiz | copiar o `.env` (confirmar com `ls -a`) |
| `No chain/target/match by that name` no `docker logs firewall` | módulo NFQUEUE não carregado no kernel da VM | `sudo modprobe nfnetlink_queue xt_NFQUEUE` e `docker restart firewall` |
| Aviso `Some networks were defined but are not used` | só parte dos containers arrancou | normal; desaparece com o lab completo |
| `can't open file '/opt/firewall/firewall.py'` e a firewall não aparece no `docker ps` | falta `firewall/src/firewall.py` no repositório (o Docker monta uma pasta vazia) | pôr o ficheiro em `firewall/src/` e `docker start firewall` |
| `curl` do cliente fica pendurado e a firewall não mostra pacotes | o iptables do host (regras do Docker para redes `internal`) descarta o tráfego dentro da br-ext/br-int | correr `sudo ./scripts/pos_arranque.sh` (acrescenta as regras na chain DOCKER-USER) |
| `curl` devolve `403 Forbidden` (nginx) | o `index.html` veio da pasta partilhada sem permissão de leitura para o nginx | o Dockerfile já faz `chmod 644`; `docker-compose up -d --build servidor` e `sudo ./scripts/pos_arranque.sh` |
| Grafana mostra `failed to load its application files` | Firefox da VM SEED demasiado antigo para o Grafana 11 | `sudo apt update && sudo apt install --only-upgrade firefox`, fechar e reabrir o Firefox |
