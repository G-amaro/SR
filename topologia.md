# TP4: topologia de rede

> IPs e nomes de interfaces indicativos; fixar no `docker-compose.yml` e atualizar este ficheiro.

## Diagrama

```mermaid
flowchart LR
    subgraph EXT["Zona EXTERNA (não confiável) · 10.9.0.0/24 · bridge br-ext<br/>modo hub: ageing_time 0"]
        ATK["<b>Atacante</b><br/>10.9.0.105<br/>Scapy, synflood, nc<br/>cap: NET_ADMIN, NET_RAW"]
        CLI["<b>Cliente legítimo</b><br/>10.9.0.5<br/>curl, telnet<br/>(tráfego benigno)<br/>cap: NET_ADMIN (rota)"]
        SW(["Switch A = br-ext<br/>(L2, não altera MAC)"])
        ATK --- SW
        CLI --- SW
    end

    subgraph FWZ["Ponto de interceção"]
        FW["<b>Firewall</b> (Python + Scapy + NFQUEUE)<br/>eth-ext 10.9.0.11<br/>eth-int 192.168.60.11<br/>eth-mon 172.20.0.11<br/>ip_forward=1 · rp_filter=0 · send_redirects=0<br/>cap: NET_ADMIN, NET_RAW<br/>iptables: PREROUTING/FORWARD → NFQUEUE"]
    end

    subgraph INT["Zona INTERNA (protegida) · 192.168.60.0/24 · bridge br-int"]
        SRV["<b>Servidor protegido</b><br/>192.168.60.5<br/>nginx :80 · telnet :23<br/>rota default → 192.168.60.11"]
    end

    subgraph MON["Zona de MONITORIZAÇÃO · 172.20.0.0/24 · bridge br-mon"]
        LOKI["<b>Loki</b> :3100"]
        GRAF["<b>Grafana</b> :3000"]
        LOKI --- GRAF
    end

    HOST["<b>Host (gestão)</b><br/>docker compose, scripts de teste<br/>browser → 127.0.0.1:3000"]

    SW ---|eth-ext| FW
    FW ---|eth-int| SRV
    FW ---|eth-mon| LOKI
    HOST -.->|porta publicada 127.0.0.1:3000| GRAF

    CLI ==>|"tráfego normal: HTTP :80, telnet :23"| FW
    ATK ==>|"ataques: SYN flood, RST, hijacking, spoofing, traceroute"| FW
    ATK -.->|"sniffing passivo (hub): vê o tráfego do cliente"| CLI
    FW ==>|"tráfego permitido"| SRV
    SRV ==>|"saída: só respostas + whitelist (default deny)"| FW
    FW -->|"eventos JSON (telemetria)"| LOKI
```

## Legenda

| Seta | Significado |
|---|---|
| `==>` | tráfego de dados (normal ou de ataque) que atravessa a firewall |
| `-->` | telemetria (eventos estruturados da firewall para o Loki) |
| `-.->` | tráfego que **não** atravessa a firewall, ou acesso de gestão |

## Tabela de endereçamento

| Container | Zona | Interface | IP | Portas expostas | Rota relevante |
|---|---|---|---|---|---|
| Atacante | externa | eth0 | 10.9.0.105 | (nenhuma; `nc -lvp 9090` só durante o teste da reverse shell) | 192.168.60.0/24 via 10.9.0.11 |
| Cliente legítimo | externa | eth0 | 10.9.0.5 | nenhuma | 192.168.60.0/24 via 10.9.0.11 |
| Firewall | ext / int / mon | eth-ext / eth-int / eth-mon | 10.9.0.11 / 192.168.60.11 / 172.20.0.11 | nenhuma | — |
| Servidor | interna | eth0 | 192.168.60.5 | 80 (nginx), 23 (telnet), só na rede interna | default via 192.168.60.11 |
| Loki | monitorização | eth0 | 172.20.0.5 | 3100, só na rede de monitorização | — |
| Grafana | monitorização | eth0 | 172.20.0.6 | 3000, publicada no host em 127.0.0.1 | — |

## Ponto de interceção

Todos os pacotes entre a zona externa e a zona interna entram no kernel da firewall. O iptables envia-os para a NFQUEUE, onde o nosso código decide entre accept, drop, reject, limit e temp block.

- **FORWARD → NFQUEUE**: tráfego externo ↔ interno (ataques 1 a 7).
- **FORWARD de/para eth-mon → DROP**: a rede de monitorização nunca é alcançável a partir das outras zonas.
- **rp_filter=0**: o uRPF é feito pelo nosso código (e registado), não pelo kernel.
- **PREROUTING → NFQUEUE**: pacotes com TTL baixo (traceroute), porque o kernel decrementa o TTL e gera o Time Exceeded antes do FORWARD.

## Tráfego que não atravessa a firewall (fora de âmbito)

- Tudo o que circula entre o atacante e o cliente dentro da br-ext: sniffing, ARP spoofing, e sniff-and-spoof de um ping do cliente para o servidor. A firewall não está nesse caminho.
- O acesso de gestão do host ao Grafana (127.0.0.1:3000).

## Pressupostos

- **br-ext em modo hub** (`ip link set dev br-ext type bridge ageing_time 0`, corrido no host depois do `docker compose up`). Representa um atacante na mesma LAN do cliente, ligado a um hub ou a uma porta SPAN, como nas aulas.
- A br-ext funciona como switch L2 entre os hosts externos e a firewall. Não há nenhum router pelo meio, e por isso o MAC de origem chega intacto à firewall (é disso que dependem os indicadores de MAC).
- Todos os containers partilham o relógio do host, o que dá timestamps sincronizados para a correlação de eventos.

## Em aberto

1. **Gateways Docker (.1).** Garantir que o servidor não consegue sair pelo 192.168.60.1 sem passar pela firewall (`internal: true` + rota default via firewall). Validar com `traceroute` a partir do servidor.
2. **Saída para o sniff-and-spoof.** Por onde a firewall encaminha o `ping 1.2.3.4` do servidor? É preciso um next hop na br-ext (o gateway 10.9.0.1?) sem dar Internet ao lab (secção 9).
3. **Transporte dos logs.** Ficheiro JSON + Promtail/Alloy, ou push direto para o Loki? O que acontece aos eventos se o Loki estiver em baixo?
4. **Estado dos serviços (secção 6).** Que componente testa se o nginx e o telnet estão up (ex.: blackbox exporter, ou um probe próprio)? Em que rede fica?
5. **Nomes das interfaces.** O Docker não garante a ordem eth0/eth1/eth2. Renomear por IP num script de arranque da firewall.
