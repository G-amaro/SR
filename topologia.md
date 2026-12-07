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
        FW["<b>Firewall</b> (Python + Scapy + NFQUEUE)<br/>eth-ext 10.9.0.11<br/>eth-int 192.168.60.11<br/>eth-mon 172.20.0.11<br/>ip_forward=1 · rp_filter=0 · send_redirects=0<br/>cap: NET_ADMIN, NET_RAW<br/>iptables: PREROUTING/FORWARD → NFQUEUE<br/>sidecar (network_mode: service:firewall):<br/>enviador (logs → Loki)"]
    end

    subgraph INT["Zona INTERNA (protegida) · 192.168.60.0/24 · bridge br-int"]
        SRV["<b>Servidor protegido</b><br/>192.168.60.5<br/>nginx :80 · telnet :23<br/>rota default → 192.168.60.11"]
    end

    subgraph MON["Zona de MONITORIZAÇÃO · 172.20.0.0/24 · bridge br-mon"]
        LOKI["<b>Loki</b> :3100"]
        GRAF["<b>Grafana</b> :3000"]
        PRB["<b>Probe</b> (script nosso)<br/>172.20.0.7"]
        LOKI --- GRAF
        PRB -->|"service_status"| LOKI
    end

    HOST["<b>Host (gestão)</b><br/>docker compose, scripts de teste<br/>browser → 127.0.0.1:3000"]

    SW ---|eth-ext| FW
    FW ---|eth-int| SRV
    FW ---|eth-mon| LOKI
    HOST -.->|porta publicada 127.0.0.1:3000| GRAF
    HOST -.-|"10.9.0.1 na br-ext: next hop falso do ping 1.2.3.4 (internal: true, sem NAT)"| SW
    HOST -.-x|"192.168.60.1 na br-int (internal: true, não usado)"| INT
    HOST -.-|"172.20.0.1 na br-mon (só gestão)"| MON
    HOST -.->|"docker exec / docker logs (via daemon Docker, não é rede; vale para todos os containers)"| FW

    CLI ==>|"tráfego normal: HTTP :80, telnet :23"| FW
    ATK ==>|"ataques: SYN flood, RST, hijacking, spoofing, traceroute"| FW
    ATK -.->|"sniffing passivo (hub): vê o tráfego do cliente"| CLI
    FW ==>|"tráfego permitido"| SRV
    SRV ==>|"saída: só respostas + whitelist (default deny)"| FW
    PRB ==>|"probe: HTTP :80, TCP :23 (exceção: só este IP)"| FW
    FW -->|"eventos JSON (enviador lê o ficheiro e envia pela eth-mon)"| LOKI
```

## Legenda

| Seta | Significado |
|---|---|
| `==>` | tráfego de dados (normal ou de ataque) que atravessa a firewall |
| `-->` | telemetria (eventos estruturados da firewall para o Loki) |
| `-.->` | tráfego que **não** atravessa a firewall, ou acesso de gestão |
| `-.-x` | caminho que existe (gateway .1 do Docker no host) mas está fechado de propósito |

## Tabela de endereçamento

| Container | Zona | Interface | IP | Portas expostas | Rota relevante |
|---|---|---|---|---|---|
| Atacante | externa | eth0 | 10.9.0.105 | (nenhuma; `nc -lvp 9090` só durante o teste da reverse shell) | 192.168.60.0/24 via 10.9.0.11 |
| Cliente legítimo | externa | eth0 | 10.9.0.5 | nenhuma | 192.168.60.0/24 via 10.9.0.11 |
| Firewall | ext / int / mon | eth-ext / eth-int / eth-mon | 10.9.0.11 / 192.168.60.11 / 172.20.0.11 | nenhuma | default via 10.9.0.1 (só para o teste do ping 1.2.3.4; br-ext sem NAT), com entrada ARP fixa 10.9.0.1 -> 02:00:00:00:00:01 (MAC de ninguém) |
| Servidor | interna | eth0 | 192.168.60.5 | 80 (nginx), 23 (telnet), só na rede interna | default via 192.168.60.11 |
| Loki | monitorização | eth0 | 172.20.0.5 | 3100, só na rede de monitorização | — |
| Grafana | monitorização | eth0 | 172.20.0.6 | 3000, publicada no host em 127.0.0.1 | — |
| Probe | monitorização | eth0 | 172.20.0.7 | nenhuma | 192.168.60.0/24 via 172.20.0.11 |

## Ponto de interceção

Todos os pacotes entre a zona externa e a zona interna entram no kernel da firewall. O iptables envia-os para a NFQUEUE, onde o nosso código decide entre accept, drop, reject, limit e temp block.

- **FORWARD → NFQUEUE**: tráfego externo ↔ interno (ataques 1 a 7).
- **FORWARD de/para eth-mon → DROP**, com uma exceção: o probe (172.20.0.7) pode abrir ligações a 192.168.60.5:80 e :23 (e receber as respostas). Nada das outras zonas chega à rede de monitorização.
- **rp_filter=0**: o uRPF é feito pelo nosso código (e registado), não pelo kernel.
- **PREROUTING → NFQUEUE**: pacotes com TTL baixo (traceroute), porque o kernel decrementa o TTL e gera o Time Exceeded antes do FORWARD.

## Tráfego que não atravessa a firewall (fora de âmbito)

- Tudo o que circula entre o atacante e o cliente dentro da br-ext: sniffing, ARP spoofing, e sniff-and-spoof de um ping do cliente para o servidor. A firewall não está nesse caminho.
- O acesso de gestão do host ao Grafana (127.0.0.1:3000).
- **O host tem uma interface em cada bridge** (o IP .1 de cada rede, gateway por omissão do Docker). É o único elemento, além da firewall, ligado a todas as zonas, e por isso um bypass possível. Fechado com `internal: true`, rota default dos containers via firewall e validado com `traceroute`.

## Pressupostos

- **br-ext em modo hub** (`ip link set dev br-ext type bridge ageing_time 0`, corrido no host depois do `docker compose up`). Representa um atacante na mesma LAN do cliente, ligado a um hub ou a uma porta SPAN, como nas aulas.
- A br-ext funciona como switch L2 entre os hosts externos e a firewall. Não há nenhum router pelo meio, e por isso o MAC de origem chega intacto à firewall (é disso que dependem os indicadores de MAC).
- Todos os containers partilham o relógio do host, o que dá timestamps sincronizados para a correlação de eventos.

## Em aberto

1. **Gateways Docker (.1).** *Decidido (26/11): os .1 mantêm-se; a br-int fica com `internal: true`.* O host tem o IP .1 em cada bridge e é o gateway por omissão de todos os containers (com NAT). Garantir que o servidor não consegue sair pelo 192.168.60.1 sem passar pela firewall (`internal: true` + rota default via firewall). Validar com `traceroute` a partir do servidor.
2. **Saída para o sniff-and-spoof.** *Decidido (26/11): o servidor faz `ping 1.2.3.4` (caso do TP1); a firewall usa `default via 10.9.0.1`; a br-ext fica com `internal: true` (o .1 existe, sem NAT, e o pedido nunca sai do lab). O hub espalha o pedido e o atacante vê-o. Não usar 10.9.0.x inexistente: sem resposta ARP, o pedido nunca sai. Whitelist de saída do servidor: ICMP echo para 1.2.3.4.* *Corrigido (7/12): como o 10.9.0.1 é a própria br-ext, as tramas para o MAC dela não eram espalhadas pelo hub; a firewall tem agora uma entrada ARP fixa para o 10.9.0.1 com um MAC de ninguém (`NEXTHOP_MAC`), e o hub espalha o pedido (ver `decisoes.md`).* Por onde a firewall encaminha o `ping 1.2.3.4` do servidor? É preciso um next hop na br-ext (o gateway 10.9.0.1?) sem dar Internet ao lab (secção 9).
3. **Transporte dos logs.** *Decidido (27/11): ficheiro JSON lines num volume partilhado + enviador próprio em Python (sidecar da firewall) a enviar para o Loki. O Grafana Alloy foi descartado: não arranca com o Docker da VM SEED (seccomp bloqueia a syscall `clone3`).* Ficheiro JSON + agente de envio, ou push direto para o Loki? O que acontece aos eventos se o Loki estiver em baixo?
4. **Estado dos serviços (secção 6).** *Decidido (26/11): probe nosso na rede de monitorização (172.20.0.7). Testa nginx/telnet através da firewall (exceção no FORWARD: só o IP do probe, só 192.168.60.5:80/23) e Loki/Grafana localmente; envia `service_status` diretamente ao Loki. Prometheus + blackbox como extra opcional.*
5. **br-mon não pode ser `internal: true`** (o Docker não publica portas de redes internas); protege-se com o DROP na firewall e a porta só em 127.0.0.1.
6. **Nomes das interfaces.** O Docker não garante a ordem eth0/eth1/eth2. Renomear por IP num script de arranque da firewall.
