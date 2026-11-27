# TP4: topologia simplificada

> Versão para apresentação. Os detalhes (sysctls, capabilities, rotas, gateways .1 do Docker, decisões em aberto) estão em `topologia.md`.

```mermaid
flowchart LR
    subgraph EXT["Rede externa · 10.9.0.0/24 (não confiável)"]
        ATK["Atacante<br/>10.9.0.105"]
        CLI["Cliente legítimo<br/>10.9.0.5"]
        SW(["Switch br-ext<br/>(modo hub)"])
        ATK --- SW
        CLI --- SW
    end

    FW["<b>FIREWALL</b><br/>Python + NFQUEUE<br/>+ enviador (envia os logs)<br/>10.9.0.11 · 192.168.60.11 · 172.20.0.11"]

    subgraph INT["Rede interna · 192.168.60.0/24 (protegida)"]
        SRV["Servidor<br/>192.168.60.5<br/>nginx :80 · telnet :23"]
    end

    subgraph MON["Rede de monitorização · 172.20.0.0/24"]
        STK["Loki → Grafana :3000<br/>+ probe de serviços"]
    end

    HOST["Host (gestão)"]

    SW ==>|"tráfego normal e ataques"| FW
    FW ==>|"só o que é permitido"| SRV
    STK ==>|"probe: nginx e telnet estão up?"| FW
    FW -->|"eventos JSON (enviador, pela eth-mon)"| STK
    HOST -.->|"browser 127.0.0.1:3000"| STK
    ATK -.->|"sniffing: não passa pela firewall"| CLI
```

**Legenda:** `==>` tráfego que atravessa a firewall · `-->` telemetria · `-.->` não passa pela firewall.

## As ideias principais

1. **A firewall é o único caminho** entre a rede externa e o servidor (a rede interna é `internal: true` e o servidor usa a firewall como rota default).
2. **O atacante e o cliente estão na mesma LAN**, ligada em modo hub: o atacante vê a sessão telnet do cliente (necessário para o RST e o Hijacking).
3. **Não há router entre a LAN e a firewall**, por isso o MAC de origem chega intacto (indicadores de MAC da matriz).
4. **A monitorização está numa rede à parte**: o atacante não lhe chega, e o Grafana só está acessível em localhost no host.
5. **Fora de âmbito:** o tráfego dentro da LAN externa (sniffing) e o acesso de gestão do host.
