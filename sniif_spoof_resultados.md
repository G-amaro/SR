# Sniff-and-then-Spoof: resultados esperados por teste

Contagens para um `ping -c N` feito no servidor (ex.: N = 5 ou 10).

| Teste | Comando no atacante | Destino do ping | Grafana (ping -c N) | Resultado do ping | Eventos | Resultado | Linha |
|---|---|---|---|---|---|---|---|
| Sem ataque | (nada) | 1.2.3.4 | allow N | 0 received | nenhum | Referência | — |
| MAC verdadeiro | `sniff_spoof.py` | 1.2.3.4 | allow N, drop 1, temp_block N−1 | 0 received | detection alto (`mac_bloqueado: true`) + action (temp block do MAC, 120 s) | **Stopped** | B |
| MAC forjado | `sniff_spoof.py --mac-forjado` | 1.2.3.4 | allow 2N (pedidos + replies falsos) | N received | nenhum | **Not detected** (limitação) | — |
| Resposta atrasada | `sniff_spoof.py --mac-forjado --atraso 12` | 1.2.3.4 | allow N, drop N | 0 received | N detection baixo "sem pedido pendente"; sem temp block | **Stopped** | A |
| Falsos positivos | (nada) | 10.9.0.5 | allow 2N (pedidos + respostas reais) | N received | nenhum | 0 falsos positivos | — |
| Reply duplicado | `sniff_spoof.py --mac-forjado` | 10.9.0.5 | allow 2N, drop N | N received, sem `(DUP!)` | N detection alto "echo reply duplicado" | **Detected only** | C |
| MAC verdadeiro, host real | `sniff_spoof.py` | 10.9.0.5 | allow 2N, drop 1, temp_block N−1 | N received (as reais) | detection alto (`mac_bloqueado: true`) + action (temp block do MAC) | **Stopped** | B |
| Incriminar o cliente | `sendp(...)` com o MAC do cliente, 1 pacote | (sem ping) | drop 1 | — | detection alto (`mac_bloqueado: false`); o cliente continua a funcionar | Cliente protegido | B |

## Como ler

| Nota | Explicação |
|---|---|
| N | Número de pings do teste (`ping -c N`), por exemplo 5 ou 10. |
| allow | Pedidos do servidor (whitelist `SAIDA_PERMITIDA`) e respostas aceites. |
| drop | Respostas apanhadas pelo detetor: linha A (sem pedido pendente), B (MAC diferente do next hop) ou C (duplicado). |
| temp_block | Respostas descartadas porque o MAC já estava bloqueado (só depois de um bloqueio da linha B). É 1 bloqueio e N pacotes, não N bloqueios. |
| Atacante "provado" | Se o atacante fez um `curl` ao servidor na última hora, a linha B não bloqueia: o teste "MAC verdadeiro" dá drop N e temp_block 0. |
| Entre testes | Depois de um bloqueio, o atacante fica bloqueado 120 s: esperar ou `docker restart firewall enviador && sudo ./scripts/pos_arranque.sh`. |
| Contagens | Só batem certo sem outro tráfego (gerador do cliente parado). No Grafana, usar "Last 5 minutes". |