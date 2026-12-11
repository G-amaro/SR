# TCP Session Hijacking — estado e testes

Este documento resume o que está implementado para o ataque **TCP Session Hijacking**
(matriz, linha 3) e como qualquer pessoa da equipa pode repetir os testes.

## Ficheiros envolvidos

| Ficheiro | Papel |
|---|---|
| `firewall/src/detetores/hijacking.py` | o detetor: as três linhas (A, B, C) e a decisão a tomar |
| `firewall/src/acoes.py` | `terminar_sessao()` — envia o RST aos dois lados |
| `firewall/src/config.py` | parâmetros (`HIJACK_*`, `ACK_STORM_*`) |
| `atacante/ataques/hijacking.py` | script de ataque único, com um modo por linha a testar |
| `scripts/test_terminacao_hijacking.sh` | verifica, do lado de fora, que a sessão caiu nos dois extremos e ficou no log |
| `firewall/src/testar_linha_c_isolada.py` | teste isolado da Linha C (blacklist sozinha), sem precisar de rede |

## O que a matriz pede e o que está feito

| Linha | Indicador (matriz) | Resposta da firewall (matriz) | Implementado em | Testado |
|---|---|---|---|---|
| A | MAC de origem difere do MAC conhecido da sessão | Drop do pacote; bloqueio temporário do MAC (nunca o IP); alerta alto | `analisar_fingerprint` | ✅ |
| A | TTL difere do TTL conhecido da sessão | idem | `analisar_fingerprint` | ✅ (ver nota¹) |
| A | IP ID não segue o padrão (salto brusco, ou `id=1`) | idem | `analisar_fingerprint` | ✅ (ver nota¹) |
| B | Dois segmentos do cliente com o mesmo seq e conteúdo diferente | **Termina a sessão** (RST aos dois lados); alerta alto; bloqueio do MAC se identificado | `analisar_seq_ack` + `terminar_sessao` | ✅ |
| B | Mais de `ACK_STORM_N` ACKs duplicados em `ACK_STORM_DUR` segundos | idem | `analisar_ack_storm` + `terminar_sessao` | ✅ |
| C | Comando da blacklist + outro sinal (comando completo num só pacote) | Drop do pacote; alerta alto | `analisar_conteudo` | ✅ |
| C | Comando da blacklist sozinho | Só alerta médio; o pacote passa | `analisar_conteudo` | ✅ (teste isolado, ver nota²) |

Todas as linhas testadas foram confirmadas **duas vezes**: uma primeira ronda de testes, e
uma segunda repetição completa (10/dez) antes do commit, com o mesmo resultado em todas.

¹ O TTL e o IP ID nunca dispararam sozinhos nos nossos testes porque o atacante está no
mesmo segmento que o cliente, por isso herda o mesmo TTL original; e o IP ID que o
atacante usa (`capturado + 1`) fica dentro do `HIJACK_IP_ID_DELTA`. O código destes dois
sinais está lá e é exercitado pelo mesmo caminho do MAC (a função devolve uma lista de
motivos, não só um); só não há, para já, um teste isolado que force *apenas* o TTL ou
*apenas* o IP ID a falhar.

² A blacklist (`rm `, `nc `, `/dev/tcp/`, etc.) é procurada **dentro de um único
pacote**. O telnet normal envia um carácter por pacote, por isso a palavra nunca
aparece inteira num só pacote quando alguém escreve devagar — este sinal só dispara
quando o comando chega todo de uma vez (como faz o nosso script de ataque, ou um
"paste" no terminal). Reproduzir isto ao vivo, num telnet real, exigiria cronometrar o
ataque para acontecer **antes** de a sessão ter mandado 5 teclas isoladas
(`hijack_teclas < 5`), o que é frágil e pouco repetível — por isso este caso foi
testado de forma isolada, chamando diretamente as funções do detetor
(`testar_linha_c_isolada.py`) com um pacote e um estado de sessão construídos à mão,
em vez de um ataque de rede cronometrado.

## Um bug encontrado e corrigido durante os testes

A primeira versão do detetor verificava a Linha B (conflito de segmentos) **antes** da
Linha C (conteúdo). Isto tinha um efeito secundário: quando um pacote malicioso (Linha
C) era descartado, o seu conteúdo já tinha ficado gravado na tabela de segmentos da
Linha B. O carácter seguinte do **cliente legítimo**, que continua a usar o mesmo seq
sem saber da injeção, era então comparado contra esse conteúdo malicioso — gerava um
"conflito de segmentos" falso e terminava a sessão de um utilizador inocente.

Corrigido invertendo a ordem: a Linha C é verificada **antes** de a Linha B gravar
qualquer coisa. Ver o comentário no código (`analisar()`, em `hijacking.py`) para o
porquê, por extenso. Confirmado por teste: a mesma injeção de comando da blacklist já
não termina a sessão do cliente legítimo, só descarta o pacote injetado.

## Como testar cada linha

Precisas sempre de **dois terminais** na VM e, salvo indicação em contrário, de uma
**sessão telnet nova** para cada teste (a Linha B termina a sessão de propósito —
depois disso não há nada vivo para o teste seguinte atacar).

### 0. Preparação (uma vez)

```bash
cd ~/TP4/SR
docker restart firewall enviador && sudo bash scripts/pos_arranque.sh
```

### Terminal 1 — sessão legítima (abrir de novo antes de cada teste)

```bash
docker-compose exec cliente telnet 192.168.60.5
# login: seed / dees
```

O simples facto de fazeres login já gera tráfego suficiente (o script de ataque sniffa
o próprio nome de utilizador/password) — não precisas de escrever mais nada antes de
correr o ataque, só depois, quando o teste pedir.

### Terminal 2 — comandos do atacante e verificação

O script de ataque é um só, `atacante/ataques/hijacking.py`, com argumentos a escolher
o modo:

```
hijacking.py [comando] [modo] [n_pacotes]
```

**Linha A — impressão digital errada (MAC)**

```bash
docker exec -it atacante python3 /opt/ataques/hijacking.py "touch /tmp/pwned" errado
```
Depois, no Terminal 1, escreve algo (ex. `whoami`) — **a sessão tem de continuar viva**.

Verificar:
```bash
docker exec servidor ls -l /tmp/pwned                 # não deve existir
docker exec firewall grep -a "MAC inconsistente" /var/log/firewall/eventos.jsonl | tail -3
```
Esperado: `detection` "MAC inconsistente" + `action` "bloqueio temporário ... MAC inconsistente" + `decision` drop. **Sem** "sessão terminada".

---

**Linha B — conflito de segmentos**

```bash
docker exec -it atacante python3 /opt/ataques/hijacking.py
```
Depois, no Terminal 1, escreve mais uma linha qualquer — **a sessão vai cair** ("Connection closed by foreign host").

Verificar:
```bash
docker exec servidor ls -l /tmp/pwned                 # não deve existir
docker exec firewall grep -a "Segmentos TCP\|sessão terminada" /var/log/firewall/eventos.jsonl | tail -3
```
Esperado: `detection` "Segmentos TCP com conteúdo inconsistente" + `action` "sessão terminada: RST ao cliente e ao servidor" + `decision` drop.

---

**Linha B — ACK storm**

```bash
docker exec -it atacante python3 /opt/ataques/hijacking.py "" ack_storm
```
Não é preciso escrever mais nada depois no Terminal 1 — a sessão já cai só com o
ataque (a rajada de ACKs idênticos não depende de mais tráfego do cliente).

Verificar:
```bash
docker exec firewall grep -a "sessão terminada" /var/log/firewall/eventos.jsonl | tail -3
```
Esperado: `detection` "ACK storm" + `action` "sessão terminada: RST ao cliente e ao servidor" + `decision` drop.

Nota: se a mensagem do script disser "enviados em" mais de 1 segundo (`ACK_STORM_DUR`),
repete o teste — o script usa `sendp(..., count=...)`, que normalmente envia os 40
pacotes em bem menos de 1 segundo.

Nota 2: usa sempre `grep -a "sessão terminada"`, não `grep -a "ACK storm"` — o evento
de ação não repete literalmente a palavra "ACK storm" no texto, por isso um grep só
por essa frase esconde a confirmação da terminação.

---

**Linha C — blacklist + comando completo**

```bash
docker exec -it atacante python3 /opt/ataques/hijacking.py "rm -rf /tmp/teste"
```
Depois, no Terminal 1, escreve algo (ex. `ls`) — **a sessão tem de continuar viva**.

Verificar:
```bash
docker exec servidor ls -l /tmp/teste                 # não deve existir
docker exec firewall grep -a "Comando suspeito" /var/log/firewall/eventos.jsonl | tail -3
```
Esperado: `detection` "Comando suspeito e padrão de escrita anómalo" + `decision` drop. **Sem** "sessão terminada".

---

### Falsos positivos (tráfego legítimo)

Depois de qualquer um dos testes acima que não termine a sessão (Linha A ou Linha C),
confirma sempre que o cliente continua a conseguir escrever comandos normais sem
serem descartados nem gerarem alerta — é o critério "Falsos positivos: deve ser 0"
da matriz.

### Linha C — blacklist sozinha (teste isolado, sem rede)

```bash
docker exec -w /opt/firewall -it firewall python3 testar_linha_c_isolada.py
```

Chama diretamente `analisar_conteudo` e `responder` com um pacote e uma sessão
construídos à mão (`hijack_teclas=2`, abaixo do limiar de 5), para forçar
`assinatura=True` e `comando_completo=False` sem depender de timing de rede.

Verificar:
```bash
docker exec firewall grep -a "Assinatura de comando suspeito" /var/log/firewall/eventos.jsonl | tail -1
```
Esperado: `severity: "médio"`, **sem** `decision: "drop"` a acompanhar.

### Verificação automática da terminação bilateral

`scripts/test_terminacao_hijacking.sh` confirma, sem depender de leres o log à mão,
que uma sessão caiu nos dois extremos (`ss -tn` no cliente e no servidor) **e** que a
firewall registou a ação. Útil para repetir o teste de forma consistente antes de um
commit ou para o relatório final.

## Parâmetros relevantes (`config.py`)

| Parâmetro | Omissão | Significado |
|---|---|---|
| `HIJACK_DEFESA` | `1` | `0` só deteta, sem aplicar a mitigação (medir sem defesa) |
| `HIJACK_BLOCK_DUR` | 120 s | duração do bloqueio temporário do MAC |
| `HIJACK_IP_ID_DELTA` | 32 | salto máximo de IP ID aceite entre pacotes da mesma sessão |
| `ACK_STORM_N` | 30 | nº de ACKs idênticos repetidos para considerar storm |
| `ACK_STORM_DUR` | 1 s | janela em que esses ACKs têm de ocorrer |
| `HIJACK_BLACKLIST` | `rm `, `/dev/tcp/`, `nc `, `bash -i`, `wget`, `curl` | assinaturas da Linha C |
