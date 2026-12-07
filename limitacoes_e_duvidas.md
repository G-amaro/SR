# TP4: limitações, vulnerabilidades e dúvidas (discutidas na matriz)

## Gerais / topologia
1. **Dependência do MAC.** Só funciona porque a firewall está ligada diretamente (bridge = switch) à rede do atacante e do cliente. Com um router pelo meio, todos os pacotes chegam com o MAC do router e o indicador deixa de servir.
2. **MAC forjável.** O atacante pode forjar o MAC (Scapy `Ether(src=...)`, `macchanger`). Testar cada ataque com o MAC verdadeiro e com o MAC forjado, e reportar o resultado real.
3. **TTL e IP ID fracos.** O TTL pouco distingue no lab (ambos Linux, mesma rede). O IP ID depende da ferramenta (o Scapy usa id=1 por omissão); um atacante cuidadoso imita-o.
4. **Tráfego que não atravessa a firewall.** Tudo o que acontece entre hosts da mesma rede externa (cliente e atacante) é invisível: sniffing, sniff-and-spoof de um ping cliente->servidor, ARP spoofing.
5. **Desempenho Python + NFQUEUE.** Pode não aguentar o débito do synflood.c. **Decidido: fail-closed** (NFQUEUE sem `--queue-bypass`, `FORWARD` com política DROP, e um pacote que dê erro no Python é descartado): uma firewall que deixa passar tudo quando falha não protege nada. Consequência: se o Python não aguentar o débito, o tráfego legítimo também é afetado.
6. **uRPF/ingress filtering** só é forte no lab; numa interface virada para a Internet (rota default) só apanha IPs internos/reservados.
7. **Parâmetros (limiares, janelas, durações)** são valores iniciais, calibrados depois do baseline.
8. **Uso de telnet.** Protocolo inseguro, mantido de propósito para reproduzir os ataques do TP2. Recomendação: SSH.
9. **Tabela de ligações em memória.** Se a firewall reiniciar, as ligações abertas (ex.: uma sessão telnet) deixam de ser reconhecidas e os pacotes seguintes são descartados; o cliente tem de voltar a ligar. Estes descartes não contam para o temp block.
10. **Rate limit por origem** não trava um SYN flood com IPs forjados aleatórios (cada IP envia poucos SYNs): isso é tratado no detetor do passo 13.

## Por ataque
### SYN Flooding Attack
- O contador por IP não dispara contra o synflood.py (IPs aleatórios, 1 SYN por IP); serve só para floods sem spoofing.
- IPs forjados dentro da subnet externa passam no uRPF; resta o indicador agregado (SYN em aberto).
- O atacante pode forjar o IP de um cliente legítimo para o fazer bloquear (DoS provocado pela firewall). Mitigar com bloqueio curto e exceção para IPs com histórico.
- Risco de flapping: resolvido com histerese (limiares diferentes para ligar e desligar, e medir a taxa de SYN à entrada da firewall).
- Sem reject: o RST iria para inocentes (backscatter).

### TCP RST Attack
- Verificar o seq não apanha o atacante das aulas (ele vê e copia o seq certo); só apanha atacantes às cegas.
- A linha "dados depois do RST" só deteta: a sessão já caiu (Detected only).
- Garantir que os RST legítimos (saída normal do telnet) passam (falsos positivos).

### TCP Session Hijacking
- A dessincronização (mesmo seq com conteúdo diferente, ACK storm) só deteta: o comando já foi executado.
- A blacklist de comandos não funciona com tráfego cifrado (SSH) nem com comandos disfarçados (`r''m`, base64), e dá falsos positivos (utilizador legítimo a escrever `rm`); por isso só leva drop combinada com outro sinal.
- O comando de teste deve ser inofensivo e fora da blacklist (`touch /tmp/pwned`), senão o teste é batota. A blacklist testa-se à parte, com variações.

### Reverse Shell
- Uma regra só sobre SYN deixa passar uma reverse shell por UDP; a regra deve cobrir qualquer fluxo novo iniciado pelo servidor (TCP/UDP/ICMP).
- A whitelist de saída pode ser abusada (ex.: destino/porta de DNS permitidos).
- Se a firewall detetar isto, o servidor já está comprometido (o hijacking passou).
- O temp block é do IP de **destino**. Um atacante que injete uma reverse shell para o IP do cliente legítimo (10.9.0.5) faz a firewall bloquear o cliente durante `RSHELL_BLOCK_DUR` (DoS provocado pela própria firewall). O ataque continua parado (reject); só o bloqueio castiga a pessoa errada.
- Uma reverse shell que reaproveite uma ligação já aberta pelo exterior (ex.: dentro da própria sessão telnet) não cria fluxo novo e não é vista por este detetor; fica para a linha C do hijacking (assinaturas).

### Spoofing (ICMP)
- Um IP forjado da mesma subnet só é apanhado pela tabela IP<->MAC, que tem de ser aprendida (pode ser envenenada na aprendizagem) ou configurada à mão.
- Um MAC forjado deixa só o rate limit (linha 3).

### Sniff-and-then-Spoof
- Só é defensável quando o ping atravessa a firewall (o servidor a fazer ping para fora). O caso "cliente faz ping ao servidor e o atacante responde" acontece todo na rede externa e é invisível.
- O id e o seq do ICMP são copiados pelo atacante; a linha A ("resposta sem pedido") só apanha respostas às cegas ou atrasadas (depois de ICMP_TIMEOUT). O atacante das aulas responde logo: no cenário real é a linha B (MAC) que o trava.
- **MAC forjado (testado a 7/12):** se o atacante usar como origem o MAC do next hop (`--mac-forjado`, copiado do Ether de destino do próprio pedido), passa a linha B. Com o 1.2.3.4, que não existe, também não há resposta verdadeira para gerar um duplicado: as 10 respostas forjadas foram aceites sem alerta (**Not detected**). Próximo passo possível: o TTL (uma resposta vinda de longe através do gateway chega com TTL abaixo do que o Scapy envia), mas o atacante controla o TTL.
- Duplicados só detetam: a primeira resposta é aceite e não se sabe se é a falsa ou a verdadeira (com o atacante na mesma LAN chegam quase ao mesmo tempo). Num host que existe, a informação "está vivo" que o servidor recebe está certa na mesma.
- O temp block da linha B apanha todo o tráfego desse MAC durante SNIFFSPOOF_BLOCK_DUR (afeta outros testes feitos a partir do atacante). Se o MAC esperado não estiver na tabela ARP, a linha B não dispara (nunca bloqueia às cegas).
- **Bloqueio do cliente forjando o MAC dele (corrigido a 7/12):** um único echo reply com o MAC do cliente punha o MAC do cliente em temp block (DoS provocado pela firewall). Agora a linha B descarta sempre, mas só bloqueia o MAC se houver pedido pendente e o MAC não for "provado" (handshake TCP completo nos últimos PROVADO_DUR s). Consequência: um atacante "provado" (fez um `curl` ao servidor) leva só drops, sem temp block; o resultado continua Stopped, porque é o drop que trava a resposta. O mesmo risco existe nos outros bloqueios por MAC (SYN flood `SP_SAME_MAC`, e futuros RST/Hijacking): a discutir uma regra comum.
- Lab: o next hop 10.9.0.1 tem uma entrada ARP fixa com um MAC de ninguém (`decisoes.md`): sem ela, o pedido ia para o MAC da br-ext e o atacante não o via. Num hub verdadeiro com um router ligado, o atacante veria o pedido a caminho do router.
- O ping a 10.9.0.99 (inexistente, mesma rede) só resulta com ARP spoofing (extra, fora de âmbito).
- O caso 8.8.8.8 (host que existe e responde) é reproduzido com o ping ao cliente 10.9.0.5: há resposta verdadeira e resposta forjada, e entra a linha C (duplicados).

### Sniffing
- É passivo e invisível à firewall: só se deteta a exposição (credenciais em claro), não o sniffer.
- Cifrar na firewall não resolve (a password já foi exposta antes de lá chegar); a solução é cifra de ponta a ponta (SSH/HTTPS), como recomendação.
- O telnet não pode ser bloqueado, porque é preciso para os testes de RST e hijacking: resultado esperado "Detected only".
- Não guardar passwords nos logs (secção 9 do enunciado).
- A mitigação (utilizador associado ao MAC do login) não impede o roubo, só o uso a partir de outra máquina. Falha se o atacante forjar o MAC do cliente (o mesmo limite do MAC das outras defesas), se fizer login antes do cliente (fica ele dono das credenciais) ou se usar a password noutro serviço que não passe pela firewall.
- Falso positivo: o utilizador legítimo a entrar de outra máquina durante SNIFF_EXPOSTA_DUR é bloqueado. Na prática equivale a "password exposta: só a máquina de onde foi usada a pode usar até ser mudada".
- Simplificações: o nome do utilizador é juntado letra a letra sem tratar backspace nem retransmissões TCP (raras no lab); um nome mal lido só faz falhar a deteção do uso, nunca bloqueia o cliente.
- O nome do utilizador (não a password) aparece nos eventos e fica em memória; a firewall não guarda nenhum carácter da password.
- Só o telnet: o nginx não pede login. HTTP Basic seria detetado da mesma forma (cabeçalho `Authorization: Basic`), mas não existe no lab.

## Dúvidas para o professor
1. Usar a associação IP<->MAC como indicador é aceitável, se também testarmos com o MAC forjado?
2. O TP3 (VPN Tunnel) conta como "cenário usado em aula" ou fica como extra (deteção de túneis não autorizados)?
3. ~~O Traceroute conta como ataque obrigatório?~~ Decidido (3/12): fazemos como obrigatório.
4. Pode correr um servidor telnet no servidor protegido, além do nginx, para reproduzir o TP2?
5. Pode ter um 5.º container (cliente legítimo) na mesma rede do atacante? **Confirmado: sim.**
