# Loki com a nossa configuração.
# Passo 1 (busybox): copiar a config e dar-lhe permissão de leitura para todos.
#   Os ficheiros da pasta partilhada da VirtualBox chegam sem leitura para "outros",
#   e o Loki corre como utilizador 10001 (não root) -> não conseguiria ler a config.
FROM busybox:1.36 AS prep
COPY loki-config.yml /cfg/loki-config.yml
RUN chmod 644 /cfg/loki-config.yml

# Passo 2: imagem oficial do Loki, com a config já com as permissões certas.
FROM grafana/loki:3.3.2
COPY --from=prep /cfg/loki-config.yml /etc/loki/config.yml
CMD ["-config.file=/etc/loki/config.yml"]
