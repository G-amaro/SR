# Grafana com a fonte de dados Loki já configurada.
# Mesmo truque do Loki: o Grafana corre como utilizador 472 e precisa de conseguir
# ler os ficheiros de provisioning que vêm da pasta partilhada.
FROM busybox:1.36 AS prep
COPY provisioning /cfg/provisioning
RUN chmod -R a+rX /cfg/provisioning

FROM grafana/grafana:11.4.0
COPY --from=prep /cfg/provisioning /etc/grafana/provisioning
