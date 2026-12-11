# Servidor protegido: nginx (:80) + telnet (:23)
# Base: a mesma imagem SEED das aulas (TP2). Já traz:
#   - telnetd via openbsd-inetd (porta 23)
#   - a conta seed / password dees
#   - ferramentas de rede (ip, ping, tcpdump, netstat)
# Escolhe a imagem SEED certa para o processador de quem constrói:
#   Intel/AMD (amd64) -> :large      |  ARM, ex. Mac M1/M2/M3 (arm64) -> :large-arm
# O Docker (BuildKit) preenche TARGETARCH sozinho; a etapa não usada é ignorada.
# Sem BuildKit (builder antigo do docker-compose 1.27) fica vazio: usa amd64, como antes.
ARG TARGETARCH
FROM handsonsecurity/seed-ubuntu:large     AS base-amd64
FROM handsonsecurity/seed-ubuntu:large-arm AS base-arm64
FROM base-${TARGETARCH:-amd64}

# Acrescentamos só o nginx (o serviço HTTP protegido).
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx \
 && rm -rf /var/lib/apt/lists/*

# Página servida pelo nginx (substitui a página por omissão).
COPY html/index.html /var/www/html/index.html
# Permissões de leitura para o nginx (utilizador www-data). Os ficheiros vindos de uma
# pasta partilhada da VirtualBox chegam muitas vezes sem permissão para "outros" -> 403.
RUN chmod 644 /var/www/html/index.html

EXPOSE 80 23

# 1) arranca o inetd (que lança o telnetd a cada ligação na porta 23)
# 2) arranca o nginx em primeiro plano: se o nginx morrer, o container pára
#    (e o probe deteta o serviço em baixo)
CMD ["bash", "-c", "/etc/init.d/openbsd-inetd start && exec nginx -g 'daemon off;'"]
