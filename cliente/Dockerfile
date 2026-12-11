# Cliente legítimo: gera tráfego benigno (HTTP e telnet) para o servidor, através da firewall.
# Base: imagem SEED das aulas (é o "user" do TP2, a vítima cuja sessão telnet é atacada).
# Escolhe a imagem SEED certa para o processador de quem constrói:
#   Intel/AMD (amd64) -> :large      |  ARM, ex. Mac M1/M2/M3 (arm64) -> :large-arm
# O Docker (BuildKit) preenche TARGETARCH sozinho; a etapa não usada é ignorada.
# Sem BuildKit (builder antigo do docker-compose 1.27) fica vazio: usa amd64, como antes.
ARG TARGETARCH
FROM handsonsecurity/seed-ubuntu:large     AS base-amd64
FROM handsonsecurity/seed-ubuntu:large-arm AS base-arm64
FROM base-${TARGETARCH:-amd64}

# Garante as ferramentas do tráfego legítimo (se já existirem na imagem, não muda nada).
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl telnet \
 && rm -rf /var/lib/apt/lists/*

# Fica ligado sem fazer nada; o tráfego é gerado com "docker exec" (e, mais tarde, pelo script do passo 11).
CMD ["tail", "-f", "/dev/null"]
