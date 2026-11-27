# Cliente legítimo: gera tráfego benigno (HTTP e telnet) para o servidor, através da firewall.
# Base: imagem SEED das aulas (é o "user" do TP2, a vítima cuja sessão telnet é atacada).
FROM handsonsecurity/seed-ubuntu:large

# Garante as ferramentas do tráfego legítimo (se já existirem na imagem, não muda nada).
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl telnet \
 && rm -rf /var/lib/apt/lists/*

# Fica ligado sem fazer nada; o tráfego é gerado com "docker exec" (e, mais tarde, pelo script do passo 11).
CMD ["tail", "-f", "/dev/null"]
