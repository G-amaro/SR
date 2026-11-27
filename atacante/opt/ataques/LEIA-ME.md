# Scripts de ataque

Esta pasta é montada em `/opt/ataques` dentro do container `atacante`.
Os scripts entram aqui à medida que cada ataque for implementado (passos 12 a 17 do `steps.txt`).

Correr um script:

```bash
docker exec -it atacante python3 /opt/ataques/<script>.py
```
