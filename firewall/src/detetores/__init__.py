"""Detetores dos ataques (passos 12 a 17): um ficheiro por ataque nesta pasta.

Cada detetor é uma função analisar(pkt, ip, t) que devolve:
  - None, se o pacote não lhe diz respeito (segue para o detetor seguinte e para a política);
  - (decisão, motivo, severidade, ataque), para decidir o pacote já ali.
Os eventos de deteção e de ação são escritos pelo próprio detetor, com eventos.registar().

Para ligar um detetor, importá-lo aqui e juntá-lo à lista DETETORES, por exemplo:
    from . import syn_flood
    DETETORES = [syn_flood.analisar]
A ordem conta: o primeiro que devolver uma decisão ganha.
"""

DETETORES = []
