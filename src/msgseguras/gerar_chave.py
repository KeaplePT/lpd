#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gerador de Chave Simétrica - Projeto LPD
-----------------------------------------
Gera a chave simétrica (Fernet) partilhada entre o cliente e o servidor de
mensagens seguras e guarda-a em 'chave.key'.

Esta chave tem de ser copiada para a máquina do cliente E do servidor; ambos
usam a MESMA chave para cifrar e decifrar.

Uso:
  python3 gerar_chave.py"""

import os
from cryptography.fernet import Fernet

PASTA = os.path.dirname(os.path.abspath(__file__))
FICHEIRO_CHAVE = os.path.join(PASTA, "chave.key")

# Fernet.generate_key() devolve uma chave aleatoria de 32 bytes em base64.
chave = Fernet.generate_key()
with open(FICHEIRO_CHAVE, "wb") as f:
    f.write(chave)
os.chmod(FICHEIRO_CHAVE, 0o600)   # so o dono pode ler a chave

print("[*] Chave simetrica gerada em:", FICHEIRO_CHAVE)
print("[*] Copie este ficheiro para o cliente e o servidor.")
