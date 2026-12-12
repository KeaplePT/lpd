#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Funcoes comuns ao cliente e ao servidor de mensagens seguras.

Cada mensagem vai pela rede com 4 bytes de tamanho antes do texto cifrado.
Assim quem recebe sabe quantos bytes tem de ler e a mensagem chega sempre
inteira, mesmo que o TCP a parta em varios bocados.
"""

import os
import struct
import sys
from cryptography.fernet import Fernet

PASTA = os.path.dirname(os.path.abspath(__file__))
FICHEIRO_CHAVE = os.path.join(PASTA, "chave.key")
TAMANHO_MAX = 1024 * 1024   # 1 MB por mensagem, para nao aceitar tamanhos absurdos


def carregar_chave():
    """Le a chave simetrica partilhada do ficheiro chave.key."""
    if not os.path.exists(FICHEIRO_CHAVE):
        print("[!] Falta 'chave.key'. Corra: python3 gerar_chave.py")
        sys.exit(1)
    with open(FICHEIRO_CHAVE, "rb") as f:
        return Fernet(f.read())


def enviar_cifrado(sock, cifrado):
    """Envia o tamanho (4 bytes, big endian) e depois a mensagem cifrada."""
    sock.sendall(struct.pack("!I", len(cifrado)) + cifrado)


def receber_exato(sock, n):
    """Le exatamente n bytes. Devolve None se a ligacao fechar a meio."""
    dados = b""
    while len(dados) < n:
        bloco = sock.recv(n - len(dados))
        if not bloco:
            return None
        dados += bloco
    return dados


def receber_cifrado(sock):
    """Le o tamanho e depois a mensagem completa. None se a ligacao fechou."""
    cabecalho = receber_exato(sock, 4)
    if cabecalho is None:
        return None
    (tamanho,) = struct.unpack("!I", cabecalho)
    if tamanho > TAMANHO_MAX:
        raise ValueError(f"mensagem demasiado grande ({tamanho} bytes)")
    return receber_exato(sock, tamanho)
