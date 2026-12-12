#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cliente de Mensagens Seguras - Projeto LPD (versão mínima)
-----------------------------------------------------------
Liga-se ao servidor, cifra cada mensagem com a chave SIMÉTRICA partilhada
(Fernet), envia-a e mostra a resposta (também cifrada) depois de decifrar.

Uso interativo:
  python3 msgclient.py [--host 127.0.0.1] [--porta 5050]
  (escreva mensagens; 'sair' termina)

Uso não interativo (para testes):
  python3 msgclient.py -m "ola servidor"
"""

import socket
import argparse
import os
import sys
from cryptography.fernet import Fernet

PASTA = os.path.dirname(os.path.abspath(__file__))
FICHEIRO_CHAVE = os.path.join(PASTA, "chave.key")


def carregar_chave():
    if not os.path.exists(FICHEIRO_CHAVE):
        print("[!] Falta 'chave.key'. Corra: python3 gerar_chave.py")
        sys.exit(1)
    with open(FICHEIRO_CHAVE, "rb") as f:
        return Fernet(f.read())


def enviar(sock, fernet, texto):
    """Cifra e envia uma mensagem; devolve a resposta decifrada."""
    sock.sendall(fernet.encrypt(texto.encode()))   # cifra antes de enviar
    resposta = sock.recv(4096)                      # recebe resposta cifrada
    return fernet.decrypt(resposta).decode()        # decifra para mostrar


def main():
    parser = argparse.ArgumentParser(description="Cliente de mensagens seguras (Projeto LPD).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--porta", type=int, default=5050)
    parser.add_argument("-m", "--mensagem", help="enviar uma unica mensagem e sair (modo teste)")
    args = parser.parse_args()

    fernet = carregar_chave()

    # ligar ao servidor TCP
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((args.host, args.porta))
    print(f"[*] Ligado a {args.host}:{args.porta}")

    try:
        if args.mensagem:
            # modo nao interativo: envia uma mensagem e termina
            print(f"[servidor] {enviar(sock, fernet, args.mensagem)}")
        else:
            # modo interativo
            while True:
                texto = input("mensagem> ").strip()
                if texto.lower() == "sair":
                    break
                if texto:
                    print(f"[servidor] {enviar(sock, fernet, texto)}")
    finally:
        sock.close()
        print("[*] Ligacao fechada.")


if __name__ == "__main__":
    main()
