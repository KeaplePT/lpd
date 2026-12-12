#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cliente de Mensagens Seguras - Projeto LPD
-------------------------------------------
Liga-se ao servidor, cifra cada mensagem com a chave SIMETRICA partilhada
(Fernet), envia-a e mostra a resposta (tambem cifrada) depois de decifrar.

Uso interativo:
  python3 msgclient.py [--host 127.0.0.1] [--porta 5050]
  (escreva mensagens; 'sair' termina)

Uso nao interativo (para testes):
  python3 msgclient.py -m "ola servidor"
"""

import socket
import argparse
import sys
from cryptography.fernet import InvalidToken
from comum import carregar_chave, enviar_cifrado, receber_cifrado


def enviar(sock, fernet, texto):
    """Cifra e envia uma mensagem; devolve a resposta decifrada."""
    enviar_cifrado(sock, fernet.encrypt(texto.encode()))   # cifra antes de enviar
    resposta = receber_cifrado(sock)                       # resposta cifrada e completa
    if resposta is None:
        raise ConnectionError("o servidor fechou a ligacao")
    try:
        return fernet.decrypt(resposta).decode()         # decifra para mostrar
    except InvalidToken:
        return "[!] resposta invalida ou adulterada"


def main():
    parser = argparse.ArgumentParser(description="Cliente de mensagens seguras (Projeto LPD).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--porta", type=int, default=5050)
    parser.add_argument("-m", "--mensagem", help="enviar uma unica mensagem e sair (modo teste)")
    args = parser.parse_args()

    fernet = carregar_chave()

    # ligar ao servidor TCP
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((args.host, args.porta))
    except OSError:
        print(f"[!] Servidor indisponivel em {args.host}:{args.porta}")
        sys.exit(1)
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
    except (ConnectionError, OSError) as erro:
        print(f"[!] Ligacao perdida: {erro}")
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        sock.close()
        print("[*] Ligacao fechada.")


if __name__ == "__main__":
    main()
