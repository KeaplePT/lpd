#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Servidor de Mensagens Seguras - Projeto LPD
--------------------------------------------
Servidor TCP que recebe mensagens CIFRADAS de um cliente, decifra-as com
uma chave SIMETRICA partilhada (Fernet) e responde tambem de forma cifrada.

A chave simetrica e lida do ficheiro 'chave.key' (gerar com gerar_chave.py).
Cliente e servidor tem de partilhar a mesma chave.

Fernet garante confidencialidade e integridade (deteta mensagens adulteradas).
Cada mensagem leva 4 bytes com o tamanho antes da mensagem (ver comum.py).

Uso:
  python3 msgserver.py [--host 0.0.0.0] [--porta 5050]"""

import socket
import argparse
from cryptography.fernet import InvalidToken
from comum import carregar_chave, enviar_cifrado, receber_cifrado


def atender(ligacao, fernet):
    """Trata as mensagens de um cliente ate ele fechar a ligacao."""
    while True:
        try:
            cifrado = receber_cifrado(ligacao)
        except ValueError as erro:
            print(f"    [!] {erro}, ligacao fechada.")
            return
        if cifrado is None:
            return                       # cliente fechou a ligacao
        try:
            # decifrar e verificar integridade
            mensagem = fernet.decrypt(cifrado).decode()
        except InvalidToken:
            print("    [!] Mensagem invalida ou adulterada.")
            continue
        print(f"    [cliente] {mensagem}")
        # responder de forma cifrada
        resposta = f"recebido: {mensagem}".encode()
        enviar_cifrado(ligacao, fernet.encrypt(resposta))


def main():
    parser = argparse.ArgumentParser(description="Servidor de mensagens seguras (Projeto LPD).")
    parser.add_argument("--host", default="127.0.0.1", help="interface a escutar")
    parser.add_argument("--porta", type=int, default=5050, help="porta TCP")
    args = parser.parse_args()

    fernet = carregar_chave()   # objeto que cifra/decifra com a chave partilhada

    # Criar socket TCP e por o servidor a escutar
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # SO_REUSEADDR permite reusar a porta logo apos fechar o servidor
    servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    servidor.bind((args.host, args.porta))
    servidor.listen(1)
    print(f"[*] Servidor a escutar em {args.host}:{args.porta} (Ctrl+C para sair)")

    try:
        while True:
            # aceita uma ligacao de cada vez
            ligacao, endereco = servidor.accept()
            print(f"[+] Ligacao de {endereco[0]}:{endereco[1]}")
            with ligacao:
                try:
                    atender(ligacao, fernet)
                except ConnectionError:
                    print("    [!] O cliente fechou a ligacao de forma abrupta.")
            print(f"[-] Ligacao com {endereco[0]} terminada.")
    except KeyboardInterrupt:
        print("\n[*] Servidor encerrado.")
    finally:
        servidor.close()


if __name__ == "__main__":
    main()
