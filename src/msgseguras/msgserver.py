#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Servidor de Mensagens Seguras - Projeto LPD (versão mínima)
------------------------------------------------------------
Servidor TCP que recebe mensagens CIFRADAS de um cliente, decifra-as com
uma chave SIMÉTRICA partilhada (Fernet) e responde também de forma cifrada.

A chave simétrica é lida do ficheiro 'chave.key' (gerar com gerar_chave.py).
Cliente e servidor têm de partilhar a mesma chave.

Fernet garante confidencialidade e integridade (deteta mensagens adulteradas).

Uso:
  python3 msgserver.py [--host 0.0.0.0] [--porta 5050]"""

import socket
import argparse
import os
import sys
from cryptography.fernet import Fernet, InvalidToken

PASTA = os.path.dirname(os.path.abspath(__file__))
FICHEIRO_CHAVE = os.path.join(PASTA, "chave.key")


def carregar_chave():
    """Lê a chave simétrica partilhada do ficheiro."""
    if not os.path.exists(FICHEIRO_CHAVE):
        print("[!] Falta 'chave.key'. Corra: python3 gerar_chave.py")
        sys.exit(1)
    with open(FICHEIRO_CHAVE, "rb") as f:
        return Fernet(f.read())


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
            # aceita uma ligacao de cada vez (versao minima)
            ligacao, endereco = servidor.accept()
            print(f"[+] Ligacao de {endereco[0]}:{endereco[1]}")
            with ligacao:
                while True:
                    dados = ligacao.recv(4096)   # recebe bytes cifrados
                    if not dados:
                        break                    # cliente fechou a ligacao
                    try:
                        # decifrar e verificar integridade
                        mensagem = fernet.decrypt(dados).decode()
                    except InvalidToken:
                        print("    [!] Mensagem invalida ou adulterada.")
                        continue
                    print(f"    [cliente] {mensagem}")
                    # responder de forma cifrada
                    resposta = f"recebido: {mensagem}".encode()
                    ligacao.sendall(fernet.encrypt(resposta))
            print(f"[-] Ligacao com {endereco[0]} terminada.")
    except KeyboardInterrupt:
        print("\n[*] Servidor encerrado.")
    finally:
        servidor.close()


if __name__ == "__main__":
    main()
