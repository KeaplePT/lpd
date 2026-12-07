#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Port Scanner TCP - Projeto LPD
--------------------------------
Deteta e lista portos TCP abertos numa ou mais máquinas remotas.

Funcionamento:
  Para cada porto, tentamos abrir uma ligação TCP (handshake de 3 vias).
  Se a ligação for aceite (connect devolve 0), o porto está ABERTO.
  Caso contrário (recusado ou timeout), consideramos o porto fechado/filtrado.

Uso em linha de comando:
  python3 portscanner.py <alvo> [-p 1-1024] [-t 0.5]
  python3 portscanner.py 192.168.1.1 -p 20-25,80,443"""

import socket      # criacao de sockets TCP para testar ligacoes
import argparse    # tratamento dos argumentos de linha de comando
import sys         # saida do programa com codigos de erro
from datetime import datetime  # registo do tempo do scan


def parse_portos(texto):
    """Converte uma string de portos (ex: "20-25,80,443") numa lista ordenada
de inteiros sem repetições. Aceita intervalos (a-b) e valores soltos."""
    portos = set()                      # conjunto evita portos repetidos
    for parte in texto.split(","):      # separa por virgulas: "20-25", "80", "443"
        parte = parte.strip()
        if "-" in parte:                # e um intervalo, ex: "20-25"
            inicio, fim = parte.split("-")
            inicio, fim = int(inicio), int(fim)
            for p in range(inicio, fim + 1):   # range nao inclui o fim, por isso +1
                portos.add(p)
        elif parte:                     # e um porto solto, ex: "80"
            portos.add(int(parte))
    # devolve ordenado e apenas portos validos (1..65535)
    return sorted(p for p in portos if 1 <= p <= 65535)


def scan_porto(alvo, porto, timeout):
    """Testa um único porto TCP no alvo.
Devolve True se estiver aberto, False caso contrário."""
    # AF_INET = IPv4 ; SOCK_STREAM = TCP
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)               # evita que o scan fique preso num porto
    try:
        # connect_ex devolve 0 se a ligacao foi aceite (porto aberto),
        # ou um codigo de erro diferente de 0 se falhou.
        resultado = s.connect_ex((alvo, porto))
        return resultado == 0
    except socket.gaierror:
        # nome/endereco do alvo nao pode ser resolvido
        print(f"[!] Nao foi possivel resolver o alvo: {alvo}")
        sys.exit(1)
    except socket.error:
        return False                    # qualquer outro erro de socket = fechado
    finally:
        s.close()                       # fecha sempre o socket, haja ou nao erro


def scan_alvo(alvo, portos, timeout):
    """
    Percorre todos os portos pedidos de um alvo e devolve a lista dos abertos.
    """
    print(f"\n[*] A analisar {alvo} ({len(portos)} portos)...")
    abertos = []                        # guarda os portos que respondem
    for porto in portos:
        if scan_porto(alvo, porto, timeout):
            # tenta descobrir o nome do servico associado ao porto (ex: 80->http)
            try:
                servico = socket.getservbyport(porto, "tcp")
            except OSError:
                servico = "desconhecido"
            print(f"    [+] Porto {porto:>5}/tcp ABERTO  ({servico})")
            abertos.append((porto, servico))
    if not abertos:
        print("    [-] Nenhum porto aberto encontrado.")
    return abertos


def main():
    # define os argumentos aceites na linha de comando
    parser = argparse.ArgumentParser(
        description="Port Scanner TCP simples (Projeto LPD)."
    )
    parser.add_argument("alvos", nargs="+",
                        help="um ou mais IPs/hostnames a analisar")
    parser.add_argument("-p", "--portos", default="1-1024",
                        help="portos a testar, ex: 20-25,80,443 (default: 1-1024)")
    parser.add_argument("-t", "--timeout", type=float, default=0.5,
                        help="timeout por porto em segundos (default: 0.5)")
    args = parser.parse_args()

    portos = parse_portos(args.portos)  # transforma o texto numa lista de portos
    inicio = datetime.now()             # marca o inicio para medir a duracao

    # permite analisar varias maquinas na mesma execucao
    for alvo in args.alvos:
        scan_alvo(alvo, portos, args.timeout)

    duracao = (datetime.now() - inicio).total_seconds()
    print(f"\n[*] Scan concluido em {duracao:.2f} segundos.")


# so corre o main se o ficheiro for executado diretamente,
# nao quando for importado como modulo por outro script
if __name__ == "__main__":
    main()
