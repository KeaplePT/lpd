#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Honeypot HTTP - Projeto LPD
----------------------------
Simula um serviço HTTP vulnerável com um portal de login FALSO. O objetivo
é atrair atacantes, registar e alertar sobre tentativas de acesso.

Para CADA interação regista num ficheiro de log local:
  - endereço IP de origem
  - data/hora (timestamp)
  - método e caminho pedidos
  - credenciais (utilizador/password) que o atacante tentou usar

Nunca autentica ninguém: mostra sempre "credenciais inválidas", mas guarda
tudo o que foi tentado.

Nota: a porta 80 exige privilégios de root. Para testes sem root use --porta 8080.

Uso:
  sudo python3 honeypot.py                 # escuta na porta 80
  python3 honeypot.py --porta 8080         # escuta na porta 8080 (sem root)"""

import argparse
import os
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

PASTA = os.path.dirname(os.path.abspath(__file__))
FICHEIRO_LOG = os.path.join(PASTA, "honeypot.log")

# Pagina de login falsa apresentada ao visitante.
PAGINA_LOGIN = """<!DOCTYPE html>
<html lang="pt">
<head><meta charset="utf-8"><title>Area Reservada - Login</title></head>
<body style="font-family:sans-serif;max-width:360px;margin:60px auto">
  <h2>Area Reservada</h2>
  <p>{aviso}</p>
  <form method="POST" action="/login">
    <p>Utilizador:<br><input name="utilizador" style="width:100%"></p>
    <p>Password:<br><input name="password" type="password" style="width:100%"></p>
    <p><button type="submit">Entrar</button></p>
  </form>
</body></html>"""


def registar(ip, metodo, caminho, utilizador=None, password=None):
    """Escreve uma linha no ficheiro de log e mostra alerta no terminal."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    linha = f"{ts} | IP={ip} | {metodo} {caminho}"
    if utilizador is not None:
        # credenciais tentadas pelo atacante
        linha += f" | utilizador='{utilizador}' password='{password}'"
    # acrescenta ao ficheiro de log (modo 'a' = append)
    with open(FICHEIRO_LOG, "a") as f:
        f.write(linha + "\n")
    # alerta imediato no terminal
    print("[ALERTA]", linha)


class HoneypotHandler(BaseHTTPRequestHandler):
    """Trata os pedidos HTTP recebidos (GET e POST)."""

    # desliga o log automatico do servidor (usamos o nosso)
    def log_message(self, formato, *args):
        pass

    def _responder(self, aviso=""):
        """Envia a página de login com uma mensagem opcional."""
        corpo = PAGINA_LOGIN.format(aviso=aviso).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        # cabecalho falso para parecer um servidor real e vulneravel
        self.send_header("Server", "Apache/2.4.29 (Ubuntu)")
        self.end_headers()
        self.wfile.write(corpo)

    def do_GET(self):
        # qualquer GET mostra a pagina de login e e registado
        registar(self.client_address[0], "GET", self.path)
        self._responder()

    def do_POST(self):
        # ler o corpo do POST (onde vem utilizador/password)
        tamanho = int(self.headers.get("Content-Length", 0))
        corpo = self.rfile.read(tamanho).decode(errors="ignore")
        campos = parse_qs(corpo)   # transforma "a=1&b=2" num dicionario
        utilizador = campos.get("utilizador", [""])[0]
        password = campos.get("password", [""])[0]
        # registar as credenciais tentadas
        registar(self.client_address[0], "POST", self.path, utilizador, password)
        # responder sempre que falhou (nunca deixa entrar)
        self._responder(aviso="Credenciais invalidas. Tente novamente.")


def main():
    parser = argparse.ArgumentParser(description="Honeypot HTTP com login falso (Projeto LPD).")
    parser.add_argument("--host", default="0.0.0.0", help="interface a escutar")
    parser.add_argument("--porta", type=int, default=80, help="porta (default: 80, precisa root)")
    args = parser.parse_args()

    servidor = HTTPServer((args.host, args.porta), HoneypotHandler)
    print(f"[*] Honeypot HTTP a escutar em {args.host}:{args.porta}")
    print(f"[*] Interacoes registadas em: {FICHEIRO_LOG}")
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Honeypot encerrado.")
        servidor.server_close()


if __name__ == "__main__":
    main()
