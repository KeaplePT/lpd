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
  - User-Agent do cliente
  - credenciais (utilizador/password) que o atacante tentou usar

Nunca autentica ninguém: mostra sempre "credenciais inválidas", mas guarda
tudo o que foi tentado.

Nota: em muitas distribuicoes a porta 80 exige root. No Kali nao (desde a
versao 2020.4 qualquer utilizador pode usar portas abaixo de 1024). Para
testes pode-se usar --porta 8088.

Uso:
  python3 honeypot.py                      # escuta na porta 80
  python3 honeypot.py --porta 8088         # escuta na porta 8088"""

import argparse
import os
import sys
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

PASTA = os.path.dirname(os.path.abspath(__file__))
FICHEIRO_LOG = os.path.join(PASTA, "honeypot.log")

# cabecalho falso para parecer um servidor real e vulneravel
SERVIDOR_FALSO = "Apache/2.4.29 (Ubuntu)"

# limites para nao deixar um atacante encher o log ou a memoria
MAX_CORPO = 10000
MAX_CAMPO = 200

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
</body></html>
"""


def limpar(texto):
    """Tira quebras de linha e caracteres de controlo para o atacante nao
    conseguir escrever linhas falsas no log (log injection)."""
    texto = str(texto)
    texto = texto.replace("\r", "\\r").replace("\n", "\\n")
    texto = "".join(c if c.isprintable() else "?" for c in texto)
    if len(texto) > MAX_CAMPO:
        texto = texto[:MAX_CAMPO] + "...(cortado)"
    return texto


def registar(ip, metodo, caminho, agente, utilizador=None, password=None):
    """Escreve uma linha no ficheiro de log e mostra alerta no terminal."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    linha = f"{ts} | IP={ip} | {metodo} {limpar(caminho)} | UA='{limpar(agente)}'"
    if utilizador is not None:
        # credenciais tentadas pelo atacante
        linha += f" | utilizador='{limpar(utilizador)}' password='{limpar(password)}'"
    # acrescenta ao ficheiro de log (modo 'a' = append)
    with open(FICHEIRO_LOG, "a", encoding="utf-8") as f:
        f.write(linha + "\n")
    # alerta imediato no terminal
    print("[ALERTA]", linha, flush=True)


class HoneypotHandler(BaseHTTPRequestHandler):
    """Trata os pedidos HTTP recebidos (GET, HEAD e POST)."""

    # usado em TODAS as respostas, incluindo as de erro (antes aparecia
    # "BaseHTTP/0.6 Python/3.x", o que denunciava o honeypot)
    def version_string(self):
        return SERVIDOR_FALSO

    # desliga o log automatico do servidor (usamos o nosso)
    def log_message(self, formato, *args):
        pass

    def _agente(self):
        return self.headers.get("User-Agent", "-")

    def _cabecalhos(self, corpo):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()

    def _responder(self, aviso="", so_cabecalhos=False):
        """Envia a página de login com uma mensagem opcional."""
        corpo = PAGINA_LOGIN.format(aviso=aviso).encode()
        self._cabecalhos(corpo)
        if not so_cabecalhos:
            self.wfile.write(corpo)

    def do_GET(self):
        # qualquer GET mostra a pagina de login e e registado
        registar(self.client_address[0], "GET", self.path, self._agente())
        self._responder()

    def do_HEAD(self):
        # scanners como o curl -I ou o nmap usam HEAD, antes dava erro 501
        registar(self.client_address[0], "HEAD", self.path, self._agente())
        self._responder(so_cabecalhos=True)

    def do_POST(self):
        # ler o corpo do POST (onde vem utilizador/password), com limite
        try:
            tamanho = int(self.headers.get("Content-Length", 0))
        except ValueError:
            tamanho = 0
        tamanho = max(0, min(tamanho, MAX_CORPO))
        corpo = self.rfile.read(tamanho).decode(errors="ignore")
        campos = parse_qs(corpo)   # transforma "a=1&b=2" num dicionario
        utilizador = campos.get("utilizador", [""])[0]
        password = campos.get("password", [""])[0]
        # registar as credenciais tentadas
        registar(self.client_address[0], "POST", self.path, self._agente(),
                 utilizador, password)
        # responder sempre que falhou (nunca deixa entrar)
        self._responder(aviso="Credenciais invalidas. Tente novamente.")


def main():
    parser = argparse.ArgumentParser(description="Honeypot HTTP com login falso (Projeto LPD).")
    parser.add_argument("--host", default="0.0.0.0", help="interface a escutar")
    parser.add_argument("--porta", type=int, default=80, help="porta (default: 80)")
    args = parser.parse_args()

    try:
        # Threading: um cliente lento nao bloqueia os outros
        servidor = ThreadingHTTPServer((args.host, args.porta), HoneypotHandler)
    except PermissionError:
        print(f"[!] Sem permissao para usar a porta {args.porta}.")
        print("    Corre com sudo ou escolhe outra porta, por exemplo: --porta 8088")
        sys.exit(1)
    except OSError as e:
        print(f"[!] Nao foi possivel abrir a porta {args.porta}: {e.strerror}")
        print("    A porta pode estar ocupada por outro programa.")
        sys.exit(1)

    print(f"[*] Honeypot HTTP a escutar em {args.host}:{args.porta}")
    print(f"[*] Interacoes registadas em: {FICHEIRO_LOG}")
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Honeypot encerrado.")
        servidor.server_close()


if __name__ == "__main__":
    main()
