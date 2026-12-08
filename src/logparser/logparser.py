#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Analisador de Logs - Projeto LPD
---------------------------------
Processa ficheiros de log de pelo menos 2 serviços (SSH e HTTP/Apache) e
lista a origem dos acessos e das tentativas inválidas.

Suporta três formatos de linha:
  1) SSH clássico (auth.log):
       "... sshd[123]: Failed password for root from 1.2.3.4 port 22 ssh2"
       "... sshd[123]: Invalid user admin from 1.2.3.4 port 22"
  2) SSH moderno (journald do OpenSSH recente, com PerSourcePenalties):
       "... sshd[18766]: drop connection #0 from [1.2.3.4]:54592 on [..]:22 penalty: ... invalid user"
  3) HTTP/Apache (Common Log Format):
       '1.2.3.4 - - [12/Nov/2026:10:15:30 +0000] "GET /admin HTTP/1.1" 404 512'

Para cada evento extrai: serviço, timestamp, IP de origem, país (GeoIP opcional)
e um detalhe. Produz:
  - resumo no terminal: top ofensores (IPs) e distribuição por hora;
  - ficheiro CSV com todos os eventos;
  - opcionalmente, um gráfico PNG dos IPs mais ativos (--png).

Uso:
  python3 logparser.py --ssh /tmp/auth_real.log --http /var/log/apache2/access.log
  python3 logparser.py --ssh auth.log -o eventos.csv --png top_ips.png"""

import re
import csv
import argparse
import os
from collections import Counter

# geoip2 e opcional: se nao existir, continuamos sem o pais.
try:
    import geoip2.database
    _TEM_GEOIP = True
except ImportError:
    _TEM_GEOIP = False

GEOIP_DB = "/usr/share/GeoIP/GeoLite2-Country.mmdb"


# ---------------------------------------------------------------------------
# Expressoes regulares para cada formato de log
# ---------------------------------------------------------------------------
# SSH classico: captura timestamp, IP e tipo (Failed password / Invalid user)
RE_SSH_CLASSICO = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]+).*sshd.*(?P<tipo>Failed password|Invalid user).*from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

# SSH moderno (journald): "drop connection #0 from [1.2.3.4]:54592 ... invalid user"
RE_SSH_MODERNO = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]+).*sshd.*from\s+\[(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\].*invalid user"
)

# SSH moderno, linha de penalizacao (aparece mesmo quando nao ha "drop connection"):
# "... sshd[648]: srclimit_penalise: 1.2.3.4/32: activating ipv4 penalty ... invalid user"
RE_SSH_PENALIZACAO = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]+).*sshd.*srclimit_penalise:\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})/\d+:.*invalid user"
)

# HTTP/Apache Common Log Format
RE_HTTP = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3}).*\[(?P<ts>[^\]]+)\]\s+"(?P<pedido>[^"]*)"\s+(?P<estado>\d{3})'
)


def abrir_geoip():
    """Abre o leitor GeoIP se a biblioteca e a base de dados existirem."""
    if _TEM_GEOIP and os.path.exists(GEOIP_DB):
        try:
            return geoip2.database.Reader(GEOIP_DB)
        except Exception:
            return None
    return None


def pais_do_ip(leitor, ip):
    """Devolve o nome do país de um IP, ou '?' se não for possível."""
    if leitor is None:
        return "?"
    try:
        return leitor.country(ip).country.name or "?"
    except Exception:
        return "?"   # IP privado ou nao encontrado


def hora_do_timestamp(ts):
    """
    Extrai a hora (HH) de um timestamp, seja no formato SSH ('Nov 12 14:42:50')
    ou HTTP ('12/Nov/2026:14:42:24 -0500'). Devolve 'HH' ou '??'.
    """
    # procura o primeiro padrao de hora HH:MM:SS na string
    # a hora (HH) e precedida por espaco (SSH) ou por dois-pontos (HTTP),
    # para nao apanhar por engano os digitos do ano (ex: 20[26]:14:42)
    m = re.search(r"[:\s](\d{2}):\d{2}:\d{2}", ts)
    return m.group(1) if m else "??"


def analisar_ssh(caminho, leitor):
    """Lê um log de SSH (clássico e/ou moderno) e devolve os eventos de falha."""
    eventos = []
    # o sshd moderno pode escrever 2 linhas para a mesma tentativa
    # (penalizacao + drop connection); guardamos (timestamp, ip) para nao contar 2 vezes
    vistos_moderno = set()
    with open(caminho, "r", errors="ignore") as f:
        for linha in f:
            # tenta primeiro o formato classico
            m = RE_SSH_CLASSICO.search(linha)
            detalhe = None
            if m:
                ip, ts = m.group("ip"), m.group("ts")
                detalhe = m.group("tipo").lower()
            else:
                # tenta os formatos modernos do journald
                m = RE_SSH_MODERNO.search(linha) or RE_SSH_PENALIZACAO.search(linha)
                if m:
                    ip, ts = m.group("ip"), m.group("ts")
                    if (ts, ip) in vistos_moderno:
                        continue
                    vistos_moderno.add((ts, ip))
                    detalhe = "tentativa com utilizador invalido"
            if detalhe:
                eventos.append({
                    "servico": "ssh",
                    "timestamp": ts,
                    "ip": ip,
                    "pais": pais_do_ip(leitor, ip),
                    "detalhe": detalhe,
                })
    return eventos


def analisar_http(caminho, leitor):
    """Lê o log de Apache/HTTP e devolve uma lista de pedidos."""
    eventos = []
    with open(caminho, "r", errors="ignore") as f:
        for linha in f:
            m = RE_HTTP.search(linha)
            if m:
                ip, estado = m.group("ip"), m.group("estado")
                eventos.append({
                    "servico": "http",
                    "timestamp": m.group("ts"),
                    "ip": ip,
                    "pais": pais_do_ip(leitor, ip),
                    # 4xx/5xx costumam indicar tentativas invalidas/suspeitas
                    "detalhe": f"HTTP {estado}: {m.group('pedido')}",
                })
    return eventos


def resumo(eventos):
    """Mostra top ofensores (IPs) e distribuição por hora no terminal."""
    contador_ip = Counter(e["ip"] for e in eventos)
    print("\n=== Top ofensores (IPs com mais eventos) ===")
    for ip, n in contador_ip.most_common(10):
        pais = next((e["pais"] for e in eventos if e["ip"] == ip), "?")
        print(f"  {ip:<16} {n:>4} eventos   pais: {pais}")

    contador_hora = Counter(hora_do_timestamp(e["timestamp"]) for e in eventos)
    print("\n=== Distribuicao por hora do dia ===")
    for hora in sorted(contador_hora):
        barra = "#" * contador_hora[hora]   # pequeno grafico ASCII
        print(f"  {hora}h  {contador_hora[hora]:>3}  {barra}")

    print(f"\n  TOTAL: {len(eventos)} eventos de {len(contador_ip)} IPs distintos")


def escrever_csv(eventos, caminho):
    """Grava todos os eventos num ficheiro CSV."""
    campos = ["servico", "timestamp", "ip", "pais", "detalhe"]
    with open(caminho, "w", newline="") as f:
        escritor = csv.DictWriter(f, fieldnames=campos)
        escritor.writeheader()
        escritor.writerows(eventos)
    print(f"\n[*] CSV escrito em: {caminho} ({len(eventos)} linhas)")


def grafico_png(eventos, caminho, n=5):
    """Gera um gráfico de barras PNG com os n IPs mais ativos (matplotlib)."""
    # importado aqui para o parser funcionar mesmo sem matplotlib instalado
    import matplotlib
    matplotlib.use("Agg")          # backend sem ecra
    import matplotlib.pyplot as plt

    top = Counter(e["ip"] for e in eventos).most_common(n)
    ips = [ip for ip, _ in top]
    valores = [v for _, v in top]

    plt.figure(figsize=(6, 3))
    plt.bar(ips, valores, color="#c0392b")
    plt.title("IPs com mais eventos")
    plt.ylabel("Nr. de eventos")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig(caminho, dpi=120)
    plt.close()
    print(f"[*] Grafico PNG gerado em: {caminho}")


def main():
    parser = argparse.ArgumentParser(description="Analisador de logs SSH e HTTP (Projeto LPD).")
    parser.add_argument("--ssh", help="caminho para o log de SSH (classico ou journald)")
    parser.add_argument("--http", help="caminho para o log Apache (ex: access.log)")
    parser.add_argument("-o", "--output", default="eventos_logs.csv",
                        help="ficheiro CSV de saida (default: eventos_logs.csv)")
    parser.add_argument("--png", help="caminho para gravar um grafico PNG dos top IPs")
    args = parser.parse_args()

    if not args.ssh and not args.http:
        parser.error("indique pelo menos um log: --ssh e/ou --http")

    leitor = abrir_geoip()
    if leitor is None:
        print("[i] GeoIP indisponivel (sem biblioteca/base de dados): pais = '?'")

    eventos = []
    if args.ssh:
        if not os.path.exists(args.ssh):
            print(f"[!] Log SSH nao encontrado: {args.ssh}")
        else:
            try:
                eventos += analisar_ssh(args.ssh, leitor)
            except PermissionError:
                print(f"[!] Sem permissao para ler o log SSH: {args.ssh}")
                print(f"    Da permissao de leitura com: sudo chmod +r {args.ssh}")
            except OSError as e:
                print(f"[!] Erro ao ler o log SSH {args.ssh}: {e}")
    if args.http:
        if not os.path.exists(args.http):
            print(f"[!] Log HTTP nao encontrado: {args.http}")
        else:
            try:
                eventos += analisar_http(args.http, leitor)
            except PermissionError:
                print(f"[!] Sem permissao para ler o log HTTP: {args.http}")
                print(f"    Da permissao de leitura com: sudo chmod +r {args.http}")
            except OSError as e:
                print(f"[!] Erro ao ler o log HTTP {args.http}: {e}")

    if not eventos:
        print("[-] Nenhum evento relevante encontrado.")
        return

    resumo(eventos)
    escrever_csv(eventos, args.output)
    if args.png:
        try:
            grafico_png(eventos, args.png)
        except ImportError:
            print("[!] matplotlib nao instalado; grafico PNG ignorado.")
            print("    Instala com: pip install matplotlib")

    if leitor is not None:
        leitor.close()


if __name__ == "__main__":
    main()
