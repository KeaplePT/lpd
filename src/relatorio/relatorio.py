#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gerador de Relatórios de Segurança em PDF - Projeto LPD
--------------------------------------------------------
Lê o CSV de eventos produzido pelo logparser e gera um relatório de
segurança em PDF, com:
  - um resumo (total de eventos, IPs distintos, período analisado);
  - um gráfico de barras com os IPs mais ativos (matplotlib);
  - estatísticas por serviço e por hora do dia;
  - uma tabela com os eventos mais recentes (ordenados por data).

Opcionalmente guarda os eventos numa base de dados SQLite (--db), sem
duplicar eventos que já lá estejam, para manter um histórico entre
várias execuções.

Dependências: reportlab, matplotlib (ver requirements.txt).

Uso:
  python3 relatorio.py eventos.csv -o relatorio_seguranca.pdf
  python3 relatorio.py eventos.csv -o relatorio.pdf --db eventos.db"""

import argparse
import csv
import os
import sqlite3
import sys
from collections import Counter
from datetime import datetime
from xml.sax.saxutils import escape

try:
    import matplotlib
    matplotlib.use("Agg")   # backend sem interface grafica (gera imagem em ficheiro)
    import matplotlib.pyplot as plt
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Image,
                                    Table, TableStyle)
    from reportlab.lib.styles import getSampleStyleSheet
except ImportError as erro:
    print(f"[!] Falta uma biblioteca: {erro.name}")
    print("    Instalar com: sudo apt install python3-reportlab python3-matplotlib")
    sys.exit(2)

CAMPOS = ["servico", "timestamp", "ip", "pais", "detalhe"]


def ler_eventos(caminho_csv):
    """Lê o CSV e devolve a lista de eventos. Falha se faltarem colunas."""
    with open(caminho_csv, newline="", encoding="utf-8", errors="replace") as f:
        leitor = csv.DictReader(f)
        em_falta = [c for c in ["servico", "timestamp", "ip", "detalhe"]
                    if c not in (leitor.fieldnames or [])]
        if em_falta:
            raise ValueError("colunas em falta: " + ", ".join(em_falta))
        eventos = list(leitor)
    for e in eventos:
        e.setdefault("pais", "?")
        e["pais"] = e["pais"] or "?"
    return eventos


def para_datetime(ts):
    """Converte o timestamp do SSH ('Dec 20 15:53:52') ou do Apache
    ('20/Dec/2026:15:53:52 -0500') para datetime. Devolve None se falhar."""
    try:
        return datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    except ValueError:
        pass
    agora = datetime.now()
    try:
        # o syslog nao traz o ano: assume o ano atual, ou o anterior se ficar no futuro
        d = datetime.strptime(f"{agora.year} {ts}", "%Y %b %d %H:%M:%S")
        return d.replace(year=agora.year - 1) if d > agora else d
    except ValueError:
        return None


def ordenar_por_data(eventos):
    """Ordena os eventos do mais antigo para o mais recente."""
    for e in eventos:
        e["_dt"] = para_datetime(e["timestamp"])
    return sorted(eventos, key=lambda e: e["_dt"] or datetime.min)


def guardar_sqlite(eventos, caminho_db):
    """Guarda os eventos em SQLite. Devolve (novos, total na base de dados)."""
    # pode haver varios eventos iguais no mesmo segundo: o numero de ordem
    # distingue-os, e importar o mesmo CSV outra vez continua a nao duplicar
    vistos = Counter()
    linhas = []
    agora = datetime.now().isoformat(timespec="seconds")
    for e in eventos:
        chave = (e["servico"], e["timestamp"], e["ip"], e["detalhe"])
        vistos[chave] += 1
        data = e["_dt"].isoformat() if e["_dt"] else None
        linhas.append((e["servico"], e["timestamp"], e["ip"], e["pais"],
                       e["detalhe"], vistos[chave], data, agora))

    con = sqlite3.connect(caminho_db)
    con.execute("""CREATE TABLE IF NOT EXISTS eventos (
                       servico TEXT, timestamp TEXT, ip TEXT, pais TEXT, detalhe TEXT,
                       ordem INTEGER, data TEXT, importado_em TEXT,
                       UNIQUE (servico, timestamp, ip, detalhe, ordem))""")
    antes = con.total_changes
    con.executemany(
        "INSERT OR IGNORE INTO eventos VALUES (?, ?, ?, ?, ?, ?, ?, ?)", linhas)
    con.commit()
    novos = con.total_changes - antes
    total = con.execute("SELECT COUNT(*) FROM eventos").fetchone()[0]
    con.close()
    return novos, total


def grafico_top_ips(eventos, caminho_png, n=5):
    """Gera um gráfico de barras com os n IPs mais ativos."""
    top = Counter(e["ip"] for e in eventos).most_common(n)
    ips = [ip for ip, _ in top]
    valores = [v for _, v in top]

    plt.figure(figsize=(6, 3))
    plt.bar(ips, valores, color="#c0392b", width=0.5)
    plt.title("IPs com mais eventos")
    plt.ylabel("Nr. de eventos")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig(caminho_png, dpi=200)   # mais resolucao para dar zoom no PDF
    plt.close()


def tabela(linhas, larguras):
    """Cria uma tabela com o estilo usado no relatório."""
    t = Table(linhas, colWidths=larguras, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#ecf0f1")]),
    ]))
    return t


def gerar_pdf(eventos, caminho_pdf, caminho_png, info_db=None):
    """Monta o PDF com resumo, gráfico, estatísticas e tabela de eventos."""
    estilos = getSampleStyleSheet()
    pequeno = estilos["BodyText"].clone("pequeno", fontSize=7, leading=8.5)
    doc = SimpleDocTemplate(caminho_pdf, pagesize=A4)
    elementos = []

    elementos.append(Paragraph("Relatório de Segurança - Projeto LPD", estilos["Title"]))
    elementos.append(Paragraph(
        "Gerado em " + datetime.now().strftime("%Y-%m-%d %H:%M"), estilos["Normal"]))
    elementos.append(Spacer(1, 0.5 * cm))

    # Resumo
    datas = [e["_dt"] for e in eventos if e["_dt"]]
    resumo = (f"Total de eventos analisados: <b>{len(eventos)}</b><br/>"
              f"IPs distintos: <b>{len(set(e['ip'] for e in eventos))}</b>")
    if datas:
        resumo += (f"<br/>Período: <b>{min(datas):%Y-%m-%d %H:%M}</b> a "
                   f"<b>{max(datas):%Y-%m-%d %H:%M}</b>")
    if info_db:
        resumo += (f"<br/>Base de dados SQLite: <b>{escape(info_db[0])}</b> "
                   f"({info_db[1]} eventos novos, {info_db[2]} no histórico)")
    elementos.append(Paragraph(resumo, estilos["Normal"]))
    elementos.append(Spacer(1, 0.5 * cm))

    # Grafico (mantem a proporcao 6x3 da figura)
    if os.path.exists(caminho_png):
        elementos.append(Image(caminho_png, width=14 * cm, height=7 * cm))
        elementos.append(Spacer(1, 0.5 * cm))

    # Estatisticas por servico e por hora, lado a lado
    por_servico = Counter(e["servico"] for e in eventos).most_common()
    por_hora = sorted(Counter(e["_dt"].hour for e in eventos if e["_dt"]).items())
    t_serv = tabela([["Serviço", "Eventos"]] + [[s, n] for s, n in por_servico],
                    [3 * cm, 2 * cm])
    t_hora = tabela([["Hora", "Eventos"]] + [[f"{h:02d}h", n] for h, n in por_hora],
                    [2 * cm, 2 * cm])
    elementos.append(Paragraph("Estatísticas", estilos["Heading2"]))
    elementos.append(Table([[t_serv, t_hora]], hAlign="LEFT",
                           style=[("VALIGN", (0, 0), (-1, -1), "TOP")]))
    elementos.append(Spacer(1, 0.5 * cm))

    # Tabela com os 10 eventos mais recentes (o detalhe e escapado porque
    # pode trazer caracteres como < e & vindos de pedidos HTTP)
    elementos.append(Paragraph("Eventos mais recentes (últimos 10)", estilos["Heading2"]))
    linhas = [["Serviço", "Data", "IP", "País", "Detalhe"]]
    for e in eventos[-10:][::-1]:
        data = f"{e['_dt']:%Y-%m-%d %H:%M:%S}" if e["_dt"] else e["timestamp"]
        linhas.append([e["servico"], data, e["ip"], e["pais"],
                       Paragraph(escape(e["detalhe"][:120]), pequeno)])
    elementos.append(tabela(linhas, [1.5 * cm, 3.2 * cm, 2.8 * cm, 1.2 * cm, 7.3 * cm]))

    doc.build(elementos)


def main():
    parser = argparse.ArgumentParser(description="Gerador de relatorio de seguranca em PDF (Projeto LPD).")
    parser.add_argument("csv", help="ficheiro CSV de eventos (do logparser)")
    parser.add_argument("-o", "--output", default="relatorio_seguranca.pdf",
                        help="PDF de saida (default: relatorio_seguranca.pdf)")
    parser.add_argument("--db", help="guarda tambem os eventos nesta base de dados SQLite")
    args = parser.parse_args()

    if not os.path.isfile(args.csv):
        print(f"[!] CSV nao encontrado: {args.csv}")
        return 1
    pasta = os.path.dirname(os.path.abspath(args.output))
    if not os.path.isdir(pasta):
        print(f"[!] A pasta de saida nao existe: {pasta}")
        return 1

    try:
        eventos = ler_eventos(args.csv)
    except ValueError as erro:
        print(f"[!] {args.csv} nao e um CSV do logparser ({erro})")
        return 1
    if not eventos:
        print("[-] CSV sem eventos, nada para reportar.")
        return 1

    eventos = ordenar_por_data(eventos)
    sem_data = sum(1 for e in eventos if e["_dt"] is None)
    if sem_data:
        print(f"[i] {sem_data} eventos com data em formato desconhecido (ficam no inicio)")

    info_db = None
    if args.db:
        try:
            novos, total = guardar_sqlite(eventos, args.db)
        except sqlite3.Error as erro:
            print(f"[!] Erro na base de dados {args.db}: {erro}")
            return 1
        info_db = (args.db, novos, total)
        print(f"[*] SQLite {args.db}: {novos} eventos novos, {total} no historico")

    png = os.path.splitext(args.output)[0] + "_grafico.png"
    try:
        grafico_top_ips(eventos, png)
        gerar_pdf(eventos, args.output, png, info_db)
    except OSError as erro:
        print(f"[!] Nao foi possivel escrever o relatorio: {erro}")
        return 1
    print(f"[*] Relatorio PDF gerado em: {args.output} ({len(eventos)} eventos)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
