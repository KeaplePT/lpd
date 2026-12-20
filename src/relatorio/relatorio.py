#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gerador de Relatórios de Segurança em PDF - Projeto LPD
--------------------------------------------------------
Lê o CSV de eventos produzido pelo logparser e gera um relatório de
segurança em PDF, com:
  - um resumo (total de eventos, IPs distintos);
  - um gráfico de barras com os IPs mais ativos (matplotlib);
  - uma tabela com os eventos mais recentes.

Cumpre o requisito do enunciado: "produção de relatórios de segurança em
formato PDF" e uso de matplotlib para gráficos com estatísticas.

Dependências: reportlab, matplotlib (ver requirements.txt).

Uso:
  python3 relatorio.py eventos_logs.csv -o relatorio_seguranca.pdf"""

import argparse
import csv
import os
from collections import Counter
from datetime import datetime

import matplotlib
matplotlib.use("Agg")   # backend sem interface grafica (gera imagem em ficheiro)
import matplotlib.pyplot as plt

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Image,
                                Table, TableStyle)
from reportlab.lib.styles import getSampleStyleSheet


def ler_eventos(caminho_csv):
    """Lê o CSV e devolve a lista de eventos (lista de dicionários)."""
    with open(caminho_csv, newline="") as f:
        return list(csv.DictReader(f))


def grafico_top_ips(eventos, caminho_png, n=5):
    """Gera um gráfico de barras com os n IPs mais ativos."""
    contador = Counter(e["ip"] for e in eventos)
    top = contador.most_common(n)
    ips = [ip for ip, _ in top]
    valores = [v for _, v in top]

    plt.figure(figsize=(6, 3))
    plt.bar(ips, valores, color="#c0392b")      # barras vermelhas
    plt.title("IPs com mais eventos")
    plt.ylabel("Nr. de eventos")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig(caminho_png, dpi=120)            # grava o grafico como imagem
    plt.close()


def gerar_pdf(eventos, caminho_pdf, caminho_png):
    """Monta o PDF com resumo, gráfico e tabela de eventos."""
    estilos = getSampleStyleSheet()
    doc = SimpleDocTemplate(caminho_pdf, pagesize=A4)
    elementos = []   # lista de blocos que compoem o documento

    # Titulo e data
    elementos.append(Paragraph("Relatorio de Seguranca - Projeto LPD", estilos["Title"]))
    elementos.append(Paragraph(
        "Gerado em " + datetime.now().strftime("%Y-%m-%d %H:%M"), estilos["Normal"]))
    elementos.append(Spacer(1, 0.5 * cm))

    # Resumo
    n_eventos = len(eventos)
    n_ips = len(set(e["ip"] for e in eventos))
    elementos.append(Paragraph(
        f"Total de eventos analisados: <b>{n_eventos}</b><br/>"
        f"IPs distintos: <b>{n_ips}</b>", estilos["Normal"]))
    elementos.append(Spacer(1, 0.5 * cm))

    # Grafico
    if os.path.exists(caminho_png):
        elementos.append(Image(caminho_png, width=14 * cm, height=7 * cm))
        elementos.append(Spacer(1, 0.5 * cm))

    # Tabela com os 10 eventos mais recentes
    elementos.append(Paragraph("Eventos (ultimos 10):", estilos["Heading2"]))
    cabecalho = ["Servico", "Timestamp", "IP", "Detalhe"]
    linhas = [cabecalho]
    for e in eventos[-10:]:
        linhas.append([e["servico"], e["timestamp"], e["ip"], e["detalhe"][:40]])
    tabela = Table(linhas, colWidths=[2 * cm, 4 * cm, 3.5 * cm, 6 * cm])
    tabela.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#ecf0f1")]),
    ]))
    elementos.append(tabela)

    doc.build(elementos)   # escreve o PDF em disco
    print(f"[*] Relatorio PDF gerado em: {caminho_pdf}")


def main():
    parser = argparse.ArgumentParser(description="Gerador de relatorio de seguranca em PDF (Projeto LPD).")
    parser.add_argument("csv", help="ficheiro CSV de eventos (do logparser)")
    parser.add_argument("-o", "--output", default="relatorio_seguranca.pdf",
                        help="PDF de saida (default: relatorio_seguranca.pdf)")
    args = parser.parse_args()

    if not os.path.exists(args.csv):
        print(f"[!] CSV nao encontrado: {args.csv}")
        return

    eventos = ler_eventos(args.csv)
    if not eventos:
        print("[-] CSV sem eventos.")
        return

    png = os.path.splitext(args.output)[0] + "_grafico.png"
    grafico_top_ips(eventos, png)        # cria o grafico
    gerar_pdf(eventos, args.output, png)  # monta o PDF


if __name__ == "__main__":
    main()
