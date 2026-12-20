# Gerador de Relatorios PDF

Le o CSV de eventos do logparser e gera um relatorio de seguranca em PDF, com
resumo, grafico de barras (matplotlib) e tabela dos eventos recentes (reportlab).

## Uso
```
python3 relatorio.py eventos.csv -o relatorio_seguranca.pdf
```
Requer `reportlab` e `matplotlib` (ver requirements.txt / venv do projeto).
