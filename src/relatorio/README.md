# Gerador de Relatorios PDF

Le o CSV de eventos do logparser e gera um relatorio de seguranca em PDF, com
resumo, grafico de barras (matplotlib), estatisticas por servico e por hora e a
tabela dos eventos mais recentes, ordenados por data (reportlab).

Com `--db` os eventos ficam tambem guardados numa base de dados SQLite. Eventos
repetidos nao sao inseridos outra vez, por isso a base de dados vai juntando o
historico de varias execucoes.

## Uso
```
python3 relatorio.py eventos.csv -o relatorio_seguranca.pdf
python3 relatorio.py eventos.csv -o relatorio_seguranca.pdf --db eventos.db
sqlite3 eventos.db "SELECT servico, COUNT(*) FROM eventos GROUP BY servico"
```
Requer `reportlab` e `matplotlib` (ver requirements.txt / venv do projeto).

Codigos de saida: 0 se correu bem, 1 em erro de entrada ou saida, 2 se faltar
uma biblioteca.
