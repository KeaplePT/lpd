# Aplicação de Segurança Informática

Ferramentas de segurança em Python 3 para Kali Linux, usadas na linha de
comandos. Trabalho individual de Linguagens de Programação Dinâmicas.

## Como começar
```
cd src
python3 menu.py
```
O menu pede os parâmetros, mostra o comando e corre o módulo escolhido. Os
módulos também podem ser corridos sozinhos, como explica o README de cada pasta.

Para ver os módulos a correr uns a seguir aos outros:
```
bash demo.sh
```

## Módulos
| Pasta | O que faz |
|---|---|
| portscanner | Procura portos TCP abertos numa ou mais máquinas |
| floods | UDP flood e SYN flood para testes controlados |
| logparser | Analisa logs do SSH e do Apache e exporta CSV e gráfico |
| msgseguras | Mensagens cifradas entre cliente e servidor |
| passwordmanager | Guarda passwords cifradas com RSA e pede 2FA na consulta |
| honeypot | Página de login falsa que regista as tentativas de acesso |
| relatorio | Relatório em PDF e histórico em SQLite a partir do CSV |

O menu guarda o CSV, o gráfico, o PDF e a base de dados em `resultados/`. Essa
pasta não vai para o git.

## Dependências
```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```
O país de origem dos IPs só aparece se existir a base de dados
`/usr/share/GeoIP/GeoLite2-Country.mmdb`. Sem ela o país fica como `?`.

## Aviso
Os floods e o honeypot servem só para testes na própria máquina ou em
máquinas com autorização.
