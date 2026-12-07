# Port Scanner TCP

Deteta e lista portos TCP abertos numa ou mais maquinas remotas, usando sockets.

## Uso
```
python3 portscanner.py <alvo> [-p PORTOS] [-t TIMEOUT]
python3 portscanner.py 127.0.0.1 -p 22,80,443,8080
python3 portscanner.py 192.168.1.1 192.168.1.2 -p 1-1024 -t 0.5
```
- `-p` aceita intervalos e listas: `20-25,80,443` (default `1-1024`).
- `-t` timeout por porto em segundos (default `0.5`).

## Como funciona
Para cada porto faz `connect_ex`; se devolver 0 a ligacao foi aceite e o porto
esta aberto. Tenta ainda descobrir o nome do servico (ex: 80 -> http).
