# Honeypot HTTP

Simula um servico HTTP vulneravel com um portal de login FALSO. Regista todas
as interacoes: IP de origem, timestamp, metodo/caminho e credenciais tentadas.

## Uso
```
python3 honeypot.py                      # porta 80 (noutras distros pode precisar de sudo)
python3 honeypot.py --porta 8088         # porta alternativa
```
As interacoes sao gravadas em `honeypot.log` (com o User-Agent) e alertadas no
terminal. Responde tambem a HEAD e o cabecalho Server diz sempre Apache. A pagina
de login nunca autentica; apenas recolhe as tentativas.

## Teste
```
curl http://127.0.0.1:8088/
curl -d "utilizador=admin&password=123456" http://127.0.0.1:8088/login
cat honeypot.log
```

As quebras de linha nos campos sao escritas como `\n`, para um atacante nao
conseguir criar linhas falsas no log.
