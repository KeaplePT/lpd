# Honeypot HTTP

Simula um servico HTTP vulneravel com um portal de login FALSO. Regista todas
as interacoes: IP de origem, timestamp, metodo/caminho e credenciais tentadas.

## Uso
```
sudo python3 honeypot.py                 # porta 80 (precisa root)
python3 honeypot.py --porta 8088         # porta alternativa (sem root)
```
As interacoes sao gravadas em `honeypot.log` e alertadas no terminal. A pagina
de login nunca autentica; apenas recolhe as tentativas.

## Teste
```
curl http://127.0.0.1:8088/
curl -d "utilizador=admin&password=123456" http://127.0.0.1:8088/login
cat honeypot.log
```
