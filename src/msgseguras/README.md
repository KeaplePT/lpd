# Mensagens Seguras Cliente/Servidor

Troca de mensagens cifradas com chave simetrica (Fernet). Versao minima.

## Uso
```
python3 gerar_chave.py          # 1) gerar a chave partilhada (chave.key)
python3 msgserver.py --porta 5050   # 2) arrancar o servidor
python3 msgclient.py                # 3) cliente interativo
python3 msgclient.py -m "ola"       #    ou enviar uma mensagem e sair
```
A mesma `chave.key` tem de existir no cliente e no servidor. O Fernet garante
confidencialidade e integridade (deteta mensagens adulteradas).
