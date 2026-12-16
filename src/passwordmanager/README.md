# Password Manager com 2FA

Guarda URL/utilizador/password em SQLite, com passwords cifradas por RSA
(chave publica cifra, privada decifra) e consulta protegida por 2FA (TOTP).

## Uso
```
python3 pwmanager.py init                 # gera chaves RSA, segredo 2FA e BD
python3 pwmanager.py init --force         # recomeca do zero (apaga o cofre)
python3 pwmanager.py add URL USER          # criar registo (pede a password)
python3 pwmanager.py list                  # listar (sem passwords)
python3 pwmanager.py get <id>              # consultar (pede codigo 2FA)
python3 pwmanager.py update <id> --pass    # atualizar (pede a password nova)
python3 pwmanager.py delete <id>           # apagar
```
No `init` e mostrado um URI `otpauth://` para configurar a app de autenticacao
(Google Authenticator, etc.). O codigo de 6 digitos e pedido ao consultar.

A password nunca e escrita na linha de comandos, por isso nao fica no
historico da shell (`~/.zsh_history`). O `init` recusa correr se ja existir
um cofre, para nao trocar as chaves e perder as passwords guardadas.
