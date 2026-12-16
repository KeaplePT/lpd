#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Password Manager com 2FA - Projeto LPD
---------------------------------------
Gestor simples de credenciais que guarda 3 campos por registo:
  URL / utilizador / password

Segurança:
  - Cada password é cifrada com criptografia ASSIMÉTRICA (RSA):
      * a CHAVE PÚBLICA cifra a password ao guardar;
      * a CHAVE PRIVADA decifra a password ao consultar.
  - O acesso à consulta das passwords exige 2FA (TOTP) com a biblioteca pyotp.
  - Os registos são guardados numa base de dados SQLite.

Operações: criar, atualizar, apagar, consultar (listar/ver).

Uso:
  python3 pwmanager.py init [--force]            # gera chaves RSA e segredo 2FA
  python3 pwmanager.py add URL USER              # cria registo (pede a password)
  python3 pwmanager.py list                      # lista registos (sem passwords)
  python3 pwmanager.py get <id>                  # consulta (pede código 2FA)
  python3 pwmanager.py update <id> --pass        # atualiza (pede a password nova)
  python3 pwmanager.py delete <id>               # apaga"""

import argparse
import sqlite3     # base de dados local
import os
import base64      # converter bytes cifrados em texto para guardar na BD
import getpass     # ler a password sem a mostrar nem a deixar no historico
import sys

import pyotp       # geracao/validacao de codigos 2FA (TOTP)
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes

# Caminhos dos ficheiros (na mesma pasta do script)
PASTA = os.path.dirname(os.path.abspath(__file__))
BD = os.path.join(PASTA, "cofre.db")                  # base de dados
CHAVE_PRIV = os.path.join(PASTA, "chave_privada.pem")  # chave RSA privada
CHAVE_PUB = os.path.join(PASTA, "chave_publica.pem")   # chave RSA publica
SEGREDO_2FA = os.path.join(PASTA, "segredo_2fa.txt")   # segredo partilhado TOTP


# ---------------------------------------------------------------------------
# Inicializacao: criar chaves RSA, segredo 2FA e base de dados
# ---------------------------------------------------------------------------
def init(forcar=False):
    # 0) Nao deixar apagar um cofre que ja existe: com chaves novas as
    #    passwords antigas deixavam de se conseguir decifrar
    if os.path.exists(CHAVE_PRIV) and not forcar:
        print("[!] Ja existe um cofre nesta pasta (chave_privada.pem).")
        print("    Correr init outra vez trocava as chaves e as passwords guardadas")
        print("    deixavam de se conseguir decifrar. Use 'init --force' para")
        print("    recomecar do zero (apaga tambem os registos).")
        return
    if forcar and os.path.exists(BD):
        os.remove(BD)   # registos antigos ja nao servem com chaves novas

    # 1) Gerar par de chaves RSA (2048 bits e seguro e rapido o suficiente)
    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # guardar a chave privada em formato PEM (sem password neste exemplo)
    with open(CHAVE_PRIV, "wb") as f:
        f.write(chave.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    # guardar a chave publica correspondente
    with open(CHAVE_PUB, "wb") as f:
        f.write(chave.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    os.chmod(CHAVE_PRIV, 0o600)   # so o dono pode ler a chave privada

    # 2) Gerar segredo 2FA (base32) e mostrar o URL para apps de autenticacao
    segredo = pyotp.random_base32()
    with open(SEGREDO_2FA, "w") as f:
        f.write(segredo)
    os.chmod(SEGREDO_2FA, 0o600)
    uri = pyotp.totp.TOTP(segredo).provisioning_uri(
        name="cofre-lpd", issuer_name="PasswordManager LPD")
    print("[*] Chaves RSA geradas:", CHAVE_PRIV, "e", CHAVE_PUB)
    print("[*] Segredo 2FA:", segredo)
    print("[*] Configure a app de autenticacao com este URI:")
    print("   ", uri)

    # 3) Criar a tabela da base de dados
    conn = sqlite3.connect(BD)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS registos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            utilizador TEXT NOT NULL,
            password_cifrada TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()
    print("[*] Base de dados criada em:", BD)


# ---------------------------------------------------------------------------
# Funcoes auxiliares de cifra/decifra
# ---------------------------------------------------------------------------
def verificar_init():
    """Sai com uma mensagem clara se o cofre ainda nao foi criado."""
    if not (os.path.exists(CHAVE_PUB) and os.path.exists(BD)):
        print("[!] Cofre nao inicializado. Corra primeiro: python3 pwmanager.py init")
        sys.exit(1)


def pedir_password():
    """Pede a password duas vezes sem a mostrar no ecra."""
    while True:
        p1 = getpass.getpass("Password: ")
        if not p1:
            print("[-] A password nao pode ficar vazia.")
            continue
        if p1 == getpass.getpass("Repita a password: "):
            return p1
        print("[-] As passwords nao coincidem, tente outra vez.")


def carregar_chave_publica():
    with open(CHAVE_PUB, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def carregar_chave_privada():
    with open(CHAVE_PRIV, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def cifrar(password_texto):
    """Cifra a password com a chave pública e devolve texto base64."""
    pub = carregar_chave_publica()
    cifrado = pub.encrypt(
        password_texto.encode(),
        # OAEP e o esquema de preenchimento recomendado para RSA
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None),
    )
    return base64.b64encode(cifrado).decode()


def decifrar(password_b64):
    """Decifra (base64 -> bytes -> texto) usando a chave privada."""
    priv = carregar_chave_privada()
    cifrado = base64.b64decode(password_b64)
    try:
        texto = priv.decrypt(
            cifrado,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None),
        )
    except ValueError:
        # acontece quando a chave privada nao e a que cifrou este registo
        return "<nao foi possivel decifrar: a chave privada nao corresponde>"
    return texto.decode()


def pedir_2fa():
    """Pede um código 2FA ao utilizador e valida-o. Devolve True/False."""
    if not os.path.exists(SEGREDO_2FA):
        print("[!] 2FA nao configurado. Corra 'init' primeiro.")
        return False
    with open(SEGREDO_2FA) as f:
        segredo = f.read().strip()
    totp = pyotp.TOTP(segredo)
    codigo = input("Introduza o codigo 2FA (6 digitos): ").strip()
    # verify aceita uma janela de tolerancia de +-1 intervalo (30s)
    if totp.verify(codigo, valid_window=1):
        return True
    print("[-] Codigo 2FA invalido.")
    return False


# ---------------------------------------------------------------------------
# Operacoes CRUD
# ---------------------------------------------------------------------------
def add(url, utilizador, password):
    conn = sqlite3.connect(BD)
    conn.execute("INSERT INTO registos (url, utilizador, password_cifrada) VALUES (?,?,?)",
                 (url, utilizador, cifrar(password)))  # password cifrada antes de guardar
    conn.commit()
    conn.close()
    print(f"[*] Registo criado para {url} ({utilizador}).")


def listar():
    """Lista os registos SEM revelar as passwords."""
    conn = sqlite3.connect(BD)
    linhas = conn.execute("SELECT id, url, utilizador FROM registos").fetchall()
    conn.close()
    if not linhas:
        print("[-] Sem registos.")
        return
    print("ID  URL                        UTILIZADOR")
    for id_, url, user in linhas:
        print(f"{id_:<3} {url:<26} {user}")


def get(id_):
    """Consulta um registo e revela a password (exige 2FA)."""
    if not pedir_2fa():                 # protege a visualizacao com 2FA
        return
    conn = sqlite3.connect(BD)
    linha = conn.execute(
        "SELECT url, utilizador, password_cifrada FROM registos WHERE id=?",
        (id_,)).fetchone()
    conn.close()
    if not linha:
        print("[-] Registo nao encontrado.")
        return
    url, user, pw_cifrada = linha
    print(f"URL:         {url}")
    print(f"Utilizador:  {user}")
    print(f"Password:    {decifrar(pw_cifrada)}")   # decifra so na consulta


def update(id_, nova_url, novo_user, nova_pass):
    conn = sqlite3.connect(BD)
    atual = conn.execute("SELECT url, utilizador FROM registos WHERE id=?", (id_,)).fetchone()
    if not atual:
        print("[-] Registo nao encontrado.")
        conn.close()
        return
    url = nova_url if nova_url else atual[0]
    user = novo_user if novo_user else atual[1]
    if nova_pass:
        conn.execute("UPDATE registos SET url=?, utilizador=?, password_cifrada=? WHERE id=?",
                     (url, user, cifrar(nova_pass), id_))
    else:
        conn.execute("UPDATE registos SET url=?, utilizador=? WHERE id=?", (url, user, id_))
    conn.commit()
    conn.close()
    print(f"[*] Registo {id_} atualizado.")


def delete(id_):
    conn = sqlite3.connect(BD)
    cur = conn.execute("DELETE FROM registos WHERE id=?", (id_,))
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        print(f"[-] Registo {id_} nao encontrado, nada foi apagado.")
    else:
        print(f"[*] Registo {id_} apagado.")


def main():
    parser = argparse.ArgumentParser(description="Password Manager com 2FA (Projeto LPD).")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_init = sub.add_parser("init", help="gerar chaves, 2FA e base de dados")
    p_init.add_argument("--force", action="store_true",
                        help="recomecar do zero mesmo que ja exista um cofre")

    p_add = sub.add_parser("add", help="criar registo")
    p_add.add_argument("url")
    p_add.add_argument("utilizador")
    # a password deixou de ir na linha de comandos porque ficava no historico da shell

    sub.add_parser("list", help="listar registos (sem passwords)")

    p_get = sub.add_parser("get", help="consultar registo (pede 2FA)")
    p_get.add_argument("id", type=int)

    p_up = sub.add_parser("update", help="atualizar registo")
    p_up.add_argument("id", type=int)
    p_up.add_argument("--url")
    p_up.add_argument("--user")
    p_up.add_argument("--pass", dest="passwd", action="store_true",
                      help="pedir uma password nova")

    p_del = sub.add_parser("delete", help="apagar registo")
    p_del.add_argument("id", type=int)

    args = parser.parse_args()

    if args.comando == "init":
        init(args.force)
        return
    verificar_init()
    if args.comando == "add":
        add(args.url, args.utilizador, pedir_password())
    elif args.comando == "list":
        listar()
    elif args.comando == "get":
        get(args.id)
    elif args.comando == "update":
        update(args.id, args.url, args.user,
               pedir_password() if args.passwd else None)
    elif args.comando == "delete":
        delete(args.id)


if __name__ == "__main__":
    main()
