#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Menu interativo do Projeto LPD
--------------------------------
Ponto de entrada da aplicação. Mostra uma lista numerada com as ferramentas
e corre cada uma sem ser preciso escrever o comando à mão.

O menu não repete a lógica dos módulos: pede os parâmetros, mostra o comando
e chama o script que já existe em cada pasta. O CSV, o gráfico, o PDF e a base
de dados ficam na pasta resultados/.

Uso:
  python3 menu.py"""

import os
import subprocess
import sys

# pasta onde estao o menu.py e as pastas dos modulos
RAIZ = os.path.dirname(os.path.abspath(__file__))
RESULTADOS = os.path.join(RAIZ, "resultados")
EXEMPLOS = os.path.join(RAIZ, "logparser", "exemplos")
# mesmo interpretador com que o menu foi lancado (funciona com ou sem venv)
PY = sys.executable


# ---------------------------------------------------------------------------
# Funcoes auxiliares
# ---------------------------------------------------------------------------
def correr(script, *args, usa_sudo=False):
    """Mostra o comando e corre um script do projeto."""
    cmd = [PY, os.path.join(RAIZ, script), *args]
    if usa_sudo:
        cmd.insert(0, "sudo")
    print("\n[menu] A executar: " + " ".join(cmd) + "\n")
    try:
        # lista de argumentos e sem shell: o que o utilizador escreve
        # nunca e interpretado como um comando
        subprocess.run(cmd)
    except KeyboardInterrupt:
        # Ctrl+C para o modulo (ex: honeypot) e volta ao menu
        print("\n[menu] Interrompido, de volta ao menu.")
    except OSError as erro:
        print(f"[!] Nao foi possivel executar: {erro}")


def pergunta(texto, omissao=None):
    """Pede um valor. Enter aceita o valor por omissao, se existir."""
    while True:
        sufixo = f" [{omissao}]" if omissao is not None else ""
        resposta = input(f"{texto}{sufixo}: ").strip()
        if resposta.startswith("-"):
            # seria lido pelo modulo como uma opcao e nao como um valor
            print("[!] O valor nao pode comecar por '-'.")
        elif resposta:
            return resposta
        elif omissao is not None:
            return omissao
        else:
            print("[!] Este valor e obrigatorio.")


def pergunta_numero(texto, omissao=None, minimo=1, maximo=None):
    """Pede um numero inteiro e repete ate ser valido. Devolve texto."""
    while True:
        resposta = pergunta(texto, omissao)
        # isascii: isdigit sozinho tambem aceita simbolos como o 2 pequeno
        if resposta.isascii() and resposta.isdigit():
            numero = int(resposta)
            if numero >= minimo and (maximo is None or numero <= maximo):
                return str(numero)
        limite = f"entre {minimo} e {maximo}" if maximo else f"a partir de {minimo}"
        print(f"[!] Escreva um numero inteiro {limite}.")


def pergunta_porta(texto, omissao):
    return pergunta_numero(texto, omissao, maximo=65535)


def confirma(texto):
    """Pergunta de sim ou nao. So 's' conta como sim."""
    return input(f"{texto} (s/N): ").strip().lower() == "s"


def submenu(titulo, opcoes, saida="Voltar"):
    """Mostra um menu numerado e corre a funcao escolhida ate se escolher 0.

    opcoes e um dicionario: numero -> (descricao, funcao)."""
    while True:
        print("\n" + "=" * 54)
        print(f"  {titulo}")
        print("=" * 54)
        for numero, (descricao, _) in opcoes.items():
            print(f"  {numero}) {descricao}")
        print(f"  0) {saida}")
        escolha = input("Opcao: ").strip()
        if escolha == "0":
            return
        if escolha in opcoes:
            opcoes[escolha][1]()
        else:
            print("[!] Opcao invalida.")


# ---------------------------------------------------------------------------
# Rede
# ---------------------------------------------------------------------------
def op_portscanner():
    # split: o port scanner aceita varias maquinas separadas por espaco
    alvos = pergunta("Alvo ou alvos, separados por espaco", "127.0.0.1").split()
    portos = pergunta("Portos", "1-1024")
    correr("portscanner/portscanner.py", "-p", portos, "--", *alvos)


def op_udpflood():
    ip = pergunta("IP alvo (proprio ou autorizado)", "127.0.0.1")
    porta = pergunta_porta("Porta UDP", "9999")
    numero = pergunta_numero("Numero de pacotes", "50")
    # sem --forcar: o modulo pede sempre a confirmacao de autorizacao
    correr("floods/udpflood.py", ip, porta, "-n", numero)


def op_synflood():
    ip = pergunta("IP alvo (proprio ou autorizado)", "127.0.0.1")
    porta = pergunta_porta("Porta TCP", "80")
    numero = pergunta_numero("Numero de pacotes", "20")
    # o scapy precisa de root para criar pacotes em bruto
    correr("floods/synflood.py", ip, porta, "-n", numero, usa_sudo=True)


def op_honeypot():
    porta = pergunta_porta("Porta do honeypot", "8088")
    print("[menu] Ctrl+C para parar o honeypot e voltar ao menu.")
    correr("honeypot/honeypot.py", "--porta", porta)


# ---------------------------------------------------------------------------
# Logs e relatorio
# ---------------------------------------------------------------------------
def recolher_logs():
    """Copia os logs do SSH e do Apache desta maquina para resultados/.

    Devolve os dois caminhos. O sudo e preciso para ler os logs do sistema."""
    ssh = os.path.join(RESULTADOS, "ssh.log")
    http = os.path.join(RESULTADOS, "apache.log")
    comandos = {
        # nas versoes recentes do OpenSSH parte das mensagens vem do sshd-session
        ssh: ["sudo", "journalctl", "_COMM=sshd", "_COMM=sshd-session",
              "-o", "short", "--no-pager"],
        http: ["sudo", "cat", "/var/log/apache2/access.log"],
    }
    for destino, cmd in comandos.items():
        print("[menu] A recolher: " + " ".join(cmd))
        try:
            with open(destino, "w") as f:
                resultado = subprocess.run(cmd, stdout=f)
            if resultado.returncode != 0:
                print("[!] Nao foi possivel recolher este log.")
        except OSError as erro:
            print(f"[!] Nao foi possivel recolher este log: {erro}")
    return ssh, http


def op_logparser():
    print("  1) Logs desta maquina (SSH e Apache, pede sudo)")
    print("  2) Logs de exemplo")
    print("  3) Indicar os ficheiros")
    origem = pergunta_numero("Origem dos logs", "1", maximo=3)
    if origem == "1":
        ssh, http = recolher_logs()
    elif origem == "2":
        ssh = os.path.join(EXEMPLOS, "ssh_exemplo.txt")
        http = os.path.join(EXEMPLOS, "apache_exemplo.txt")
    else:
        ssh = os.path.expanduser(pergunta("Log do SSH"))
        http = os.path.expanduser(pergunta("Log do Apache"))
    correr("logparser/logparser.py", "--ssh", ssh, "--http", http,
           "-o", os.path.join(RESULTADOS, "eventos.csv"),
           "--png", os.path.join(RESULTADOS, "top_ips.png"))


def op_relatorio():
    csv = os.path.join(RESULTADOS, "eventos.csv")
    if not os.path.exists(csv):
        print("[!] Ainda nao ha eventos. Corra primeiro o analisador de logs.")
        return
    correr("relatorio/relatorio.py", csv,
           "-o", os.path.join(RESULTADOS, "relatorio_seguranca.pdf"),
           "--db", os.path.join(RESULTADOS, "eventos.db"))


# ---------------------------------------------------------------------------
# Mensagens seguras
# ---------------------------------------------------------------------------
def msg_chave():
    chave = os.path.join(RAIZ, "msgseguras", "chave.key")
    if os.path.exists(chave) and not confirma("Ja existe uma chave. Substituir?"):
        return
    correr("msgseguras/gerar_chave.py")


def msg_servidor():
    porta = pergunta_porta("Porta", "5050")
    print("[menu] Abra o menu noutro terminal para usar o cliente.")
    print("[menu] Ctrl+C para parar o servidor e voltar ao menu.")
    correr("msgseguras/msgserver.py", "--porta", porta)


def msg_cliente():
    host = pergunta("IP do servidor", "127.0.0.1")
    porta = pergunta_porta("Porta", "5050")
    print("[menu] Escreva 'sair' para terminar a conversa.")
    correr("msgseguras/msgclient.py", "--host", host, "--porta", porta)


def op_mensagens():
    submenu("Mensagens seguras", {
        "1": ("Gerar a chave partilhada", msg_chave),
        "2": ("Arrancar o servidor", msg_servidor),
        "3": ("Abrir o cliente", msg_cliente),
    })


# ---------------------------------------------------------------------------
# Password manager
# ---------------------------------------------------------------------------
def cofre(*args):
    correr("passwordmanager/pwmanager.py", *args)


def pw_criar():
    url = pergunta("URL")
    utilizador = pergunta("Utilizador")
    cofre("add", url, utilizador)   # a password e pedida pelo modulo


def pw_atualizar():
    args = ["update", pergunta_numero("ID do registo")]
    url = pergunta("URL novo (Enter para manter)", "")
    utilizador = pergunta("Utilizador novo (Enter para manter)", "")
    if url:
        args += ["--url", url]
    if utilizador:
        args += ["--user", utilizador]
    if confirma("Mudar a password?"):
        args.append("--pass")
    cofre(*args)


def pw_apagar():
    numero = pergunta_numero("ID do registo")
    if confirma(f"Apagar o registo {numero}?"):
        cofre("delete", numero)


def op_passwords():
    submenu("Password manager", {
        "1": ("Criar o cofre (chaves RSA e 2FA)", lambda: cofre("init")),
        "2": ("Criar registo", pw_criar),
        "3": ("Listar registos", lambda: cofre("list")),
        "4": ("Consultar password (pede 2FA)",
              lambda: cofre("get", pergunta_numero("ID do registo"))),
        "5": ("Atualizar registo", pw_atualizar),
        "6": ("Apagar registo", pw_apagar),
    })


# ---------------------------------------------------------------------------
# Menu principal
# ---------------------------------------------------------------------------
OPCOES = {
    "1": ("Port scanner", op_portscanner),
    "2": ("UDP flood", op_udpflood),
    "3": ("SYN flood (pede sudo)", op_synflood),
    "4": ("Analisador de logs (SSH e HTTP)", op_logparser),
    "5": ("Mensagens seguras", op_mensagens),
    "6": ("Password manager com 2FA", op_passwords),
    "7": ("Honeypot HTTP", op_honeypot),
    "8": ("Relatorio em PDF e SQLite", op_relatorio),
}


def main():
    os.makedirs(RESULTADOS, exist_ok=True)
    try:
        submenu("Projeto LPD - Aplicacao de Seguranca Informatica", OPCOES, saida="Sair")
    except (KeyboardInterrupt, EOFError):
        # Ctrl+C ou Ctrl+D numa pergunta fecha o menu sem traceback
        print()
    print("[menu] Ate a proxima.")


if __name__ == "__main__":
    main()
