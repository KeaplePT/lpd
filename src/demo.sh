#!/bin/bash
# Demonstracao do Projeto LPD: corre os modulos uns a seguir aos outros.
#
# Trabalha numa copia temporaria do codigo, apagada no fim. Assim a demo
# nunca mexe no cofre de passwords, nas chaves nem nos logs verdadeiros.
#
# Uso: bash demo.sh

ORIGEM="$(cd "$(dirname "$0")" && pwd)"
COPIA="$(mktemp -d)"
SAIDA="$ORIGEM/resultados/demo"

limpar() {
    kill $(jobs -p) 2>/dev/null   # servidores que ainda estejam a correr
    rm -rf "$COPIA"
}
trap limpar EXIT
trap 'exit 130' INT

titulo() {
    echo
    echo "=== $1 ==="
}

# copia so o codigo, sem chaves nem bases de dados
cp -r "$ORIGEM"/*/ "$COPIA"
rm -rf "$COPIA/resultados"
rm -f "$COPIA"/passwordmanager/{cofre.db,*.pem,segredo_2fa.txt}
rm -f "$COPIA/msgseguras/chave.key" "$COPIA/honeypot/honeypot.log"
mkdir -p "$SAIDA"
cd "$COPIA" || exit 1

titulo "1) Port scanner (servidor de teste na porta 8090)"
python3 -m http.server 8090 --bind 127.0.0.1 >/dev/null 2>&1 &
sleep 1
python3 portscanner/portscanner.py 127.0.0.1 -p 22,80,443,8090

titulo "2) UDP flood (20 pacotes para a propria maquina)"
python3 floods/udpflood.py 127.0.0.1 9999 -n 20 --forcar

titulo "3) Analisador de logs (logs de exemplo)"
python3 logparser/logparser.py --ssh logparser/exemplos/ssh_exemplo.txt \
        --http logparser/exemplos/apache_exemplo.txt \
        -o "$SAIDA/eventos.csv" --png "$SAIDA/top_ips.png"

titulo "4) Relatorio em PDF e SQLite"
python3 relatorio/relatorio.py "$SAIDA/eventos.csv" \
        -o "$SAIDA/relatorio_seguranca.pdf" --db "$SAIDA/eventos.db"

titulo "5) Honeypot (login falso na porta 8091)"
python3 honeypot/honeypot.py --host 127.0.0.1 --porta 8091 >/dev/null 2>&1 &
sleep 1
curl -s -o /dev/null -d "utilizador=admin&password=123456" http://127.0.0.1:8091/login
curl -s -o /dev/null -d "utilizador=root&password=toor" http://127.0.0.1:8091/login
cat honeypot/honeypot.log

titulo "6) Mensagens seguras (porta 5051)"
python3 msgseguras/gerar_chave.py >/dev/null
python3 msgseguras/msgserver.py --porta 5051 >/dev/null 2>&1 &
sleep 1
python3 msgseguras/msgclient.py --porta 5051 -m "mensagem secreta de teste"

titulo "7) Password manager com 2FA"
python3 passwordmanager/pwmanager.py init >/dev/null
echo "Escreva uma password de teste, duas vezes:"
python3 passwordmanager/pwmanager.py add https://exemplo.com joao
python3 passwordmanager/pwmanager.py list
CODIGO=$(python3 -c "import pyotp; print(pyotp.TOTP(open('passwordmanager/segredo_2fa.txt').read()).now())")
echo "Consulta com o codigo 2FA $CODIGO:"
echo "$CODIGO" | python3 passwordmanager/pwmanager.py get 1

titulo "Fim da demonstracao"
echo "O SYN flood nao entra na demo porque precisa de root (opcao 3 do menu)."
echo "Ficheiros gerados em: $SAIDA"
