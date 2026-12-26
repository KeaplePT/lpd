# Analisador de Logs (SSH + HTTP)

Processa logs de 2 servicos (SSH e Apache/HTTP), lista top ofensores e a
distribuicao por hora, exporta CSV e um grafico PNG.

## Uso
```
python3 logparser.py --ssh /tmp/auth_real.log --http /var/log/apache2/access.log \
        -o eventos.csv --png top_ips.png
```
- `--ssh` log SSH no formato classico (`auth.log`) OU moderno (journald).
- `--http` log Apache em Common Log Format.
- `--png` (opcional) grava um grafico de barras dos IPs mais ativos.

## Gerar logs reais para teste
```
# HTTP real: arrancar apache e fazer pedidos
sudo systemctl start apache2
curl -s http://127.0.0.1/admin >/dev/null
sudo cp /var/log/apache2/access.log /tmp/apache_real.log

# SSH real: exportar tentativas do journald
sudo journalctl _COMM=sshd -o short | grep -iE "invalid user|Failed|from \[" > /tmp/auth_real.log
```
Ha tambem dois logs inventados em `exemplos/`, com IPs reservados para documentacao,
para testar sem ter o SSH e o Apache a correr.
