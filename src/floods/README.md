# Floods (UDP e SYN) - testes DoS controlados

Ferramentas de teste de carga/stress para usar APENAS contra o proprio
localhost/VM, com autorizacao, em laboratorio. Nunca contra terceiros.

## UDP flood
```
python3 udpflood.py <ip> <porta> [-n NUM] [-s TAMANHO] [--forcar]
python3 udpflood.py 127.0.0.1 9999 -n 300 -s 512 --forcar
```
Abre um socket UDP e envia `-n` datagramas de `-s` bytes.

## SYN flood (precisa root)
```
sudo python3 synflood.py <ip> <porta> [-n NUM] [--forcar]
sudo python3 synflood.py 127.0.0.1 80 -n 200 --forcar
```
Usa scapy para enviar pacotes TCP SYN com IP de origem aleatorio (spoof).
`--forcar` dispensa a confirmacao interativa.
