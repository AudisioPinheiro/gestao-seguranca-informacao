

import json
import os
from collections import Counter
import sys

# Caminho do log na máquina física (Debian)
ARQUIVO_LOG = 'honeypot/var/log/cowrie/cowrie.json'

if not os.path.exists(ARQUIVO_LOG):
    print(f"[-] Erro: Arquivo {ARQUIVO_LOG} não encontrado.")
    print("Certifique-se de executar o script de dentro da pasta lab-honeypot.")
    sys.exit(1)

# Variáveis para armazenar as métricas
total_conexoes = 0
ips_atacantes = Counter()
senhas_tentadas = Counter()
sucessos_login = set()
comandos_executados = []

print("[*] Lendo e analisando os logs do Honeypot...\n")

# Lê o arquivo JSONL (uma linha por evento)
with open(ARQUIVO_LOG, 'r') as f:
    for linha in f:
        try:
            evento = json.loads(linha.strip())
            evento_id = evento.get('eventid')
            ip_origem = evento.get('src_ip', 'Desconhecido')

            # Filtra e contabiliza cada tipo de evento
            if evento_id == 'cowrie.session.connect':
                total_conexoes += 1
                ips_atacantes[ip_origem] += 1
                
            elif evento_id == 'cowrie.login.failed':
                user = evento.get('username', '')
                pw = evento.get('password', '')
                senhas_tentadas[f"{user}:{pw}"] += 1
                
            elif evento_id == 'cowrie.login.success':
                user = evento.get('username', '')
                pw = evento.get('password', '')
                sucessos_login.add(f"{user}:{pw}")
                
            elif evento_id == 'cowrie.command.input':
                cmd = evento.get('input', '')
                comandos_executados.append(cmd)
                
        except json.JSONDecodeError:
            continue

# Gera o Relatório de Inteligência
print("="*55)
print(" 🛡️  RELATÓRIO DE INTELIGÊNCIA - HONEYPOT COWRIE 🛡️ ")
print("="*55)
print(f"[+] Total de Conexões Inbound: {total_conexoes}")
print(f"[+] IPs Ofensores Únicos: {len(ips_atacantes)}")
for ip, count in ips_atacantes.items():
    print(f"    -> {ip} ({count} conexões registradas)")
    
print(f"\n[+] Top 5 Tentativas de Força-Bruta (Hydra):")
for cred, count in senhas_tentadas.most_common(5):
    print(f"    -> Credencial '{cred}' (Testada {count} vezes)")

print(f"\n[+] Logins Comprometidos (Acesso Concedido):")
for cred in sucessos_login:
    print(f"    -> {cred}")

print(f"\n[+] Comandos Pós-Exploração Identificados (Paramiko):")
for cmd in comandos_executados:
    print(f"    $ {cmd}")
print("="*55)
