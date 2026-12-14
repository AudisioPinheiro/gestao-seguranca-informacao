FROM python:3.11-slim

# Atualiza os repositórios e instala as ferramentas de ataque
RUN apt-get update && \
    apt-get install -y nmap hydra && \
    rm -rf /var/lib/apt/lists/*

# Instala a biblioteca Paramiko para o script de pós-exploração
RUN pip install --no-cache-dir paramiko

# Define o diretório de trabalho do atacante
WORKDIR /root

# Copia as wordlists para dentro do container
COPY usuarios.txt senhas.txt /root/

# Mantém o container rodando indefinidamente em background
CMD ["tail", "-f", "/dev/null"]
COPY attack3.py /root/attack3.py
