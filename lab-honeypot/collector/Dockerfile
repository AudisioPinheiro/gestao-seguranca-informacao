FROM python:3.11-slim

# Define o diretório de trabalho do coletor
WORKDIR /app

# Copia o código-fonte do script para dentro do container
COPY collector.py /app/

# Mantém o container ativo em background para execução ao vivo
CMD ["tail", "-f", "/dev/null"]
