### Registro de Interação e Troubleshooting - Ataque 3 (Pós-Exploração com Paramiko)

**Fase do Projeto:** Parte 3 - Pós-exploração (Simulação T1059 e T1105)
**IA Utilizada:** Gemini

**1. Contexto e Prompt Original:**
Solicitei à IA a criação do script `attack3.py` utilizando a biblioteca `paramiko` para automatizar o acesso SSH ao honeypot (usando as credenciais obtidas no Ataque 2) e executar uma esteira de comandos de reconhecimento (`whoami`, `uname -a`, `cat /etc/passwd`) e transferência de artefato (`wget`).

**2. O Problema (Issue):**
O primeiro script gerado utilizava o método padrão `client.exec_command(cmd)`. Ao executar, a conexão SSH estabelecia com sucesso, mas no envio do primeiro comando o honeypot abortava a sessão imediatamente, retornando:
`[-] Erro ao conectar: Channel closed.`

**3. Análise da IA e Causa Raiz:**
Ao reportar o erro para a IA, ela identificou um comportamento de defesa avançado do honeypot. O Cowrie é projetado para interagir com terminais humanos (com alocação de Pseudo-Terminal - PTY). O método `exec_command()` envia a instrução em um formato de automação (sem shell interativo). O Cowrie detecta que não há um PTY humano atrelado e derruba a conexão preventivamente. Até mesmo a tentativa de forçar um terminal via `exec_command(cmd, get_pty=True)` falhou na engine do Cowrie.

**4. Solução Aplicada:**
A IA reescreveu o script alterando a abordagem técnica: em vez de enviar comandos soltos, o código passou a utilizar `client.invoke_shell()`. Este método abre um canal de Shell Interativo real, emulando perfeitamente um usuário logado. 
Os comandos passaram a ser injetados como strings de texto (`shell.send(cmd + "\n")`) seguidos de pausas lógicas (`time.sleep()`) para aguardar o tempo de processamento (echo) do honeypot antes da leitura (`shell.recv()`). A solução driblou a detecção de automação do Cowrie e o ataque foi 100% bem-sucedido.
