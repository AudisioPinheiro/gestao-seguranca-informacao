# Honeypot e Análise de Ataques em Rede

- **Curso:** Tecnólogo em Redes de Computadores
- **Disciplina:** Gestão de Segurança da Informação
- **Natureza:** trabalho prático com Python, containers e vulnerabilidades de rede.

## Sumário

1. [Objetivos de aprendizagem](#objetivos-de-aprendizagem)
2. [Escopo e ética](#️-escopo-e-ética)
3. [Pré-requisitos](#pré-requisitos)
4. [Arquitetura](#arquitetura)
5. [Parte 0 — Preparar o ambiente](#parte-0--preparar-o-ambiente)
6. [Parte 1 — Ataque 1: Reconhecimento](#parte-1--ataque-1-reconhecimento)
7. [Parte 2 — Ataque 2: Força-bruta de credenciais](#parte-2--ataque-2-força-bruta-de-credenciais)
8. [Parte 3 — Ataque 3: Pós-exploração](#parte-3--ataque-3-pós-exploração)
9. [Parte 4 — Coletor e análise em Python](#parte-4--coletor-e-análise-em-python)
10. [Parte 5 — Amarração com gestão](#parte-5--amarração-com-gestão)
11. [Especificação da Apresentação](#6-especificação-da-apresentação)
12. [Especificação da Demonstração](#7-especificação-da-demonstração)
13. [Uso de Inteligência Artificial](#8-uso-de-inteligência-artificial)
14. [Entregáveis](#entregáveis)
15. [Referências](#referências)

## Objetivos de aprendizagem

Ao final, você deve ser capaz de:

1. Montar um ambiente de laboratório isolado com containers (honeypot + atacante).
2. Gerar e observar 3 tipos de ataque em diferentes fases da cadeia de ataque.
3. Coletar e analisar evidências (logs) com Python.
4. **Apresentar de forma técnica** os conhecimentos, técnicas e dados adquiridos na construção do trabalho.

## ⚠️ Escopo e ética

Todo o exercício roda em **rede Docker isolada, na sua própria máquina**, contra uma isca que você mesmo sobe. **Nenhum alvo externo pode ser tocado.**

## Pré-requisitos

- Docker e Docker Compose instalados.
- Noções de linha de comando Linux e Python básico.
- Conceitos: cadeia de ataque, CVE/CVSS, resposta a incidentes.

## Arquitetura

<!-- ```mermaid
flowchart LR
    subgraph lab["Rede Docker isolada (172.28.0.0/16)"]
        A["ATACANTE<br/>nmap · hydra · paramiko"]
        H["HONEYPOT<br/>Cowrie (SSH falso)"]
        C["COLETOR (Python)<br/>classifica e gera a saída de análise<br/>◄ você escreve"]
        A XX|3 ataques| H
        H XX|logs JSON| C
    end
``` -->

Três componentes:

1. **Honeypot (isca)** — Cowrie, honeypot SSH/Telnet consagrado, registra toda interação.
2. **Atacante** — container dedicado que gera os 3 ataques.
3. **Coletor (Python)** — lê os logs, classifica os ataques e gera a saída de análise para a apresentação.

Os 3 ataques e seu mapeamento:

| #   | Ataque                                                       | Ferramenta | Fase            | MITRE ATT&CK            |
| --- | ------------------------------------------------------------ | ---------- | --------------- | ----------------------- |
| 1   | Reconhecimento (scan de portas/versão)                       | nmap       | pré-acesso      | T1595 (Active Scanning) |
| 2   | Força-bruta de credenciais SSH                               | hydra      | acesso inicial  | T1110 (Brute Force)     |
| 3   | Pós-exploração (comandos + tentativa de download de payload) | paramiko   | execução/coleta | T1059 / T1105           |

A isca é configurada para que **só uma credencial funcione** (`root:1234`): o hydra "quebra" ela no ataque 2 e o ataque 3 usa essa credencial para entrar — o Cowrie grava cada comando da sessão.

## Parte 0 — Preparar o ambiente

Use a seguinte estrutura de pastas e escreva os arquivos Docker necessários assim com os arquivo `userdb.txt` e `collector.py`

**Estrutura de pastas:**

```
lab-honeypot/
├── docker-compose.yml
├── honeypot/
│   └── etc/userdb.txt
├── attacker/
│   ├── Dockerfile          # imagem do atacante (nmap, hydra, paramiko)
│   └── ...                 # scripts de ataque
├── collector/
│   ├── Dockerfile          # imagem do coletor (Python)
│   └── collector.py        # ← você escreve
└── entrega/
    ├── apresentacao.pdf          # slides da apresentação
    └── demonstracao-plano-b.mp4  # vídeo de backup (plano B) da demonstração
```

**Dockerfiles:**

- O honeypot usa a imagem pronta do Cowrie, então **não tem Dockerfile**.
- O atacante e o coletor têm **cada um o seu próprio `Dockerfile`, na raiz da respectiva pasta** — `attacker/Dockerfile` e `collector/Dockerfile` — referenciados pelo `docker-compose.yml` via `build:`.

O `docker-compose.yml` sobe os três serviços na <u>rede isolada</u>. O `userdb.txt` do Cowrie define **qual credencial funciona** (para o ataque de força-bruta ter o que "encontrar"):

`userdb.txt`

```
# honeypot/etc/userdb.txt — só esta credencial autentica; o resto falha
root:x:1234
```

**Subida dos containers:**

Suba os serviços com o comando `up` do `docker compose`, confirme a correta inicialização com o comando `logs` e liste os containers em execução com o comando `ps`. Verifique também que a rede está corretamente configurada.

**Evidências (obrigatório):** registre tudo em imagens (prints) e documente **quais comandos foram usados** e **o porquê de cada um**.

**Ponto de reflexão (vai pra apresentação):** por que um honeypot deve ficar _isolado_ do resto da rede corporativa?

## Parte 1 — Ataque 1: Reconhecimento

- **Tarefas:**
  - Identificar quais portas/serviços a isca expõe e qual banner ela devolve.
  - Registrar o que o atacante _vê_ vs. o que é real.
- **Classifique no MITRE ATT&CK:** este ataque é um exemplo da técnica [T1595 — Active Scanning](https://attack.mitre.org/techniques/T1595/). Na apresentação, explique com suas palavras o que essa técnica significa e por que o que você fez se enquadra nela.

**Evidências (obrigatório):** registre tudo em imagens (prints) e documente **quais comandos foram usados** e **o porquê de cada um**.

> **Nota:** o `nmap` não vem instalado por padrão — instale-o no container de ataque (ex.: no `attacker/Dockerfile`).

## Parte 2 — Ataque 2: Força-bruta de credenciais

- **Tarefas:**
  - Montar uma lista de usuários (`usuarios.txt`) e uma lista de senhas (`senhas.txt`) — as wordlists.
  - Usar a ferramenta **hydra**, a partir do container de ataque, para tentar adivinhar as credenciais do SSH do honeypot. Consulte a documentação do hydra para montar o comando contra o serviço SSH da isca (endereço e porta).
  - Identificar a credencial quebrada e registrar quantas tentativas falharam antes do sucesso.
- **Classifique no MITRE ATT&CK:** este ataque é um exemplo da técnica [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/). Na apresentação, explique com suas palavras o que essa técnica significa e por que o que você fez se enquadra nela.

**Evidências (obrigatório):** registre tudo em imagens (prints) e documente **quais comandos foram usados** e **o porquê de cada um**.

> **Nota:** o `hydra` não vem instalado por padrão — instale-o no container de ataque (ex.: no `attacker/Dockerfile`).

## Parte 3 — Ataque 3: Pós-exploração

- **Tarefas:**
  - Com a credencial descoberta na Parte 2, acessar o SSH do honeypot (manualmente ou via script com a biblioteca **paramiko**).
  - Executar alguns comandos de reconhecimento no shell falso (ex.: identificar o usuário, o sistema e os usuários da máquina).
  - Simular a transferência de um artefato malicioso, tentando baixar um arquivo de uma URL externa.
  - Observar que o Cowrie **grava a sessão inteira** — cada comando e a tentativa de download.
- **Classifique no MITRE ATT&CK:** este ataque combina duas técnicas — [T1059 — Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/) (os comandos executados no shell) e [T1105 — Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) (a tentativa de baixar um payload). Na apresentação, explique com suas palavras o que cada técnica significa e por que o que você fez se enquadra nelas.

**Evidências (obrigatório):** registre tudo em imagens (prints) e documente **quais comandos foram usados** e **o porquê de cada um**.

> **Nota:** se optar por automatizar o acesso com a biblioteca `paramiko`, ela não vem instalada por padrão — instale-a no container de ataque (ex.: no `attacker/Dockerfile`).

## Parte 4 — Coletor e análise em Python

**Especificação do `collector.py`:**

- **Entrada:** o log JSON do Cowrie (`var/log/cowrie/cowrie.json`, um evento por linha).

- **O programa deve:**
  1.  Ler e parsear os eventos (campos `eventid`, `src_ip`, `username`, `password`, `input`, `url`, `timestamp`).
  2.  **Classificar** cada evento em uma das 3 fases (recon / força-bruta / pós-exploração).
  3.  **Agregar métricas:**
      - total de tentativas de login,
      - taxa de falha vs. sucesso,
      - usuários e senhas mais tentados,
      - comandos executados pós-acesso,
      - URLs de download.
  4.  **Gerar uma saída de análise** (console + arquivo `.md` ou `.csv`) com um resumo executivo.

> _Dica:_ trate linhas malformadas com `try/except`.

<!--**Desafio extra (pontos bônus):** rodar o coletor em modo "monitor" (acompanhar o log em tempo real) e disparar um alerta no console quando passar de N tentativas de login por minuto — uma mini **detecção de incidente**.-->

**Evidências (obrigatório):** registre tudo em imagens (prints) — trechos do `collector.py` e a saída de análise gerada — e documente **quais comandos foram usados** para executá-lo e **o porquê**.

## Parte 5 — Amarração com gestão

Na apresentação, você deve:

- Encaixar os achados nas fases do **NIST SP 800-61**: Detecção → Análise → Contenção → Lições aprendidas.
- Propor **controles de mitigação** para cada ataque (ex.: MFA, fail2ban, política de senhas, segmentação de rede).
- Discutir o **valor do honeypot como fonte de inteligência** para a gestão de risco.

**Evidências (obrigatório):** sustente cada ponto com imagens (prints) dos dados do coletor que embasam suas conclusões, documentando **o que cada evidência mostra** e **por quê**.

## 6. Especificação da Apresentação

- **Formato**: exposição + demonstração + perguntas
- **Duração mínima:** 35 minutos (exposição + demonstração apenas)
- **Divisão de tempo:** a critério do grupo
- **Participação**: Todos apresentam pelo menos uma seção

**Estrutura obrigatória de slides:**

| #    | Seção                             | Conteúdo mínimo                                                                     |
| ---- | --------------------------------- | ----------------------------------------------------------------------------------- |
| 1    | **Capa**                          | Título, integrantes, disciplina, data                                               |
| 2    | **Escopo e discussão ética**      | Motivação da criação isolada da demonstração                                        |
| 3    | **Objetivo e arquitetura**        | Diagrama do lab (arquitetura); papel de cada container                              |
| 4    | **Metodologia**                   | Os 3 ataques, ferramentas e a fase de cada um                                       |
| 5    | **Descrição dos ataques**         | Apenas o **conceito** — sem "como foi feito" (isso vai para a Demonstração)         |
| 5.1  | Ataque 1 — Recon                  | Conceito geral + linha da tabela ataque → técnica (T1595)                           |
| 5.2  | Ataque 2 — Força-bruta            | Conceito geral + linha da tabela ataque → técnica (T1110)                           |
| 5.3  | Ataque 3 — Pós-exploração         | Conceito geral + linha da tabela ataque → técnica (T1059, T1105)                    |
| 6    | **Métricas a serem coletadas**    | O que o coletor agrega: taxa de falha/sucesso, top usuários/senhas, comandos, URLs  |
| 7    | **Fase de resposta a incidentes** | Os achados mapeados nas fases do NIST SP 800-61 (Detecção → Análise → Contenção → Lições) |
| 8    | **Controles de mitigação**        | 1 controle por ataque, justificado                                                  |
| 9    | **Demonstração (ao vivo)**        | Parte prática — detalhada nos slides abaixo                                         |
| 9.1  | Infraestrutura                    | Apresentar os `Dockerfile` (atacante/coletor) e o `docker-compose.yml`             |
| 9.2  | Ataque 1 — execução               | Como foi feito + evidências + execução ao vivo no momento da apresentação           |
| 9.3  | Ataque 2 — execução               | Como foi feito + evidências + execução ao vivo no momento da apresentação           |
| 9.4  | Ataque 3 — execução               | Como foi feito + evidências + execução ao vivo no momento da apresentação           |
| 9.5  | Coletor — execução                | Como foi feito + imagem do arquivo de saída + execução ao vivo no momento da apresentação |
| 10   | **Lições aprendidas / conclusão** | O que o honeypot entregou como inteligência de gestão                               |

**Separação entre conceito e demonstração:**

- Na **Descrição dos ataques** (seção 5) entra **só a fundamentação teórica** — o que é o ataque, como funciona, por que é uma ameaça, em que fase da cadeia se encaixa — mais a linha da tabela ataque → técnica ATT&CK.
- **Como cada ataque foi feito, as evidências e a execução ao vivo** ficam na **Demonstração** (seção 9).

**Regras de qualidade:** slides com evidência _real_ (prints do próprio lab, não imagens da internet); no máximo ~6 linhas de texto por slide; todo comando mostrado deve ter sido realmente executado.

## 7. Especificação da Demonstração

**Objetivo:** provar que o lab funciona de ponta a ponta, ao vivo. A duração fica a critério do grupo, dentro do mínimo total da apresentação.

**Roteiro obrigatório (nesta ordem):**

1. **Mostrar o ambiente isolado** — `docker compose ps` com os containers na rede do lab.
2. **Honeypot limpo** — mostrar o log do Cowrie vazio/zerado antes de atacar.
3. **Disparar os 3 ataques** — executar nmap, hydra e a sessão pós-exploração, narrando cada um.
4. **Mostrar o honeypot reagindo** — o log do Cowrie registrando as tentativas em tempo real.
5. **Rodar o coletor** — executar o `collector.py` e exibir a saída de análise gerada com as métricas.
6. **Fechar o ciclo** — apontar na tela um evento específico e dizer a que técnica MITRE ele corresponde.

**O que precisa aparecer na tela:** o terminal do atacante, o log do honeypot e a saída do coletor. Telas devem estar legíveis (fonte grande).

**Contingência (obrigatória no roteiro):** gravar um **vídeo de backup** da demonstração funcionando. Se a demo ao vivo falhar, o vídeo é aceito **sem penalidade**; não ter backup e a demo falhar → perde os pontos de demonstração. Isso ensina continuidade / plano B, que é tema de gestão.

## 8. Uso de Inteligência Artificial

**É permitido usar qualquer ferramenta de IA** (ChatGPT, Claude, Copilot, Gemini etc.) para **criar e construir todo o projeto** — código, configuração, scripts e textos. Não há restrição sobre _gerar_ o trabalho com IA.

O que vale nota **não é escrever o código do zero, e sim entender e explicar o que foi feito.** A avaliação e a arguição partem do princípio de que você domina cada parte entregue, independentemente de como ela foi produzida.

**Requisitos obrigatórios quando houver uso de IA:**

1. **Apontar onde a IA foi usada** — indicar, na apresentação, os pontos em que a IA foi empregada (ex.: "o parsing do log em `collector.py` foi gerado com IA", "o `docker-compose.yml` foi ajustado com auxílio de IA"). Pode ser uma subseção ou comentários no próprio código.
2. **Registrar as _issues_ encontradas** — descrever os problemas que a IA causou ou não resolveu e como foram contornados (ex.: comando que não funcionou, configuração do Cowrie incorreta, dependência faltando, resposta errada que precisou de correção manual).
3. **Saber explicar** — qualquer trecho entregue pode ser questionado na arguição; não saber explicar algo gerado por IA conta como não domínio do conteúdo.

> **Em resumo:** a IA pode construir; você precisa entender, apontar onde usou e relatar o que deu errado. Transparência e compreensão é que valem nota.

## Entregáveis

1. Repositório do lab com o `collector.py` funcionando.
2. **Apresentação (mín. 25 min)** cobrindo: escopo/autorização, arquitetura, evidências dos 3 ataques (cada um com _Fundamentação_ + _Execução_), análise do coletor, mapeamento MITRE e NIST e controles propostos — com demonstração ao vivo ou gravada dos ataques + exibição da saída de análise gerada pelo coletor.
3. **Registro de uso de IA** (seção ou apêndice da apresentação): onde a IA foi usada e as _issues_ encontradas, conforme a Seção 8.
4. **Pull Request** aberto a partir de uma branch nomeada `<ano>-<mês>/honeypot` (ex.: `2026-10/honeypot`), contendo todo o material do projeto — código do lab, `apresentacao.pdf` e o vídeo plano B (pasta `entrega/`).

## Referências

**Técnicas MITRE ATT&CK dos ataques:**

- [T1595 — Active Scanning](https://attack.mitre.org/techniques/T1595/) (Ataque 1 — Reconhecimento)
- [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) (Ataque 2 — Força-bruta)
- [T1059 — Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/) (Ataque 3 — execução de comandos)
- [T1105 — Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) (Ataque 3 — download de payload)

**Frameworks e ferramentas:**

- [NIST SP 800-61 — Computer Security Incident Handling Guide](https://csrc.nist.gov/pubs/sp/800/61/r2/final)
- [Cowrie — documentação oficial](https://cowrie.readthedocs.io/)
- [Nmap — Reference Guide](https://nmap.org/book/man.html)
- [THC-Hydra](https://github.com/vanhauser-thc/thc-hydra)
- [Paramiko — documentação](https://www.paramiko.org/)
