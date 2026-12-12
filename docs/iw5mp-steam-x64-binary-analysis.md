# MW3 Steam x64 — análise estática do binário fornecido

Data da análise: 2026-12-12  
Escopo: inspeção estática e somente leitura do `iw5mp.exe` fornecido pelo usuário. Nenhum byte do executável foi alterado; nenhum processo do jogo foi iniciado, injetado ou modificado.

## 1. Identidade exata do arquivo

| Campo | Valor |
|---|---|
| Arquivo | `iw5mp.exe` |
| Tamanho | 6.167.104 bytes |
| SHA-256 | `e4e9531d807bc4b302db61460858ebf11af16a365f235f23688e2a885784b286` |
| MD5 | `f09cf68fc95c3c0ec1827e673cb37dc6` |
| SHA-1 | `85c1ee3051fd0558dd44d388c354e56a3882267a` |
| Máquina | AMD64 / x86-64 (`0x8664`) |
| Formato | PE32+ |
| Timestamp do cabeçalho PE | `0x6A743A5E` — 2026-08-06 07:40:14 UTC |
| ImageBase | `0x140000000` |
| SizeOfImage | `0x089BB000` |
| Entry point | VA `0x1408981310` (seção `.bind`) |

O perfil de identificação usado pelo aplicativo deve corresponder ao SHA-256 completo. Nome de arquivo, arquitetura e timestamp isolados não identificam uma build com segurança.

## 2. Estrutura PE observada

| Seção | RVA | Virtual size | Raw offset | Raw size |
|---|---:|---:|---:|---:|
| `.text` | `0x1000` | `0x445310` | `0x400` | `0x445400` |
| `.rdata` | `0x447000` | `0xF0340` | `0x445800` | `0xF0400` |
| `.data` | `0x538000` | `0x83F8494` | `0x535C00` | `0x22400` |
| `.pdata` | `0x8931000` | `0x36468` | `0x558000` | `0x36600` |
| `_RDATA` | `0x8968000` | `0xF4` | — | — |
| `.rsrc` | `0x8969000` | `0x174C0` | `0x58E000` | `0x17600` |
| `.bind` | `0x8981000` | `0x39248` | `0x5A5E00` | `0x39400` |

A seção `.data` possui uma área virtual muito maior que sua representação no arquivo, consistente com uma grande região BSS/dados inicializados em tempo de execução. A tabela `.pdata` fornece limites de funções/unwind para a imagem x64 e foi usada para evitar tratar endereços arbitrários como entradas de função.

O diretório de segurança/Authenticode aponta para o offset de arquivo `0x5DF048`, tamanho `0x29F8`. A presença de uma estrutura de certificado no PE, por si só, não foi tratada como prova de cadeia confiável ou editor verificado.

## 3. Dependências e subsistemas

A tabela de importação inclui, entre outros:

- `steam_api64.dll`: APIs de Steam User, Apps, Matchmaking, Networking e GameServer;
- `WS2_32.dll`: rede Winsock;
- `WINHTTP.dll`: transporte HTTP;
- `bcrypt.dll`: primitivas criptográficas;
- `d3d9.dll`, `DSOUND.dll`, `X3DAudio1_7.dll` e `bink2w64.dll`: componentes multimídia.

As referências a Steam Matchmaking/Networking e Winsock são compatíveis com a observação de tráfego distribuído por Steam/P2P. Não identificam, sozinhas, o protocolo de payload usado em cada pacote nem provam que todo peer UDP seja um jogador.

## 4. Evidências de avaliação de host e migração

O binário contém nomes de variáveis e descrições de configuração que tratam explicitamente da classificação/seleção de hosts. Estas são evidências estáticas fortes de um subsistema de **host migration**; não devem ser confundidas com prova de que a mesma rotina escolhe o host inicial de uma partida pública.

### 4.1 Variáveis de ranking e bônus

| Nome encontrado | VA do texto | Descrição associada no binário |
|---|---:|---|
| `pt_useHostPingForDesirability` | `0x1404635B8` | Usa o ping do host em vez da média de ping dos membros para classificar salas a ingressar; não é, por si, uma eleição de host. |
| `pt_migrationBandwidthBonusThreshold` | `0x1404634D0` | Excesso percentual de upload necessário para receber bônus ao pontuar hosts. |
| `pt_migrationBandwidthBonusPing` | `0x140463548` | Ping equivalente ao bônus de largura de banda ao pontuar hosts. |
| `partymigrate_pingtest_filterThreshold` | `0x140464348` | Diferença de ping aceitável em relação ao melhor host durante a seleção (ms). |
| `partymigrate_pingtest_minThreshold` | `0x1404643A8` | Diferença mínima de ping considerada significativa para selecionar host (ms). |
| `partymigrate_cpuBonusThreshold` | `0x140464488` | Excesso percentual de CPU exigido para bônus na pontuação do host. |
| `partymigrate_cpuBonusPing` | `0x140464500` | Valor de ping associado ao bônus de CPU. |
| `partymigrate_uploadtest_minThreshold` | `0x140464798` | Diferença mínima significativa de upload para seleção de host (bps). |
| `partymigrate_preferSameHost` | `0x140464800` | Prefere manter o mesmo host durante migrações, quando possível. |
| `partymigrate_logResults` | `0x1404645A0` | Registra resultados do cálculo do melhor host: jogos, parties ou ambos. |

Outros nomes registrados no mesmo grupo incluem `partymigrate_pingtest_active`, `partymigrate_pingtest_retry`, `partymigrate_pingtest_timeout`, `partymigrate_selectiontime`, `partymigrate_broadcast_interval`, `partymigrate_timeout`, `partymigrate_timeoutmax`, `partymigrate_makeHostTimeout`, `partymigrate_pingtest_useLegacyKillswitch` e `partymigrate_useLegacyKillswitch`.

### 4.2 Registro das variáveis

A sequência de inicialização em torno de VA `0x1400E88E0` contém chamadas repetidas para funções de registro de DVAR. É possível observar o endereço do nome/descrição passado a cada chamada e, em diversos casos, o slot global que recebe o ponteiro retornado. Por exemplo:

- o registro de `partymigrate_pingtest_active` ocorre na chamada próxima de `0x1400E8AF2`, com o ponteiro resultante guardado em `0x14160DD60`;
- `partymigrate_pingtest_retry` é registrado na chamada próxima de `0x1400E8B23`, com o retorno guardado em `0x14160DD68`;
- os registros de timeout, seleção, thresholds, logging e upload aparecem no mesmo bloco de inicialização, que se estende aproximadamente até `0x1400E8E0D`.

Esses slots globais são específicos do hash acima. Não são endereços portáteis para outra atualização, outra edição do jogo ou um executável x86.

### 4.3 Rotinas próximas ao estado de migração

O disassembly de funções próximas a `0x1400F77C0`, `0x1400F7900`, `0x1400F7A80`, `0x1400F7C40` e `0x1400F7DD0` mostra:

- leituras de slots globais associados ao grupo de DVARs de migração;
- validação de mensagens/estruturas antes de atualizar o estado;
- uso de registros por candidato em uma estrutura indexada com stride `0x148`;
- campos observados em offsets `+0x2C8`, `+0x2CC`, `+0x2D0` e `+0x2D4` dentro desses registros;
- chamadas a helpers de validação, relógio, comparação e atualização de estado.

A estrutura é compatível com o processamento de testes/avaliação de candidatos durante migração, mas os nomes semânticos de todos os campos e a função de todas as rotinas ainda não foram provados. Não se atribuiu a essas funções um nome simbólico inventado.

Também aparecem estados de interface/rede como `MP_PICKING_NEW_HOST`, `MP_WAITING_NEW_HOST`, `MP_CONNECTING_NEW_HOST`, `MP_MIGRATION_EVALUATING`, `MP_MIGRATION_SENDING` e `MP_MIGRATING_SESSION`, além de mensagens `makehost`, `makehosttest`, `makehosterror` e do formato de log `besthost%i:%i(c%s)`.

### 4.4 Comparador e laço de seleção de candidatos (mapeamento de fluxo)

A correlação entre .pdata, instruções de chamada e DVARs permite afirmar mais que a simples presença de strings:

| Rotina/trecho | RVA/VA | Evidência |
|---|---|---|
| Comparador de candidatos | RVA 0xF87E0, VA 0x1400F87E0, .pdata [0xF87E0, 0xF89D4) | Compara dois registros recebidos por registradores; verifica flags/campos, calcula bits ativos do campo +0xC, consulta partymigrate_cpuBonusThreshold e, quando o delta ultrapassa o limite, subtrai o bônus lido de partymigrate_cpuBonusPing; desempata por valores inteiros e retorna booleano. |
| Wrapper/configuração do comparador | RVA 0xFAAF0, VA 0x1400FAAF0, .pdata [0xFAAF0, 0xFAC75) | Consulta um DVAR global em 0x14160DDE0; em um caminho faz tail-jump para o comparador 0x1400F87E0, no outro contém uma comparação semelhante com ramos adicionais. |
| Avaliador/seleção | RVA 0xF9871, VA 0x1400F9871, .pdata [0xF9871, 0xF9BBC) | Consulta partymigrate_selectiontime (slot global observado 0x14160DDA8), percorre índices de 0 a 17 com stride 0x148, aplica filtros de elegibilidade, compara os registros através do wrapper e conserva o melhor candidato encontrado. |
| Chamada ao comparador | VA 0x1400F9991 | Chama 0x1400FAAF0 durante a segunda passagem pelos slots; o retorno booleano controla se o registro de 24 bytes passa a ser o melhor candidato corrente. |
| Registro do resultado | Trecho em torno de VA 0x1400F9A5A | Consulta partymigrate_logResults no slot global 0x14160DDA0; quando o nível permite, monta a mensagem usando o formato besthost%i:%i(c%s). |

O comparador também consulta os dados dos registros em offsets +0x10 e +0x14, além de valores em +0x0, +0x4, +0x8 e +0xC. Não atribuo nomes definitivos a esses campos sem uma definição de estrutura ou uma correlação adicional com suas origens. O stride 0x148 e o limite 0x12 são propriedades observadas nesse laço; não provam, sozinhos, o número máximo de jogadores exibido pelo jogo.

A sequência é evidência forte de que esta build executa comparação e escolha de um melhor candidato em um caminho ligado a partymigrate_*. Ela não é evidência de que o mesmo comparador controle a eleição inicial do host feita pelo matchmaking público. O fato de o nome de variável incluir "migration" e de o resultado ser enviado/registrado nesse contexto mantém a conclusão no escopo de host migration.

## 5. O que está confirmado e o que não está

**Confirmado para este arquivo:**

1. É o executável MW3 Multiplayer x64 com a identidade indicada na seção 1.
2. Inclui integração Steam Matchmaking/Networking e rede Winsock.
3. Contém DVARs e descrições explícitas de classificação de hosts, bônus de CPU/upload/ping e preferência de manter o host em migrações.
4. Contém um grupo `partymigrate_*` e strings de estados/logs associados à migração.
5. A sequência de registro dos DVARs e os acessos a slots globais podem ser localizados nesta build específica.

**Ainda não confirmado:**

1. Que essas rotinas sejam usadas para escolher o host inicial do matchmaking público.
2. Que alterar os DVARs localmente faça o Steam/Activision selecionar esta máquina como host.
3. Que o jogo aceite uma configuração externa ou console para controlar a pontuação.
4. O layout completo de sessão/party, a semântica completa dos campos de candidato, as mensagens de rede e a ABI segura de qualquer função de host.
5. Um parser de roster MW3 que consiga decodificar nickname/SteamID a partir dos datagramas observados.
6. Um procedimento de Force Host para MW3.

O rótulo **Force Host** não será habilitado com base apenas em strings, DVARs, funções de migração ou uma assinatura de bytes. A migração de host é uma etapa diferente da escolha inicial de host; os caminhos podem compartilhar componentes, mas essa relação precisa ser demonstrada por callers e fluxo de dados.

## 6. Consequências para o MW Lobby Admin

Esta revisão adiciona um fingerprint exato para MW3 e o inclui no relatório de diagnóstico. O app pode, assim, informar se o `iw5mp.exe` executado corresponde ao arquivo que foi analisado. Isso evita associar futuras descobertas a uma build diferente.

Também foi corrigida a classificação de portas UDP dinâmicas: uma porta obtida da tabela de sockets do Windows só é usada como evidência quando pertence ao lado cujo IP foi identificado como local. Uma porta remota que coincida numericamente com a porta local do processo deixa de ser suficiente para classificar o datagrama. Quando a identidade IP local não é conhecida, o caminho de fallback usa apenas faixas de porta previamente configuradas.

O aplicativo continua sem decodificador validado de roster MW3. Endpoints apresentados são apenas candidatos de rede; não são nicknames, jogadores confirmados nem indicação de host. A captura atual é IPv4 UDP, então este relatório não prova cobertura de tráfego IPv6 ou de todo o transporte Steam.

## 7. Próximas etapas técnicas seguras

1. Correlacionar os callers das rotinas de migração e os acessos ao registro de candidatos até demonstrar se alguma parte também participa da eleição inicial.
2. Comparar as mensagens capturadas com os limites de comprimento, identificadores, fragmentação e sequência do protocolo, sem inventar um formato baseado em nomes de strings.
3. Implementar o parser MW3 somente após um conjunto de PCAPs controlados fornecer exemplos repetíveis e suficientes para testes de regressão.
4. Manter o perfil de endereços fechado para qualquer escrita. O hash precisa corresponder exatamente, e cada ABI/campo teria de ser provado antes de considerar uma leitura estruturada em runtime.
5. Validar a detecção com relatório gerado durante uma sessão privada, incluindo hash efetivo, IPs locais, portas UDP pertencentes ao PID e PCAP sanitizado.

## 8. Ferramentas e limites da análise

A inspeção do executável foi feita em modo somente leitura: parsing de cabeçalhos/seções PE, imports, strings ASCII, disassembly x64 com GNU binutils e correlação de chamadas/RVAs relevantes. Não foi executado o jogo nem testado matchmaking ao vivo. Não foi usada uma sessão Ghidra/Capstone nesta análise; por isso, as conclusões acima se limitam aos fatos observados no arquivo e ao disassembly apresentado.

Referências públicas para contexto de build:
- [MW32011NCP — notas de engenharia reversa do iw5mp x64](https://github.com/k8se10/MW32011NCP/blob/main/re_notes/iw5mp_x64.md)
- [MW32011NCP — trilha da migração x64](https://github.com/k8se10/MW32011NCP/blob/main/re_notes/x64_migration/README.md)
- [bgIW5 — suporte LAN para Steam MW3 x64](https://bgamer.dev/projects/iw5/)

A documentação pública sobre o MW3 x64 descreve uma linha de recompile/update e projetos de controle/compatibilidade; ela não substitui a análise do hash deste usuário nem comprova Force Host.