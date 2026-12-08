# Pesquisa de rede — build Steam x64, assinaturas e ferramentas de engenharia reversa

Data: 2026-12-08  
Projeto consumidor: MW Lobby Admin (`feature/standalone-mw2-tool`)  
Executável alvo registrado pelo usuário: `iw4mp.exe`  
SHA-256: `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`  
Tamanho registrado em auditoria pública independente: 6,254,136 bytes.

## 1. Confirmação de contexto da build

A atualização de setembro de 2026 migrou os executáveis Windows de MW2 (2009) para x64. SteamDB identifica o depot multiplayer 10184, AppID 10190, build 25374019 e o arquivo `iw4mp.exe` de aproximadamente 5.96 MiB no manifesto consultado. PCGamingWiki também registra a substituição dos executáveis Windows por versões 64-bit em setembro de 2026.

O hash SHA-256 informado pelo usuário apareceu numa auditoria pública independente do repositório `Ghostso/COD4-IW4X-OL`, que registra o mesmo `iw4mp.exe`, o mesmo hash e tamanho 6,254,136 bytes. A auditoria ressalva que a correspondência do executável com endereços fixos de IW4X não estava demonstrada. A ocorrência confirma a identidade/hash já informado, mas não oferece uma tabela de RVAs para matchmaking.

Fontes:
- https://steamdb.info/depot/10184/manifests/
- https://steamdb.info/depot/10184/history/
- https://www.pcgamingwiki.com/wiki/Modern_Warfare_2
- https://github.com/Ghostso/COD4-IW4X-OL/blob/2eb04d1754a563e5359d2ae719669b93ca649566/docs/CODOL_ANALYSIS_20261020/IW4X_INDEPENDENT_AUDIT.md

## 2. Repositório de engenharia reversa x64 encontrado: mw2_enhanced

Projeto: https://github.com/stxlvn/mw2_enhanced

**Limite de escopo:** este projeto trabalha com `iw4sp.exe` (Campaign/Spec Ops), não com `iw4mp.exe`. Ele não é fonte de endereços transferíveis nem implementa Force Host do Multiplayer. Seu valor está no método de engenharia reversa do mesmo jogo/engine e no exemplo real de como suportar versões x64.

### 2.1 O que o projeto disponibiliza

- `src/game.h`: inventário de RVAs da build de referência x64 de `iw4sp.exe`, identificados com Ghidra.
- `content/release/addresses-x64.txt`: arquivo de aproximadamente 2.65 MB com assinaturas de bytes para funções e dados.
- `tools/addrsig.py`: gerador e verificador de assinaturas.
- `src/addr.c` e `src/addr.h`: resolver C usado pelo mod.
- `docs/address-resolution.md`: especificação do método, critérios de aceitação e medições.
- `tools/match_funcs.py`: mapeia funções x64 para x86 usando strings, grafo de chamadas e vizinhança.
- `src/party.c`: análise implementada de join de party/co-op e estado dos slots no modo campanha.

### 2.2 Regras de resolução por assinatura (a parte reutilizável)

O projeto gera várias assinaturas em janelas de bytes em torno de cada endereço conhecido. Bytes que variam por endereço relativo/RIP-relative são mascarados como curingas. Uma assinatura só conta quando encontra exatamente uma ocorrência na seção executável.

Critério de aceitação descrito no resolver:
- endereço aceito quando pelo menos duas assinaturas concordam; para endereço de código, uma assinatura suficientemente longa pode ser suficiente;
- candidato concorrente com votação igual ou maior impede aceitar o resultado;
- global sem assinatura pode ser derivada de globais vizinhas apenas quando deslocamentos concordam dos dois lados;
- endereços não resolvidos permanecem não resolvidos; o consumidor não deve usá-los;
- hooks verificam os bytes do local antes de alterar o código;
- recurso cujo endereço não foi validado permanece desativado.

O projeto documenta resultados de testes em build x86 oficial, cliente iw4x-sp 1.0.159 e build x64 de referência. **A própria documentação declara que a rota x64 para build deslocada ainda só foi provada na build de referência, pois não havia uma segunda build x64 disponível para teste.** Essa limitação é importante: não copiar uma porcentagem de sucesso como garantia universal.

### 2.3 DVARs e introspecção que podem orientar nosso diagnóstico

O código de referência demonstra:
- função de busca de DVAR por nome;
- tabela hash global de 1024 buckets;
- iteração de DVARs registrados;
- leitura do nome, flags, tipo, valor atual, valor latched e reset;
- comandos registrados em uma lista própria.

A estrutura x64 de DVAR declarada nesse projeto tem ponteiros de 8 bytes e layout diferente da estrutura x86. Isso reforça que o MW Lobby Admin deve validar cada layout do seu `iw4mp.exe` e não reutilizar structs de 32 bits.

**Importante:** as RVAs em `src/game.h` são da build `iw4sp.exe` identificada pelo autor (buildid 25374375, timestamp PE 0x6aaaa257). Não são RVAs de `iw4mp.exe`, mesmo sendo o mesmo jogo. Não transplantar endereços, globals, funções ou estruturas.

### 2.4 Party analisada pelo projeto

`src/party.c` examina o join de uma party co-op e seus slots. A documentação de pesquisa descreve heartbeat, handshake OOB, estado de host da sessão co-op, tabela de slots e estado de clientes. Isso é útil como exemplo de análise do caminho de conexão e de estado da party no engine x64, mas não equivale à eleição pública de host do Multiplayer. A função `isHost` citada ali identifica quem iniciou/aceitou a sessão co-op, não demonstra a função de matchmaking `Live_CanHostServer`.

## 3. Evidência de build multiplayer Steam x64

SteamDB:
- AppID 10190: MW2 (2009) Multiplayer.
- Depot 10184: multiplayer binaries.
- Build listado: 25374019.
- Manifesto consultado lista `iw4mp.exe` com 5.96 MiB.
- Histórico mostra atualização de 3 setembro de 2026 e alterações subsequentes no depot.

A informação da migração x64 também aparece em PCGamingWiki e em discussões da comunidade Steam. Para o projeto, a evidência mais forte da arquitetura do arquivo exato continua sendo o hash e o PE analisado localmente, não apenas a página SteamDB.

## 4. Símbolos do IDA no projeto Scoudcorp

O repositório https://github.com/Scoudcorp/MW2-Lobby-Tools inclui:
- `IDA-cod6-128.rar`
- `IDA-cod6-latest.rar`
- `IDA-cod4-console-all-symbols.rar`

A página do GitHub informa que `IDA-cod6-latest.rar` tem 73.5 MB. É um recurso potencialmente valioso para recuperar nomes, funções e comentários da análise histórica do MW2. Ainda não foi possível inspecionar o conteúdo do arquivo compactado nesta execução; portanto, não afirmamos que ele contém banco IDA compatível com a build Steam x64 2026. Pelo contexto do MW2 Lobby Tools e dos endereços x86 usados no código, deve ser tratado inicialmente como material legado x86 até provar o contrário.

## 5. Ferramentas recomendadas para o nosso alvo

A lista abaixo é um conjunto de ferramentas, não uma afirmação de que todas estão instaladas no computador do usuário.

| Ferramenta | Uso na investigação | Prioridade |
|---|---|---|
| Ghidra | análise estática PE x64, desassemblagem, decompilação, strings, xrefs e exportação de funções | essencial |
| IDA Free/IDA | análise estática alternativa e inspeção dos bancos de símbolos históricos | alta |
| Detect It Easy (DIE) | identificação de PE, compilador, packer e arquitetura | alta |
| PE-bear ou CFF Explorer | cabeçalhos PE, seções, imports, relocations, timestamp e ImageBase | alta |
| x64dbg | depuração dinâmica controlada e observação de chamadas/estado | alta, somente após baseline |
| WinDbg | módulos, threads, exceções, símbolos e memória virtual | alta |
| ReClass.NET | reconstrução/validação de estruturas e campos em runtime | alta |
| Wireshark | confirmar tráfego UDP e fluxo real de conexão entre clientes | essencial |
| HxD | inspeção de bytes e comparação de binários | auxiliar |
| Sysinternals Process Monitor | observar arquivos, registry, criação de processos e carregamento de módulos | auxiliar |

Referência geral para ferramentas de reversing: https://github.com/AvgProtecc/awesome-game-reversing

## 6. Plano de coleta para o Multiplayer x64

### Fase A — identidade e baseline (somente leitura)

1. Calcular SHA-256 e tamanho do `iw4mp.exe`.
2. Extrair PE Machine, Optional Header, ImageBase, SizeOfImage, timestamp, seções e diretórios de exceção/unwind.
3. Exportar strings ASCII/UTF-16 e imports.
4. Procurar nomes de DVAR relacionados a party, NAT, matchmaking, migração e host.
5. Criar projeto Ghidra com a arquitetura detectada e análise automática completa.
6. Exportar lista de funções com RVA, tamanho, strings referenciadas, chamadas e chamadas recebidas.

### Fase B — reconstrução semântica

1. Encontrar strings `Live_CanHostServer` e nomes de DVAR e mapear xrefs.
2. Seguir callers da rotina que verifica elegibilidade para hospedar.
3. Separar seleção inicial de host de migração após desconexão.
4. Encontrar funções que calculam NAT, fazem bandwidth test e pontuam candidatos.
5. Encontrar estado Party/Session, sem presumir que nomes/offsets de x86 sejam válidos.
6. Exportar decompilações e assembly das funções candidatas, incluindo xrefs e callers.

### Fase C — correspondência x86/x64

Se uma build x86 de referência puder ser analisada:
1. exportar funções de ambas as arquiteturas;
2. mapear por strings exclusivas, imports, grafo de chamadas e vizinhos;
3. usar correspondência para propor candidatos, nunca para declarar equivalência sem revisão;
4. criar assinaturas para as funções confirmadas no próprio `iw4mp.exe` x64;
5. validar cada assinatura contra o binário exato e contra qualquer outra build disponível.

### Fase D — validação runtime passiva

1. Observar valores de DVAR antes/durante/depois de buscar partida.
2. Registrar mudanças de estado de party, host e NAT sem escrever memória.
3. Capturar UDP com Wireshark em paralelo.
4. Correlacionar os momentos de seleção, conexão e tráfego com funções observadas.
5. Só depois de evidência suficiente desenhar um mecanismo de alteração reversível.

## 7. Lista de dados que a rede ainda não forneceu

Apesar das descobertas, não foi encontrado publicamente:
- código-fonte do Multiplayer Steam x64 2026;
- tabela de RVAs x64 do `iw4mp.exe` para a hash registrada;
- assinatura confirmada de `Live_CanHostServer` nessa build;
- definição x64 validada das estruturas públicas de Party/Session/Host election;
- algoritmo completo de seleção inicial do host;
- pesos e regras reais do ranking de candidatos;
- teste público reproduzível que demonstre Force Host funcionando na build atual.

## 8. Decisão para o MW Lobby Admin

1. Usar `mw2_enhanced` como referência metodológica de assinatura, validação e exportação Ghidra, não como fonte de offsets de Multiplayer.
2. Tratar os símbolos IDA Scoud como material a investigar, com arquitetura/build ainda desconhecidas.
3. Usar SteamDB para registrar a linhagem de builds e comparar manifests.
4. Manter o Force Host desativado até encontrar as funções de elegibilidade e seleção no executável multiplayer exato.
5. Não gravar memória nem instalar hooks durante a fase de coleta.
6. O primeiro incremento de código seguro é um analisador offline do PE + exportação de strings/imports/seções e um validador de assinaturas, sem anexar ao processo do jogo.

**Resultado:** fontes públicas e metodologia x64 ampliadas; ainda não há dados públicos suficientes para fornecer endereços confiáveis do Force Host para a hash do `iw4mp.exe` do usuário.
