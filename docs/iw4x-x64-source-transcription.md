# Transcrição técnica — IW4x x64 party, host, NAT, handshake e migração

**Referência fixada:** `iw4x/iw4x-client` commit `e5acc4b041a019e44e6cf96195413468bc50277e`  
**Data da revisão:** 08/12/2026  
**Objetivo:** traduzir o comportamento documentado no código IW4x x64 para o MW Lobby Admin, mantendo o aplicativo independente e o executável original Steam x64 como alvo de integração.

> Importante: os endereços absolutos citados neste documento pertencem ao executável IW4x x64 usado pelo projeto de referência. Não são offsets para o `iw4mp.exe` Steam. Os nomes e layouts de structs são modelo semântico de referência; não autorizam dereferenciar essas estruturas em outro processo.

## 1. Resultado principal da leitura

O cenário de uma party IW4x hospedada por um cliente e recebendo jogadores MW2 Steam não é explicado por um único ajuste de NAT ou por uma opção chamada Force Host. No código IW4x, há um conjunto de alterações no processo host:

1. O host passa a anunciar um estado de party por `party_host`.
2. O endpoint do host é exposto por handlers OOB `getInfo`/`infoResponse` e `getStatus`/`statusResponse`.
3. O cliente que entra consulta o endpoint por IP:porta, valida challenge e interpreta `matchtype`.
4. Para party, o IW4x cria um Lobby ID local e mapeia esse ID ao endereço de rede observado.
5. O host modifica verificações de conexão/handshake que normalmente rejeitariam clientes que não pertencem à party original.
6. O IW4x informa ao motor que o NAT punch está pronto e define seu estado de NAT como aberto.
7. A implementação de referência desativa caminhos de migração porque a migração nativa não funciona corretamente naquela build.

Esses elementos descrevem como a referência IW4x se comporta. O MW Lobby Admin deve reproduzir no processo Steam somente o comportamento que tiver equivalente demonstrado no alvo Steam x64. Os hooks que fazem clientes externos entrarem em um host IW4x não devem ser copiados indiscriminadamente para o cliente Steam.

## 2. Fluxo de entrada OOB — do endpoint até a conexão

### 2.1 Framing de rede

Arquivo: [Network.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Network.cpp)

O envio connectionless é composto por:

- quatro bytes `FF FF FF FF`;
- comando ASCII;
- newline;
- corpo do comando.

O código `Network::SendCommand` monta `command + '\\n' + data`. `Network::Send` acrescenta o marcador de quatro bytes e `SendRaw` transmite o datagrama UDP. O separador pode ser newline ou espaço; esta implementação escolhe newline.

O dispatcher normaliza o nome do comando para minúsculas. Portanto, o registro `getInfo` é alcançado também por um comando enviado como `getinfo`. O corpo começa após o marcador, o nome do comando e o separador.

**Transcrição no MW Lobby Admin:** o parser `parseIw4xOobDatagram` reconhece o marcador, normaliza o comando e preserva o corpo; as consultas ativas enviam `getinfo\\nchallenge` e `getstatus\\nchallenge`. A resposta só é aceita quando IP, porta e challenge correspondem ao destino consultado.

### 2.2 Cliente IW4x: `Party::Connect`

Arquivo: [Party.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Party.cpp)

Fluxo demonstrado no código:

1. Recebe um `Network::Address` com IP e porta. Não pressupõe que o endpoint remoto use a porta local 28960.
2. Antes de conectar, verifica se os dados/statistics do usuário estão carregados.
3. Se ainda não estiverem disponíveis, guarda o último destino, inicia a leitura e aguarda até 10 segundos. Expirado esse prazo, aborta.
4. Quando os dados estão prontos, adiciona o destino à lista de nós e registra o estado local da tentativa.
5. Gera um challenge aleatório.
6. Envia `getinfo` ao endpoint e aguarda `infoResponse`.

**Consequência:** o endpoint é um par IP:porta aprendido/selecionado. Não há uma porta remota fixa no fluxo de conexão descrito.

### 2.3 Validação de `infoResponse`

O handler confere se a resposta veio do endereço esperado e compara o challenge retornado com o challenge que o cliente enviou. Depois interpreta:

- `matchtype`;
- `securityLevel`;
- `mapname` e `gametype`;
- `isPrivate`;
- `usermaphash`;
- `wwwDownload` e `wwwUrl`;
- `fs_game`, quando o suporte a mod loading está compilado;
- versão e quantidade de clientes no caminho dedicado.

Respostas incompatíveis ou inconsistentes são recusadas. O IW4x também verifica mapa instalado, DLC, nome de mapa personalizado, hash do mapa e necessidade de senha.

Isso é importante para o nosso diagnóstico: receber um `infoResponse` não significa que a sessão já esteja conectada. A resposta apenas descreve o modo oferecido e permite que o cliente escolha o caminho de entrada correto.

### 2.4 Os quatro valores de `matchtype`

A enumeração `JoinContainer::MatchType` no Party.cpp define:

| Valor | Constante | Significado | Caminho de entrada |
|---:|---|---|---|
| 0 | `NO_MATCH` | Nenhuma partida ativa/conectável | Recusar |
| 1 | `PARTY_LOBBY` | Party pública | `Steam_JoinLobby`, precedido por `getplaylist` |
| 2 | `DEDICATED_MATCH` | Partida em servidor dedicado | `CL_ConnectFromParty` |
| 3 | `PRIVATE_PARTY` | Party privada | `Steam_JoinLobby` via `PlaylistContinue` |

O código do cliente IW4x:
- recusa `NO_MATCH`;
- recusa valores fora do intervalo 0–3;
- para o tipo 2, valida clients/maxClients e chama `CL_ConnectFromParty`;
- para o tipo 1, solicita `getplaylist` com a senha e aguarda a resposta;
- para o tipo 3, continua pelo caminho da party privada.

**Implementação no MW Lobby Admin:** `src/iw4x_x64_reference.h` contém a enumeração semântica e o parser de valores. O relatório OOB agora mostra nome e fluxo de entrada, sem tratar `matchtype` como um número sem significado.

### 2.5 Lobby ID local — não confundir com roster Steam compartilhado

O IW4x gera um Lobby ID com os campos SteamID:
- accountID derivado de `Sys_Milliseconds()`;
- universe 1;
- accountType 8;
- accountInstance `0x40000`.

Em seguida registra `LobbyMap[lobbyId] = targetAddress` e chama `Steam_JoinLobby`. Quando o código de matchmaking local pergunta por `addr` ou `port`, `GetLobbyInfo` resolve os valores pelo mapa local.

A interface Steam local do IW4x declara um membro e não implementa descoberta de lobbies públicos nesse caminho. Portanto, esse ID funciona como ponte local entre a API de lobby esperada pelo motor e o endpoint IP:porta conhecido pelo IW4x. Não prova que todos os jogadores Steam sejam membros de um lobby Steam real compartilhado.

## 3. O que o host IW4x publica

Arquivo: [Party.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Party.cpp)

### 3.1 Campos de `getinfo`

O handler `getInfo` gera uma InfoString com challenge e vários campos:

| Campo | Origem/semântica no código |
|---|---|
| `challenge` | Challenge recebido na consulta |
| `gamename` | Literal `IW4` |
| `hostname` | `sv_hostname` |
| `gametype` | DVAR de gametype |
| `fs_game` | Diretório de mod |
| `xuid` | SteamID/XUID do usuário Steam no processo host |
| `clients` | Contagem efetiva calculada pelo host |
| `bots` | Contagem de bots/espectadores |
| `sv_maxclients` | Limite máximo de jogadores |
| `protocol` | Protocolo do jogo |
| `version` | Revisão IW4x |
| `checksum` | Valor temporal usado pela implementação |
| `mapname` | Mapa atual ou `ui_mapname` quando necessário |
| `isPrivate` | Se há senha configurada |
| `hc` | Estado hardcore |
| `securityLevel` | Nível de segurança anunciado |
| `sv_running` | Estado de servidor de jogo iniciado |
| `aimAssist` | Estado de aim assist |
| `voiceChat` | Estado de voz |
| `usermaphash` | Hash de mapa custom quando aplicável |
| `sv_motd` | MOTD quando disponível |
| `matchtype` | Modo de conexão 0–3 |
| `wwwDownload`, `wwwUrl` | Configuração de download rápido |

A contagem tem dois caminhos:
- se `svs_clientCount` indica servidor ativo, percorre clientes ativos;
- caso contrário, usa `PartyHost_CountMembers(g_lobbyData)`, o limite de `party_maxplayers` (fallback 18) e ajusta a contagem para excluir bots/espectadores ativos.

O XUID publicado por `getinfo` é o do processo host. Não é o conjunto de XUIDs dos participantes.

### 3.2 Campos de `getstatus`

Arquivo: [ServerInfo.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/ServerInfo.cpp)

O handler `getStatus`:
1. chama `GetInfo()`;
2. acrescenta o challenge recebido;
3. percorre os slots até `MAX_CLIENTS`;
4. em modo dedicado, usa dados de clientes ativos, score e ping do servidor;
5. em modo party, chama `PartyHost_GetMemberName(g_lobbyData, slot)`;
6. em modo party, score e ping são fixados em zero;
7. ignora slots sem nome e exclui bots/espectadores quando já há estado de cliente ativo;
8. envia InfoString, newline, linhas `score ping "nickname"` e newline final por `statusResponse`.

**Limite comprovado:** `statusResponse` é um roster textual de nomes/score/ping. Não serializa o XUID individual nem IP individual de cada jogador. A resposta também não contém um marcador explícito de host para cada linha.

### 3.3 Como interpretar a resposta

O MW Lobby Admin deve conservar separadas estas fontes:

- `getinfo.xuid`: XUID do host;
- `getinfo.matchtype`: tipo de serviço/modo de conexão;
- `statusResponse`: nomes e métricas de roster;
- `partystate`: potencial fonte de slot, SteamID/XUID, endereços e host anunciado;
- endpoint de origem: IP:porta do host/respondente observado na rede.

Nenhuma dessas fontes deve ser usada isoladamente para inventar os campos que outra fonte não transmite.

## 4. Marcador de host — `party_host` não é comando Force Host

Arquivo: [Dvar.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Dvar.cpp)

A implementação IW4x registra/restaura `party_host` como DVAR read-only (`DVAR_ROM`) porque a build x64 compila o registro e setters originais para fora.

O projeto cria explicitamente o marcador e liga os pontos de transição:
- call site `PartyHost_StartParty` na RVA `+0x1122DF`: estabelece `party_host = true`;
- call site do caminho de host migration na RVA `+0x111DB8`: estabelece `party_host = true`;
- call site `Party_StopParty` na RVA `+0x10C1DC`: estabelece `party_host = false`.

A função de wrapper do IW4x chama `Dvar_SetBool(dvar, value)` e, separadamente, `Dvar_SetBool(Game::party_host, true/false)`. Isso mostra que o marcador fica sincronizado com as transições de start/migration/stop; não é a seleção de nominee.

A função `Party::IsInLobby()` verifica, em conjunto:
- não estar no modo dedicado;
- `party_enable` habilitado;
- `party_host` verdadeiro.

**Conclusão:** `party_host` representa o estado local de estar hospedando a party. Não é o mecanismo que escolhe o candidato nem um comando para forçar a eleição.

O código separa:
- `PartyData.currentHost`;
- `PartyData.potentialHost`;
- `PartyData.areWeHost`;
- `MigrateData.bestHost.nominee`;
- marcador `party_host`.

O MW Lobby Admin deve manter esses conceitos separados. Não deve marcar um candidato como host só porque seu nickname aparece primeiro, porque tem mais tráfego ou porque um DVAR chamado host aparece no binário.

## 5. Aceitação de clientes externos — o que torna a party mista possível

Arquivo: [Party.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Party.cpp)

O código IW4x documenta uma família de alterações para permitir participantes que não pertencem à party original:

| Área | Alvo referenciado no binário IW4x x64 | Intenção declarada no código |
|---|---:|---|
| `SV_DirectConnect` | `+0x235FD6`, `+0x236098` | Contornar verificações de ingresso de não-membro |
| `SV_UserinfoChanged` | `+0x238096`, `+0x23810C` | Evitar descartar cliente ausente da sessão |
| `AnonymousAddRequest` | `+0x10E5D6`, `+0x10E5FB` | Contornar a verificação de Lobby ID para a vaga anônima |
| `HandleClientHandshake` | `+0x10D285`, `+0x10D293` | Contornar checagens Steam do handshake |
| conexões locais | `+0x112ACE` | Permitir conexão local |
| mismatch de Lobby ID | `+0x10FD84` | Pular validação de correspondência do Lobby ID |
| `Steam_JoinLobby` | `+0x24C3C9` | Ignorar comparação com lobby Steam atual |
| timeout de membros | `+0x110214` | Pular timeout inlined em `PartyHost_Frame` |
| início de migração associado ao join | `+0x107310`, `+0x10731F` | Contornar caminho que provoca migração |

Os endereços acima são apenas identificadores da build IW4x. O valor importante para a engenharia reversa é a função lógica: o host aceita clientes fora da lista original da party e permite que prossigam pelo handshake e registro de sessão.

**Portabilidade:** essas alterações foram feitas dentro do processo host IW4x. Elas não são implementações a aplicar no MW2 Steam cliente. O nosso alvo é encontrar a lógica equivalente necessária ao cliente Steam tornar-se elegível/ser escolhido como host, não emular todos os hooks usados para permitir que terceiros entrem em uma party IW4x.

## 6. NAT e conectividade — quatro sinais separados

Arquivos: [Network.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Network.cpp) e [Party.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Party.cpp)

A referência IW4x faz duas alterações distintas:

1. Coloca o estado de login/LSP no valor 2 e substitui `NET_IsNatPunchReady` por um retorno `true`. O próprio comentário explica que o IWnet não fornece o evento real de NAT punch para o cliente; o projeto simula que a etapa está pronta.
2. Define um inteiro global usado pelo código nativo como estado de NAT aberto.

As referências identificadas nessa build IW4x são RVA `+0x1B2500` para `NET_IsNatPunchReady`, global `+0x6784F04` para o estado LSP inicial e global `+0x426830` para o tipo/estado NAT que a referência define como aberto. São endereços IW4x, não pontos de patch Steam.

O comentário do projeto classifica a simulação como arriscada, ainda que sem problemas conhecidos naquela implementação. Isto **não** é uma operação no roteador, não cria automaticamente uma regra de port forwarding e não demonstra que cada par consiga estabelecer conexão UDP.

Na estrutura `NomineeInfo`, o código também expõe `NAT` e `connectivity`; em `ClientInfo`, existe `natType`, endereço e `voiceConnectivityBits`. Esses dados são distintos da prontidão global de NAT punch.

O projeto deve representar, no mínimo, sinais separados:
- prontidão do NAT punch;
- classificação/tipo NAT por participante;
- conectividade dos peers;
- estado/ligação LSP;
- elegibilidade para ser host.

Não existe base para colapsar tudo em um booleano `openNat` ou afirmar que `NET_IsNatPunchReady == true` elege o host.

## 7. Migração — caminho separado da eleição inicial

Arquivo: [Party.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Party.cpp)

A referência IW4x desativa a migração em vários pontos:
- `PartyMigrate_HandlePacket` no ponto de entrada RVA `+0x1152E0` é substituído por uma função que retorna 0;
- o caminho de timeout no interior de `PartyHost_Frame` é pulado;
- `PartyMigrate_Frame` é ignorado;
- o ramo `PartyClient_HostTimedOut` é alterado;
- o caminho de migração associado a `Steam_JoinLobby` é contornado.

O comentário explica que `party_hostmigration` em x64 é compilado como sempre verdadeiro, não existindo o DVAR editável da build x86; por isso a referência pula também os caminhos nativos. O projeto afirma que a migração não funciona corretamente nessa build.

Isso é uma decisão de estabilidade da implementação IW4x, não uma prova de que impedir migração faça a máquina ser escolhida como host inicial. No comportamento de falha, se o host parar, a sessão pode terminar.

Há ainda uma alteração específica do módulo Dedicated para ignorar um teste de “bad host”. Ela pertence ao caminho de servidor dedicado e não deve ser misturada com o controle de uma party listen-host.

## 8. Estruturas do código-fonte IW4x x64

Arquivo: [Structs.hpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Game/Structs.hpp)

O cabeçalho declara estruturas para até 18 participantes. Os campos relevantes são:

### 8.1 `SessionDynamicData` e `ClientInfo`

`ClientInfo` inclui:
- flags de registro e registro de voz;
- XUID;
- tipo NAT;
- endereço de rede;
- bits de conectividade de voz;
- horário do último teste de conectividade;
- estado de mute e slot privado.

`SessionDynamicData` inclui:
- estado/handle da sessão e XSESSION_INFO;
- slots privados e públicos;
- flags de sessão e estado QoS;
- vetor `users[18]`;
- bits de conectividade;
- controller de criação/tempo de exclusão;
- vetor `internalRegisteredUsers[18]` com XUID.

A identidade do jogador, o endereço e o estado NAT são campos separados.

### 8.2 `PartyMember`

Inclui:
- status e headset;
- gamertag/clan;
- qport e challenge;
- timestamps de pacote, heartbeat e ACK de PartyState;
- XNADDR;
- map-pack flags e dados de ranking/time;
- NAT;
- campo de 64 bits chamado `player`;
- estado de migração, ping e nomination.

O nome do campo `player` não autoriza tratá-lo como XUID. O XUID explicitamente declarado está em `ClientInfo.xuid`; a relação entre ambos exige prova adicional.

### 8.3 `PartyHostDetails` e `PartyData`

`PartyHostDetails` contém:
- party-list slot;
- endpoint `netadr_t`;
- XSESSION_INFO;
- último pacote recebido/enviado;
- quantidade de slots privados/públicos;
- hostNum;
- aceitação e challenge.

`PartyData` mantém separadamente:
- ponteiros para session/presenceSession/searchSession;
- `MigrateData`;
- lista/array de PartyMember;
- subparties;
- `currentHost` e `potentialHost`;
- estado de host;
- Lobby Steam ID;
- `areWeHost`, `joiningAnotherParty`, `searchingForGames`, `inParty`;
- tempos de estado, timeout e flags;
- contadores e buffers de serialização multipart de PartyState;
- ACK e timestamps relacionados.

O próprio cabeçalho possui `static_assert(sizeof(PartyData) == 0x2408)` para a build x64 de referência. O tamanho não comprova que a build Steam alvo possua o mesmo layout.

### 8.4 `PartyInfo` — lista de candidatos de busca

Além de `currentHost` e `potentialHost`, `PartyData` possui `PartyInfo* partyList` e `partyListSize`. Cada `PartyInfo` declara:
- `active`;
- `XSESSION_INFO info`;
- `occupiedPublicSlots` e `occupiedPrivateSlots`;
- `numPublicSlots` e `numPrivateSlots`;
- `pingBias`, `ping`, `upload`;
- `desirability`.

Esse é um conjunto explícito de atributos de entradas na lista de busca/party. O campo `desirability` é especialmente relevante e precisa ser seguido nos consumidores da lista. Na busca textual realizada no commit IW4x fixado, `partyListSize`, `partyList` e `desirability` aparecem na declaração de `Structs.hpp`, mas não encontrei consumidores C++ adicionais no repositório. Portanto, o cabeçalho não prova que `desirability` seja o score final da eleição do host local, nem revela sua fórmula. Também não declara limite fixo para `partyListSize`; não reutilizar o limite 18 de membros como limite de parties encontradas. Não devemos confundir uma lista de parties encontradas para entrar com a escolha do membro que será host da party atual.

### 8.5 `MigrateData` e `NomineeInfo`

`NomineeInfo` disponibiliza seis métricas:
- `upload`;
- `NAT`;
- `onLSP`;
- `connectivity`;
- `cpuSpeed`;
- `avgPing`.

`MigrateData` mantém flags/tempo de migração, arbitrator, estado de decisão, `BestHostData bestHost`, host esperado e dados de bandwidth test. O array por cliente de bandwidth test guarda bytes recebidos, além de índices, rounds, nome do cliente e tempos.

Isso confirma que o subsistema de migração possui dados para avaliar nominees e medir upload/ping/conectividade. Não revela pesos, ordenação, limites ou desempate do comparador nativo. A lista de busca (`PartyInfo`) e o failover (`MigrateData.bestHost`) são estruturas distintas.

## 9. Funções nativas referenciadas pelo IW4x x64

Arquivo: [Functions.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Game/Functions.cpp) e [Functions.hpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Game/Functions.hpp)

O mapa de funções da referência declara, entre outras:

| Função | VA na referência IW4x | Papel declarado |
|---|---:|---|
| `PartyHost_CountMembers` | `0x140105770` | Conta membros |
| `PartyHost_GetMemberAddressBySlot` | `0x1402415D0` | Obtém endereço por slot |
| `PartyHost_GetMemberName` | `0x1401108C0` | Obtém nome por slot |
| `Party_InParty` | `0x14010A5F0` | Estado de party |
| `Party_StopParty` | `0x14010BFE0` | Finaliza party |
| `Party_GetMaxPlayers` | `0x1402418B0` | Obtém limite de jogadores |
| `Steam_JoinLobby` | `0x14024C320` | Entrada pelo lobby Steam |

A declaração de `PartyHost_GetMemberAddressBySlot` tem ABI `netadr_t*(int unk, void* party, int slot)`; o primeiro argumento extra não está explicado pelo cabeçalho. Não o reescrevemos como `PartyData*, slot` por suposição.

Essas VAs são úteis para identificar símbolos e relações dentro da referência IW4x. Não devem ser usadas como chamadas/offsets no Steam x64. O projeto Steam deve localizar o equivalente por disassembly da imagem específica, tabela .pdata, ABI, chamadores e invariantes runtime.

## 10. O que é e o que não é conhecido sobre eleição de host

**Conhecido a partir do código:**
- O motor mantém `currentHost`, `potentialHost`, `areWeHost` e o marcador `party_host` como estados distintos.
- O motor mantém uma estrutura `MigrateData.bestHost` separada.
- `NomineeInfo` contém upload, NAT, LSP, conectividade, CPU e ping médio.
- `PartyHost_StartParty` e o caminho de migração atualizam o marcador `party_host`.
- O código IW4x usa/expõe funções nativas para contar membros e recuperar nome/endereço por slot.

**Não publicado integralmente no código C++ IW4x consultado:**
- o comparador que escolhe o candidato inicial;
- pesos/ordem das métricas de upload, NAT, LSP, connectivity, CPU e ping;
- critérios de desempate;
- limites mínimos para que um cliente possa hospedar;
- o algoritmo de busca/seleção completo de `PartyHost_Frame`.

O código público chama rotinas nativas do motor por endereço e fornece structs/patches. A busca no repositório fixado encontra `PartyHost_Frame` apenas em um comentário de `Party.cpp` que explica a inlining do timeout x64; não há corpo C++ de `PartyHost_Frame`, `PartyHost_SearchForGames`, `PartyHost_SetUpPotentialHost`, `PartyHost_TestPotentialHost` ou `PartyMigrate_DetermineBestHost` no código consultado. `Functions.hpp/Functions.cpp` expõem algumas APIs de host, mas não o comparador da eleição. Portanto, não é correto afirmar que NAT aberto, maior upload ou menor ping, individualmente, garantem a eleição.

A referência comunitária Croella que motivou o perfil Force Host modifica slots, timeout e DVARs de matchmaking no contexto de `PartyHost_Frame`. Isso fornece uma hipótese de ajuste de parâmetros durante a busca, mas não prova sozinho que tais valores provoquem vitória numa build Steam diferente.

## 11. Transcrição para o MW Lobby Admin

| Componente do aplicativo | Ação baseada no IW4x |
|---|---|
| Parser OOB | Mantém marcador, comando normalizado, newline e InfoString |
| Consulta de endpoint | Valida remetente IP:porta e challenge |
| Modelo `matchtype` | Distingue party pública, dedicated match e party privada |
| Relatório `getinfo` | Exibe host XUID, hostname, mapa, slots, clientes e protocolo |
| Relatório `getstatus` | Exibe roster textual sem inventar SteamID/IP individual |
| Captura passiva | Registra comandos OOB por endpoint |
| Modelo de host | Mantém marcador, current host, potential host e nominee separados |
| Modelo NAT | Mantém NAT punch, tipo NAT, LSP e conectividade separados |
| Perfil de migração | Mantém eleição inicial separada do failover |
| Perfil Steam x64 | Exige busca e validação independente no hash Steam alvo |

Código transcrito:
- `src/iw4x_x64_reference.h`: enumerações `MatchType`, parser numérico, fluxo de entrada, transições do marcador `party_host`, `NomineeMetrics`, modelos de NAT e snapshots semânticos de `PartyInfo` (lista de busca), `PartyHostDetails`, `PartyHostData`, membros, migração, bandwidth test e PartyState multipart.
- `src/iw4x_x64_reference.h`: parser protobuf da mensagem Playlist, defaults proto3, leitor de varint e hash Jenkins compatível com a implementação MSVC de referência.
- `src/main.cpp`: relatório OOB interpreta os quatro tipos de `matchtype`, identifica o XUID como identidade do host e imprime as semânticas descobertas no código IW4x; a captura ampla decodifica `playlistResponse` e valida o hash sem carregar a playlist no jogo.
- `runResearchGuardSelfTests`: testa valores 0–3, fluxos Steam_JoinLobby/CL_ConnectFromParty, transições do marcador, distinção entre currentHost/potentialHost/migration nominee, protobuf de playlist, defaults, campos desconhecidos, truncamento, overflow e vetor Jenkins binário.

## 12. Próximas provas necessárias no alvo Steam x64

Ordem recomendada de investigação:

1. Confirmar no hash Steam alvo as funções equivalentes a `PartyHost_StartParty`, `PartyHost_Frame`, `PartyHost_SetUpPotentialHost` e `PartyHost_TestPotentialHost`.
2. Mapear o produtor e os consumidores de `potentialHost` e `currentHost`; não inferir semântica pelo nome de um campo.
3. Seguir referências a `party_IAmSelected`, `party_matchedPlayerCount`, `party_minplayers`, `party_maxplayers`, `party_searchPauseTime` e `party_maxTeamDiff` até os branches que as usam.
4. Localizar o caminho real que atualiza `areWeHost` e distinguir o estado de eleição de uma flag de UI/DVAR.
5. Mapear o consumidor Steam de NAT punch e separá-lo de NAT type, conectividade e decisão de host.
6. Capturar PartyState desde a criação da party até todos os ACKs e reconstruir o formato multipart antes de ampliar o parser.
7. Somente após confirmar o alvo e o efeito de cada parâmetro, habilitar uma operação transacional reversível.

**Critério de validação:** compilação e testes unitários aprovados não substituem um teste real em uma partida MW2 Steam. Nenhum offset IW4x será tratado como offset Steam sem validação independente.


## 13. Troca de playlist da party pública — `getplaylist` / `playlistResponse`

Arquivos: [Party.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Party.cpp), [Playlist.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Playlist.cpp), [party.proto](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Proto/party.proto), [Cryptography.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Utils/Cryptography.cpp), [Compression.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Utils/Compression.cpp).

### 13.1 Host — processamento de `getplaylist`

O host recebe `getPlaylist` e executa `PlaylistRequest(address, data)`:
1. lê a senha atual configurada no host;
2. se houver senha, compara o corpo recebido com a senha usando `CompareConstantTime`;
3. mantém uma tabela `failedRequests` indexada pelo IPv4 e aplica intervalo de 1000 ms entre tentativas incorretas do mesmo IP;
4. em senha incorreta, remove entradas expiradas, registra a tentativa, envia `playlistInvalidPassword` e não envia a playlist;
5. se a validação passar ou não houver senha, usa `CurrentPlaylistBuffer`, que foi criado comprimindo o texto de playlist durante a carga;
6. calcula JenkinsOneAtATime sobre os bytes comprimidos;
7. serializa a mensagem protobuf e envia `playlistResponse`.

**Observação de segurança:** o comando OOB é `getplaylist\n{password}`. O corpo da solicitação contém a senha como texto do protocolo. O código observado não aplica criptografia de aplicação a esse campo; por isso um PCAP bruto da consulta pode registrar a senha. O MW Lobby Admin avisa sobre esse risco antes da captura ampla e não imprime nem solicita a senha.

### 13.2 Formato protobuf da resposta

O arquivo `src/Proto/party.proto` declara:

```proto
message Playlist {
  uint32 hash = 1;
  bytes buffer = 2;
}
```

No wire format protobuf:
- campo 1 usa tag `0x08`, wire type 0 (varint), valor uint32 do hash;
- campo 2 usa tag `0x12`, wire type 2 (length-delimited), seguido pelo comprimento varint e pelos bytes comprimidos.

A ordem dos campos não deve ser assumida pelo decoder; campos desconhecidos podem ser ignorados conforme o wire type protobuf. O leitor deve rejeitar varints truncados/overflow, comprimentos fora do pacote e wire types inválidos.

### 13.3 Hash e descompressão

`JenkinsOneAtATime::Compute` começa com zero e, para cada byte:
- soma o byte;
- soma o hash deslocado 10 bits;
- XOR com o hash deslocado 6 bits.

Ao final:
- soma deslocado 3 bits;
- XOR com deslocado 11 bits;
- soma deslocado 15 bits.

O retorno é uint32. Na fonte, a função recebe `std::string`; para reproduzir exatamente o binário Windows da referência, a promoção de `char` deve ser compatível com o comportamento de signed-char do MSVC para bytes maiores que 0x7F.

Depois do parsing protobuf, o cliente:
1. exige que esteja aguardando playlist;
2. exige que o IP:porta do remetente seja igual ao host alvo definido em `Party::Connect`;
3. valida o hash calculado sobre o buffer ainda comprimido;
4. descomprime esse buffer por zlib `inflate`;
5. passa o texto descomprimido a `Playlist_ParsePlaylists`;
6. só então chama `Party::PlaylistContinue`, que cria o Lobby ID local e chama `Steam_JoinLobby`.

O estado `awaitingPlaylist` expira após 5 segundos. Uma resposta atrasada, inesperada ou de outro endpoint é ignorada; senha inválida, protobuf inválido ou hash divergente encerra a tentativa.

### 13.4 Implementação portável no MW Lobby Admin

Foi acrescentado a `src/iw4x_x64_reference.h`:
- leitor limitado de varint protobuf, com limite para o número de campo;
- leitura dos campos 1 e 2 da mensagem `Playlist`;
- aplicação dos defaults proto3 (hash zero e buffer vazio) quando um campo não está presente, mantendo flags de presença;
- salto de campos protobuf desconhecidos nos wire types 0, 1, 2 e 5;
- rejeição de varint truncado/overflow, comprimento fora do pacote e wire type inválido;
- cálculo JenkinsOneAtATime sobre o buffer comprimido, reproduzindo o comportamento signed-char da build MSVC upstream.

Na captura ampla, o aplicativo reconhece `playlistResponse`, decodifica o envelope e registra por endpoint:
- quantidade de respostas;
- envelopes protobuf válidos ou inválidos;
- presença de `hash`/`buffer` versus defaults proto3;
- hashes coincidentes ou divergentes;
- tamanho do buffer comprimido;
- hash esperado e hash calculado.

Os self-tests cobrem payload binário com bytes acima de `0x7F` e um vetor de referência Jenkins fixo (`zlib 00 80 FF` → `0x53D8BD5D`), hash incorreto, campos ausentes/default, campos desconhecidos, truncamento e overflow do hash uint32.

**Limite intencional:** o monitor não envia `getplaylist`, não pede senha, não injeta playlists no MW2 e não executa `Playlist_ParsePlaylists`. A validação Jenkins não comprova que o conteúdo descomprimido é uma playlist semanticamente válida. A implementação do jogo também executa zlib inflate e o parser de playlist. O PCAP segue disponível para análise no Wireshark; deve ser tratado como dado sensível porque pode conter a senha no request.

## 14. O que ainda falta para fechar a engenharia reversa do host

Os dados-fonte IW4x permitem reconstruir com precisão o protocolo de entrada, o handshake da party mista, o marcador de host, estruturas de membros/nominees, o roster textual, a troca de playlist e a desativação da migração. O elo que não está publicado como código C++ pronto no repositório é o algoritmo nativo de seleção inicial do host.

As estruturas fornecem seis métricas de nominee, mas não fornecem pesos ou critérios de desempate. Para ir além, é necessário continuar a engenharia reversa do executável Steam x64 alvo:
1. call graph e consumidores de `PartyHost_Frame`;
2. produtores/leitores de `potentialHost` e `currentHost`;
3. referências e branches consumidores de `party_IAmSelected` e dos DVARs de matchmaking;
4. transição que grava `areWeHost`;
5. consumo real de NAT punch, separado de NAT type e eligibility;
6. criação da sessão e atualização dos slots.

A ausência dos corpos dessas rotinas no fonte público deve permanecer registrada como limite de evidência, não preenchida com conjectura.


## 15. Handlers OOB com InfoString semelhante, mas não idêntica

A leitura cruzada de `Party.cpp` e `ServerInfo.cpp` mostra que existem dois geradores de InfoString:

### 15.1 `Party::getInfo` — resposta usada no handshake de conexão

É o handler `Network::OnClientPacket("getInfo")` em `Party.cpp`. Ele inclui:
- challenge, gamename, hostname, gametype, fs_game;
- XUID do usuário Steam do processo host;
- clients, bots e sv_maxclients;
- protocol, version, checksum e mapname;
- isPrivate, hardcore, securityLevel, sv_running;
- aimAssist, voiceChat;
- usermaphash quando aplicável;
- sv_motd quando dedicado;
- matchtype 0, 1, 2 ou 3;
- wwwDownload e wwwUrl.

O valor 3 só é gerado quando o marcador indica party host e `PartyEnable` está desligado (party privada).

### 15.2 `ServerInfo::GetInfo` — base de `statusResponse)

O gerador homônimo em `ServerInfo.cpp` tem outro conjunto de campos:
- os campos DVAR_SERVERINFO do servidor;
- gamename, sv_maxclients, protocol, version, mapname;
- isPrivate, checksum, aimAssist, voiceChat;
- matchtype 1 se Party está habilitada e `party_host` é verdadeiro; 2 se `Dedicated::IsRunning()`; caso contrário 0.

Nesse gerador usado pelo handler `getStatus`, não há ramo para matchtype 3. Ele também não inclui o campo XUID host que aparece no getInfo de Party.cpp.

**Implicação para o parser:** os dados de `infoResponse` e os metadados que antecedem a lista de jogadores em `statusResponse` não devem ser normalizados como se viessem de uma única função. O parser precisa tolerar campos ausentes, preservar a origem de cada resposta e não assumir que o XUID estará em statusResponse.

## 16. Proteção do ingresso, remoção de membros e kick do host

### 16.1 Limite de jogadores no pedido de ingresso

Arquivo: [Security.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Security.cpp).

O helper `AtolAdjustPlayerLimit(const char* string)` faz:

```cpp
return std::min<long>(std::atol(string), 18);
```

O helper é instalado no call site `+0x10CDE3` de `PartyHost_HandleJoinPartyRequest`. A intenção comentada é proteger a rotina contra pedidos maliciosos de limite de jogadores. A regra limita o máximo a 18; ela não impõe limite inferior, pois o código literal é `min(valor, 18)`, não `clamp(valor, 1, 18)`.

O header semântico `src/iw4x_x64_reference.h` agora reproduz essa regra em `capPartyJoinRequestPlayerLimit`, com teste explícito de valores 24, 18, 4 e -2.

### 16.2 Checagem de autenticação Steam no loop de servidor

O módulo Security pula uma verificação em `Steam_Frame` no call site `+0x24BB3D`. O comentário do upstream explica que o código nativo verifica clientes do servidor Steam a cada 10 segundos e pode removê-los após 40 segundos sem autenticação. No cenário IW4x observado, a camada Steam do projeto nunca informa que o game server está conectado ao Steam e nenhum dos clientes é autenticado por essa checagem; o upstream desativa o caminho para não derrubar todos após o timeout.

Isso é outra adaptação do processo host IW4x para o seu modelo de sessão. Não é uma regra que o monitor externo possa reproduzir sozinho nem prova de que o cliente Steam original deva alterar esse mesmo caminho.

### 16.3 Remoção e limpeza de slots

Arquivo: [Operator.cpp](https://github.com/iw4x/iw4x-client/blob/e5acc4b041a019e44e6cf96195413468bc50277e/src/Components/Modules/Operator.cpp).

O projeto referencia `PartyHost_RemoveMember` na VA IW4x `0x140110F70`, com assinatura usada como:
`void(PartyData*, int clientNum, bool, const char*)`.

Em `SV_DropClientIfInactive`:
- se o slot já está `CS_FREE`, chama `PartyHost_RemoveMember(g_lobbyData, clientNum, false, "")` para desregistrar o slot da sessão;
- caso o slot continue ocupado, compara o tempo desde `lastPacketTime` com `sv_rejoinTimeout`;
- abaixo do timeout, mantém o membro;
- quando o timeout expira, executa `SV_DropClient`.

Portanto, apagar uma linha da tabela visual do monitor não equivale a remover o membro da party: o motor mantém estado de membro, reconexão e registro de slot.

### 16.4 Kick do host e migração

No helper `SV_KickClient`, o host é reconhecido pelo endereço `NA_LOOPBACK`:
- numa private match ou quando `onlinegame` está desligado, o comando é recusado e retorna a mensagem `EXE_CANNOTKICKHOSTPLAYER`;
- numa sessão online pública, o host não é diretamente derrubado: se não houver migração ativa, chama `SV_MigrationStart(reason)` e retorna como operação tratada;
- para um jogador remoto comum, chama `SV_DropClient`.

Isso comprova mais uma vez que expulsar/migrar o host é uma transição especial. O processo não trata o host como um membro remoto comum.

### 16.5 Transições de mapa e limpeza da party

O módulo Maps explica que um servidor dedicado que executa `xstartprivatematch` pode ter iniciado uma party e definido `party_host`. Antes de carregar o mapa, quando `Dedicated::IsEnabled()` e `Party::IsEnabled()` está desabilitado, o comando `map` chama `SV_StopParties()`. Sem essa limpeza, o código poderia continuar anunciando que clientes devem entrar numa private party antiga mesmo depois da transição para o mapa dedicado.

Esse detalhe reforça que o marcador `party_host` precisa acompanhar o ciclo de vida da party; não representa simplesmente “o cliente está executando um mapa”.

## 17. Novas transcrições semânticas no código

O header `src/iw4x_x64_reference.h` agora contém também:
- `capPartyJoinRequestPlayerLimit`: reprodução literal do teto 18, sem inventar limite inferior;
- `HostKickOutcome` / `hostKickOutcome`: separa kick normal, kick do host recusado e início de migração;
- `inactiveSlotNeedsCleanup`: separa slot livre (desregistro imediato) de slot ocupado (aguarda `sv_rejoinTimeout`).

O self-test verifica esses três ramos, incluindo o limite negativo não truncado pelo `std::min` do upstream.
