# Engenharia reversa IW4x x64 — party, host, roster e rede

Data: 2026-12-07  
Escopo: análise estática do código-fonte público IW4x x64; nenhuma alteração no executável Steam, nenhuma escrita em memória e nenhum hook aplicado.

## Resumo executivo

A leitura do código-fonte IW4x x64 confirma quatro elementos:

1. O endereço do host é um objeto de rede que contém IP e porta. O fluxo de conexão usa esse endpoint diretamente; a porta remota não é fixada em 28960.
2. O IW4x mantém um mapa local de Lobby ID Steam (64 bits) para Network::Address, permitindo recuperar addr e port a partir do Lobby ID.
3. O modelo interno de party contém campos explícitos para host atual, host potencial, membros, identificadores de jogador, nomes, endereços e estado de migração.
4. O IW4x possui uma consulta getInfo cuja resposta inclui hostname, XUID do servidor, contagem de clientes/bots, máximo de clientes, protocolo, mapa e modo de jogo. Isso não é, por si só, o roster completo.

Esses achados são referências semânticas. As estruturas e VAs da implementação IW4x não podem ser transplantados diretamente para o executável Steam x64 do usuário.

## 1. Porta variável e fluxo de conexão

Fonte: src/Components/Modules/Party.cpp e Network.hpp.

- Party::Connect(Network::Address target, bool downloadOnly) recebe o endpoint como argumento.
- O objeto é guardado em Container.target.
- A rotina envia getinfo ao endereço de destino e mantém o endereço para a continuação da conexão.
- Network::Address encapsula netadr_t e expõe getPort(), setPort(), getIP() e setIP().
- Não há exigência de que a porta remota seja 28960 nesse fluxo.

**Implicação para o scanner:** não filtrar por porta fixa. Registrar pares IP:porta e agrupar fluxos por endpoint e sequência temporal. A porta local do Steam (28960 no diagnóstico anterior) e a porta remota do host IW4x (30014 naquele exemplo) são dimensões distintas.

## 2. Mapeamento Lobby ID → endpoint

Fonte: src/Components/Modules/Party.cpp.

O código declara um mapa std::map<std::uint64_t, Network::Address> LobbyMap.

- Ao continuar a conexão, gera um Lobby ID e grava LobbyMap[id.bits] = Container.target.
- GetLobbyInfo(lobby, "addr") retorna o IP associado.
- GetLobbyInfo(lobby, "port") retorna a porta associada.
- RemoveLobby(lobby) remove o mapeamento.

**Implicação:** o Lobby ID Steam de 64 bits é uma chave de correlação importante. Se o protocolo/captura expuser o mesmo identificador, ele pode ajudar a correlacionar anúncios de lobby com o endpoint, sem depender do nome do host ou de 28960.

## 3. Modelo de dados de Party e roster

Fonte: src/Game/Structs.hpp e declarações em src/Game/Functions.hpp.

O código define PartyData com tamanho validado por static_assert(sizeof(PartyData) == 0x2408) na configuração x64 deste projeto. Entre os membros documentados:

- currentHost e potentialHost (PartyHostDetails);
- partyMembers[18] e subparties[18];
- lobbySteamID (64 bits);
- areWeHost, inParty, searchingForGames e party_systemActive;
- estado de migração em migrateData;
- estado de montagem de pacotes em partyStatePartMsgs[2] e partyStatePartMsgBufs[2][1400].

### 3.1 Host atual e host potencial

PartyHostDetails contém:
- netadr_t addr — endereço de rede do host;
- sessionInfo;
- lastPacketTime e lastPacketSentTime;
- slots públicos/privados;
- hostNum e accepted.

Em PartyData, currentHost e potentialHost são campos separados. Portanto, host atual e candidato a host não devem ser tratados como a mesma entidade.

### 3.2 Jogadores

PartyMember contém:
- gamertag[32];
- player (64 bits);
- xnaddr;
- status, qport e challenge[6];
- rank, prestige, team e dados de voz;
- estado de participação na migração, incluindo migrateNominated e dados do candidato.

A interface de funções declara:
- PartyHost_CountMembers(PartyData*);
- PartyHost_GetMemberAddressBySlot(..., PartyData*, slot);
- PartyHost_GetMemberName(PartyData*, clientNum).

Essas funções demonstram que o código IW4x separa contagem, endereço por slot e nome por índice. Não se deve inferir o nome a partir do IP nem considerar todo slot ocupado como jogador ativo sem verificar status.

### 3.3 Sessão e XUID

SessionData contém SessionDynamicData, que inclui:
- users[18] (ClientInfo);
- internalRegisteredUsers[18] (RegisteredUser);
- RegisteredUser.xuid (64 bits);
- sessionInfo, flags, slots e estado de criação da sessão.

Isso oferece uma trilha de investigação para correlacionar SteamID/XUID, membros da party e informações da sessão. O layout exato depende da compilação e não foi convertido em offsets para o executável Steam.

## 4. Consulta getInfo: metadados que podem aparecer no tráfego

Fonte: src/Components/Modules/Party.cpp, handler Network::OnClientPacket("getInfo", ...).

A resposta construída pelo handler inclui:
- gamename=IW4;
- hostname;
- gametype;
- xuid (SteamID do usuário que executa o servidor);
- clients, bots, sv_maxclients;
- protocol, version e checksum;
- mapname, isPrivate, hc, securityLevel e sv_running;
- aimAssist, voiceChat e eventualmente usermaphash.

**Importante:** o handler responde a uma consulta de informações. Ele não serializa a lista completa de jogadores. hostname, xuid, clients, protocol e mapname podem identificar o servidor quando visíveis na captura; não devem ser tratados como roster.

## 5. Estado de migração e seleção de host

As estruturas MigrateData, BestHostData, NomineeInfo e PartyMember contêm informações como:
- candidato/nominee;
- tempo desde a última comunicação;
- ping médio;
- conectividade/NAT;
- upload e conectividade;
- indicação de que o membro foi ouvido ou nomeado.

PartyData mantém currentHost e potentialHost em paralelo ao estado de migração. Isso reforça que devemos distinguir host atual, candidato a host, arbitragem/eleição, timeout/migração e estado de NAT/conectividade.

Não foi provado que um DVAR isolado seja suficiente para vencer a eleição inicial. O código IW4x também desabilita partes da migração e de timeout por compatibilidade própria; isso não é uma receita pronta para o Steam original.

## 6. Relação com a captura do usuário

Na captura analisada anteriormente, o endpoint associado ao jogador identificado pelo usuário como host mw2 dedi gwar2 foi 103.137.15.3:30014, enquanto o cliente Steam local utilizava UDP 28960.

Essa observação é consistente com o modelo de endpoint variável encontrado no código. Entretanto:
- o IP/porta é uma correlação de rede com o host informado, não uma prova obtida de dentro do payload;
- contadores de pacotes não identificam host sozinhos;
- a ausência do marcador 0partystate naquela captura não prova que o IW4x não use mensagens de estado fragmentadas; é necessário examinar os bytes reais do PCAP e os limites de cada datagrama;
- nenhum pacote PCAP foi reprocessado neste commit.

## 7. O que ainda falta confirmar

1. Protocolo observado no PCAP: identificar comandos OOB, prefixos binários, fragmentos, números de sequência e payloads que carreguem estado da party.
2. Roster em rede: determinar se o cliente Steam recebe nomes/XUIDs em partystate, em mensagens de servidor ou em outro fluxo. O código-fonte consultado prova os campos em memória, não o formato exato de todos os pacotes.
3. Correlação por sessão: procurar Lobby ID, XUID, session ID/challenge e endpoint em várias mensagens da mesma sessão.
4. Mapeamento no Steam x64: localizar equivalentes semânticos no binário Steam de SHA-256 926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492. Não reutilizar endereços absolutos do IW4x.
5. Host election: seguir os chamadores e acessores de PartyHost_StartParty, PartyHost_Frame, funções de membros e estado de migração; separar criação/hosting da party, seleção inicial e prevenção de migração.

## 8. Consequência para o MW Lobby Admin

Próxima evolução recomendada, ainda somente leitura:

- manter captura UDP sem filtro por porta;
- adicionar decodificação de comandos OOB Quake-style, incluindo getinfo/getInfo e respostas de info;
- preservar payload bruto e timestamp;
- identificar endpoints e construir sessões por IP:porta + challenge/Lobby ID quando disponível;
- extrair metadados de servidor sem confundi-los com lista de jogadores;
- adicionar parser de roster apenas depois de identificar com evidência o formato e os limites dos pacotes;
- rotular host como confirmado pelo usuário, correlacionado por fluxo ou confirmado por protocolo, mantendo essas categorias separadas.

## Fontes

- IW4x Party.cpp: https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Party.cpp
- IW4x Party.hpp: https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Party.hpp
- IW4x Structs.hpp: https://github.com/iw4x/iw4x-client/blob/main/src/Game/Structs.hpp
- IW4x Functions.hpp: https://github.com/iw4x/iw4x-client/blob/main/src/Game/Functions.hpp
- IW4x Network.hpp: https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Network.hpp
- IW4x Dedicated.cpp: https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Dedicated.cpp


## 9. Cruzamento adicional com o relatório runtime Steam x64 (07/12/2026)

O relatório MW-Lobby-Admin-Relatorio-20261207-215936.txt foi localizado na biblioteca e consultado. Ele não contém o PCAP bruto, mas registra uma varredura do executável Steam com hash exato informado.

### 9.1 PartyHost_Frame no Steam x64

- RVA +0x10FE70, entrada .pdata exata, tamanho 0x51.
- UNWIND_INFO legível e estruturalmente coerente.
- 19 instruções decodificadas integralmente.
- Três CALLs diretos para +0x23CA30, +0x23CA40 e +0x23C6B0.
- Após as chamadas, a rotina compara [RDI+0x1800] com RAX e [RDI+0x1870] com zero. O layout x64 de PartyData em Structs.hpp identifica esses campos como lobbySteamID (+0x1800) e gameStartTime (+0x1870).
- A rotina fragmentada/encadeada em +0x110640 também lê [RDI+0x1868], [RDI+0x1880] e [RDI+0x1874], correspondentes a mapPackFlags, lobbyFlags e interEndTime. A convergência de vários offsets independentes dá alta confiança de que RDI é PartyData*.
- Essa confirmação é estrutural e estática; ainda falta capturar o RCX/RDI real em runtime e validar o objeto apontado.

O helper +0x23CA40 possui entrada .pdata exata e corpo de 0x118 bytes. A análise observa leitura de [RBX+0xD0] e [RBX+0xD4], além de uma chamada indireta. O objeto apontado por RBX nesse helper continua sem identificação; não se deve confundi-lo com o PartyData recebido em RCX/RDI por PartyHost_Frame.

### 9.2 Evidência de código compartilhado no caminho de migração

O relatório registra que a referência IW4x altera o byte +0x10EC66 de uma instrução condicional cuja sequência original no Steam é 0F 84 CD 00 00 00, iniciada em +0x10EC64.

Isso é uma correspondência de bytes e controle de fluxo entre as referências IW4x e o Steam x64. Não é autorização para aplicar o patch: antes seriam necessários confirmar função/ramo, propósito semântico, estado original em runtime e efeito colateral no alvo exato. O patch continua fora do escopo desta análise somente leitura.

### 9.3 DVARs e helpers ainda não resolvidos

- party_host: string não encontrada no binário Steam analisado.
- party_hostmigration: string presente, mas sem XREF RIP validado.
- party_IAmSelected: uma referência RIP, sem semântica confirmada.
- requireOpenNat: duas strings, uma referência RIP.
- xblive_hostingprivateparty e xblive_privatematch: referências RIP encontradas.
- party_connectTimeout, party_minplayers, party_maxplayers, party_matchedPlayerCount, party_searchPauseTime e party_maxTeamDiff: referências encontradas em rotina de configuração/consumo próxima de RVA +0x10A740; o relatório alerta que isso pode ser registro/inicialização de DVARs, não leitura em decisão de host.
- A referência requireOpenNat em +0x292600 prepara RCX=&requireOpenNat, DL=1 e R8D=0x2000 e chama +0x274840. A ABI e a semântica do helper +0x274840 ainda não foram estabelecidas. A antiga hipótese +0x1B4840 foi rejeitada porque o endereço cai no interior de outra função .pdata.

### 9.4 Cadeias de estruturas rejeitadas

A tentativa de seguir o global g_lobbyData apontou para um objeto cujo primeiro campo levava à string somente leitura "gameSession". A hipótese de layout PartyData/SessionData derivada da referência Croella foi rejeitada para essa cadeia; nenhum offset de publicSlots deve ser lido a partir dela.

O contador g_svsClientCount foi observado como zero na amostra. Mesmo quando diferente de zero, é apenas indício de servidor local ativo, não prova de que a máquina seja o host da party P2P.

### 9.5 Limite da evidência de rede

O relatório da captura registra 735 segundos e 29 endpoints UDP, sem roster armazenado e sem pacote partystate observado. Não há payload bruto associado a este relatório. Assim, os campos internos descritos na fonte IW4x ainda não foram mapeados para bytes de datagramas reais desta sessão.

**Conclusão desta etapa:** agora temos uma trilha de análise estática mais estreita no Steam x64 (PartyHost_Frame e seus três helpers, além do helper de requireOpenNat), mas ainda não temos ABI, layout de PartyData/SessionData nem parser de roster validado para o hash Steam. Nenhuma escrita, hook ou patch foi aplicado.


## 10. Descoberta de protocolo: consulta getstatus e roster textual

Arquivos IW4x consultados: `src/Components/Modules/ServerInfo.cpp`, `Network.cpp` e `Utils/Utils.cpp`.

Esta é a descoberta de rede mais prática desta etapa.

### 10.1 Formato do pacote OOB

`Network::SendCommand` constrói:
- quatro bytes `FF FF FF FF`;
- nome do comando;
- byte separador de nova linha;
- dados opcionais.

A tabela de handlers normaliza o nome do comando para minúsculas. A rotina `CL_HandleCommand` extrai os dados após o prefixo de quatro bytes, o comando e o separador. Portanto, o handler declarado como `getStatus` recebe o comando OOB `getstatus`.

### 10.2 Requisição de estado

O próprio código UI do IW4x envia `getstatus` para o endereço do servidor selecionado. O handler `Network::OnClientPacket("getStatus", ...)` responde com `statusResponse`.

O campo `challenge` da resposta é derivado do primeiro token do corpo da requisição por `Utils::ParseChallenge` (até espaço ou newline). Isso permite ao diagnóstico usar um identificador aleatório curto e correlacionar a resposta com a requisição, descartando respostas atrasadas ou de outro endpoint.

### 10.3 Formato da resposta e dados do roster

O handler monta:
1. uma primeira linha de InfoString com metadados do servidor e o challenge;
2. uma nova linha;
3. zero ou mais linhas de jogadores;
4. uma linha final separadora.

Cada linha de jogador tem o formato textual:

`score ping "nickname"`

Na party não-dedicada, o handler percorre os 18 slots e chama `PartyHost_GetMemberName(g_lobbyData, slot)`. Slots cujo ponteiro de nome seja nulo ou cujo texto esteja vazio são ignorados. Se o jogador já estiver ativo, bots/test clients e espectadores também são filtrados. Em party antes do início do mapa, nomes de membros ainda podem ser incluídos mesmo sem um cliente de jogo ativo.

**O que a resposta fornece:** hostname/metadados do servidor e nicknames, score e ping dos participantes listados.

**O que não fornece:** SteamID/XUID de cada nickname, endereço IP/porta de cada jogador, nem prova criptográfica da identidade de host. Esses campos não são serializados nas linhas do roster.

### 10.4 Metadados de modo

A primeira linha usa `GetInfo()`. Entre os campos há `gamename=IW4`, `sv_maxclients`, `protocol`, `version`, `mapname`, `isPrivate`, `checksum`, `aimAssist`, `voiceChat` e `matchtype`.

No código ServerInfo.cpp, `matchtype=1` representa party hospedada; `matchtype=2` representa partida em servidor dedicado; `matchtype=0` indica que não há partida hospedável. O handler de `getinfo` em Party.cpp ainda inclui outros campos, como hostname, gametype, XUID do usuário servidor, clients, bots e informação de download; seus valores não devem ser confundidos com o roster.

### 10.5 Plano para o MW Lobby Admin

O scanner pode, sob ação explícita do usuário e somente para o endpoint que já foi correlacionado à sessão:
- enviar uma única consulta OOB `getstatus` com challenge aleatório;
- aguardar `statusResponse` do mesmo IP e porta;
- validar o prefixo OOB, tamanho máximo e challenge;
- separar InfoString da lista por newline;
- parsear linhas no formato score/ping/nickname com limites de comprimento;
- marcar o roster como `respondido pelo endpoint`, não como identidade Steam verificada;
- não fazer varredura de faixas de portas ou de IPs.

Isto é uma consulta ativa e pontual, não captura passiva. Deve ficar separada do botão de captura e não deve ser repetida em loop agressivo. A compatibilidade com o host observado ainda precisa de teste: a existência do handler no IW4x não prova que o endpoint da captura do usuário o implemente.

## 11. Fluxo de entrada IW4x e mapeamento local do endpoint da party

Arquivos IW4x consultados: `Party.cpp` e `Steam/Interfaces/SteamMatchmaking.cpp`.

O fluxo de conexão do próprio cliente IW4x é:

1. `Party::Connect(target)` guarda IP e porta em `Container.target`.
2. Envia `getinfo` com challenge para o endpoint, sem fixar a porta remota em 28960.
3. Valida `infoResponse` e o `matchtype`.
4. Para party pública, solicita `getplaylist`; após a resposta, `PlaylistContinue()` cria um Lobby ID local e armazena `LobbyMap[lobbyId] = target`.
5. O IW4x chama `Steam_JoinLobby` com esse Lobby ID.
6. A implementação SteamMatchmaking do IW4x resolve `GetLobbyData(lobby, "addr")` e `GetLobbyData(lobby, "port")` a partir do mapa local.

A implementação de matchmaking consultada retorna `GetNumLobbyMembers() == 1` e `GetLobbyMemberByIndex()` retorna o SteamID local. Ela também não implementa RequestLobbyList (retorna zero). Portanto, esse mecanismo é uma camada local de compatibilidade para o próprio IW4x localizar o endpoint, não evidência de um lobby Steam compartilhado contendo usuários Steam externos.

## 12. Host marker, Force Host e migração são caminhos distintos

Fontes consultadas: `Dvar.cpp`, `Party.cpp`, e a referência Croella `partyhost.cpp`/ `symbols.h`.

### 12.1 party_host é estado, não comando de força

O IW4x registra `party_host` como `DVAR_ROM` com descrição "True if we are the host of the party". O projeto atualiza esse marcador internamente:
- wrapper associado a `PartyHost_StartParty`;
- wrapper associado à migração de host;
- wrapper de limpeza associado a `Party_StopParty`.

Assim, `party_host 1` não é o mecanismo de Force Host. O DVAR representa o estado local depois que a party foi iniciada ou transferida.

### 12.2 Hook de Force Host na referência Croella

A referência Croella define explicitamente a assinatura de `PartyHost_Frame` como:

`void(PartyData* party, int localControllerIndex, int localClientNum)`

e usa a assinatura de bytes:

`44 89 44 24 ? 89 54 24 ? 57`

O relatório runtime do usuário encontrou exatamente essa assinatura, uma única vez, na entrada Steam x64 RVA `+0x10FE70`, com entrada .pdata e corpo decodificado integralmente. O ABI de três argumentos agora tem boa corroboracão independente: RCX é o ponteiro de PartyData, EDX e R8D são os dois inteiros, coerente com a convenção Windows x64 e com a referência.

A referência Croella aplica, quando seu DVAR próprio `force_host` está ligado:
- `party->session->dyn.publicSlots = party_maxplayers`;
- `party_connectTimeout = 0`;
- `party_matchedPlayerCount = party_maxplayers`;
- `party_searchPauseTime = 0x7FFFFFFF`;
- `party_maxTeamDiff = 18`.

Quando desliga, repõe connectTimeout=1000, matchedPlayerCount=4, searchPauseTime=2000 e maxTeamDiff=1. **Não repõe publicSlots**, e não restaura os valores originais lidos da máquina. Isso é uma implementação comunitária de referência, não um perfil transacional seguro.

O dado mais relevante é que esse Force Host atua dentro de PartyHost_Frame, na preparação contínua da sessão/matchmaking. Não é um comando para definir `party_host`, não é uma troca de porta e não é, isoladamente, uma rotina de migração. O efeito exato de cada campo na elegibilidade/seleção inicial ainda requer rastrear o corpo da função original e observar o runtime.

### 12.3 Estruturas de sessão e jogador

A declaração x64 do IW4x separa:
- `PartyData.currentHost` de `PartyData.potentialHost`;
- `SessionDynamicData.users[18]`, contendo XUID, NAT e netadr_t por usuário;
- `PartyMember[18]`, contendo gamertag, dados de jogador e migração;
- `MigrateData.bestHost`, nominee, arbitragem e dados de bandwidth test.

A lista de nomes usada em `statusResponse` vem de `PartyHost_GetMemberName`. A consulta de endereços por slot é uma função separada (`PartyHost_GetMemberAddressBySlot`). Isso confirma que nome, IP, XUID, currentHost e candidato a host são dimensões separadas; não devem ser inferidas umas das outras.

O `PartyData` no código oficial x64 tem `static_assert(sizeof(PartyData) == 0x2408)`. Isso valida o layout da build IW4x que compila esse cabeçalho, mas não valida automaticamente o mesmo tamanho/offsets para o executável Steam alvo do usuário.

## 13. Host de party, sessão mista e servidor dedicado são conceitos diferentes

A ressalva anterior misturava três conceitos e estava formulada de maneira excessiva. Para o cenário investigado, o modelo correto é:

- **Cliente IW4x:** processo do jogo executado por um jogador.
- **Host da party/lobby:** esse cliente assume o papel de coordenador/host da sessão multiplayer e mantém o estado de party.
- **Servidor dedicado:** processo separado/configurado para hospedar partidas sem ser o cliente de um jogador.

O fato de IW4x estar atuando como host não significa que ele seja um servidor dedicado. O código de party trabalha com `PartyData`, `currentHost`, `potentialHost`, `PartyHost_Frame` e `party_host`. A referência Force Host intercepta `PartyHost_Frame` no processo do jogo e ajusta campos de matchmaking e slots. Isso descreve uma função de host dentro do cliente.

### 13.1 Evidência do modo listen-host

O arquivo oficial `iw4x/iw4-server-configs/userraw/partyserver.cfg` define `dedicated 0` e comenta explicitamente que o valor zero significa listen server. Essa configuração é uma referência adicional de que party/lobby pode operar em modo não dedicado. Não devemos chamar automaticamente o host de servidor dedicado só porque ele aceita conexões de outros jogadores.

Fonte: https://github.com/iw4x/iw4-server-configs/blob/main/userraw/partyserver.cfg

### 13.2 Sobre a FAQ de separação Steam/IW4x

A FAQ oficial descreve a separação entre os serviços/matchmaking padrão do IW4x e os serviços MW2 Steam. Isso não descreve todos os caminhos de conexão de uma build modificada. O próprio Party.cpp do IW4x documenta patches de SV_DirectConnect, AnonymousAddRequest, HandleClientHandshake, validação do Lobby ID e SV_UserinfoChanged para permitir non-party joinees. Portanto, a FAQ não pode ser usada como prova de impossibilidade de uma sessão mista hospedada por um cliente IW4x modificado.

Para este projeto, o fato empírico fornecido pelo usuário é o cenário de referência: um cliente IW4x usa Force Host e recebe/atrai jogadores MW2 Steam na mesma sala. O host deve ser modelado como **host de party/sessão P2P**, não como servidor dedicado.

A FAQ continua sendo contexto sobre o matchmaking padrão, mas não é prova de impossibilidade para o cenário modificado em investigação:
- FAQ: https://forum.alterware.dev/t/iw4x-frequently-asked-questions/845
- Site do projeto: https://iw4x.io/en

### 13.3 Interpretação da captura

Na captura anterior, o endpoint associado pelo usuário ao host `mw2 dedi gwar2` foi `103.137.15.3:30014`, enquanto o cliente Steam local utilizava UDP `28960`. Isso é coerente com uma sessão em que o cliente Steam conecta a um host de party em porta remota variável.

Não precisamos supor um daemon dedicado remoto para explicar o fluxo. A hipótese operacional correta é que o processo IW4x do jogador anfitrião participa da rede do jogo e assume o papel de host da party/sessão. A confirmação da implementação exata ainda depende dos payloads brutos e da identificação do processo remoto, mas a classificação funcional de host P2P vem da descrição e observação do usuário.

## 14. Próximas validações prioritárias

1. **Compatibilidade OOB:** em uma nova sessão, verificar passivamente se o host envia/responde `getinfo/infoResponse` ou `getstatus/statusResponse`. Não assumir que a implementação IW4x é compatível com um host Steam modificado.
2. **Teste de roster pontual:** se o usuário autorizar, enviar uma única consulta `getstatus` apenas ao IP:porta do host já observado e validar challenge/resposta. Sem varredura.
3. **Identidade do host:** registrar separadamente nickname indicado pelo usuário, endpoint correlacionado, metadados `hostname/xuid/matchtype` e eventual confirmação do protocolo.
4. **Steam x64 PartyHost_Frame:** usar a assinatura única +0x10FE70 e ABI corroborado para refinar o call graph e os campos da estrutura. Não aplicar a escrita Croella sem validar layout de `PartyData.session`, `SessionDynamicData`, original values e rollback.
5. **Roster IDs/IPs:** a resposta `statusResponse` só entrega nomes/score/ping. Para SteamID/XUID e endereços dos participantes, será necessário decodificar mensagens de estado de party ou validar os acessores internos em runtime no processo que de fato hospeda a party.
6. **Force Host vs migração:** tratar a alteração de slots/timeout/matchmaking como elegibilidade/seleção inicial; tratar currentHost/potentialHost e os patches de migração como manutenção/failover. Não combinar as duas coisas num único toggle.

Nenhum hook, patch de bytes, escrita de DVAR ou alteração de memória foi executado nesta etapa.


## 15. Correção do modelo operacional — host IW4x atraindo clientes Steam

Correção incorporada após esclarecimento do usuário (07/12/2026):

1. IW4x, no cenário estudado, não deve ser descrito como um servidor dedicado. É um cliente de jogo que assume o papel de host da party.
2. Os participantes Steam entram na mesma sessão/lobby hospedada por esse cliente; o fluxo de jogo é tratado como P2P/listen-host.
3. A porta 28960 é o padrão observado para o cliente Steam local, mas o endpoint remoto do host IW4x usa uma porta escolhida/variável (por exemplo, 3000, 3001 ou 30014 na captura relatada).
4. A separação dos serviços oficiais de matchmaking Steam e IW4x não deve ser confundida com impossibilidade de uma sessão mista após o mecanismo de Force Host conduzir clientes Steam a um host de party.
5. O diagnóstico deve identificar host pelo endpoint e evidência do protocolo, não pelo rótulo genérico "servidor".
6. A consulta `getstatus` permanece uma hipótese de obtenção de roster: o código do IW4x implementa o handler, mas o host observado deve responder com o formato compatível para que o MW Lobby Admin possa usar esse caminho.

Essa correção substitui a interpretação anterior que sugeria ser improvável uma sessão mista por se tratar de IW4x oficial. A análise daqui em diante parte do comportamento efetivamente relatado: **IW4x como host de party P2P; jogadores Steam como clientes da mesma sessão**.


## 16. Cross-validação de PartyData entre IW4x x64 e Steam x64

Fontes: Structs.hpp no commit IW4x e64b4675db5cbf29f47464eff9aea10d9a67ac3f e disassembly do executável Steam com o SHA-256 registrado neste relatório.

### 16.1 Correspondências observadas no Steam

A estrutura PartyData x64 do IW4x tem sizeof(PartyData) == 0x2408. O disassembly Steam não apenas encontra a assinatura de PartyHost_Frame: ele acessa offsets que coincidem com campos documentados dessa estrutura.

| Offset PartyData | Campo IW4x | Evidência no Steam x64 |
|---:|---|---|
| +0x1774 | início de potentialHost | função +0x10439D lê um DWORD nesse offset |
| +0x1800 | lobbySteamID | PartyHost_Frame compara [RDI+0x1800] com o valor retornado por +0x23C6B0 |
| +0x1808 | areWeHost | funções +0x10439D e +0x109B40 testam esse campo |
| +0x1814 | inParty | função +0x10439D testa esse campo |
| +0x1860 | partyId | consumidor +0x10FEE9 testa esse campo |
| +0x1868 | mapPackFlags | fragmento encadeado alcançado por PartyHost_Frame compara esse campo |
| +0x1870 | gameStartTime | PartyHost_Frame compara esse campo com zero; consumidor +0x10FEE9 também o lê |
| +0x1874 | interEndTime | fragmento encadeado compara o tempo atual com esse campo |
| +0x1880 | lobbyFlags | fragmento encadeado lê, compara e modifica bits desse byte |

A função principal +0x10FE70 move RCX para RDI e usa RDI em todos os acessos posteriores. Sua assinatura coincide com a declaração independente PartyHost_Frame(PartyData*, int, int) da referência Croella/IW4x. O conjunto de correspondências acima torna a identificação de RDI como PartyData* de alta confiança.

Limite: não equivale a uma leitura de memória em runtime. O tamanho total e todos os offsets foram definidos na build IW4x; o Steam pode divergir em campos que não foram comparados. A identificação deverá ser validada capturando o primeiro argumento RCX na entrada de +0x10FE70 e verificando, somente para leitura, os invariantes do objeto.

### 16.2 O fragmento +0x110640 pertence ao fluxo de PartyHost_Frame

O branch de PartyHost_Frame chega a +0x1106D0, que está dentro da faixa .pdata +0x110640..+0x1106DD. Essa entrada tem UNW_FLAG_CHAININFO (flags=0x4) e não é uma função independente normal; é um fragmento com unwind encadeado. Ele preserva o contexto do PartyData em RDI e contém acessos adicionais aos offsets +0x1868, +0x1880 e +0x1874.

Na parte decodificada:
- +0x11064E: compara PartyData.mapPackFlags com resultado de helper;
- +0x110686: carrega PartyData.lobbyFlags;
- +0x110698: compara o tempo atual com PartyData.interEndTime;
- +0x1106A0: aplica AND 0x87 ao byte PartyData.lobbyFlags;
- +0x1106C2: reutiliza o terceiro argumento da função ao chamar +0x10EB90.

A interpretação semântica exata dos helpers e de cada flag ainda exige análise adicional, mas o fragmento fornece três correspondências estruturais independentes.

### 16.3 Os três helpers imediatos de PartyHost_Frame

A rotina +0x10FE70 chama, nessa ordem:
1. +0x23CA30, que retorna um byte de um global (stub movzx eax, byte ptr [rip+...] ; ret);
2. +0x23CA40, que possui corpo próprio em .pdata, acessa um objeto global por offsets +0xD0/+0xD4 e executa uma chamada indireta;
3. +0x23C6B0, que carrega um qword de [global+0xD0].

O resultado do terceiro helper é comparado com PartyData.lobbySteamID. Isso demonstra que o valor de [global+0xD0] precisa coincidir com o Lobby ID do objeto para o fluxo seguir. É uma associação forte com a sessão/lobby ativo, mas o tipo e o nome do objeto global permanecem não estabelecidos.

No helper +0x23CA40, o fluxo observável é mais específico: carrega o ponteiro global em RBX; retorna falso se for nulo; chama +0x23AAB0 com RCX=&[RBX+0xD0]; retorna falso se AL for zero; lê o DWORD [RBX+0xD4]; exige que os bits mascarados por 0xF00000 sejam exatamente 0x800000; e exige que o bit 0x12 desse DWORD esteja ligado. Depois executa chamadas indiretas por slots de função e valida outros campos antes de retornar AL=1. Isso comprova um gate de estado/identidade da sessão, mas os nomes dos campos e das interfaces ainda não estão demonstrados. Não atribuir nomes fictícios a esses flags.

### 16.4 Ponteiro global antigo continua rejeitado

A cadeia anteriormente chamada de g_lobbyData, candidata Steam RVA +0xFBEE0, não passou na validação: o encadeamento chega à string somente leitura gameSession. Essa cadeia não é o PartyData usado por PartyHost_Frame. A forma correta de obter um candidato a PartyData no Steam é observar o argumento RCX em +0x10FE70, não continuar a dereferenciar o global rejeitado.

## 17. Layout de referência de SessionData, jogadores e endereços

Os offsets abaixo foram calculados com as declarações x64 de Structs.hpp e conferidos por sizeof/offsetof em um teste de layout C++. São offsets do layout IW4x de referência; para Steam, são candidatos a validar, não autorização para dereferenciar ou escrever.

### 17.1 SessionData

| Campo | Offset relativo a SessionData | Tamanho / observação |
|---|---:|---|
| staticData | +0x000 | inclui sessionName |
| dyn | +0x010 | SessionDynamicData, tamanho 0x748 |
| dyn.publicSlots | +0x22C | inteiro |
| dyn.users[18] | +0x238 | ClientInfo, stride 0x38 |
| dyn.internalRegisteredUsers[18] | +0x638 | RegisteredUser, stride 0x10 |
| tamanho total | 0x758 | sizeof(SessionData) |

Como PartyData.session fica no offset +0x000, o caminho de referência para publicSlots é [PartyData+0x00] -> SessionData*, depois [SessionData+0x22C]. Esse é o campo ajustado pela referência Croella (party->session->dyn.publicSlots = party_maxplayers), mas no Steam ele só poderá ser considerado alvo após validar ambos os ponteiros, o valor original, o intervalo esperado e a identidade da build.

### 17.2 ClientInfo e XUID/endereço por slot

sizeof(ClientInfo) == 0x38, com:
- registered em +0x00;
- voiceRegistered em +0x01;
- xuid em +0x08 (64 bits);
- natType em +0x10;
- addr em +0x14 (netadr_t, tamanho 0x14);
- voiceConnectivityBits em +0x2C;
- lastConnectivityTestTime em +0x30;
- muted em +0x34;
- privateSlot em +0x35.

Como users[] começa em SessionData+0x238, os offsets por slot i são:
- registro: +0x238 + 0x38*i;
- XUID explícito: +0x240 + 0x38*i;
- NAT: +0x248 + 0x38*i;
- netadr_t: +0x24C + 0x38*i;
- porta do netadr_t: +0x254 + 0x38*i.

netadr_t no IW4x x64 tem 20 bytes: tipo +0, IP +4 (união de 4 bytes), porta +8 (uint16), campo IPX +0xA (10 bytes). O endereço é network-order; Network::Address::setPort usa htons e getPort usa ntohs. A ordem dos bytes do IP deve ser lida pelos bytes da união, sem tratar a união como um campo de 8 bytes.

RegisteredUser tem 16 bytes, com active em +0 e XUID em +8; a lista começa em SessionData+0x638. Essa lista representa usuários registrados, enquanto users[] inclui também NAT e endereço. Não misturar os dois arrays nem assumir que um registro ativo representa um cliente já ativo no mapa.

### 17.3 PartyMember por slot

PartyData.partyMembers começa em +0x110; cada PartyMember ocupa 0xE0. Campos relevantes:
- status +0x00;
- nome gamertag +0x02;
- qport +0x28;
- challenge +0x2C;
- lastPacketTime +0x34;
- lastHeartbeatTime +0x38;
- lastPartyStateAck +0x3C;
- XNADDR +0x40;
- natType +0xA8;
- campo player de 64 bits +0xB0;
- migrateNominated +0xC4.

Para o slot i, some 0xE0*i ao início PartyData+0x110; portanto:
- nome: PartyData+0x112 + 0xE0*i;
- XNADDR: PartyData+0x150 + 0xE0*i;
- NAT: PartyData+0x1B8 + 0xE0*i;
- player: PartyData+0x1C0 + 0xE0*i.

O campo PartyMember.player não deve ser rotulado automaticamente como XUID. ClientInfo.xuid é explicitamente XUID na declaração; PartyMember.player é apenas o nome dado pelo cabeçalho. A igualdade, diferença ou transformação entre esses campos precisa ser observada em runtime.

### 17.4 Acessores declarados no código do jogo

A API de funções IW4x declara:
- PartyHost_CountMembers(PartyData*) -> int;
- PartyHost_GetMemberName(PartyData*, slot) -> const char*;
- PartyHost_GetMemberAddressBySlot(unk, PartyData*, slot) -> netadr_t*.

O endereço da terceira função na build de referência é 0x1402415D0, mas o primeiro argumento é declarado como int unk; seu significado não foi estabelecido. A existência de uma função que devolve netadr_t* por slot torna-a uma trilha prioritária para localizar o endereço dos membros. Nenhum endereço absoluto IW4x deve ser usado diretamente no Steam.

## 18. Consumidores Steam x64 dos DVARs usados pelo Force Host

O relatório runtime não encontrou apenas as strings: ele recuperou slots globais de ponteiros DVAR e localizou instruções consumidoras fora da rotina de registro/configuração.

### 18.1 Slots de ponteiro identificados

| DVAR | RVA do slot global de ponteiro |
|---|---:|
| party_minplayers | +0xE58488 |
| party_matchedPlayerCount | +0xE58520 |
| party_maxTeamDiff | +0xE58528 |
| party_connectTimeout | +0xE58538 |
| party_searchPauseTime | +0xE58560 |
| party_IAmSelected | +0xE58630 |
| party_maxplayers | +0xE58618 |
| bandwidthtest_enable | +0xE585C0 |

A análise observa leituras dos valores de DVAR em [Dvar*+0x10] nos consumidores descritos abaixo. Isso não significa que todo DVAR seja inteiro; o tipo e o membro correto precisam ser confirmados individualmente. Slots globais e valores atuais em memória são coisas distintas.

### 18.2 Consumidores encontrados

- Função +0x10EBBD..+0x10ED71: lê party_minplayers e party_maxTeamDiff, consulta contagem derivada de helper(s), verifica lobbyFlags e chama funções de party. É evidência de que minplayers/maxTeamDiff participam de lógica de população/elegibilidade de party. Não prova, sozinha, a escolha final do host.
- Função +0x10FEE9..+0x110305: lê party_minplayers e party_matchedPlayerCount, além de partyId e gameStartTime. O padrão está associado a contagem/condição de início/andamento da party, não é prova de eleição inicial.
- Função +0x10439D..+0x1044C6: lê party_connectTimeout e consulta inParty, areWeHost e o início de potentialHost. Isso é evidência direta de que o timeout é consumido em uma rotina ligada ao estado do host/party.
- Função +0x109B40..+0x109E76: também lê party_connectTimeout; o corpo examina flags de estado e executa lógica temporal. O nome exato dessa função não foi recuperado.
- Função +0x111793..+0x11193C: lê party_searchPauseTime, partyToNotify e estado da sessão. Isso a aproxima da agenda/temporização de busca, não da confirmação direta de host.
- Função +0x261FD0..+0x2620C8: contém referência consumidora a party_IAmSelected em um caminho que também compara valores/índices de candidato. Isso torna o DVAR relevante para investigar a seleção, mas o trecho recuperado não é suficiente para declarar seu significado exato nem afirmar que controlaria a eleição sozinho.

### 18.3 O que os parâmetros Croella parecem fazer — e o que não está provado

A referência Croella altera em PartyHost_Frame:
- publicSlots = party_maxplayers;
- party_connectTimeout = 0;
- party_matchedPlayerCount = party_maxplayers;
- party_searchPauseTime = 0x7FFFFFFF;
- party_maxTeamDiff = 18.

Cruzando os consumidores, isso atua em pelo menos três dimensões: capacidade/slots, timeout/estado de conexão e critérios/temporização de busca e população. Essa evidência explica por que o hook pode mudar a chance de uma máquina ser mantida/considerada na busca e na formação da party.

Ainda falta demonstrar, instrução por instrução, como o motor transforma esses parâmetros em pontuação de candidato e decisão final. party_IAmSelected, o produtor do valor de potentialHost, o acesso a PartyHostDetails, as verificações NAT/QoS e o trecho que confirma currentHost são os próximos alvos. Não declarar esses DVARs como “forçar host garantido” sem teste.

## 19. Evidência explícita de admissão de participantes que não pertencem ao lobby Steam

A ressalva de incompatibilidade genérica foi corrigida com evidência diretamente no Party.cpp IW4x x64. O código comenta literalmente que aplica mudanças em rotinas do tipo SV_DirectConnect “to allow non-party joinees”.

Entre os caminhos modificados na build IW4x x64 de referência (VAs absolutos dessa build):
- SV_DirectConnect: +0x140235FD6 recebe WORD 0xE990 e +0x140236098 recebe byte 0xEB;
- SV_UserinfoChanged: +0x140238096 recebe NOP de 2 bytes e +0x14023810C recebe byte 0xEB;
- AnonymousAddRequest: +0x14010E5D6 recebe byte 0xEB e +0x14010E5FB recebe NOP de 2 bytes;
- HandleClientHandshake: +0x14010D285 e +0x14010D293 recebem NOP de 2 bytes;
- conexão local: +0x140112ACE recebe byte 0xEB;
- validação de Lobby ID mismatch: +0x14010FD84 recebe NOP de 6 bytes;
- comparação de lobby atual no Steam_JoinLobby: +0x14024C3C9 recebe byte 0xEB;
- timeout de membros, inlined em PartyHost_Frame: +0x140110214 recebe byte 0xEB;
- caminho de migração provocado por Steam_JoinLobby: +0x140107310 recebe NOP de 5 bytes e +0x14010731F recebe byte 0xEB;
- outros pontos de migração: +0x14010EC66 recebe byte 0xEB, +0x140109A69 recebe NOP de 5 bytes (PartyMigrate_Frame) e +0x14010688D recebe byte 0xEB (PartyClient_HostTimedOut).

Os comentários de Party.cpp explicam que, no x64, alguns caminhos foram invertidos/otimizados de forma diferente do x86; por isso, os comprimentos e bytes não são intercambiáveis entre arquiteturas.

Isso explica tecnicamente como um processo IW4x modificado pode atuar como host P2P da party e aceitar participantes que não vieram do mesmo lobby Steam nativo. O Steam_JoinLobby do IW4x também usa um Lobby ID local sintético, mapeado para IP:porta; a camada SteamMatchmaking local não representa uma lista de todos os participantes externos.

Importante: os endereços absolutos 0x140... acima pertencem à build IW4x consultada. Eles são evidência de comportamento e pontos de comparação, não endereços para escrever no executável Steam alvo. Cada candidato Steam precisa de sua própria análise de bytes, .pdata, ABI e efeito de fluxo.

Fonte principal: [Party.cpp — IW4x x64, commit e64b4675](https://github.com/iw4x/iw4x-client/blob/e64b4675db5cbf29f47464eff9aea10d9a67ac3f/src/Components/Modules/Party.cpp).

## 20. Estado da party e fragmentação: pistas para o protocolo de roster

O layout de PartyData inclui:
- partyStatePacketCount em +0x1894;
- partyStateLastMemberIndex em +0x1898;
- unfinishedPartServerTimes[2] em +0x189C;
- partyStatePartMsgs[2] em +0x18A8;
- partyStatePartMsgBufs[2][1400] em +0x1908;
- lastEntries[8] em +0x23F8.

O msg_t x64 tem 0x30 bytes e contém overflowed (+0), readOnly (+4), data (+8), splitData (+0x10), maxsize (+0x18), cursize (+0x1C), splitSize (+0x20), readcount (+0x24), bit (+0x28) e lastEntityRef (+0x2C). Os dois descritores ocupam 0x60 bytes, exatamente de +0x18A8 a +0x1907. Os dois buffers de 1400 bytes (0x578 cada) ocupam de +0x1908 a +0x23F7; em seguida começam lastEntries em +0x23F8. Essa contiguidade reforça que os campos pertencem a um subsistema interno de montagem/fragmentação do estado da party, embora não revele por si só o formato no fio. Isso não prova que cada fragmento seja enviado em um datagrama UDP de exatamente 1400 bytes: o msg_t pode apontar para buffer, usar cursor/bit e passar por outra camada de transporte.

O relatório da captura anterior não guardou o PCAP bruto. Por isso, não é possível confirmar hoje:
- qual pacote inicia ou identifica a sequência de estado;
- se o estado é dividido em dois datagramas, vários datagramas ou pacotes agregados;
- qual campo identifica o índice do membro;
- como o Steam valida/acknowledges partyStateLastMemberIndex;
- se os bytes do protocolo observado são idênticos aos da build IW4x de referência.

A ausência de um pacote de texto 0partystate na captura anterior não elimina a hipótese de estado de party; é necessário guardar os payloads brutos e verificar comandos OOB, prefixos binários, números de sequência, fragmentação e reordenação.

## 21. Próximos alvos de engenharia reversa, em ordem

1. Capturar RCX em PartyHost_Frame (+0x10FE70) em uma sessão real e validar, somente para leitura, o objeto PartyData e o ponteiro PartyData.session. Confirmar também estabilidade do objeto ao longo de vários frames.
2. Validar SessionData: checar publicSlots, os 18 ClientInfo, flags registered, XUIDs e netadr_t. Valores impossíveis, ponteiros inválidos ou campos desalinhados invalidam a hipótese imediatamente.
3. Mapear membros e IDs: comparar nome de PartyMember.gamertag, PartyMember.player, SessionDynamicData.users[i].xuid, internalRegisteredUsers[i].xuid e endereço retornado pelo acessor por slot. Não presumir que os índices ou identificadores sejam equivalentes antes de observar a mesma sessão.
4. Disassemblar party_IAmSelected consumer (+0x261FD0) e encontrar o produtor/consumidor do campo potentialHost. Isso deve esclarecer a fronteira entre “sou elegível”, “fui selecionado” e “sou o host atual”.
5. Seguir PartyHost_StartParty e os setters do marcador party_host: localizar no Steam os chamadores equivalentes, sem reaproveitar VAs IW4x, para distinguir criação da party de seleção inicial do host.
6. Mapear migração e heartbeat separadamente: revisar PartyMigrate_Frame, PartyClient_HostTimedOut e o trecho inlined de timeout. Não misturar esses caminhos com o primeiro host eleito.
7. Nova captura de rede com payloads: exportar PCAP/PCAPNG, incluindo datagramas brutos, timestamps, direção, IP/porta local/remota e interface. Capturar do início ao fim da formação da party e da entrada de um jogador.
8. Somente depois validar um parser: usar limites de pacote, índices, challenge e chaves de sessão reais; nada de assumir o parser MW2KT 0partystate até casar com bytes da sessão IW4x/Steam observada.

Nenhuma escrita em memória, hook, patch de bytes ou alteração de DVAR foi executada nesta etapa. O progresso desta etapa é documental e de análise estática.


## 22. Fluxo completo de conexão com um host P2P IW4x

O código Party.cpp, ServerInfo.cpp e Playlist.cpp permite reconstruir o caminho do cliente que entra na party. Este fluxo também evita confundir a party hospedada pelo cliente com um servidor dedicado.

### 22.1 Descoberta e validação inicial

1. Party::Connect recebe um endereço IP:porta como target. Se as estatísticas locais ainda não estiverem carregadas, o endereço fica pendente e o fluxo só continua depois que LiveStorage_DoWeHaveStats(0) retornar verdadeiro.
2. O cliente grava target, marca Container.valid, gera um challenge aleatório e envia OOB getinfo ao endpoint.
3. O host trata getInfo em Party.cpp e responde infoResponse com metadados, incluindo matchtype, mapname, gametype, isPrivate, securityLevel, versão, contagem e capacidade.
4. O cliente só aceita a resposta enquanto Container.valid estiver ativo e o endereço de origem for exatamente Container.target. Compara também o challenge, verifica nível de segurança, mapa/gametype, senha e compatibilidade de usermap/mod.

O getinfo/infoResponse é o caminho de descoberta e validação do tipo de sessão. Ele não é, por si só, a entrada final na party.

### 22.2 O significado de matchtype

O código diferencia explicitamente:
- matchtype 0: NO_MATCH, não aceita conexão;
- matchtype 1: PARTY_LOBBY, party pública; usa getplaylist e depois Steam_JoinLobby;
- matchtype 2: DEDICATED_MATCH, partida com CL_ConnectFromParty;
- matchtype 3: PRIVATE_PARTY, party privada; vai para PlaylistContinue sem buscar playlist pública.

No ServerInfo::GetInfo, matchtype 1 é definido quando Party::IsEnabled() e party_host estão ativos. O matchtype 2 depende de Dedicated::IsRunning(). Portanto, o caso do host de party P2P que estamos investigando deve ser distinguido do caminho dedicado, não classificado automaticamente como servidor dedicado.

### 22.3 Playlist pública e autenticação

Para matchtype 1, o cliente envia getplaylist com o valor da senha configurada e inicia um timeout de cinco segundos para a resposta.

No host, Playlist::PlaylistRequest:
- consulta a senha configurada;
- se houver senha, compara-a em tempo constante com o payload do pedido;
- aplica uma limitação de novas tentativas inválidas por IP durante 1000 ms, para dificultar tentativa acelerada de senha;
- responde playlistInvalidPassword se a senha não conferir;
- se a requisição for aceita, pega CurrentPlaylistBuffer, que é comprimido com Zlib no caminho de carregamento da playlist;
- calcula JenkinsOneAtATime sobre o buffer comprimido;
- monta Proto::Party::Playlist com os campos hash e buffer;
- serializa o protobuf e envia playlistResponse.

No cliente, Playlist::PlaylistResponse:
- ignora respostas se não estiver aguardando playlist;
- exige que a origem seja Party::Target();
- faz ParseFromString do protobuf;
- recalcula JenkinsOneAtATime do buffer e compara com o hash recebido;
- descomprime via Zlib;
- chama Playlist_ParsePlaylists;
- somente então chama Party::PlaylistContinue.

Assim, playlistResponse é um protobuf contendo buffer compactado e checksum, não uma lista simples de jogadores. Seu tamanho/formato não deve ser confundido com statusResponse.

### 22.4 Ponte local para o Lobby ID Steam

Party::PlaylistContinue:
- limpa xblive_privateserver e g_lobbyCreateInProgress;
- gera um SteamID local usando Sys_Milliseconds(), accountType 8, universe 1 e accountInstance 0x40000;
- registra LobbyMap[id.bits] = Container.target;
- chama Steam_JoinLobby(id, 0).

Party::GetLobbyInfo intercepta as consultas pelas chaves addr e port e devolve o IP e a porta do Container.target guardados em LobbyMap. Se o target for loopback, há um ajuste para o IP local real quando disponível.

Isso é uma ponte: o Lobby ID sintético é usado internamente para satisfazer o fluxo de UI/cliente; o mapa de rede aponta ao IP:porta externo do host. Não significa que o lobby Steam oficial contém todos os participantes externos.

### 22.5 Como isso se liga aos non-party joinees

Depois da ponte local, as alterações em AnonymousAddRequest, HandleClientHandshake, SV_DirectConnect e SV_UserinfoChanged removem as premissas de que o cliente precisa estar previamente registrado no mesmo lobby Steam. Isso torna compatível o cenário de um cliente IW4x hospedando uma party e recebendo clientes por um caminho de sessão P2P modificado.

### 22.6 Separação entre os três protocolos úteis para o Lobby Admin

| Comando/resposta | Finalidade | Dados principais |
|---|---|---|
| getinfo / infoResponse | descobrir e validar a sessão | challenge, matchtype, hostname/mapa/gametype, capacidade, segurança |
| getplaylist / playlistResponse | obter a playlist antes de entrar em uma party pública | protobuf com buffer Zlib e hash Jenkins; pode exigir senha |
| getstatus / statusResponse | consultar metadados e roster de nomes | InfoString, seguida de linhas score ping "nickname" |

O statusResponse não substitui infoResponse nem playlistResponse. Para monitorar jogadores de um host já conhecido, getstatus é a rota de roster mais simples encontrada no código; para entender a conexão completa, os três pares de mensagens devem ser observados separadamente.

Fontes:
- [Party.cpp](https://github.com/iw4x/iw4x-client/blob/e64b4675db5cbf29f47464eff9aea10d9a67ac3f/src/Components/Modules/Party.cpp)
- [Playlist.cpp](https://github.com/iw4x/iw4x-client/blob/e64b4675db5cbf29f47464eff9aea10d9a67ac3f/src/Components/Modules/Playlist.cpp)
- [ServerInfo.cpp](https://github.com/iw4x/iw4x-client/blob/e64b4675db5cbf29f47464eff9aea10d9a67ac3f/src/Components/Modules/ServerInfo.cpp)


## 23. Separação comprovável: busca de party, host atual e migração

Nesta seção cruzo as estruturas e declarações oficiais IW4x com o inventário público do OpenIW4 (decompilação do motor IW4) e o mapa de símbolos mw2-recompiled (MW2 TU6 para Xbox 360). As duas últimas fontes não são a build Steam x64; servem para validar nomes e a arquitetura do subsistema, não para transportar endereços ou afirmar que todos os detalhes de outra compilação são idênticos.

### 23.1 Três estados diferentes

| Conceito | Campo / subsistema | Papel observável |
|---|---|---|
| Host atual | PartyData.currentHost | Endpoint/sessão do host atualmente aceito |
| Candidato durante busca de party | PartyData.potentialHost e PartyHost_TestPotentialHost | Candidato consultado durante o processo de procurar/entrar em outra party |
| Candidato de migração | PartyData.migrateData.bestHost e PartyMember.migrateNominated | Nominee escolhido/negociado quando há migração |

PartyHostDetails é usado tanto por currentHost quanto por potentialHost. Ele contém endereço netadr_t, XSESSION_INFO, tempo do último pacote, tempo do último pacote enviado, slots públicos/privados, hostNum, flag accepted e challenge. Portanto, os dois campos têm um formato que descreve host/endereço/sessão, mas são instâncias distintas.

MigrateData.bestHost não é um alias de potentialHost: BestHostData contém índice nominee, NomineeInfo, lastHeardFrom e lastSentTo. NomineeInfo, por sua vez, contém upload, NAT, onLSP, connectivity, cpuSpeed e avgPing. Esses são dados de qualificação de nominee para failover, não os mesmos campos de PartyHostDetails.

### 23.2 Funções que separam procura de party e migração

O inventário público do código IW4 decompilado declara, em partyhost.cpp:
- PartyHost_SetUpPotentialHost(party, controller, PartyInfo* host, localAddr, port, partyIndex);
- PartyHost_TestPotentialHost(party, controller, partyIndex, PartyInfo**, localAddr*, port*);
- PartyHost_SearchForGames(party);
- PartyHost_FindAnotherGameToJoin(party, controller).

A presença de PartyInfo*, índice de party e endereço local/porta nessa família deixa claro que potentialHost participa do fluxo de seleção/entrada em outra party ou busca de jogo. PartyInfo guarda sessão, slots ocupados/livres, ping, upload e desirability. O cabeçalho não demonstra qual score vence nem se todos os campos participam da comparação; os corpos de OpenIW4 estão marcados __UNIMPLEMENTED__.

O inventário de partymigrate.cpp, também com corpos __UNIMPLEMENTED__, é separado:
- GetOurNominee, GetOurNomineeUpload, GetOurNomineeNAT, GetOurNomineeLSPConnection, GetOurNomineeXUID;
- PartyMigrate_SendNomineeMsg, PartyMigrate_SendOurNominee, PartyMigrate_AnnounceOurNominee, PartyMigrate_SetOurNominee;
- PartyMigrate_CanWeTalkToAllClients, PartyMigrate_DoWeHavePartyData, PartyMigrate_DoWeHaveNecessaryMapPacks, PartyMigrate_CanWeHost;
- IsTheirNomineeBetter, PartyMigrate_HandleNomineeMsg, PartyMigrate_HandleFindBestCommand, PartyMigrate_HandleToMsg, PartyMigrate_HandleSessionInfoMsg;
- PartyMigrate_DetermineBestHost, PartyMigrate_To, PartyMigrate_Frame, PartyMigrate_RequestFindBestHost.

Isso permite afirmar com segurança arquitetural que a busca inicial de uma party (PartyHost_*) e a eleição por failover (PartyMigrate_*) são subsistemas distintos. Não permite recuperar o algoritmo comparador completo: esses corpos estão vazios na decompilação e não são implementados pelo componente IW4x, que chama funções nativas do motor.

### 23.3 O que os critérios de migração significam — e o que não significam

O layout expõe métricas candidatas de migração:
- upload;
- tipo NAT;
- ligação ao serviço LSP;
- conectividade;
- CPU;
- ping médio;
- tempo desde a última comunicação;
- resultado/estado de bandwidth test.

Também há PartyMember.migrateHeardFrom, migratePingTime, migratePing, migrateNominated e migrateNomineeInfo. Isso demonstra que a migração mantém estado por membro e uma estrutura global para o melhor nominee. Não prova a ordem dos critérios, os pesos, o desempate nem que NAT aberto sempre vence.

O projeto IW4x x64 observado modifica justamente o fluxo de failover: PartyMigrate_HandlePacket() retorna zero; o handler de pacote é substituído; e o componente pula PartyMigrate_Frame, o ramo de PartyClient_HostTimedOut e a lógica de timeout inlined em PartyHost_Frame. O comentário do código diz que a migração nativa é desabilitada porque não funciona corretamente para essa build. Logo, o comportamento Force Host de Croella não deve ser interpretado a partir desses patches de migração: são objetivos diferentes.

## 24. O que o código permite comprovar sobre membros e identidade

### 24.1 Adição de membro recebe identidade e endereço como argumentos separados

O inventário OpenIW4 lista PartyHost_AddPlayerAtSlot com argumentos distintos:
- netadr_t addr;
- ponteiro unsigned __int64* xuid;
- remoteClientIndex;
- XNKID privatePartyId;
- gamertag;
- clanAbbrev;
- headset, rank, prestige, player card, map-pack flags, invited e NAT.

PartyHost_ClaimAnonymousSpot recebe, separadamente, endereço, XUID, índice remoto, private-party ID, challenge, gamertag e dados adicionais. O desenho sugere uma etapa em que um membro inicialmente anônimo é associado a uma identidade quando conclui o handshake.

O que isto comprova: a implementação nativa foi desenhada para tratar endereço de transporte, XUID, índice de cliente, challenge e nickname como dados separados. Não se deve usar nickname como chave única nem deduzir XUID pelo IP.

O que não comprova: os corpos estão __UNIMPLEMENTED__; portanto, ainda não revela qual array recebe cada argumento, a regra de slot, nem se PartyMember.player é igual a ClientInfo.xuid.

### 24.2 APIs do IW4x e uso real

No IW4x x64:
- PartyHost_GetMemberName(PartyData*, slot) devolve const char* e é usado em ServerInfo.cpp e Download.cpp para construir listas de jogadores em party não dedicada;
- PartyHost_CountMembers(PartyData*) é usado por Party.cpp e Console.cpp para exibir contagem;
- PartyHost_GetMemberAddressBySlot(int unk, void* party, slot) é declarado como retorno netadr_t*, mas não encontrei uso/call site no código C++ público do componente.

A declaração x64 de GetMemberAddressBySlot tem um argumento inteiro extra que não aparece na declaração decompilada x86 (PartyData*, slot). Isso é uma incompatibilidade de ABI real, não um detalhe que possamos ignorar. O significado do primeiro argumento também não está documentado. Até desassemblar a função nativa no binário x64 e validar a chamada, não é correto dizer que o retorno corresponde diretamente a SessionDynamicData.users[slot].addr ou a PartyMember.xnaddr.

### 24.3 Roster por protocolo versus informações internas

O caminho getstatus/statusResponse só serializa nome, score e ping. O uso de PartyHost_GetMemberName para obter o nome do slot é confirmado no código IW4x. O handler não serializa XUID nem IP de cada membro.

Portanto, há duas fontes diferentes:
- roster externo: nicknames e estatísticas básicas via statusResponse;
- inventário interno: XUID, NAT, endereço, XNADDR, slot e status, potencialmente disponíveis apenas no processo host por leitura de estruturas/acessores nativos.

A leitura interna precisa de um PartyData* validado em runtime e de confirmação do layout de SessionData. Não há atualmente uma API OOB identificada que devolva todos esses IDs aos clientes remotos.

## 25. Protocolo de estado da party: o que sabemos e onde termina a prova

### 25.1 Funções de escrita e envio encontradas

O inventário do partyhost.cpp IW4 declara:
- PartyHost_WritePartyStateMember;
- PartyHost_WritePartyStateFullHeader;
- PartyHost_WritePartyStatePartHeader;
- PartyHost_WritePartyStateHeader;
- PartyHost_WritePartyStateMembers;
- PartyHost_RemapClientAddr;
- PartyHost_SendPartyStateToPlayer;
- PartyHost_SendPartyStates;
- PartyHost_HandleClientPartyStateAckForMember;
- PartyHost_HandleClientPartyStateAck.

Os nomes e parâmetros demonstram um processo em etapas: escrever registro individual, escrever cabeçalho completo/fragmento, escrever grupo de membros, enviar para cada jogador e acompanhar ACK de estado. A estrutura PartyData complementa essa evidência com dois msg_t, dois buffers de 1400 bytes, contador de pacotes, índice do último membro e unfinishedPartServerTimes[2]. Em cada PartyMember também existe lastPartyStateAck.

Limite: os corpos do OpenIW4 para essas funções são stubs vazios. Os campos e nomes indicam o fluxo de serialização, mas não revelam o layout de bits/bytes, os opcodes, o critério de divisão, a ordem de membros ou a confirmação de cada fragmento. Não é possível reconstruir honestamente o pacote completo apenas com os cabeçalhos.

### 25.2 Distinção de três famílias de tráfego

O mapa de símbolos público do MW2 TU6 (Xbox 360) separa:
- PartyHost_PacketDispatch e PartyClient_PacketDispatch: mensagens de controle/membros da party;
- PartyMigrate_PacketDispatch: mensagens findbest, nominee, migrateto, nomigrate, sessinfo;
- CL_MigrationPacketDispatch: mensagens mstart, mdata, ping, pinga, mhead, mstate.

A documentação do mesmo repositório descreve mhead como cabeçalho do save state e mdata como blocos de 1200 bytes que transferem o estado completo do jogo durante host migration. Esse tráfego não é a mesma coisa que partyStatePartMsgs[2], que guardam o estado dos membros da party.

Isso ajuda a evitar uma confusão comum: party state/roster, negociação de nominee e transferência do estado completo da partida são três protocolos distintos.

O mapa TU6 é uma referência de arquitetura de MW2 para Xbox 360, não uma captura do Steam x64. Ele serve para identificar as famílias de mensagens, não para usar os seus endereços ou presumir identidade de payload entre builds.

### 25.3 Evidência adicional do PartyClient_HandlePartyState

A análise pública do TU6 identifica o consumidor PartyClient_HandlePartyState e observa que ele grava ui_mapname a partir do conteúdo recebido na mensagem de party state. O leitor de nome aceita até 1024 bytes nessa rotina analisada. Isso demonstra que party state pode transportar metadados de mapa além dos dados de membros.

Não usamos esse limite como limite do Steam x64: ele pertence ao TU6 e precisa ser medido na build que o usuário executa. Também não é prova de que o Steam use o mesmo opcode, ordem de campos ou codificação.

## 26. Correção de offset — netadr_t dentro de ClientInfo

A revisão do layout revelou um erro na tabela anterior de SessionData: netadr_t não tem o IP representado como um campo de 8 bytes. O tipo correto do IW4x é:

| Campo de netadr_t | Offset |
|---|---:|
| type | +0x00 |
| IP union (4 bytes) | +0x04 |
| port (uint16, network byte order) | +0x08 |
| ipx[10] | +0x0A |
| sizeof | 0x14 |

Como ClientInfo.addr começa em ClientInfo+0x14, e users[] começa em SessionData+0x238 com stride 0x38, os offsets corretos por slot são:
- início de netadr_t: SessionData+0x24C + 0x38*i;
- IP: SessionData+0x250 + 0x38*i;
- porta: SessionData+0x254 + 0x38*i.

O offset +0x258 indicado na versão anterior era incorreto e foi substituído. Não confundir netadr_t com XNADDR: neste último, o campo wPortOnline fica em XNADDR+0x08, mas é outro tipo e outra representação.

## 27. Matriz final de evidências: confirmado, provável e ainda sem prova

| Dúvida | Estado | Base da evidência |
|---|---|---|
| PartyHost_Frame recebe PartyData* no Steam x64? | Alta confiança estática | Assinatura/ABI + nove offsets que coincidem com a estrutura IW4x; falta leitura real em runtime |
| currentHost e potentialHost são a mesma coisa? | Não | Campos distintos e estruturas independentes em PartyData |
| potentialHost é candidato da busca? | Fortemente sustentado | Família PartyHost_SetUpPotentialHost / TestPotentialHost / SearchForGames; corpos indisponíveis |
| migrateData.bestHost é o mesmo candidato? | Não | Estrutura MigrateData separada e família PartyMigrate_* separada |
| O que escolhe o host inicial? | Ainda sem prova do algoritmo final | Rotinas nativas do motor não implementadas no componente IW4x; consumidor party_IAmSelected do Steam ainda sem semântica completa |
| O que escolhe o host após queda? | Arquitetura conhecida, score final não | GetOurNominee, IsTheirNomineeBetter, DetermineBestHost, métricas NAT/upload/LSP/CPU/ping; corpos indisponíveis |
| party_host força a eleição? | Não | DVAR ROM usado como marcador, setado por StartParty/migração e limpo em StopParty |
| O IW4x x64 usa migração nativa normalmente? | Não nesta build | Handler retorna 0 e componentes pulam o caminho de migração/timeout |
| Dá para obter nicknames via protocolo? | Sim, se host responder compatível | getstatus/statusResponse usa PartyHost_GetMemberName |
| Dá para obter XUID/IP por nickname via statusResponse? | Não | Esses campos não são serializados na lista textual |
| O accessor por slot revela endereço? | Sim, pela assinatura | Declarado como netadr_t*; a relação exata com arrays internos ainda não provada |
| partyState tem escrita multipart/ACK? | Fortemente sustentado | Writer/header/part/send/ACK function inventory + dois msg_t e lastPartyStateAck |
| Conhecemos o wire format exato? | Não | Corpos indisponíveis; PCAP bruto não fornecido |

## 28. Próximas provas que fechariam o restante

1. No Steam x64 alvo, observar RCX na entrada de PartyHost_Frame +0x10FE70 e validar [RCX] como SessionData* somente quando o ponteiro estiver legível e estável; confirmar users[] e partyMembers[] contra nomes e slots mostrados na partida.
2. Disassemblar o Steam x64 PartyHost_SetUpPotentialHost/TestPotentialHost por semelhança de função e consumidores de potentialHost +0x1774..+0x17E3; recuperar o produtor que escreve PartyData.potentialHost.
3. Completar a função Steam +0x261FD0 e seus chamadores antes de atribuir semântica a party_IAmSelected; localizar também o caminho que atualiza currentHost e areWeHost.
4. Disassemblar o acessor Steam equivalente a PartyHost_GetMemberAddressBySlot, confirmar ABI completa e mapear seu retorno com PartyMember.xnaddr e SessionData.users[i].addr.
5. Capturar PCAP/PCAPNG com payload bruto desde o início da criação da party até um segundo membro entrar, incluindo pacotes de direção host→cliente e ACKs. Só então correlacionar bytes com partyStatePacketCount, partyStateLastMemberIndex e lastPartyStateAck.
6. Manter a transferência mhead/mdata de host migration separada do estado de roster. Validar ambos em capturas diferentes e não usar um parser para a outra família.
7. Só depois produzir um parser Steam x64 ou um perfil Force Host; não usar os endereços absolutos TU6/IW4x como patch points.

Nenhum patch, hook, escrita de memória, alteração de DVAR ou probe de rede foi executado. Esta etapa acrescenta análise documental e corrige um offset de porta que estava errado na versão anterior.


## 29. Premissa funcional IW4x e continuação da engenharia reversa

A partir desta etapa, a referência operacional aceita é que **IW4x x64 funciona como host de party e consegue receber clientes MW2 Steam no cenário misto relatado pelo usuário**. A investigação não deve voltar a tratar esse comportamento como improvável apenas porque o matchmaking padrão Steam/IW4x é separado. A pergunta técnica passa a ser: quais estados, funções e mensagens tornam esse cenário possível e quais partes podem ser reproduzidas no aplicativo independente para o cliente Steam original?

Essa premissa não significa que o MW Lobby Admin vá carregar IW4x, usar iw4x.exe/iw4x.dll ou transplantar endereços do binário IW4x. A implementação continua sendo C++/Qt externa ao iw4mp.exe Steam x64.

### 29.1 Modelo funcional adotado

1. O processo IW4x do jogador anfitrião atua como listen-host/host da party.
2. Clientes MW2 Steam podem participar da mesma sessão no cenário misto observado.
3. O endpoint do host é um par IPv4:porta variável; não se presume 28960, 3000 ou 3001.
4. O host da party, o servidor dedicado e o serviço de matchmaking são conceitos separados.
5. Eleição inicial, manutenção do host e migração após perda do host permanecem três fluxos separados.
6. A existência de um handler OOB no código IW4x prova que o recurso está implementado nessa referência; a resposta de um endpoint específico ainda é uma evidência de rede que precisa ser observada, não presumida.

### 29.2 Implementação de protocolo no aplicativo

A interface foi reduzida aos controles operacionais. Botões de varredura manual, leitura avulsa de memória, alterações de firewall, coleta auxiliar e relatórios de teste foram retirados do layout. Os testes continuam no CI.

O parser OOB continua reconhecendo o cabeçalho connectionless FF FF FF FF, normaliza o nome do comando e preserva o corpo. A consulta ativa getinfo/getstatus valida origem IP:porta e challenge antes de aceitar uma resposta.

A consulta agora também registra:
- quantidade de datagramas recebidos do endpoint consultado;
- datagramas recebidos de outros endpoints e descartados;
- datagramas sem cabeçalho OOB válido;
- comandos OOB inesperados;
- respostas com challenge ausente ou divergente;
- nomes e contagens de comandos OOB observados.

A captura UDP ampla registra por endpoint os comandos OOB transmitidos e recebidos, sem confundir tráfego bidirecional com identidade de host. Esses contadores são evidência de protocolo, não prova isolada de função de servidor.

Foram adicionados testes de regressão para statusResponse, incluindo normalização do comando, extração da InfoString (challenge, hostname) e parsing de linhas score ping "nickname".

### 29.3 Próximas etapas de engenharia reversa

**A. Caminho de host inicial**
- Mapear todos os chamadores e consumidores de PartyHost_Frame.
- Seguir a escrita/leitura de potentialHost, party_IAmSelected, party_matchedPlayerCount, party_minplayers, party_maxplayers, party_searchPauseTime, party_maxTeamDiff e requireOpenNat.
- Diferenciar registro de DVAR, leitura de valor, teste de elegibilidade e decisão final.
- Localizar as rotinas que criam a party, anunciam o endpoint e promovem o candidato a currentHost/areWeHost.

**B. NAT e conectividade**
- Separar o predicado NET_IsNatPunchReady de classificação NAT, abertura efetiva de socket, conectividade de peers e elegibilidade de host.
- Identificar o consumidor do resultado de NAT punch e os estados que ele habilita.
- Não tratar NAT_OPEN ou um retorno true isolado como garantia de eleição.

**C. Manutenção e migração**
- Mapear currentHost, potentialHost, migrateData.bestHost, nominee e timeouts.
- Seguir a rotina de host timeout até o ponto em que a migração é iniciada ou cancelada.
- Manter o fluxo de seleção inicial separado do fluxo de failover.
- Avaliar o custo de desabilitar migração: perda do host pode encerrar a sala.

**D. PartyState e roster**
- Manter getstatus/statusResponse como fonte de nomes/score/ping quando houver resposta.
- Manter PartyState como fonte potencial de SteamID/XUID, endpoints, Lobby ID e host anunciado.
- Correlacionar por Lobby ID, challenge, sequência, slot e identidade; não por nickname isolado ou IP público compartilhado.
- Capturar e decodificar datagramas brutos antes de alterar os offsets do parser.

**E. Compatibilidade Steam x64**
- Reproduzir as rotinas por semântica, não por RVA IW4x.
- Confirmar cada função Steam a partir de entrada .pdata, unwind, disassembly integral, chamadores e consumidores.
- Validar o PartyData* recebido em runtime e os objetos apontados por session, currentHost e potentialHost.
- Para qualquer futura escrita, exigir hash exato, tipo de DVAR, valores originais, transação, confirmação e rollback.

### 29.4 Critério de conclusão

Uma implementação não será marcada como funcional apenas porque compila ou porque o código IW4x contém a função. Para cada recurso, o projeto deverá registrar separadamente:
- evidência documental no IW4x;
- equivalente localizado no Steam x64;
- ABI e estrutura confirmadas;
- teste automatizado;
- resultado observado em lobby real;
- comportamento de falha e restauração.

Nenhuma memória do jogo foi modificada nesta etapa. O Force Host Steam x64 continua fechado até completar as provas de compatibilidade acima.


## 30. Cross-play funcional no código IW4x atual — revisão upstream de 08/12/2026

Fonte revisada: iw4x/iw4x-client, commit e5acc4b041a019e44e6cf96195413468bc50277e. Arquivos principais: Components/Modules/Party.cpp, ServerInfo.cpp e Network.cpp.

Esta revisão confirma que o cenário misto não depende de um único toggle de NAT. O cliente IW4x implementa um conjunto de compatibilizações no processo que hospeda a party.

### 30.1 Caminho de entrada do cliente Steam

A rotina Party::Connect recebe Network::Address com IP e porta, aguarda o carregamento das estatísticas do usuário e envia getinfo com challenge. O handler infoResponse valida o endpoint e o challenge, interpreta matchtype e segue pelo fluxo de playlist/Steam_JoinLobby quando o tipo é party. O LobbyMap guarda o Lobby ID gerado localmente associado ao endereço IP:porta de destino.

No lado host, Party.cpp documenta patches para:
- permitir clientes que não pertencem à party original em SV_DirectConnect;
- não descartar o cliente em SV_UserinfoChanged por ausência de registro prévio na sessão;
- contornar as verificações de Steam em HandleClientHandshake;
- contornar a verificação de Lobby ID em AnonymousAddRequest;
- ignorar a comparação de Steam lobby em Steam_JoinLobby;
- permitir conexões locais e xpartygo em lobbies públicos.

**Conclusão:** a compatibilidade de clientes externos é um conjunto de alterações do caminho de handshake/aceitação do host IW4x. Não é explicada apenas por abrir NAT, nem pelo cliente Steam enviar getinfo. Esses hooks estão no processo host IW4x; não devem ser transplantados automaticamente para o cliente Steam controlado pelo MW Lobby Admin.

### 30.2 NAT punch, NAT anunciado e migração

O código atual de Network.cpp:
- coloca o estado de login/LSP em 2 para evitar que a interface aguarde indefinidamente;
- substitui NET_IsNatPunchReady por retorno true (mov al, 1; ret);
- comenta explicitamente que isso simula prontidão de NAT punch e que é uma escolha arriscada, embora não tenham observado problemas na implementação.

Party.cpp também define um estado global de NAT como 1, separadamente do retorno de NET_IsNatPunchReady.

O código atual ainda desativa migração em múltiplos pontos:
- PartyMigrate_HandlePacket retorna 0;
- PartyMigrate_Frame é pulado;
- o caminho PartyClient_HostTimedOut é alterado;
- o timeout de membros inlined em PartyHost_Frame é pulado;
- o caminho de migração associado a Steam_JoinLobby é contornado.

**Conclusão:** prontidão de NAT punch, tipo NAT anunciado, manutenção da conexão e migração são mecanismos distintos. O Force Host do aplicativo não deve resumir esses estados em um único campo "NAT aberto".

### 30.3 getinfo e getstatus na revisão atual

O handler getInfo inclui hostname, gametype, fs_game, XUID do usuário Steam que executa o host, clients, bots, sv_maxclients, protocol, version, checksum, mapname, isPrivate, securityLevel, sv_running e matchtype.

O handler getStatus:
- constrói a InfoString com challenge;
- em modo dedicado, percorre clientes ativos e obtém score/ping/nome do estado do servidor;
- em modo party, obtém o nome por PartyHost_GetMemberName(g_lobbyData, slot); score e ping são definidos como zero porque não são relevantes nesse modo;
- ignora slots sem nome e filtra bots/espectadores quando o cliente já está ativo;
- envia statusResponse com InfoString, newline, linhas score/ping/nickname e newline final.

Isso confirma a interpretação anterior: statusResponse pode entregar os nomes da party, mas não serializa XUID/IP individual. O XUID anunciado por getinfo é do host, não dos participantes.

### 30.4 Consequência para o projeto

A implementação do MW Lobby Admin deve ter dois perfis conceituais independentes:

1. **Cliente Steam original:** identificar o caminho de eleição/eligibilidade local e ajustar apenas parâmetros comprovados para o hash Steam alvo.
2. **Host IW4x de referência:** entender as alterações de handshake, aceitação de clientes externos, NAT punch e migração que tornam o cenário misto funcional.

Não devemos tentar fazer o cliente Steam imitar todos os hooks do host IW4x. Primeiro precisamos localizar o equivalente Steam do caminho de elegibilidade/seleção de host. O conjunto de compatibilidade cruzada do host IW4x serve para explicar por que clientes Steam conseguem entrar, não prova que os mesmos patches existam ou sejam necessários no processo Steam.

Fonte fixada: https://github.com/iw4x/iw4x-client/tree/e5acc4b041a019e44e6cf96195413468bc50277e
