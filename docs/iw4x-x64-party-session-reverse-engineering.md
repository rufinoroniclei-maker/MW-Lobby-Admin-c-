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
- Após as chamadas, a rotina compara [RDI+0x1800] com RAX e [RDI+0x1870] com zero.
- Os papéis desses campos e o tipo do objeto apontado por RDI permanecem sem validação.

O helper +0x23CA40 possui entrada .pdata exata e corpo de 0x118 bytes. A análise observa leitura de [RBX+0xD0] e [RBX+0xD4], além de uma chamada indireta. Ainda não foi demonstrado que RBX seja PartyData ou SessionData, nem a semântica dos campos.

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
