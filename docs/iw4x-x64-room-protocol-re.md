
# Engenharia reversa IW4x x64 — protocolo de sala e extração de jogadores

Data da análise: 07–08/12/2026  
Projeto consumidor: MW Lobby Admin Roni  
Alvo funcional: MW2 Steam x64 conectado a host IW4x x64  
Escopo: análise estática da fonte pública IW4x + análise observacional do PCAP fornecido. Não aplica patches no IW4x nem escreve na memória do jogo.

## 1. Resultado executivo

O caminho recomendado para identificar o host e extrair a lista de jogadores de uma sala IW4x não é depender do pacote 0partystate do MW2 original. A fonte pública do IW4x x64 implementa dois comandos OOB (out-of-band) apropriados:

- getinfo → infoResponse: metadados públicos da sala e XUID do processo host.
- getstatus → statusResponse: metadados e roster de jogadores; no modo party-host, os nomes são obtidos por PartyHost_GetMemberName(g_lobbyData, slot).

Formato OOB documentado em Network.cpp:
- prefixo: quatro bytes FF FF FF FF;
- comando ASCII;
- separador newline (0A);
- dados adicionais opcionais.

A porta de destino é a porta UDP do endpoint da sala e deve ser tratada como variável. Não se deve assumir 28960, 3000 ou 3001.

## 2. Evidências do PCAP fornecido

Arquivo: iw4x-steam-room-20261207-221441.pcap  
Interface local informada no relatório: 192.168.0.207  
Duração observada: aproximadamente 50,58 segundos  
Frames Ethernet: 2.120; nesta leitura os 2.120 frames eram UDP IPv4 não fragmentados.

Fluxo UDP dominante:

| Direção | Origem | Destino | Pacotes | Bytes UDP |
|---|---|---|---:|---:|
| Cliente Steam → peer | 192.168.0.207:28960 | 103.137.15.3:30014 | 1.427 | 77.424 |
| Peer → cliente Steam | 103.137.15.3:30014 | 192.168.0.207:28960 | 505 | 209.950 |

O fluxo dominante é tráfego binário contínuo de jogo. A análise individual dos datagramas encontrou:
- Cliente → peer: os primeiros quatro bytes, interpretados como inteiro little-endian, percorrem 876 até 2.302 em 1.427 pacotes, com incremento de exatamente +1 em todos os pares consecutivos.
- Peer → cliente: os primeiros quatro bytes percorrem 266 até 770 em 505 pacotes, também com incremento de exatamente +1 em todos os pares consecutivos.
- Cliente → peer: os bytes 4 e 5, interpretados como little-endian, mantêm o valor 10.013 em todos os 1.427 pacotes.

Esse padrão é fortemente compatível com um cabeçalho de canal de jogo do tipo Netchan: número de sequência de 32 bits e, no sentido cliente→servidor, um campo adicional constante que é candidato a qport. A fonte IW4x declara netchan_t com outgoingSequence, incomingSequence, remoteAddress e qport (tamanho x64 0x638). A associação dos primeiros quatro bytes à sequência é corroborada pelo incremento perfeito em ambas as direções; o valor 10.013 no deslocamento +4 é candidato a qport, mas ainda deve ser confirmado com a implementação/disassembly do caminho de leitura Netchan antes de tratá-lo como campo definitivamente decodificado.

Os tamanhos de payload do cliente para o peer concentram-se em 43–46 bytes; no sentido inverso, os datagramas são bem maiores (o primeiro tem 625 bytes). Isso é compatível com fluxo de entrada/estado e confirma que o tráfego binário dominante não é uma sequência de respostas OOB getinfo/getstatus.

Não foi encontrado o marcador literal FF FF FF FF 30 "partystate" 00 nesse fluxo. O relatório da ferramenta também não observou roster partystate.

O endpoint 103.137.15.3:30014 é o principal peer da sessão observado nesta captura. A associação dele ao nickname mw2 dedi gwar2 foi informada pelo usuário; o nickname não aparece em texto legível no fluxo binário apresentado. A confirmação protocolar deverá vir da resposta statusResponse e do hostname/XUID retornado por infoResponse.

Outros datagramas pequenos com prefixo OOB foram observados para endpoints na porta 28960, mas aparecem como tráfego de ping/keepalive e não como o fluxo de jogo dominante. Não foram usados para inferir o host da sala.

## 3. Extração de metadados pelo código IW4x x64

Fonte: src/Components/Modules/Network.cpp, função Network::SendCommand.

O código monta:
FF FF FF FF | command | 0A | data

O despachante Network::CL_HandleCommand recebe o comando OOB, separa o texto de dados e encaminha ao callback registrado por Network::OnClientPacket.

### 3.1 getinfo / infoResponse

Fonte: src/Components/Modules/Party.cpp, callback getInfo.

O callback IW4x constrói um InfoString contendo, entre outros, estes campos:

| Campo | Significado / uso |
|---|---|
| challenge | challenge ecoado na resposta; correlaciona consulta e resposta |
| gamename | identificador de jogo, definido como IW4 |
| hostname | nome configurado do servidor/sala |
| gametype | modo de jogo |
| fs_game | diretório/mod em uso |
| xuid | XUID/SteamID do processo IW4x que responde |
| clients | jogadores efetivos |
| bots | bots/espectadores contabilizados pelo callback |
| sv_maxclients | limite de clientes |
| protocol | protocolo IW4x; a fonte define PROTOCOL 0x99 |
| version | versão/revisão apresentada |
| mapname | mapa |
| isPrivate | indicador de sala privada |
| sv_running | estado do servidor em execução |
| matchtype | 1 party pública, 3 party privada, 2 dedicated match, 0 sem partida |

O campo xuid corresponde ao SteamID do próprio processo que responde à consulta; não é um XUID por jogador.

### 3.2 getstatus / statusResponse

Fonte: src/Components/Modules/ServerInfo.cpp, callbacks getStatus e statusResponse.

O servidor responde com:
InfoString + 0A + linhas de jogadores + 0A

Cada linha de jogador usa:
score ping "nickname"

No caminho party-host (não dedicated), o código solicita o nome do slot com:
PartyHost_GetMemberName(Game::g_lobbyData, slot)

No caminho dedicated, o nome vem de svs_clients[slot].name. A implementação ignora slots sem nome/estado válido e bots/espectadores conforme o ramo.

O que getstatus fornece: nickname, score e ping por jogador.

O que getstatus não fornece nessa resposta: SteamID individual, IP individual, porta individual ou um marcador separado dizendo “este jogador é o host”. A identidade do host deve ser confirmada correlacionando o roster com hostname/XUID do getinfo e com o endpoint que respondeu.

O parser deve validar o challenge retornado e conferir o IP e a porta de origem da resposta. Uma resposta de outro endpoint não deve ser associada à consulta.

## 4. Estruturas internas IW4x x64 úteis para pesquisa estática

A fonte src/Game/Structs.hpp descreve:

- PartyData: estrutura da party com partyMembers[18], currentHost, potentialHost, lobbySteamID, areWeHost e estado da party.
- PartyMember: inclui gamertag[32], dados de endereço/XNADDR, NAT e campos de migração.
- PartyHostDetails: inclui endereço atual, informações de sessão, hostNum e estado de aceitação.
- netadr_t: tipo de endereço, IPv4 e porta.
- netchan_t: sequência de saída/entrada, endereço remoto, qport e estado de fragmentação; tamanho x64 declarado como 0x638.
- msg_t: estrutura de leitura de mensagem.
- msgHuff / tabelas Huffman: suporte ao codec de mensagens do jogo.

A fonte src/Game/Functions.cpp expõe, no build IW4x correspondente, funções como PartyHost_CountMembers, PartyHost_GetMemberAddressBySlot e PartyHost_GetMemberName.

Regra crítica: VAs e layouts internos do IW4x são específicos do executável IW4x. Não podem ser aplicados diretamente ao MW2 Steam x64. Para o nosso aplicativo, a consulta OOB é preferível porque usa o protocolo de rede documentado pelo próprio projeto, sem acessar memória remota do host.

## 5. Implementação integrada ao MW Lobby Admin

Na branch feature/player-detection-ui-forcehost-safety, foi adicionada a ação “Consultar host IW4x / jogadores”.

Fluxo implementado:
1. Sugere o endpoint UDP dominante observado na captura, se houver.
2. Permite informar ou corrigir manualmente o IPv4:porta (porta variável).
3. Inicializa Winsock para a consulta.
4. Envia um par de consultas OOB getinfo e getstatus, cada uma com challenge aleatório derivado de SHA-256.
5. Aguarda respostas por até 3 segundos.
6. Aceita somente respostas vindas do mesmo IPv4:porta consultado e cujo challenge corresponda.
7. Extrai InfoString e linhas score/ping/nickname.
8. Salva um TXT na pasta diagnostics e copia o relatório para a área de transferência.

O botão é uma consulta pontual e limitada a um endpoint selecionado pelo usuário. Não varre faixas de IP/portas, não altera a memória do jogo e não aplica patches no host IW4x.

## 6. Limitações e próximos dados necessários

- A captura atual não contém respostas OOB infoResponse ou statusResponse da sessão observada. Portanto, nomes/XUIDs ainda não foram extraídos do PCAP.
- A confirmação do endpoint 103.137.15.3:30014 como host do nickname mw2 dedi gwar2 depende da consulta OOB retornar o roster/hostname esperado.
- A lista getstatus não associa SteamID ou IP a cada nickname. Para obter essa associação será necessário um segundo estudo de mensagens de sessão/PartyData ou leitura observacional do próprio cliente IW4x, com autorização e build exato.
- O canal de jogo principal do PCAP é binário e sequenciado; não foi decodificado até a semântica de slots/nicks. Não se deve chamá-lo de criptografia sem prova.
- Se getstatus não responder em um host de matchmaking, a próxima etapa será registrar o tráfego OOB durante o fluxo real de matchmaking/entrada e confirmar o comando aceito pela instância.

## 7. Fontes

Código oficial IW4x:
- src/Components/Modules/Network.cpp
- src/Components/Modules/Party.cpp
- src/Components/Modules/ServerInfo.cpp
- src/Components/Modules/Dedicated.cpp
- src/Game/Structs.hpp
- src/Game/Functions.cpp
- src/Utils/Utils.cpp (ParseChallenge)

Repositório: https://github.com/iw4x/iw4x-client

PCAP e relatório produzidos pelo usuário em 07/12/2026:
- iw4x-steam-room-20261207-221441.pcap
- iw4x-steam-room-20261207-221441.pcap.txt
