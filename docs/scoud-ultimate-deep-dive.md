# Aprofundamento técnico — GRIIM, Scoudcorp Ultimate e Revolution

Data da análise: 2026-12-08  
Alvo do MW Lobby Admin: `iw4mp.exe` Steam x64  
SHA-256 informado para o alvo: `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`

## Conclusão executiva

A melhor evidência pública de um mecanismo real de Force Host para o MW2 Multiplayer Steam antigo vem de dois projetos Scoudcorp:

1. **MW2 Lobby Tools (2016):** aplica uma política de DVARs por nome.
2. **Scoudcorp Ultimate:** expõe essa política de DVARs e, adicionalmente, registra um hook de `Live_CanHostServer` cujo callback retorna `true`.

O segundo ponto é a descoberta mais importante desta etapa: a função de elegibilidade para hospedar é interceptada diretamente. Isso é diferente de alterar `party_host`, que é um indicador de estado e não um seletor universal de host.

**Limite decisivo:** os dois projetos C++ Scoudcorp declaram exclusivamente `Win32`. As VAs, layouts e convenções de chamada publicados são x86. Não são endereços/RVAs para o alvo x64 deste projeto.

## 1. Scoudcorp Ultimate — caminho direto de elegibilidade

Fontes:
- https://github.com/Scoudcorp/Ultimate
- https://github.com/Scoudcorp/Ultimate/blob/06bc77ddb58766f346067cb40796fe268b85beb0/Ultimate/src/hook/party/CanHostServerDetour.cpp
- https://github.com/Scoudcorp/Ultimate/blob/06bc77ddb58766f346067cb40796fe268b85beb0/Ultimate/src/hook/DetourManager.cpp
- https://github.com/Scoudcorp/Ultimate/blob/06bc77ddb58766f346067cb40796fe268b85beb0/Ultimate/Ultimate.vcxproj

### 1.1 Hook observado

`CanHostServerDetour::applyDetour()` define a função original como endereço absoluto `0x5C7430`, com assinatura C++ equivalente a:

```cpp
bool (*CanHostServerFunction)(int numplayers);
```

O callback `hookCanHostServer(int numplayers)` retorna `true` sem consultar o resultado original nem o número de jogadores.

O `DetourManager` registra `CanHostServerDetour` na lista de hooks ativos. O `Ultimate::hook()` aplica o conjunto de detours durante a inicialização da DLL.

**Interpretação:** nessa build x86, o autor força a resposta da checagem `Live_CanHostServer` a “pode hospedar”. É uma intervenção no caminho de elegibilidade. O código publicado não prova que isso sozinho garanta vencer a seleção final do host em todos os cenários de matchmaking, nem prova compatibilidade com a build x64 atual.

### 1.2 Política separada de DVARs e estado NAT

Em `Ultimate/src/settings/Settings.cpp`, o checkbox `Force host` altera, ao ativar:

| Campo | Valor gravado |
|---|---:|
| `party_connectTimeout.current.integer` | 1 |
| `bandwidthtest_enable.current.enabled` | false |
| `party_autoTeams.current.enabled` | true |
| `party_maxTeamDiff.current.integer` | 18 |
| `requireOpenNat.current.enabled` | false |
| `*doWeSuckAsHost` | false |
| `*natType` | `NAT_OPEN` (enum 1) |

O construtor localiza também `party_minLobbyTime` e `partymigrate_timeoutmax`, mas o checkbox não os modifica. O controle `Max clients` é separado: aponta para `Party::g_partyData->gameSession->publicSlots`.

Ao desativar, o código restaura cinco DVARs a partir dos respectivos campos `.reset`. Não restaura explicitamente `doWeSuckAsHost` nem `natType`. Isso é uma deficiência de restauração; não deve ser reproduzida.

**Distinção:** o hook de elegibilidade é registrado independentemente do checkbox. O checkbox ajusta parâmetros de lobby/NAT; não é o próprio hook.

### 1.3 Endereços e layouts legados encontrados

O código declara, entre outros:
- `Live_CanHostServer`: `0x5C7430`;
- `Dvar::FindDvar`: `0x5BCF30`;
- tabela global de DVARs: `0x637C470`;
- indicador `doWeSuckAsHost`: `0x6427E66`;
- estado NAT: `0x85CCC0`;
- `Party::g_partyData`: `0x10F9268`;
- `g_hostId`: `0x10FA9B8`;
- `g_serverId`: `0x2022928`;
- array de clientes de jogo: `g_clients` em `0x1B0E1C0`;
- array de entidades: `g_entities` em `0x194B9D0`.

Esses valores são endereços absolutos da imagem x86 antiga. Não converter adicionando a base do módulo, não aplicar como RVA x64 e não usar como assinatura.

### 1.4 Estruturas de jogador e sessão publicadas

O cabeçalho `party.h` declara `PartyClient` com:
- status em offset `0x18`;
- nome começando em `0x1A`;
- IP local em `0x58`;
- IP remoto em `0x5C`;
- nível/prestígio em `0x94`/`0x98`;
- SteamID em `0xC8`;
- tamanho implícito de `0xE0` bytes por membro.

`PartyData_s` contém:
- ponteiros para `gameSession` e `presenceSession`;
- array `partyMembers[24]` a partir de `0xE0`;
- `partyActive` em `0x17FC`;
- `areWeHost` em `0x1800`;
- `mapIndex` em `0x23CC).

`SessionData_s` declara `numRegisteredUsers`, 18 entradas de usuário registrado, `publicSlots`, SteamID e endereço de rede. `ActivePlayer::getPartyClient()` usa `Party::g_partyData->partyMembers[m_index]`.

Esses campos são úteis para formular hipóteses de busca por semântica no alvo x64. Os offsets, tamanhos, packing e ponteiros não são transferíveis.

### 1.5 Limitações adicionais do Ultimate

- O projeto é Win32; o `.vcxproj` só define `Debug|Win32` e `Release|Win32`.
- Os detours e funções usam VAs absolutas.
- A restauração de Force Host não restaura dois estados internos.
- O código usa endereços absolutos sem mecanismo público de resolução por assinatura/build hash.
- O callback de elegibilidade retorna `true` sempre; não há filtro por modo, sessão, conectividade ou número de jogadores.

## 2. Scoudcorp MW2 Lobby Tools — política anterior

Fontes:
- https://github.com/Scoudcorp/MW2-Lobby-Tools
- https://github.com/Scoudcorp/MW2-Lobby-Tools/blob/master/README.MD
- https://github.com/Scoudcorp/MW2-Lobby-Tools/blob/master/MW2%20Lobby%20Tools/GameManager.cpp

O README declara como alvo o MW2 Steam Multiplayer v1.2.211 e descreve injeção de uma DLL em `iw4mp.exe`. O projeto Visual Studio também declara apenas Win32.

`GameManager::ToggleForceHost()` aplica esta transição:

| Estado | `party_hostmigration` | `party_connectTimeout` | `party_minplayers` | `requireOpenNat` |
|---|---:|---:|---:|---|
| Ativar | 0 | 1 | 2 | true |
| Desativar | 1 | 0 | 1 | false |

A implementação usa comandos de console para três campos e `Dvar::SetBoolByName` para `requireOpenNat`. O próprio código comenta que teve dificuldade para desligar Force Host de forma confiável.

### Contraste entre as duas versões Scoudcorp

| Campo | Lobby Tools (ativar) | Ultimate (ativar) |
|---|---:|---:|
| `party_connectTimeout` | 1 | 1 |
| `bandwidthtest_enable` | não mostrado no toggle | false |
| `party_autoTeams` | não mostrado no toggle | true |
| `party_maxTeamDiff` | não mostrado no toggle | 18 |
| `party_minplayers` | 2 | não alterado pelo checkbox |
| `requireOpenNat` | true | false |
| `party_hostmigration` | 0 | não alterado pelo checkbox |
| elegibilidade `Live_CanHostServer` | sem hook identificado nesta rotina | hook que retorna true |

O conflito de `requireOpenNat` é especialmente importante. Não devemos escolher um dos valores por palpite; precisamos localizar o consumidor real na build x64 e compreender em que fase ele é consultado.

## 3. GRIIM Force Host — o que é e não é possível recuperar

Fonte:
- https://github.com/josh155/GRIIM-MW2-Force-Host
- https://github.com/josh155/GRIIM-MW2-Force-Host/blob/master/Default.ini

O executável publicado é PE32/x86 e .NET Framework. A análise estática anterior identificou:
- busca de processo por `iw4mp`;
- `VirtualAllocEx`, `WriteProcessMemory` e `CreateRemoteThread`;
- rotinas de escrita de inteiros/bytes;
- métodos de envio de comandos e reinício de mapa;
- parâmetros de matchmaking/migração em `HostManager`;
- fórmula x86 de cliente com base `0x1B0E1C0` e stride `0x366C`.

A configuração contém `InstantForceHost=1`, `CountdownForceHost=0`, `MaxClients=18`, `AntiNoob=1` e `EasyLobbies=1`. O repositório não publica o código que explica a eleição do host. Os endereços e o mecanismo remoto não devem ser transplantados.

A lista de comandos encontrada no IL inclui `party_host 1`, mas isso não demonstra que `party_host` seja uma variável gravável ou um comando eficaz na build x64. Na referência IW4x, `party_host` é um indicador somente leitura do estado de host.

## 4. Revolution Mod — baixa utilidade para Force Host

Fonte:
- https://github.com/SleepTheGod/MW2-Revolution-Mod
- https://github.com/SleepTheGod/MW2-Revolution-Mod/blob/main/src/Revolution.cpp
- https://github.com/SleepTheGod/MW2-Revolution-Mod/blob/main/build.bat

O DLL distribuído é PE32/x86, apesar do comentário no código citar compilação com `x86_64-w64-mingw32-g++`. O código fonte contém:
- `GetBaseAddress()` truncando o resultado de `GetModuleHandle(NULL)` para `DWORD`;
- offsets fixos de memória;
- `VirtualProtect` e cópia direta para memória;
- `ToggleForceHost()` que apenas inverte uma variável booleana;
- `NetworkLoop()` que apenas dorme;
- `ScriptEngine::Execute()` vazio;
- funções de kick/ban/mapa/endgame/record que, na revisão consultada, também só alteram flags.

A mensagem de boas-vindas diz que o mod é apenas para partidas privadas. Não usar como referência de implementação de Force Host; no máximo, a organização visual do menu pode servir de inspiração.

## 5. O que precisa ser validado no executável x64 do usuário

O alvo foi identificado anteriormente pelo usuário com SHA-256:
`926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`.

A evidência pública ainda não fornece endereços x64 correspondentes. Para fechar essa lacuna, a análise precisa do próprio executável exato (ou de um dump/relatório de engenharia reversa produzido a partir dele) e de observações runtime somente leitura.

### Itens obrigatórios

1. **Identidade da build:** confirmar SHA-256, PE Machine, Optional Header, ImageBase, SizeOfImage, timestamp, seções, imports e versão do arquivo.
2. **DVARs:** localizar por string e referências cruzadas os nomes `party_connectTimeout`, `bandwidthtest_enable`, `party_autoTeams`, `party_maxTeamDiff`, `party_minplayers`, `requireOpenNat`, `partymigrate_timeoutmax`, `party_hostmigration` e `party_host`; confirmar tipo, flags, default/reset/current e consumidores.
3. **Elegibilidade:** localizar a função x64 correspondente semanticamente a `Live_CanHostServer`; reconstruir callers e condições; confirmar se o retorno realmente governa elegibilidade de host inicial.
4. **Seleção inicial:** seguir a cadeia que reúne candidatos e escolhe o host. Não confundir com migração após queda do host.
5. **NAT:** identificar quem calcula NAT real, quem grava o tipo NAT exibido e quem consome o requisito de NAT aberto. Um enum `NAT_OPEN` forçado não abre portas nem garante tráfego entrante.
6. **Estado da party:** localizar os equivalentes x64 de party/session/client; validar cada ponteiro, tamanho e campo por múltiplas leituras e mudanças de estado.
7. **ABI e hook:** confirmar assinatura, convenção de chamada, prólogo, fronteira de instrução, unwind/.pdata, callers e caminho de restauração.
8. **Teste:** somente depois da validação estática e de runtime, executar teste controlado em lobby real, registrar host anunciado e tráfego P2P de entrada/saída. Uma UI mostrando “host” não basta.

### Dados que faltam do usuário para fechar a análise

O hash está disponível, mas o arquivo binário do `iw4mp.exe` não está anexado ao contexto atual. Enviar o executável exato (ou um dump de análise estática equivalente) permite confirmar os bytes, seções, funções e assinaturas da build. Se não puder compartilhar o executável, o próximo melhor material é um relatório do Ghidra/IDA com as funções de matchmaking e as janelas de bytes com RVA e xrefs.

## 6. Decisão para o MW Lobby Admin

- Manter Force Host desativado e sem escrita de memória.
- Não copiar nenhum VA, offset, estrutura ou patch x86.
- Preservar os nomes de DVAR como alvos de pesquisa, sem assumir que existam ou tenham o mesmo significado no x64.
- Priorizar a busca pela função x64 equivalente a `Live_CanHostServer` e seus callers, seguida do consumidor de `requireOpenNat` e do estado NAT.
- Implementar, futuramente, apenas um perfil transacional com snapshot real dos valores originais, validação do hash/assinatura e rollback integral.
- Não declarar Force Host funcional antes de confirmar que a própria máquina foi escolhida como host e que os demais clientes conseguem estabelecer tráfego com ela.

**Estado desta etapa:** pesquisa e análise estática de fontes públicas concluídas; nenhuma DLL/EXE de terceiros foi executada; nenhum endereço foi gravado; nenhum código funcional do MW Lobby Admin foi alterado.
