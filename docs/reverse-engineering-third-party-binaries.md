# Engenharia reversa de ferramentas MW2 — GRIIM e Revolution

Data da análise: 2026-12-08

Escopo: inspeção estática dos binários públicos, sem execução, injeção ou alteração de qualquer processo. O alvo do projeto permanece o MW2 Steam Multiplayer x64 (`iw4mp.exe`). Nenhum endereço deste documento deve ser usado no alvo x64.

## Resumo executivo

- `GRIIMS MW2 Force Host.exe`: PE32/x86, aplicação .NET Framework. A análise do metadata e do IL confirma chamadas para `Process.GetProcessesByName("iw4mp")`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread` e `VirtualFreeEx`. O método `HostManager` envia uma sequência de comandos de console que alteram matchmaking, migração, testes de banda, regras e limite de clientes. É uma implementação externa de 32 bits, dependente de endereços e stubs fixos; não é portável para x64.
- `Revolution.dll`: PE32/x86, apesar do comentário de build no código publicado mencionar compilador `x86_64-w64-mingw32-g++`. O código publicado mostra que a opção `ToggleForceHost` apenas alterna uma variável booleana; não há implementação de Force Host. Os handlers de kick, ban, map change e force end também apenas alternam booleanos. O loop de rede só dorme 100 ms. Não é uma solução funcional para o nosso objetivo.

## 1. GRIIM MW2 Force Host

Arquivo público: `GRIIMS MW2 Force Host.exe`  
Repositório: https://github.com/josh155/GRIIM-MW2-Force-Host  
Git blob SHA-1: `40d2d2882c1b6abf61f8041344165b6fb67edd5f`  
Tamanho: 157.184 bytes  
PE Machine: `0x014C` (Intel 386)  
Optional Header: `0x10B` (PE32)  
Import principal: `mscoree.dll` (aplicação gerenciada .NET).

### 1.1 Métodos .NET identificados

Classes e métodos recuperados do metadata:
- `Form1`: interface e eventos.
- `HostManager`: preset de configurações de host.
- `Send`: envia comandos para o processo do jogo.
- `SendClientServerCMD`: envia comandos por uma segunda rotina de processo remoto.
- `RestartMap`: rotina de reinício de mapa.
- `Process_Handle`: obtém o processo `iw4mp` e seu handle.
- `G_Client`: calcula um endereço de estrutura de cliente.
- `NoClipToggles`, `kicktoolnames`, `KickButton1_Click` a `KickButton18_Click`, `Sendtoconsole`.

### 1.2 Mecanismo de envio

O IL de `Send` e `SendClientServerCMD` confirma:
1. Localização do processo pelo nome `iw4mp` (em uma das rotinas também confere o nome do processo associado ao PID).
2. Uso de `Process.Handle`.
3. Alocação remota de memória com `VirtualAllocEx` (tamanho imediato observado: 12.288 bytes).
4. Escrita de dados/stubs com `WriteProcessMemory`.
5. Execução remota por `CreateRemoteThread`.
6. Liberação com `VirtualFreeEx`.

Portanto, o GRIIM não é apenas um editor de INI: seu executável contém um mecanismo de execução remota no processo do jogo. O código depende de estruturas, endereços e código x86 específicos.

### 1.3 Preset Host recuperado do IL

O método `HostManager` contém chamadas sucessivas a `Send` com comandos, entre eles:

- `xblive_privatematch 1` e depois `xblive_privatematch 0`
- `party_connecttoothers 0`
- `party_connectTimeout 1`
- `party_host 1`
- `party_hostmigration 0`
- `migration_msgtimeout 0`
- `migration_timeBetween 999999`
- `migration_verboseBroadcastTime 0`
- `migrationPingTime 0`
- `bandwidthtest_duration 0`
- `bandwidthtest_enable 0`
- `bandwidthtest_ingame_enable 0`
- `bandwidthtest_timeout 0`
- `lobby_partySearchWaitTime 0`
- `bandwidthtest_announceinterval 0`
- `partymigrate_broadcast_interval 99999;`
- `partymigrate_pingtest_timeout 0`
- `partymigrate_timeout 0`
- `partymigrate_timeoutmax 0`
- `partymigrate_pingtest_retry 0`
- `badhost_endGameIfISuck 0`
- `badhost_maxDoISuckFrames 0`
- `badhost_maxHappyPingTime 99999`
- `badhost_minTotalClientsForHappyTest 99999`
- `party_maxTeamDiff 18`
- `sv_maxclients <valor da interface>`
- `g_gametype gtnw; ui_gametype gtnw; party_gametype gtnw`
- `scr_player_maxhealth <valor da interface>`

O método também contém chamadas a `WriteInteger` e `WriteBytes`, ou seja, além dos comandos de console, há patches de memória no fluxo do preset.

O arquivo `Default.ini` confirma opções como `InstantForceHost`, `CountdownForceHost`, `AntiNoob`, `EasyLobbies`, `MaxClients=18`, `AutoRefillAmmo`, `NoClipToggle`, `DisableADS` e `DisableEquipment`. A presença dessas opções confirma configuração/interface, não eficácia em matchmaking atual.

### 1.4 Endereços e limitações

O IL contém constantes imediatas como `0x563D10`, `0x588480` e `0x5851E0` em rotinas de execução remota. Também recuperamos a fórmula de `G_Client`: base imediata `0x1B0E1C0` mais índice multiplicado por `0x366C`. Esses valores são evidência de uma implementação amarrada a um layout x86 específico. Não foram validados contra o executável Steam x64 atual e não devem ser reutilizados.

### 1.5 O que está comprovado e o que não está

Comprovado estaticamente:
- o binário procura `iw4mp`;
- contém rotinas de execução remota;
- envia os comandos listados no preset;
- escreve dados no processo;
- possui uma interface para até 18 entradas de jogadores e controles de lobby.

Não comprovado:
- que o preset realmente consiga ser host em matchmaking público;
- que `party_host 1` seja aceito/efetivo na build de jogo pretendida;
- que os endereços funcionem em qualquer build além daquela para a qual foram escritos;
- que o binário seja compatível com o `iw4mp.exe` Steam x64 atual.

## 2. MW2 Revolution Mod

Binário: `Revolution.dll`  
Repositório: https://github.com/SleepTheGod/MW2-Revolution-Mod  
Git blob SHA-1: `135d4745cb7629df6d6316a6cb88a91c18be3e97`  
Tamanho: 134.652 bytes  
PE Machine: `0x014C` (Intel 386)  
Optional Header: `0x10B` (PE32).

O repositório publica também `src/Revolution.cpp`. O código contém comentários de compilação com `x86_64-w64-mingw32-g++`, mas o binário disponibilizado é objetivamente PE32/x86. Não há build reproduzível que demonstre que a DLL publicada veio exatamente desse código-fonte.

### 2.1 Evidências no código publicado

- `MemoryManager::GetBaseAddress` converte `GetModuleHandle(NULL)` para `DWORD`, tipo de 32 bits. Isso trunca ponteiros em processo x64.
- A tabela de offsets é fixa e usa valores como `0x1C7B2C0`, `0x1CA0000` e outros.
- `MemoryManager::Read/Write/Patch` opera sobre endereços calculados a partir da base do módulo do processo hospedeiro. Usa `VirtualProtect` e cópia direta; não implementa resolução de assinatura ou validação de build.
- `ToggleForceHost()` apenas alterna uma variável estática `active`.
- `ToggleHostKick()`, `ToggleHostBan()`, `ToggleChangeMap()`, `ToggleForceEnd()` e `ToggleAutoRecord()` também apenas alternam variáveis estáticas.
- `NetworkManager::NetworkLoop()` executa somente `Sleep(100)`; não há envio/recepção de pacotes nessa rotina.
- `ScriptEngine::Execute()` está vazio.
- A mensagem do mod declara uso em partidas privadas; o README orienta injeção em `iw4x.exe` ou `iw4sp.exe`, não no `iw4mp.exe` Steam Multiplayer.

As strings do binário incluem nomes de menu como `Force Host`, `Host Kick`, `Host Ban` e `HOST ONLINE`, mas o código publicado mostra que esses controles são apenas rótulos/alternâncias sem a lógica prometida.

### 2.2 Conclusão

Não aproveitar lógica de Force Host, kick, ban ou rede dessa DLL. No máximo, o menu pode servir como referência visual. A DLL não é uma implementação funcional demonstrada para o nosso alvo.

## 3. Decisão para o MW Lobby Admin

1. Não copiar endereços, stubs ou patches do GRIIM: o executável é x86 e depende de offsets fixos.
2. Aproveitar do GRIIM apenas o inventário de comandos como material de pesquisa, sem assumir que os comandos são válidos ou eficazes no Steam x64 atual.
3. Não incorporar a lógica de Force Host da Revolution: os handlers são stubs.
4. Para o nosso alvo x64, continuar com resolução de funções por assinatura, validação explícita do hash/build, leitura somente enquanto os alvos não forem validados e desligamento automático de cada recurso quando uma assinatura não corresponder.
5. Não habilitar escrita de memória nem anunciar Force Host funcional até comprovação controlada em build Steam x64 e partida Multiplayer real.

## 4. Referências públicas

- GRIIM: https://github.com/josh155/GRIIM-MW2-Force-Host
- Revolution: https://github.com/SleepTheGod/MW2-Revolution-Mod
- Fonte publicada de Revolution: https://github.com/SleepTheGod/MW2-Revolution-Mod/blob/main/src/Revolution.cpp
- README Revolution: https://github.com/SleepTheGod/MW2-Revolution-Mod
