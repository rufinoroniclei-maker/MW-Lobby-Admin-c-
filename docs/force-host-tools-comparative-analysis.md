# Engenharia reversa comparativa — Force Host no MW2

Data da pesquisa: 2026-12-08

## Escopo e conclusão executiva

Foram examinados três projetos públicos com alegações de Force Host para Call of Duty: Modern Warfare 2:

1. `Scoudcorp/MW2-Lobby-Tools` — código C++ aberto, DLL injetada no `iw4mp.exe` Steam v1.2.211.
2. `Scoudcorp/Ultimate` — reescrita com o código-fonte do toggle Force Host disponível em `Ultimate/src/settings/Settings.cpp` e `Settings.h`.
3. `josh155/GRIIM-MW2-Force-Host` e o fork `WiiZARDD/MW2-Force-Host` — distribuem executáveis e configuração/README, mas não publicam o código que implementa a seleção do host.

**Resultado mais importante:** a reescrita Ultimate revela uma combinação concreta de parâmetros de matchmaking e NAT, não uma única variável mágica. Entretanto, os endereços e estruturas publicados são de um build x86 antigo. Eles não são offsets aplicáveis ao `iw4mp.exe` x64 deste projeto. O MW Lobby Admin registra os parâmetros como referência semântica e mantém o caminho de escrita bloqueado até a validação independente do alvo x64.

## 1. Scoudcorp/MW2-Lobby-Tools — implementação original

Fontes:
- https://github.com/Scoudcorp/MW2-Lobby-Tools
- https://github.com/Scoudcorp/MW2-Lobby-Tools/blob/master/README.MD
- https://github.com/Scoudcorp/MW2-Lobby-Tools/blob/master/MW2%20Lobby%20Tools/GameManager.cpp

O README anuncia Force Host e informa que o programa deve ser compilado com Detours, iniciar o MW2 Steam v1.2.211 e injetar a DLL em `iw4mp.exe`.

O método `GameManager::ToggleForceHost()` executa os seguintes comandos:

| Estado | `party_hostmigration` | `party_connectTimeout` | `party_minplayers` | `requireOpenNat` |
|---|---:|---:|---:|---|
| Ativar | 0 | 1 | 2 | true |
| Desativar | 1 | 0 | 1 | false |

A implementação usa `IW4::CMD::ExecuteSingleCommand` para os comandos e `IW4::DVAR::SetBoolByName` para `requireOpenNat`. O código ainda contém o comentário FIXME de que encontrou dificuldade em desligar Force Host de uma forma melhor.

**Implicação:** o README do nosso projeto já copiava os três comandos de console, mas isso não reproduz a chamada interna que altera `requireOpenNat`. O comando de console `set requireOpenNat` não é equivalente garantido à chamada interna da referência.

## 2. Scoudcorp/Ultimate — reescrita e parâmetros adicionais

Fontes fixadas na revisão consultada:
- https://github.com/Scoudcorp/Ultimate/blob/06bc77ddb58766f346067cb40796fe268b85beb0/Ultimate/src/settings/Settings.cpp
- https://github.com/Scoudcorp/Ultimate/blob/06bc77ddb58766f346067cb40796fe268b85beb0/Ultimate/src/settings/Settings.h
- https://github.com/Scoudcorp/Ultimate/blob/06bc77ddb58766f346067cb40796fe268b85beb0/Ultimate/lib/iw4/dvar.h
- https://github.com/Scoudcorp/Ultimate/blob/06bc77ddb58766f346067cb40796fe268b85beb0/Ultimate/lib/iw4/party.h
- https://github.com/Scoudcorp/Ultimate/blob/06bc77ddb58766f346067cb40796fe268b85beb0/Ultimate/lib/iw4/network.h

Ao marcar a caixa `Force host`, `PartySettings::drawPartySettings()` altera:

| Campo | Ação ao ativar | Interpretação cautelosa |
|---|---|---|
| `party_connectTimeout` | `current.integer = 1` | Reduz o timeout de conexão para o valor 1 |
| `bandwidthtest_enable` | `current.enabled = false` | Desliga o teste de largura de banda |
| `party_autoTeams` | `current.enabled = true` | Ativa balanceamento/atribuição automática de times |
| `party_maxTeamDiff` | `current.integer = 18` | Amplia a diferença máxima permitida para 18 |
| `requireOpenNat` | `current.enabled = false` | Remove o requisito de NAT aberto |
| `doWeSuckAsHost` | grava `false` em um bool interno | Zera um indicador interno de avaliação negativa do host |
| tipo NAT interno | grava `NAT_OPEN` | Faz o estado interno reportar NAT aberto |

O enum do projeto define `NAT_OPEN = 1`, `NAT_MODERATE = 2`, `NAT_STRICT = 3`.

O construtor também procura `party_minLobbyTime` e `partymigrate_timeoutmax`, mas o toggle mostrado não os altera. `m_maxClients` aponta para `Party::g_partyData->gameSession->publicSlots` e é exposto como controle separado de limite de clientes; não é uma das gravações executadas pelo checkbox Force Host.

### 2.1 Restauração incompleta no código de referência

Ao desativar o checkbox, a reescrita restaura cinco DVARs com seus campos `.reset`:
- `party_connectTimeout`;
- `bandwidthtest_enable`;
- `party_autoTeams`;
- `party_maxTeamDiff`;
- `requireOpenNat`.

O código consultado não restaura explicitamente `doWeSuckAsHost` nem o tipo NAT interno. O MW Lobby Admin não deve reproduzir essa assimetria: qualquer futuro preset precisa guardar o valor anterior de cada campo, aplicar de forma transacional e restaurar exatamente o snapshot original, inclusive em falha/encerramento.

### 2.2 Por que os endereços não são transplantáveis

O código Ultimate usa endereços absolutos baixos, por exemplo:
- `Dvar::FindDvar` em `0x5BCF30`;
- tabela global de DVARs em `0x637C470`;
- indicador interno em `0x6427E66`;
- estado NAT em `0x85CCC0`;
- `Party::g_partyData` em `0x10F9268`.

As estruturas do mesmo projeto usam layout/ponteiros de 32 bits, incluindo `PartyData_s`, `SessionData_s` e os campos de sessão. Isso caracteriza um perfil legado x86, não um perfil x64. Mesmo quando o nome de um DVAR é comum entre versões, endereço, tipo, ABI, valor default e efeito podem mudar.

## 3. GRIIM MW2 Force Host

Fontes:
- https://github.com/josh155/GRIIM-MW2-Force-Host
- https://github.com/josh155/GRIIM-MW2-Force-Host/blob/master/Default.ini
- https://github.com/WiiZARDD/MW2-Force-Host

O README do GRIIM manda manter `Default.ini` junto do executável. O arquivo de configuração contém:

| Seção | Chave | Valor inicial |
|---|---|---:|
| Host | `InstantForceHost` | 1 |
| Host | `CountdownForceHost` | 0 |
| Host | `AntiNoob` | 1 |
| Host | `EasyLobbies` | 1 |
| Host | `MaxClients` | 18 |

Há também opções de gameplay, como desativar ADS/killstreaks/equipamentos, recarga automática, noclip, killcams, saúde e FOV/FPS. Elas não demonstram, por si só, participação no algoritmo de eleição do host.

O README de WiiZARDD descreve ativar/desativar por teclas do teclado numérico e anuncia “automatically makes you host”, “merges other players” e “automatically merges lobbies”. Não há código-fonte da lógica de Force Host nos arquivos públicos examinados. Portanto:
- `InstantForceHost=1` é um valor de configuração observado, não uma explicação do mecanismo;
- não é possível concluir quais DVARs, flags, hooks ou pacotes o executável altera;
- não foi encontrada evidência pública suficiente de que esse executável seja x64 ou compatível com a build Steam x64 atual;
- o binário fechado não será tratado como fonte confiável para copiar offsets ou gravar memória.

## 4. O que esses projetos sugerem sobre o mecanismo

A evidência aberta aponta para três famílias de ajuste, que precisam permanecer separadas:

1. **Elegibilidade/avaliação de host:** `doWeSuckAsHost`, `requireOpenNat` e o tipo NAT interno.
2. **Busca e formação de lobby:** `party_connectTimeout`, `party_minplayers`, `party_autoTeams`, `party_maxTeamDiff` e `bandwidthtest_enable`.
3. **Continuidade da sessão:** `party_hostmigration` e parâmetros de timeout de migração.

Não se deve concluir que todos esses campos compõem o mesmo comparador, nem que definir NAT como Open cria conectividade real. O estado reportado pelo jogo é diferente de port forwarding, NAT traversal bem-sucedido ou capacidade de receber tráfego de outros peers.

A documentação P2P da Microsoft descreve host migration como eleição de substituto após perda do host atual; isso não é o mesmo que a seleção do host inicial. Fonte: https://learn.microsoft.com/openspecs/windows_protocols/mc-dpl8cs/c188116b-228c-4c39-9959-381845f3d1af

## 5. Transcrição aplicada ao MW Lobby Admin

Foi adicionado ao código um perfil semântico de referência, explicitamente marcado como legado x86 e não operacional. Ele registra os valores observados nos dois projetos Scoudcorp, os campos não usados e a política de restauração incompleta do Ultimate.

O perfil não contém endereços absolutos do Ultimate, não lê nem grava esses endereços, não injeta DLL e não altera o jogo. Serve para:
- orientar a busca no executável Steam x64 por DVARs de mesmo nome;
- comparar os valores encontrados com a evidência das referências;
- impedir que a implementação confunda o preset do código original com o preset da reescrita;
- orientar uma futura transação reversível com snapshot/restauração.

### Matriz de compatibilidade

| Fonte | Arquitetura/escopo demonstrado | Reutilizável no Steam x64? |
|---|---|---|
| MW2 Lobby Tools | DLL injetada, Steam v1.2.211, endereços legados | Somente nomes/semântica como hipótese |
| Ultimate | Estruturas e VAs x86 de build legado | Somente nomes/semântica como hipótese |
| GRIIM | EXE fechado + INI | Não; mecanismo não verificável |
| WiiZARDD Force Host | EXE fechado + instruções de uso | Não; mecanismo/arquitetura não verificáveis |
| IW4x x64 | Fonte de referência x64 e hooks específicos do projeto | Não copiar VAs; usar para semântica e comparação |

## 6. Próxima etapa técnica no executável alvo

Executável alvo do MW Lobby Admin:
- nome: `iw4mp.exe`;
- SHA-256 esperado: `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`;
- arquitetura: x64.

A próxima investigação deve, para esse hash exato:
1. localizar a tabela de DVARs e confirmar se os nomes citados existem;
2. identificar os tipos, flags, valores reset/current e rotinas válidas de leitura/escrita;
3. seguir referências cruzadas de cada DVAR até seus consumidores reais;
4. separar o caminho de seleção inicial do host do caminho de migração;
5. identificar o produtor/consumidor de `doWeSuckAsHost` e do estado NAT, sem assumir que os endereços x86 correspondem a globals x64;
6. identificar se `bandwidthtest_enable` participa da pontuação, da elegibilidade ou apenas de uma fase de teste;
7. validar em duas ou mais máquinas/lobbies controlados se a alteração muda a eleição e se a máquina consegue receber tráfego P2P.

**Estado de segurança:** Force Host automático continua bloqueado. Um preset documentado não é uma prova de compatibilidade nem de sucesso. Nenhuma gravação de memória foi executada nesta transcrição.


## 7. Listas comunitárias de DVARs — contexto adicional, não prova de implementação

Foram comparadas também listas públicas de comandos/DVARs do MW2:
- https://github.com/Gerst20051/Game-Mods/blob/master/Modern%20Warfare%202/Commands.txt
- https://github.com/Gerst20051/Game-Mods/blob/master/Modern%20Warfare%202/Commands%20List.txt
- https://nextgenupdate.com/forums/call-duty-modern-warfare-2/457835-mw2-codes-explanations.html

Elas mostram presets comunitários diferentes:
- `party_hostmigration 0`;
- `party_connecttimeout 1`;
- `badhost_endGameIfISuck 0`;
- `party_minplayers 1`;
- em outro exemplo, `party_connectToOthers 0` junto de `party_hostmigration 0`.

A lista de DVARs descreve `party_connectToOthers=0` como iniciar o próprio lobby em vez de conectar-se a outro lobby, mesmo quando existem outros. Isso é relevante para o caminho de matchmaking/ingresso, mas **não demonstra que o jogo selecionará a máquina como host da sessão pública**. A mesma lista descreve `party_hostmigration` como controle de migração, e `party_minLobbyTime` como tempo mínimo de lobby antes do início automático. São dimensões distintas.

As listas também enumeram parâmetros de migração como `partymigrate_broadcast_interval`, `partymigrate_cpuBonusPing`, `partymigrate_cpuBonusThreshold`, `partymigrate_pingtest_retry`, `partymigrate_pingtest_timeout`, `partymigrate_selectiontime`, `partymigrate_timeout` e `partymigrate_timeoutmax`. Esses nomes apontam para temporização/testes/seleção de substituto durante migração; não são evidência de pesos do algoritmo de eleição inicial.

O valor documentado para `party_connectTimeout` em uma lista é 1000, enquanto os toggles de Force Host observados gravam 1. Como as fontes não provam a unidade, o contexto de versão nem se a escala foi alterada, o projeto registra o número literal e não converte para segundos/milissegundos.

**Uso no projeto:** o scanner de DVARs já acompanha `party_connectToOthers`, `badhost_endGameIfISuck`, `party_hostmigration`, os campos `party_search*`, `party_minplayers`, os parâmetros de migração e os nomes revelados pelo código Ultimate. A análise x64 deve priorizar referências dentro de funções consumidoras reais, não apenas referências da rotina de registro de DVARs.


### 7.1 Subsistema `badhost_*` — qualidade/continuidade, não eleição inicial

A lista pública de DVARs também registra:
- `badhost_endGameIfISuck`;
- `badhost_maxDoISuckFrames`;
- `badhost_maxHappyPingTime`;
- `badhost_minPercentClientsUnhappyToSuck`;
- `badhost_minTotalClientsForHappyTest`.

As descrições comunitárias associam esses valores a detectar quando o host está com desempenho ruim e a encerrar a partida quando muitos clientes sofrem lag. Um exemplo documenta `badhost_endGameIfISuck=1`, `badhost_maxDoISuckFrames=300`, `badhost_maxHappyPingTime=400`, `badhost_minPercentClientsUnhappyToSuck=0.51` e `badhost_minTotalClientsForHappyTest=3`.

Isso fornece uma interpretação plausível para o grupo de variáveis internas `doWeSuckAsHost` e `badhost_*`: avaliação de qualidade/continuidade do host. **Não prova** que `doWeSuckAsHost` seja o mesmo estado interno que esses DVARs, nem que participe da escolha do primeiro host. O código Ultimate apenas mostra que o toggle força esse bool interno para `false`; a ligação exata deve ser estabelecida pelo call graph no executável x64.

### 7.2 Por que desativar o bandwidth test pode importar

A lista comunitária também documenta `bandwidthtest_enable`, duração, tamanho máximo de pacote, quota, rounds e timeout. Ultimate desativa `bandwidthtest_enable` no preset Force Host. Isso sugere que a ferramenta tenta evitar ou contornar a etapa de teste de capacidade que poderia alimentar a avaliação do host. Ainda assim, a fonte não revela o consumidor nem prova que esse teste seja usado para eleger o host inicial. O scanner do MW Lobby Admin agora agrupa e rastreia os DVARs `badhost_*` e `bandwidthtest_*` para identificar seus consumidores no alvo x64.
