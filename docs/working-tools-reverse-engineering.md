# Engenharia reversa comparativa — ferramentas MW2 funcionais

Data da análise: 2026-12-06

Alvo atual: Steam `iw4mp.exe` x64, SHA-256
`926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`.

Esta análise usa como evidência primária os três arquivos fornecidos pelo usuário:
- `MW2-Force-Host-main.zip`
- `MW2-Lobby-Tools-master.zip`
- `MW2KT-master.zip`

Nenhum dos endereços x86 abaixo deve ser usado no executável x64 atual. O objetivo é recuperar semântica e fluxo de controle, não transplantar endereços.

## 1. MW2 Force Host (WiiZARDD) — mecanismo de escrita externo

O projeto contém código C# e um executável .NET PE32 x86 embutido em `MW2 Force Host.zip`.

O fluxo observado em `Form1.cs`:
1. Localiza o processo pelo nome `iw4mp`.
2. A cada 500 ms, chama `Process_Handle`.
3. Lê um DWORD no endereço absoluto decimal `20135204` (`0x01333D24`).
4. Interpreta o DWORD lido como ponteiro, soma 12 bytes e escreve o DWORD `1`.
5. Ao desligar, lê novamente o ponteiro e escreve DWORD `4` no campo `+12`.

O código correspondente está em `Form1.cs` (`Timer1_Tick`, botão Disable) e `SimpleClass.cs` (`ReadProcessMemory`, `WriteProcessMemory`).

**O que isso comprova:** a ferramenta não altera diretamente uma instrução de código. Ela repete uma escrita de 4 bytes em um campo de uma estrutura alcançada por um ponteiro global. O par de valores ON=1/OFF=4 é evidência útil para descobrir a semântica do campo.

**O que não comprova:** o nome/tipo do campo em si. O código-fonte não nomeia a estrutura nem o membro. O valor `0x01333D24` é endereço absoluto x86; `BaseAddress` é calculado, mas não é usado para relocação. Não pode ser copiado para x64.

**Riscos do original:** não verifica o retorno nem o número de bytes lidos/escritos; não valida o ponteiro; não valida a proteção da região; não salva o valor original; o OFF força 4 em vez de restaurar o valor anterior. A implementação nova não deve reproduzir essas fragilidades.

SHA-256 do executável embutido analisado estaticamente:
`6f98d6a857c3d54bc182b25bd5bf8c2d6f5c80e01be2aae25a8340757443acae`.
É um PE32 .NET x86. Strings e código-fonte mostram uso de `ReadProcessMemory`, `WriteProcessMemory`, hotkeys e timer. Não apareceu, nesta inspeção estática limitada, evidência óbvia de persistência ou exfiltração; isso não equivale a uma certificação antimalware.

## 2. MW2 Lobby Tools (Scoud) — alteração de DVARs e hooks internos

O código é uma DLL C++ x86 com endereços absolutos e Detours. O README declara como alvo a versão Steam v1.2.211; isso é uma geração diferente do executável x64 atual.

Em `GameManager.cpp::ToggleForceHost`, a transição de estado aplica conjuntos de parâmetros:
- Ao ativar (ramo em que `ForceHost` ainda é false): `party_hostmigration 0`, `party_connectTimeout 1`, `party_minplayers=2`, `requireOpenNat=true`.
- Ao desativar: `party_hostmigration 1`, `party_connectTimeout 0`, `party_minplayers=1`, `requireOpenNat=false`.

O próprio código comenta: `FIXME: find a better way, unable to toggle forcehost off`. Portanto, o desligamento não é uma restauração confiável dos valores originais.

O projeto usa wrappers de DVAR por nome:
- `FindDvar` em VA x86 `0x5BCE00`
- `SetStringByName` em `0x5BE730`
- `SetFromStringByName` em `0x5BE810`
- `SetBoolByName` em `0x5BE5C0`

Também expõe referências x86 a:
- `GetHostId`: global em `0x10FA938`
- `G_LOBBYDATA`: `0x10F91E8`
- `PARTYSESSION_P`: `0x10F5A18`

Esses endereços servem como pistas semânticas para procurar o host ID e os objetos de lobby/sessão no x64; não são endereços portáveis.

**Interpretação:** essa implementação combina uma política de DVARs e desabilitação/controle de migração. Isso pode ajudar a manter um host depois de estabelecido, mas não prova, por si só, que o cliente local vença a eleição inicial. Não misturar os valores dessa versão com os parâmetros de IW4x/Croella.

## 3. MW2KT — protocolo de rede e roster

O MW2KT não força host por escrita de memória. Ele captura tráfego UDP com PcapDotNet, filtra a porta 28960 e interpreta mensagens `0partystate`.

O parser identifica:
- cabeçalho `FF FF FF FF 30 70 61 72 74 79 73 74 61 74 65 00`;
- PacketType no byte 20 e PlayerCount no byte 21 do payload MW2;
- variantes `?4` (lista completa), `?8` (primeira parte) e `?9` (continuação);
- SteamID, nickname, IPs/portas internas e externas, PartyID, level e prestige;
- IP externo do host no cabeçalho do pacote.

A identificação de host do MW2KT compara `HostIP_ext` do cabeçalho com `ExternalIP` de cada jogador. Isso é uma heurística útil, mas pode marcar mais de um jogador quando vários estão atrás do mesmo NAT; a implementação nova deve cruzar também porta externa, IP/porta interna, PlayerID e consistência entre pacotes.

**Fragilidades do parser original:**
- assume Ethernet 14 + IPv4 20 + UDP 8 = 42 bytes fixos, sem tratar VLAN, IPv4 options ou outros link types;
- usa offsets fixos no cabeçalho;
- o leitor de string nula acessa `buffer[offset]` sem limitar a leitura em todos os caminhos, podendo ultrapassar o buffer em pacote truncado/malformado;
- a remontagem de ?8/?9 mantém a primeira metade em estado e pode combinar pacotes de ciclos diferentes se não houver chave/timeout de sequência.

A estrutura e o protocolo são a melhor base para consolidar a detecção de jogadores já existente no projeto. O parser deve ser endurecido, não copiado literalmente.

## 4. Cruzamento com o relatório do Steam x64

O relatório do alvo exato confirma:
- `PartyHost_Frame` em RVA `+0x10FE70`, com assinatura única e entrada .pdata/unwind coerentes;
- `party_minplayers`, `party_maxplayers`, `party_matchedPlayerCount`, `party_autoteams`, `party_maxTeamDiff`, `party_connectTimeout`, `party_IAmSelected`, `party_searchPauseTime` e outros DVARs aparecem no consumidor de matchmaking próximo de RVA `+0x10A88E`;
- `requireOpenNat` é referenciado em uma rotina de inicialização/configuração em RVA `+0x292600`;
- `party_host` não aparece como DVAR nessa build;
- `svsClientCount` não é prova suficiente de host P2P.

O consumidor de matchmaking em `+0x10A88E` é a trilha mais direta para comparar os DVARs alterados por Scoud com o Steam x64. `PartyHost_Frame` continua sendo ponto de entrada candidato, mas não se deve instalar o hook nem escrever os campos de estrutura até identificar os acessores e validar o layout com observação em runtime.

## 5. Plano técnico derivado das ferramentas funcionais

1. Recuperar, na referência x86, o tipo/semântica do campo escrito por `0x01333D24 -> *(pointer + 12)`. Usar os bancos/artefatos IDA do MW2 Lobby Tools e referências de símbolos x86, sem transportar o offset para x64.
2. Mapear o mesmo estado semântico no Steam x64 por referências cruzadas, acessos RIP-relative, call graph e validação de ponteiros; procurar relação com `PartyData`, `SessionData` e o estado de host.
3. Comparar cada DVAR de Scoud com o consumidor x64 e observar valores originais em runtime antes de qualquer teste de escrita.
4. Distinguir eleição inicial, elegibilidade de host, NAT readiness e bloqueio de migração. Registrar o host real por uma fonte independente, não por `svsClientCount` isolado.
5. Consolidar o parser MW2KT com os relatórios de captura já existentes, validando ?4/?8/?9, SteamID e IP/porta. Aplicar limites de tamanho, timeout de remontagem e deduplicação.
6. Só depois implementar um perfil transacional x64: validar hash, assinatura, fronteira de instrução, proteção, valor original e rollback; abortar tudo se qualquer pré-condição falhar.

## Conclusão

A referência mais direta para descobrir o campo de Force Host é o app WiiZARDD (ponteiro global + offset 12, escrita periódica). A referência mais rica para compreender política de matchmaking é Scoud MW2 Lobby Tools (DVARs e host ID). MW2KT é a referência de protocolo para roster e host anunciado pela rede.

As três ferramentas resolvem partes diferentes do problema. Nenhuma fornece, sem adaptação e validação, um perfil de escrita seguro para o Steam x64 atual. Até essa validação, o perfil Force Host permanece bloqueado e não deve aplicar alterações.
