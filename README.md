[README.md](https://github.com/user-attachments/files/35911989/README.md)
# MW Lobby Admin Roni — C++ / Windows

Aplicativo Windows em C++/Qt para observar tráfego UDP de lobbies MW2, decodificar membros de `partystate`, identificar endpoints, marcar o host anunciado pelo pacote e exportar CSV.

## Interface principal

O layout do aplicativo foi simplificado para manter somente as ações de uso diário:
- captura automática ao abrir o MW2;
- seleção/atualização da interface de captura;
- iniciar/parar captura;
- captura UDP ampla e exportação do PCAP;
- consulta OOB de metadados públicos (getinfo/getstatus);
- exportação do roster confirmado para CSV;
- painel de estado do host.

Botões de varredura manual, leitura avulsa de memória, alterações de firewall, coleta auxiliar e relatórios de teste não fazem parte da interface principal. Os testes automatizados permanecem no pipeline do GitHub Actions. O Force Host continua bloqueado enquanto o perfil do executável Steam x64 não estiver validado.


## Estado atual do Force Host (2026-12-06)

**Force Host para o MW2 Steam x64 permanece BLOQUEADO.** O executavel-alvo perfilado e o `iw4mp.exe` original da Steam, com SHA-256:

```
926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492
```

O gate `kSteamX64ForceHostRuntimeValidated` permanece `false` no perfil e a interface interrompe a ativacao antes de carregar a DLL. A propria DLL tambem recusa instalar o hook enquanto esse gate estiver fechado. Portanto, a presenca do codigo experimental do bridge nao significa que o Force Host esteja funcionando ou que altere o jogo.

A validacao ainda precisa demonstrar, para esse hash exato: (1) semantica e ABI de `PartyHost_Frame`; (2) ABI real dos acessores DVAR; (3) layout e offsets de `PartyData` / `SessionData`; e (4) o caminho de eleicao inicial do host. Uma assinatura unica e uma entrada em `.pdata` nao comprovam, isoladamente, a semantica da funcao.

**Perfil NAT / migracao tambem desativado.** O botao de aplicacao permanece desabilitado. Enderecos ou bytes de patch vistos em fontes IW4x/x86 ou em diagnosticos anteriores nao sao tratados como validos para esta build Steam x64. O perfil nao deve ser ativado ate que cada local e instrucao seja confirmada no executavel exato.

**Scanner atual: somente leitura.** A analise usa identidade do executavel, secoes PE, strings, referencias RIP-relative, Capstone e faixas `.pdata`. O novo rastreamento tenta associar o registro de um DVAR ao slot global que recebe o retorno da chamada e, depois, localiza referencias de codigo a esse slot. Esses resultados sao pistas de fluxo de dados; nao provam sozinhos que o DVAR participa da eleicao do host. O relatorio completo pode ser salvo em arquivo `.txt`.

Nao use esta branch como uma versao de Force Host funcional. O objetivo atual e fechar as lacunas de engenharia reversa sem aplicar configuracoes ou alterar a memoria do jogo.


## Nicks

Extraídos de payloads `partystate` (método MW2sa / RE pública).

## Build

Qt 6 + Npcap SDK + CMake, x64. Execute como Administrador.

## Licença

O código-fonte original deste projeto é disponibilizado sob a licença **MIT**. Consulte o arquivo [LICENSE](LICENSE) para o texto completo e as permissões.

A licença MIT deste repositório não substitui nem amplia as licenças de bibliotecas, SDKs ou ferramentas de terceiros. Componentes como Qt e Npcap permanecem sujeitos aos respectivos termos. Marcas, jogos, conteúdo e arquivos de Call of Duty / Modern Warfare pertencem aos respectivos titulares e não são licenciados por este arquivo.

## Development branch: player detection and safe host status

This branch introduces a conservative UI and packet-processing pass:

- The MW2 roster and the MW3 traffic table use distinct identity rules. MW3 traffic alone never confirms a player.
- Recurring MW3 endpoints appear as unconfirmed traffic. Player names, when available, come from a separate local source.
- The MW3 CSV adds an origin column. Local names have no assigned network address.
- MW2 `partystate` decoding follows the supplied MW2KT source offsets, including the validation byte, host internal/external IPs and ports, UTF-8 names, and packet variants (`0x?4`, `0x?8`, `0x?9`). Split packets are merged by SteamID with a bounded timeout.
- Host identity is read from the partystate header's external host IP; it is not inferred from member order.
- Remote endpoint direction prefers local IPv4 addresses enumerated from Windows adapters, avoiding the previous mistake of treating a peer port (30000+) as the local game port. Ethernet VLAN tags and raw/loopback link types are also handled.
- The MW2-style parser is not applied to MW3 traffic.
- UDP payload parsing respects the IPv4 total-length field.
- The parser no longer assumes that the first member in a partystate packet is the host.

### Important limitations

**Player identification still needs live validation.** The MW2 parser now follows the MW2KT `PckPartystate` / `PckPartystatePlayer` offsets and packet-type flow, but must be tested against real captures and compared with MW2KT output. MW3 requires a separately verified parser. Memory string scanning is diagnostic only and must not be used to associate a nickname with an IP. Bounded IPv4 fragment reassembly is implemented, including overlap rejection and expiry. IPv6 is not implemented. The capture still needs testing against the exact Npcap adapter/link type and real lobby traffic.

**Force Host console fallback.** The UI can copy the command set used by the public MW2 Lobby Tools reference project for MW2 (Steam v1.2.211). Enable:
```
party_hostmigration 0
party_connectTimeout 1
party_minplayers 2
set requireOpenNat 1
```
Disable:
```
party_hostmigration 1
party_connectTimeout 0
party_minplayers 1
set requireOpenNat 0
```
This is a manual, experimental console route—not proof that the current executable accepts every DVAR or that matchmaking selected this PC as host. In the reference source, `requireOpenNat` is changed through an internal DVAR function, so the copied `set requireOpenNat` line may be rejected by the console. The original reference project uses an injected DLL and internal game functions; this project does not inject it.

**Legacy Force Host profile diagnostics.** The supplied `MW2-Force-Host-main` C# source targets x86, sets the process name to `iw4mp`, and uses absolute pointer-slot VA `0x01333D24` (decimal `20135204`). It reads a 32-bit pointer there and writes a 32-bit value at pointer `+12`: `1` while enabled and `4` when disabled, on a 500 ms timer. The source does not relocate that VA using the process module base. This is a build-specific memory layout, not a universal MW2 address.

The consolidated **GERAR E COPIAR RELATORIO COMPLETO** button includes the legacy x86 profile probe. It reports executable path/file SHA-256, process architecture, image base/size, SHA-256 of executable sections as loaded in memory, whether the legacy pointer slot is in the expected x86 image, the pointer currently stored there, and the readability/writability/current value of the `+12` field. The in-memory code hash helps identify the actual game build when a Steam wrapper changes the on-disk executable. It never writes to the game. **The automatic Force Host remains disabled** until the exact `iw4mp.exe` hash and layout have been validated. Run the game and click the single report button; the complete report is copied automatically.

**Force Host is intentionally fail-closed in this branch.** An AOB hit and nearby RIP-relative global are only candidates; they do not prove the target variable's type, layout, game build, or safe value. The scan is restricted to the main executable module and displays the process executable SHA-256 so a future profile can be tied to an exact build. The application therefore refuses to write to the guessed address. A version-specific profile and independent validation are required before enabling writes. The UI must not report Force Host as active merely because a scan succeeded.

### Validation still required

- Npcap runtime is required only when starting packet capture; the executable now delay-loads Npcap so the parser self-tests and UI can start without the runtime installed.
- Build with the Windows workflow (Qt 6 / MSVC / Npcap SDK); CI runs `--self-test` against synthetic MW2 `0x?8` + `0x?9` and `0x?4` packets, invalid validation bytes, UTF-8 names, host identification and two players sharing one public NAT IP.
- Compare the parser output against a real MW2 capture / MW2KT output before treating live results as verified.
- Capture a real MW2 lobby and compare decoded party members against MW2sa output or another trusted reference.
- Test packet fragmentation/reassembly and multiple network adapters.
- Implement and test MW3 parsing independently.
- Validate a version-specific Force Host profile before re-enabling memory writes.

### Captura Npcap: ciclo de vida e filtro

- Se `pcap_next_ex` encerrar a captura com erro inesperado, a aplicação agenda a recuperação da interface na thread Qt, junta a thread de captura e fecha o handle sem deixar o botão preso em “Capturando...”.
- Se o filtro BPF UDP não puder ser compilado ou instalado, a inicialização é interrompida e o erro de `pcap_geterr` é exibido. A aplicação não continua silenciosamente com a captura sem o filtro previsto.
- O encerramento manual continua separado da recuperação por erro, evitando uma segunda rotina de parada.

### Diagnóstico de salas com 12 jogadores

- Pacotes UDP MW2 com a assinatura exata `FF FF FF FF 30 "partystate" 00` são reconhecidos antes do filtro de portas. Isso permite processar partystate recebido em portas P2P/peer fora da faixa observada, sem aceitar tráfego UDP genérico fora das portas configuradas.
- Se a direção do pacote não puder ser determinada porque os dois endpoints não correspondem a um IP local e usam portas peer equivalentes, a lista de jogadores do partystate ainda é processada, mas o endpoint remoto do próprio pacote não é inventado.
- O parser preserva separadamente o byte `PlayerCount` do cabeçalho e a quantidade de registros decodificados. O relatório completo de um clique inclui o último diagnóstico de jogadores, com tipo do pacote, contagem bruta, registros do pacote, lista combinada após 0x?8/0x?9 e a relação dos jogadores.
- O self-test agora cobre uma sala sintética de 12 jogadores dividida entre 0x?8 e 0x?9, incluindo a deduplicação do último jogador repetido no início do pacote de continuação.
- The protocol's 64-byte UTF-8 name bound is retained, but a separate 32-character restriction was removed; a regression now verifies a valid 40-character nickname is not discarded.
- Player roster diagnostics distinguish the raw header count, successfully parsed records in the current packet, and the unique combined roster.
- The 12-player split-packet regression now includes detailed decoded-name/count output on failure so any boundary mismatch is diagnosable from CI.
- The 0x?9 follow-up parser now reads the raw PlayerCount byte at offset 21, matching MW2KT's constructor behavior; the 12-player regression checks this header field as well as the merged roster.
- Starting a new capture clears the previous player-diagnostic report until the new lobby produces a valid partystate packet, preventing stale reports from being copied accidentally.

### Salas grandes e continuações múltiplas MW2

- A lista pendente agora acumula registros únicos de cada datagrama `0x?9` sucessivo, deduplicando por SteamID contra a primeira metade `0x?8` e contra continuações anteriores.
- O parser mantém a regra do protocolo de ler registros por limite de bytes disponíveis; o byte `PlayerCount` é registrado como valor bruto e não usado como quantidade de registros dentro de cada datagrama.
- O diagnóstico mostra comprimento do payload, offset inicial dos registros, bytes consumidos, bytes restantes e motivo exato do fim da leitura (`REGISTRO_INVALIDO`, `CAUDA_MENOR_QUE_73_BYTES`, `LIMITE_DE_18_REGISTROS` ou `FIM_EXATO_DO_PAYLOAD`).
- O diagnóstico informa se a primeira metade `0x?8` está disponível, quantos registros vieram nela, quantos pacotes `0x?9` foram acumulados e a idade do estado pendente.
- O self-test de 12 jogadores agora divide a continuação em dois datagramas `0x?9`, repetindo o jogador de fronteira e verificando a lista final com 12 SteamIDs únicos.

## Assinatura digital e reputação do executável

Os ZIPs produzidos atualmente pelo GitHub Actions são **não assinados com Authenticode**. Uma compilação aprovada e um SHA-256 verificável comprovam a origem do artefato dentro do fluxo do projeto, mas não significam que Microsoft Defender ou Avast tenham certificado o programa.

Para distribuição pública, o projeto ainda precisa de:
- Uma identidade de editor e um certificado de assinatura de código (por exemplo, OV de uma autoridade certificadora), ou aprovação em um programa de assinatura para software open source elegível.
- Assinatura Authenticode do EXE final com carimbo de tempo confiável, executada no pipeline protegido; a chave privada nunca deve ser enviada no chat nem armazenada no repositório.
- Verificação pós-assinatura e publicação do SHA-256 do EXE e do ZIP.

A assinatura permite ao Windows exibir o editor verificado, mas não garante ausência imediata de alertas SmartScreen: arquivos e certificados novos precisam construir reputação. O SmartScreen avalia reputação do editor e do hash do arquivo. Consulte [SmartScreen para desenvolvedores](https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation) e [opções de assinatura do Windows](https://learn.microsoft.com/windows/apps/package-and-deploy/code-signing-options).

O Avast mantém revisão e whitelist próprias. Se um build for detectado incorretamente, envie o arquivo detectado e os dados da detecção pelo [formulário oficial de falso positivo](https://www.avast.com/en-us/submit-a-sample). O programa de whitelist da Avast tem critérios próprios e exclui hacks de jogos, cracks e keygens; portanto, a elegibilidade deste projeto precisa ser avaliada pela Avast, não pode ser garantida pelo desenvolvedor.


## Monitoramento automatico de lobby MW2

- A opção **Captura automatica ao abrir MW2** vem ativada por padrão. O programa monitora o processo `iw4mp.exe` e inicia a captura Npcap assim que ele aparece, antes de o usuário entrar no lobby, para reduzir a chance de perder o primeiro pacote `0x?8`.
- A sessão de jogadores começa quando chega um `partystate` válido. Um novo Lobby ID limpa os jogadores da sala anterior. Um pacote `0x?4` é tratado como roster completo e substitui a lista anterior, removendo jogadores que saíram.
- Se a captura começar depois da primeira metade `0x?8`, continuações `0x?9` consecutivas são agora acumuladas por até 10 segundos, mesmo sem a primeira metade. A deduplicação usa SteamID; se ele não estiver disponível, usa endpoint e nickname. O diagnóstico mantém **Primeira metade 0x?8 disponivel: NAO** nesse cenário e mostra a idade real da sequência pendente.
- Ao fechar o processo do jogo, a captura termina e o estado dos jogadores é limpo. Troca de processo/PID ou novo Lobby ID também inicia um contexto separado.
- **Limitação conhecida:** ainda não há um marcador de fim de partida validado para esta build. Portanto, a aplicação não apaga a lista no intervalo entre partidas nem usa o pacote `0x?4` como sinal de fim: esse pacote significa roster completo. A captura permanece ativa enquanto `iw4mp.exe` estiver aberto e a lista é renovada por novos estados completos/Lobby IDs. A detecção precisa de fim de partida dentro do processo continua pendente de evidência de protocolo confiável.
- A captura automática de tráfego funciona nos dois modos. O leitor de sessão do MW2 é exclusivo desse jogo. No MW3, a leitura direta de nomes e host em salas públicas continua pendente. Veja a [verificação das fontes do MW3](docs/mw3-fontes-2026-12-26.md).

## Prioridade Force Host — estado atual

O Force Host foi promovido na interface, mas a automação continua bloqueada para não aplicar alterações em endereços x64 não comprovados.

A investigação do projeto de referência [MW2 Lobby Tools](https://github.com/Scoudcorp/MW2-Lobby-Tools) confirmou que seu toggle combina comandos de console para `party_hostmigration`, `party_connectTimeout`, `party_minplayers` com uma chamada interna `DVAR::SetBoolByName("requireOpenNat", true/false)`. O README do projeto de referência descreve uma DLL injetada em `iw4mp.exe` Steam v1.2.211. O botão externo deste projeto copia apenas os três comandos de console; ele **não** executa a chamada interna de DVAR, não força por si só a eleição do host e não modifica a memória do jogo.

O mecanismo legado x86 e os padrões AOB examinados até agora não comprovam um perfil equivalente para o executável Steam x64 do usuário. Para avançar, ainda é necessário localizar e validar a função/estado relevante na build exata, identificar os parâmetros/ABI e comprovar o resultado em lobbies de teste. Até lá, o scanner continua somente leitura e o botão Force Host automático fica desativado. A prioridade de pesquisa não altera esse bloqueio de segurança.


Uma segunda referência de código, [Scoudcorp/Ultimate](https://github.com/Scoudcorp/Ultimate), mostra outro caminho histórico: um detour em `Live_CanHostServer` no endereço fixo `0x5C7430` que retorna `true`. Esse endereço e implementação também pertencem ao binário antigo x86; servem para identificar a função semântica a investigar, não para copiar o endereço para o executável x64 atual. O scanner deste projeto já procura os nomes `Live_CanHostServer` e `CanHostServer` em modo somente leitura.



### Nova triagem de Force Host para MW2 x64

- A área Force Host agora inclui **Buscar referências x64 (somente leitura)**. O diagnóstico procura as strings conhecidas do fluxo de lobby e referências RIP-relative no código executável, e também conta ocorrências das assinaturas candidatas de `PartyHost_Frame` e `Dvar_FindVar` documentadas em uma referência comunitária de IW4 multiplayer x64.
- As assinaturas externas são pontos de partida para comparar a build; ocorrência única não confirma o executável, a ABI, a lógica do hook nem os valores corretos. Zero ocorrências pode indicar uma revisão diferente; múltiplas ocorrências permanecem ambíguas. O relatório inclui SHA-256 do executável, VA/RVA e bytes de referência.
- A etapa seguinte lê a tabela PE x64 `.pdata` (`RUNTIME_FUNCTION`) para delimitar as faixas registradas pelo compilador em torno das duas assinaturas, reporta os bytes iniciais e procura sequências candidatas `E8 rel32` dentro da faixa de `PartyHost_Frame` apontando para `Dvar_FindVar`. Também procura os DVARs usados pela referência comunitária (`force_host`, `party_maxplayers`, `party_matchedPlayerCount`, `party_searchPauseTime` e `party_maxTeamDiff`).
- A busca de chamadas diretas em `PartyHost_Frame` decodifica sequencialmente instruções x64 conhecidas e lista `CALL rel32` somente em limites alcançados pelo decoder. O decoder é conservador e para no primeiro opcode não suportado; não substitui um disassembler completo.
- A inspeção de `UNWIND_INFO` agora interpreta a quantidade de slots consumida por cada `UNWIND_OP` (por exemplo, `ALLOC_LARGE`, `SAVE_NONVOL` e suas variantes), em vez de tratar slots de operandos como novos códigos. O relatório expõe bytes brutos e operações reconhecidas. Testes sintéticos cobrem slots auxiliares e offsets primários fora de ordem.
- O scanner amplia a descoberta para DVARs adicionais publicados em inventários comunitários MW2 PC: `party_connectToOthers`, tiers/tempos de busca, limite de sala, `partymigrate_*`, `onlinegame*`, entre outros. São nomes candidatos; só uma ocorrência no executável exato e uma referência de código válida permitem avançar na análise.
- Referências RIP que apontam para o mesmo destino e terminam no mesmo byte de instrução são deduplicadas, evitando contar duas vezes a mesma instrução com prefixo REX.
- O relatório também associa cada referência RIP encontrada à faixa `.pdata` única que contém seu endereço de instrução, agrupando as strings/DVARs por função e mostrando limites, RVA, tamanho, `UNWIND_INFO` e bytes iniciais. Isso aponta qual rotina contém as referências sem inventar seu nome ou semântica.
- A busca cega por `E8` foi substituída na análise de `PartyHost_Frame` por uma decodificação sequencial conservadora de instruções x64. Só são listados `CALL rel32` encontrados em limites de instrução alcançados pelo decoder; o decoder para no primeiro opcode que não reconhece e não é um disassembler completo.
- Um teste de regressão usa os bytes reais fornecidos para `PartyHost_Frame` e confirma que `E8` dentro de `45 8B E8` não seja contado como chamada. O teste também confere as três chamadas reais presentes no trecho conhecido.
- A referência `Croella/all-source` registra o próprio DVAR `force_host` no componente de lobby. Portanto, a ausência da string no módulo principal do jogo é esperada nessa arquitetura. A lógica publicada ajusta `publicSlots`, `party_connectTimeout`, `party_matchedPlayerCount`, `party_searchPauseTime` e `party_maxTeamDiff`; os valores são exibidos apenas como referência documental no diagnóstico e não são aplicados ao jogo.
- A correspondência da assinatura e da faixa `.pdata` de `PartyHost_Frame` é uma pista forte, não uma autorização para hook ou escrita. ABI, `Dvar_FindVar` e layouts de `PartyData`/`SessionDynamicData` precisam ser validados para o hash exato antes de habilitar qualquer automação.
- No diagnóstico recebido para o executável atual, a assinatura candidata de `Dvar_FindVar` estava no início de uma faixa `.pdata` de apenas `0xA` bytes, enquanto a assinatura consultada tem 14 bytes. Como o padrão atravessa o limite da faixa, esse hit não deve ser considerado uma identificação validada até a nova checagem do `UNWIND_INFO` e da faixa.
- Este scan não injeta DLL, não instala detours, não escreve na memória e não altera variáveis do jogo. Não ativa Force Host. Os endereços antigos x86 e os RVAs de IW4 single-player não são reaproveitados no multiplayer x64.
- Antes de qualquer automação, os resultados precisam ser comparados ao hash exato do `iw4mp.exe`, conferidos em desassembly e validados em lobby privado. O botão Force Host automático permanece desativado até existir um perfil de build demonstrado e um mecanismo de ativação/desativação reversível.

### Pesquisa adicional: MW2 DEDI / DediGamer

- A expressão pública mais clara encontrada é **DediGamer**, um diretório/site de servidores MW2 com tiles para entrar em partidas e estatísticas, associado ao grupo Steam **MW2 DEDICATED**. As páginas públicas não disponibilizam o código-fonte nem uma lista verificável dos parâmetros internos do software que opera os hosts.
- Uma discussão Steam de 13 de agosto de 2025 descreve a hipótese de um peer persistente (super-peer) que o matchmaking tende a eleger como host por permanecer online e apresentar bom perfil de rede. Isso é um relato comunitário, não documentação técnica oficial nem prova de que todos os servidores DEDI usem exatamente esse método.
- A documentação pública também descreve o sistema como partidas Steam que aparentam servidores dedicados, e a comunidade refere matchmaking manipulado/Force Host. Portanto, DEDI pode designar tanto o serviço de lista/entrada quanto a máquina cliente que mantém a sala; não devemos confundir isso com um servidor dedicado oficial separado.
- Fontes: [DediGamer](https://www.dedigamer.com/), [grupo Steam MW2 DEDICATED](https://steamcommunity.com/groups/mw2dedi), [discussão sobre como o DediGamer mantém hosts P2P](https://steamcommunity.com/app/10190/discussions/0/595157217621064942/).
- Inventários públicos antigos listam parâmetros adicionais de busca e migração: party_connectToOthers, party_currentSearchTier, party_defaultSearchTier, party_maxSearchTier, party_searchRandomDelay, party_searchResultsLifetime, party_searchResultsMin, party_maxPrivatePartyPlayers, party_minLobbyTime, partymigrate_broadcast_interval, partymigrate_cpuBonusPing, partymigrate_cpuBonusThreshold, partymigrate_pingtest_retry, partymigrate_pingtest_timeout, partymigrate_selectiontime, partymigrate_timeout e partymigrate_timeoutmax. Os valores e efeitos dessas listas são de referência histórica; não são presumidos compatíveis com a build x64 atual.
- O scanner do aplicativo procura esses nomes em modo somente leitura e agrupa referências pelo proprietário .pdata, mas não modifica valores. Para identificar o programa DEDI específico mencionado pelo usuário, ainda é necessário seu nome exato, página de download ou o ZIP original.

### Atualizacao de pesquisa: compatibilidade IW4x x64 e DEDI (2026-12-05)

A interface agora inclui **Guia IW4x / DEDI** e a varredura x64 inclui uma classificacao contextual das strings detectadas.

- **\`party_host\` no IW4x x64:** o codigo atual do IW4x registra esse nome com a flag \`DVAR_ROM\` e atualiza o estado internamente ao iniciar/parar uma party ou durante a transicao de host. Ele representa o estado de quem ja esta hospedando; nao e um comando de console para se eleger host. Referencias: [Dvar.cpp](https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Dvar.cpp) e [Structs.hpp - DVAR_ROM](https://github.com/iw4x/iw4x-client/blob/main/src/Game/Structs.hpp).
- **\`party_hostmigration\` no IW4x x64:** a fonte comenta que o antigo DVAR x86 e compilado como uma condicao sempre verdadeira em x64; o projeto usa alteracoes internas especificas para tratar migracao. Portanto, nao se deve transportar o antigo \`party_hostmigration 0\` de guias x86 para IW4x x64. Referencia: [Party.cpp](https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Party.cpp).
- **Alvos separados:** o IW4x e o executavel Steam original \`iw4mp.exe\` nao compartilham automaticamente assinaturas, enderecos, RVAs, ABI ou layouts internos. O aplicativo rotula essas informacoes como referencia, nunca como perfil aplicavel ao binario original.
- **Servidor dedicado IW4x:** o projeto oficial documenta o modo dedicado pelo proprio \`iw4x.exe -dedicated\`. A varredura passou a incluir nomes como \`party_enable\`, \`sv_lanonly\`, \`net_port\`, \`sv_maxclients\`, \`sv_timeout\`, \`sv_reconnectlimit\` e configuracoes de voz. Encontrar esses nomes no \`iw4mp.exe\` nao comprova que o executavel Steam ofereca o mesmo modo ou semantica. Referencia: [IW4x Client](https://github.com/iw4x/iw4x-client).
- **MW2 DEDI / DediGamer:** a explicacao de peer persistente/super-peer vem de uma discussao comunitaria de 13 de agosto de 2025, nao de documentacao tecnica oficial do DediGamer. O projeto nao presume que essa hipotese seja universal nem inventa parametros internos do servico. [Discussao Steam](https://steamcommunity.com/app/10190/discussions/0/595157217621064942/).
- **Self-test:** o \`--self-test\` tambem valida a classificacao de \`party_host\`, \`party_hostmigration\`, \`partymigrate_*\`, \`party_search*\` e \`sv_lanonly\`, alem de verificar que o guia continue contendo as ressalvas de compatibilidade e seguranca.

O novo botao apenas copia o guia para a area de transferencia. O scanner continua sem escrita na memoria, sem injecao de DLL e sem detours; Force Host automatico permanece desativado.


### Triagem do relatorio Steam x64 e correcoes de identidade (2026-12-05)

A leitura do executavel Steam informado pelo usuario (\`iw4mp.exe\`, SHA-256 \`926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492\`) produziu estas conclusoes conservadoras:

- A rotina em RVA \`+0x10a740\` referencia 31 nomes de party/migracao e tem faixa PE \`.pdata\` coerente. Ela e classificada como rotina candidata de registro/configuracao de DVAR, nao como funcao Force Host.
- A assinatura candidata \`PartyHost_Frame\` aparece uma vez em RVA \`+0x10fe70\`, com faixa \`.pdata\` de \`0x51\` bytes. Foram decodificadas tres chamadas diretas, mas nenhuma aponta para a assinatura candidata \`Dvar_FindVar\`.
- O hit candidato \`Dvar_FindVar\` em RVA \`+0x273bd0\` esta numa faixa \`.pdata\` de apenas \`0x0A\` bytes, menor que os 14 bytes da assinatura. O hit continua rejeitado como identificacao de funcao.
- A funcao em RVA \`+0x292600\` contem referencias a \`xblive_privatematch\`, \`xblive_hostingprivateparty\` e \`requireOpenNat\`. Isso merece estudo estatico adicional, mas nao prova que a rotina controle a eleicao de host nem autoriza alterar o processo.
- A primeira versao do scanner contava substrings. Assim, \`party_host\` podia aparecer tambem no inicio de \`party_hostmigration\`; \`onlinegame\` podia aparecer dentro de \`onlinegameandhost\`. A varredura agora exige limites de identificador, evitando essas falsas ocorrencias por prefixo/sufixo. A classificacao de \`party_host\` no executavel Steam nao importa a flag \`DVAR_ROM\` que pertence a referencia IW4x.
- O diagnostico de jogadores agora conserva linhas separadas por SteamID, mesmo que dois membros tenham o mesmo IP publico e a mesma porta. O relatorio mostra slot, fingerprint SHA-256 curto do SteamID, IP/porta interno e externo, e marca endpoints ambiguos. O fingerprint nao revela o SteamID completo.
- O pacote observado era \`0x?9\`, sem primeira metade \`0x?8\`, com dois datagramas de continuacao, sete identidades unicas e Lobby ID zero. A interface agora descreve esse resultado como parcial/nao confirmado, em vez de sugerir que os sete registros formam necessariamente o roster completo. O byte bruto \`PlayerCount=17\` nao e tratado como numero de registros presentes no datagrama \`0x?9\`.
- Endpoints IP:porta compartilhados deixam de ser usados como chave primaria de identidade, nao sobrescrevem um nickname por outro e nao recebem associacao automatica de pacote UDP quando a relacao endpoint/jogador e ambigua. Mapeamentos antigos tambem sao limpos quando um endpoint passa a ser ambiguo.

Os self-tests adicionados cobrem limites de identificadores, falsos prefixos, dois SteamIDs no mesmo endpoint publico e a preservacao do roster. Ainda e necessaria uma captura com \`0x?8\` e/ou \`0x?4\` para validar o estado completo da sala, alem da comparacao ao MW2KT/MW2sa no jogo real.


## Captura multipart de 15 jogadores e verificação de cobertura (2026-12-05)

- Nova captura informada para o executável Steam x64 com hash `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`: primeira metade `0x?8` com 11 registros e uma continuação `0x?9` com cinco registros decodificados; após deduplicação por SteamID, o roster agregado contém 15 jogadores.
- O cabeçalho anuncia `PlayerCount=15`; o roster agregado também contém 15 identidades. O payload do último datagrama terminou exatamente, sem bytes residuais ou registro inválido.
- A igualdade `15/15` é uma verificação numérica positiva, mas não equivale à observação da variante `0x?4`. O relatório agora diferencia contagem agregada coincidente, abaixo/acima de `PlayerCount` e pacote `0x?4` efetivamente observado.
- O Lobby ID observado foi `0x7989a517285e8979`. O estado continua identificado como multipart porque a captura não informou pacote `0x?4`.
- O endpoint público `216.58.199.78:28960` foi compartilhado por oito identidades SteamID distintas. O parser conserva cada jogador e marca o endpoint como ambíguo; não associa datagramas UDP a um único nickname por esse endpoint.
- Foram adicionados self-tests para os estados `15/15`, `12/15`, `16/15`, ausência de `0x?8` e presença efetiva de `0x?4`.

## Correspondência documental da referência Croella (2026-12-05)

- O arquivo `IW4 CONTROLLER/iw4mp/iw4mp-lobbytools/common/game/symbols.h` da referência Croella declara `PartyHost_Frame` como `void(PartyData* party, int localControllerIndex, int localClientNum)` e usa a assinatura `44 89 44 24 ? 89 54 24 ? 57`. Essa assinatura coincide com o candidato único localizado no executável informado.
- O arquivo `serenity/partyhost.cpp` instala um detour nessa função e, quando o DVAR próprio `force_host` está habilitado, altera `PartyData::session->dyn.publicSlots` e campos `current` de DVARs de matchmaking. Portanto, a referência implementa Force Host por integração interna/detour, não por um simples comando de console.
- Essa correspondência aumenta a confiança de que o hit `PartyHost_Frame` é a rotina pretendida pela referência, mas não prova que os offsets, os objetos DVAR, a ABI completa ou o layout de `PartyData/SessionData` sejam compatíveis com a build Steam de hash acima.
- A referência Croella também usa a assinatura de `Dvar_FindVar` `48 89 5C 24 ? 57 48 83 EC 20 48 89 6C 24`. No executável examinado, o hit candidato está em uma faixa `.pdata` de apenas `0x0A` bytes, menor que a assinatura; por isso continua rejeitado como identificação validada de função.
- No candidato `PartyHost_Frame` do executável, a faixa `.pdata` mede `0x51` bytes e o `UNWIND_INFO` é estruturalmente coerente. O decoder conservador encontrou três chamadas diretas, nenhuma para o candidato `Dvar_FindVar`; isso não elimina chamadas indiretas ou auxiliares.
- Os tipos `PartyData`, `SessionData`, `SessionDynamicData` e `dvar_t` existentes na referência são material para comparação estática, não uma validação independente dos layouts do executável do usuário.

Referências Croella examinadas:
- `partyhost.cpp`: https://github.com/Croella/all-source/blob/068af9a05514cc42d802f6067d779d0ddd2e5f12/IW4%20CONTROLLER/iw4mp/iw4mp-lobbytools/serenity/partyhost.cpp
- `symbols.h`: https://github.com/Croella/all-source/blob/068af9a05514cc42d802f6067d779d0ddd2e5f12/IW4%20CONTROLLER/iw4mp/iw4mp-lobbytools/common/game/symbols.h
- `structs.h`: https://github.com/Croella/all-source/blob/068af9a05514cc42d802f6067d779d0ddd2e5f12/IW4%20CONTROLLER/iw4mp/iw4mp-lobbytools/common/game/structs.h

Force Host automático continua bloqueado. Nenhuma memória do processo é escrita, nenhuma DLL é injetada e nenhum detour é instalado pelo nosso aplicativo.


## Host header versus endpoint collisions (2026-12-05)

- A captura multipart mostrou que vários SteamIDs podem compartilhar o mesmo endpoint público exato. A associação do host agora é feita em duas passagens: primeiro o parser determina quais endpoints são ambíguos; depois compara o endpoint anunciado no cabeçalho.
- Um endpoint externo ambíguo não marca todos os jogadores que o compartilham como host. Uma correspondência interna única ainda pode identificar um membro; sem correspondência única, o host fica sem associação e o relatório explica a ambiguidade.
- O diagnóstico agora imprime os endpoints externo/interno do host anunciados pelo cabeçalho, a resolução da associação e a marca do jogador identificado.
- O self-test de colisão agora configura o endpoint externo do host como compartilhado por dois SteamIDs e verifica que somente o membro cujo endpoint interno é único seja marcado como host.
 
## Captura restrita a interfaces Realtek (2026-12-05)

- A lista de interfaces Npcap agora exibe somente adaptadores identificados como Realtek pela descrição do dispositivo ou pela correspondência do GUID Npcap com `GetAdaptersAddresses` do Windows (descrição/nome amigável).
- A interface mostra explicitamente `Interface (somente Realtek)`; o botão de atualização foi renomeado para `Atualizar Realtek`. Interfaces Intel, Wi-Fi, VPN e adaptadores virtuais não são listados.
- A inicialização da captura revalida a interface selecionada no inventário atual do Windows/Npcap e bloqueia a abertura se ela não for confirmada como Realtek.
- O conjunto de IPs locais usado para distinguir direção dos pacotes é obtido somente da interface Realtek selecionada. Foi removido o fallback que misturava IPs de todas as placas de rede, evitando classificar tráfego de outra NIC como local.
- Se nenhum adaptador Realtek for identificado, a lista fica vazia e o botão de captura permanece desativado; o status informa que é necessário verificar o driver/identificação do dispositivo.
- Os self-tests verificam identificação sem diferenciar maiúsculas/minúsculas, rejeição de Intel/Wi-Fi/virtual e normalização do GUID `\\Device\\NPF_{...}` para comparação com `AdapterName` do Windows.

Observação sobre a captura mais recente: o pacote `0x?9` anunciado com `PlayerCount=17` continha sete registros válidos, mas não havia primeira metade `0x?8` nem pacote completo `0x?4`; o roster permanece parcial/não confirmado. Quatro SteamIDs diferentes compartilham `216.58.199.78:28960`; a associação por esse endpoint permanece ambígua. A varredura Force Host continua apontando `com_statmon` no destino LEA e não fornece um perfil válido de Force Host.


## Verificações adicionais Force Host x64 (2026-12-05)

- O scan somente leitura agora procura também a assinatura pública de `g_lobbyData` usada pela referência Croella. Quando há uma única ocorrência, resolve o LEA RIP-relative e segue apenas os ponteiros `g_lobbyData -> PartyData -> session` com `ReadProcessMemory`.
- A rotina lê somente o prefixo de 16 bytes de `SessionData` e um inteiro candidato em `SessionData + 0x22C`, offset derivado manualmente das estruturas publicadas pela Croella (`SessionStaticData`, `IWNetSessionStatus`, `XSESSION_INFO` e `SessionDynamicData`). O relatório o rotula explicitamente como candidato: um valor entre 0 e 18 é plausível, mas não valida sozinho o layout do binário Steam. Nenhuma chave de sessão ou conteúdo de `XSESSION_INFO` é despejado.
- Para o hit de `Dvar_FindVar`, o relatório agora inclui até 96 bytes a partir do hit e as entradas `.pdata` imediatamente anterior e posterior, com seus limites, unwind e bytes iniciais. Isso permite verificar se o hit de 10 bytes é um fragmento/thunk ou falso positivo.
- O relatório inspeciona também os destinos dos CALLs decodificados dentro de `PartyHost_Frame`: faixa `.pdata`, `UNWIND_INFO`, bytes iniciais e chamadas diretas decodificáveis de cada destino.
- Tudo permanece estritamente somente leitura. Não chama `Dvar_FindVar`, não altera `publicSlots`, não escreve em DVARs, não injeta DLL e não instala detours. O Force Host automático segue bloqueado até a identidade/ABI de `Dvar_FindVar` e os layouts do alvo exato serem validados.


## Resultado do scan de validação Force Host x64 (2026-12-05)

Executável Steam reportado: SHA-256 `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`.

- `PartyHost_Frame` continua sendo um candidato fortemente sustentado: uma ocorrência, início exato de faixa `.pdata` de `0x51` bytes e `UNWIND_INFO` estruturalmente coerente.
- O hit bruto de `Dvar_FindVar` em RVA `+0x273BD0` foi rejeitado. Restam apenas `0x0A` bytes na faixa `.pdata` atual, enquanto o padrão exige 14 bytes. Os bytes seguintes `48 89 6C 24 30` iniciam a faixa distinta em RVA `+0x273BDA`; portanto, a correspondência anterior era uma concatenação acidental de duas funções, não uma identificação válida de `Dvar_FindVar`.
- A assinatura de `g_lobbyData` foi encontrada uma vez em RVA `+0x0FBEE0`, mas o teste de ponteiros não confirmou o layout Croella. O primeiro campo do objeto candidato apontou para RVA `+0x38C5CE8`, onde a memória é somente leitura e contém a string ASCII `gameSession`, não uma estrutura `SessionData` dinâmica.
- O inteiro lido anteriormente em `SessionData +0x22C` (`1931501856`, hexadecimal `0x73206120`) veio desse destino inválido e não representa `publicSlots`. O offset `+0x22C` foi invalidado para esta cadeia e não pode ser usado.
- O scanner agora exige que a assinatura inteira de `Dvar_FindVar` caiba em uma única faixa `.pdata`; hits brutos que cruzam limites são rejeitados. Também exige região `READWRITE` antes de consultar o candidato `publicSlots` e imprime a classificação do destino.
- As três chamadas diretas encontradas dentro de `PartyHost_Frame` continuam sendo analisadas separadamente. A ausência de chamada direta a `Dvar_FindVar` dentro da função original não prova que um wrapper externo não possa chamá-la, mas não fornece endereço validado para ela.

**Conclusão:** a lógica Croella não pode ser aplicada com os layouts/ponteiros presumidos. O alvo `PartyHost_Frame` permanece promissor, mas `Dvar_FindVar` e a cadeia `g_lobbyData -> PartyData -> SessionData` não foram validados para o binário Steam deste hash. Force Host automático permanece bloqueado; nenhuma escrita, injeção ou detour é habilitado.


## Nova triagem do scan Steam x64 e roster parcial (2026-12-05)

Executável informado: `iw4mp.exe`, x64, SHA-256 `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`.

### Âncora de inicialização / DVAR

- A assinatura adicional `45 33 C0 48 8D 0D ?? ?? ?? ?? 33 D2 E8 ?? ?? ?? ?? 4C 8D 0D` apareceu em RVA `+0x2FE97`. O operando `LEA RCX` resolve para `com_statmon` em RVA `+0x3C6590`; `LEA R9` resolve para uma mensagem de extensões SIMD em RVA `+0x3C65A0`.
- O `CALL rel32` dessa âncora aponta para código em RVA `+0x274840`. Em conjunto, esses destinos reforçam a classificação de rotina de registro/configuração, não uma função Force Host identificada.
- Cinco instruções `48 89 05` próximas ao hit referenciam globais/regiões `READWRITE`. O relatório mostra seus destinos e prévias, mas não há evidência suficiente para atribuir semântica de host, DVAR ou matchmaking a esses objetos. A proteção gravável não é prova de finalidade.

### Referências de configuração de party/matchmaking

- A função delimitada por `.pdata` em RVA `+0x10A740` até `+0x10B349` contém referências RIP-relative a 30 nomes distintos de configuração de party e migração, entre eles `party_maxplayers`, `party_connectTimeout`, `party_matchedPlayerCount`, `party_searchPauseTime`, `party_maxTeamDiff`, `party_minplayers` e vários `partymigrate_*`.
- Essa faixa tem `UNWIND_INFO` estruturalmente coerente. É uma região relevante para análise estática de configuração/matchmaking, mas a lista de referências, isoladamente, não prova que a função selecione o host nem revela se os DVARs são editáveis.
- A função candidata `PartyHost_Frame` permanece em RVA `+0x10FE70`, separada daquela rotina. Não foi demonstrada uma ligação semântica entre as duas por este relatório.

### Estado do Force Host

- `Live_CanHostServer`, `CanHostServer`, `force_host` e `party_host` não foram encontrados como strings no módulo principal. Isso não prova inexistência: nomes podem ser removidos, hashados ou criados dinamicamente.
- Os nomes encontrados para `xblive_hostingprivateparty`, `xblive_privatematch` e `requireOpenNat` continuam sendo evidência contextual. A função em RVA `+0x292600` referencia esses três nomes, mas ainda não foi demonstrado que controle a eleição do host.
- O destino de `LEA RCX` da âncora adicional não deve ser confundido com `xblive_hostingprivateparty`; ele é a string `com_statmon`.
- Não foi validado endereço de escrita, ABI, objeto DVAR ou layout de sessão. Force Host automático continua desativado; não há escrita de memória, injeção de DLL ou detour.

### Nova captura partystate

- O último diagnóstico contém um datagrama `0x?9` com `PlayerCount=17`, um registro decodificado nesse datagrama e sete SteamIDs distintos após combinar os pacotes de continuação.
- Foram acumulados seis pacotes `0x?9`; o payload deste datagrama tinha 107 bytes, início dos registros no offset 22, 81 bytes consumidos e quatro bytes residuais. O término foi classificado como `CAUDA_MENOR_QUE_73_BYTES`, sem registro inválido.
- Não houve pacote `0x?8` nem `0x?4`; Lobby ID e endpoints do host estavam indisponíveis. O roster permanece **PARCIAL/NÃO CONFIRMADO**, e o host não foi associado a um jogador.
- Dois registros podem ter o mesmo slot de wire (`slot=11`) e ainda representar jogadores distintos: a identidade continua sendo o SteamID, não o slot nem o nickname. O diagnóstico reportou zero endpoints IP:porta ambíguos nesta captura.

A próxima validação útil é uma captura da mesma build que inclua a primeira metade `0x?8` e, idealmente, o pacote completo `0x?4`, além de desassembly mais abrangente da rotina `+0x10A740` e das chamadas relevantes. Até lá, os resultados são pistas estáticas e não autorizam ativar Force Host automático.



## Diagnostico ampliado de processos MW2 / Steam (somente leitura)

O botao **GERAR E COPIAR RELATORIO COMPLETO** inclui tambem um inventario do ecossistema de processos envolvido no lobby:

- Snapshot de processos com PID e PPID, identificacao do \`iw4mp.exe\`, cliente Steam e descendentes da arvore do Steam.
- Deteccao de componentes conhecidos de Steam/overlay, Discord, gravacao/captura, ferramentas de overlay de GPU, Xbox Game Bar e Gaming Services.
- Busca de processos adicionais pelo PID proprietario de sockets TCP/UDP que usem portas observadas do MW2/peer ou portas comuns do cliente/relay Steam. Isso ajuda a localizar processos de rede nao identificados pelo nome.
- Endpoints IPv4 e IPv6 com protocolo, PID, endereco/porta local, endereco/porta remoto quando disponivel e estado TCP.
- Caminho do executavel e arquitetura dos processos; SHA-256 do \`iw4mp.exe\` e do \`steam.exe\`, quando acessiveis.
- Modulos com nomes relacionados a overlay, hook, captura, Steam, Discord, RTSS, GPU e Game Bar carregados dentro do processo do jogo.
- Estado consultavel dos servicos Npcap, driver NPF legado, Steam Client Service e Gaming Services.

O inventario e um retrato do instante da coleta. Tabelas UDP do Windows mostram o socket local e o PID dono, mas nao fornecem um peer remoto; a captura Npcap continua necessaria para observar os pares UDP reais. Portas dinamicas podem mudar, processos protegidos podem ocultar caminho/modulos e o acesso elevado do Windows pode melhorar a cobertura.

A analise nao coleta linha de comando, credenciais, tokens, conteudo privado ou chaves. Tambem nao encerra processos, altera prioridades, modifica firewall, escreve na memoria, injeta DLL ou instala hooks. Encontrar um overlay ou uma conexao nao demonstra que o componente esteja interferindo no jogo.

Os self-tests \`--self-test\` tambem verificam a classificacao dos processos e as regras de portas do inventario. O pipeline Windows compila o projeto e executa os testes antes de publicar o ZIP.

Para manter o relatorio legivel, a exibicao e limitada a 100 processos relacionados e 120 endpoints por execucao; o contador total de processos selecionados e endpoints detectados continua sendo informado. Processos conhecidos sao relacionados por funcao/nome e descendencia Steam; processos desconhecidos entram quando o PID aparece como proprietario de uma porta filtrada.

## Relatorio automatico completo - um unico botao

A interface de diagnostico foi consolidada em **GERAR E COPIAR RELATORIO COMPLETO**. Com o MW2 aberto, um clique executa a bateria de verificacoes somente leitura e copia um unico relatorio para a area de transferencia.

O relatorio reune:
- Identidade do processo, arquitetura, caminho e SHA-256 do executavel.
- Busca de nomes/DVARs e referencias RIP-relative no modulo principal.
- Validacao de assinaturas contra limites de funcao em `.pdata`, verificacao estrutural de `UNWIND_INFO`, chamadas diretas e chamadas indiretas RIP-relative.
- Analise detalhada dos RVAs `+0x23CA40`, `+0x23AAB0`, `+0x10A740` e `+0x292600`, **somente quando o SHA-256 for exatamente** `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`. Em qualquer outro binario, esses RVAs sao pulados.
- Self-tests do parser MW2 partystate (0x?8, 0x?9, 0x?4, acumulacao, SteamID, colisao NAT, validacao e UTF-8) e dos guardas de compatibilidade/filtro Realtek.
- Estado do Npcap, interfaces Realtek enumeradas, captura ativa, idade do ultimo partystate e diagnostico de roster mais recente, quando disponivel.
- Contagem objetiva de testes aprovados, falhas e avisos que dependem de validacao em jogo.

Os avisos de campo nao sao mascarados como aprovacao: sem Npcap, sem interface Realtek ou sem trafego partystate atual, o relatorio indica explicitamente o que falta. O botao de Force Host automatico permanece desabilitado; o relatorio nao injeta DLL, nao instala hooks e nao escreve na memoria do jogo.

A bateria automatizada `--self-test` continua sendo executada pelo pipeline Windows antes de publicar o ZIP. O relatorio em tempo de execucao complementa esses testes com a identidade e as evidencias do executavel aberto no computador do usuario; nao substitui a comparacao com uma captura real nem comprova que o matchmaking elegeu este computador como host.

## Analise x64 completa para pesquisa de NAT / Force Host

A triagem x64 agora usa **Capstone 5.0.9** como disassembler completo, fixado no commit upstream `022575848782a4801fd150fdbc927effcbca0864`. Somente o backend x86 do Capstone e compilado, e a biblioteca e vinculada estaticamente. A licenca BSD do Capstone esta em `third_party/CAPSTONE-LICENSE.txt`.

O relatorio de jogadores tambem compara o IP interno de cada registro com os IPv4 da interface Realtek selecionada. Quando ha correspondencia, marca `JOGADOR LOCAL`; isso nao equivale a declarar o jogador como host se o cabecalho nao fornecer os endpoints do host.

As rotinas auxiliares chamadas pelas funcoes de registro de DVARs (`+0x1B4840`, `+0x1B4D50` e `+0x1B50F0`) agora entram na lista de probes para que a proxima coleta permita verificar assinatura, ABI e convencao dos argumentos. No binario de referencia, `+0x292600` prepara `RCX=&requireOpenNat` e `DL=1` antes de chamar `+0x1B4840`; o relatorio marca isso como hipotese de default booleano `true`, ainda dependente da identificacao semantica do helper.

O relatorio completo decodifica as faixas de funcao delimitadas pela tabela PE `.pdata` para:
- `PartyHost_Frame` candidato (`+0x10FE70`);
- `+0x23CA40`;
- `+0x10A740`;
- `+0x292600`.

Para cada funcao, o Capstone informa a quantidade de instrucoes e bytes realmente decodificados, CALLs diretos/indiretos, branches e operandos RIP-relative. As instrucoes relevantes incluem os destinos de chamadas, slots indiretos e nomes de DVARs quando o destino coincide com uma string conhecida. O decodificador conservador anterior permanece como verificacao independente.

A triagem tambem pesquisa `bandwidthtest_enable` e `party_autoTeams`, citados pela referencia publica Scoudcorp/Ultimate. Esses nomes e estados sao candidatos documentais; sua presenca nao prova DVAR ativo, efeito na eleicao ou compatibilidade com o executavel Steam x64.

### Criterio de compatibilidade NAT

A referencia Scoudcorp/Ultimate e configurada como Win32/x86 e usa estruturas/endereco absolutos de outra build. Sua rotina de Force Host altera `party_connectTimeout`, `bandwidthtest_enable`, `party_autoTeams`, `party_maxTeamDiff`, `requireOpenNat`, um indicador interno de qualidade do host e um estado de NAT. A referencia MW2 Lobby Tools anterior usa valor oposto para `requireOpenNat`. Essa divergencia e explicitada no relatorio; nenhum desses enderecos ou valores e transplantado para o Steam x64.

Os botoes de preset de console foram renomeados como **legados/experimentais**. Eles apenas copiam texto e nao aplicam configuracoes. Force Host automatico continua desabilitado: nao ha escrita de memoria, injecao de DLL, detour ou alteracao automatica do matchmaking.

O pipeline Windows executa os novos testes Capstone dentro de `--self-test`: decodificacao integral dos 81 bytes da amostra real de `PartyHost_Frame`, tres CALLs diretos e resolucao de uma referencia RIP-relative rotulada como `requireOpenNat`.


## Arquitetura standalone MW2 Steam x64

O MW Lobby Admin é um aplicativo independente. **Não requer IW4x, `iw4x.exe`, `iw4x.dll` ou launcher**. O código IW4x serve exclusivamente como referência de engenharia reversa. O alvo de integração é o executável original `iw4mp.exe` da Steam x64, com perfis e endereços validados por hash.

Consulte [a arquitetura standalone](docs/standalone-mw2-architecture.md). Um servidor dedicado real compatível com o cliente original é uma linha de pesquisa separada: exige implementar um runtime de jogo e protocolo compatível, não apenas iniciar o cliente com parâmetros ou bloquear migração. Não será anunciado como funcional até passar por testes reais com clientes Steam.

## Transcrição detalhada da referência IW4x x64

A análise dos fluxos de party/host, OOB, matchtype, Lobby ID local, handshake de clientes externos, NAT punch, migração e estruturas internas foi transcrita em [docs/iw4x-x64-source-transcription.md](docs/iw4x-x64-source-transcription.md).

O modelo semântico de referência utilizado pelo código está em [src/iw4x_x64_reference.h](src/iw4x_x64_reference.h). Ele não é overlay de memória e não deve ser interpretado como layout do executável Steam.
Na captura ampla, o aplicativo também reconhece `playlistResponse`, decodifica a mensagem protobuf da referência IW4x e compara o Jenkins hash do buffer comprimido. Ele não envia `getplaylist`, não solicita senha e não injeta a playlist no jogo. Como o request IW4x pode transmitir a senha da party em UDP, a captura PCAP ampla apresenta um aviso de privacidade e o arquivo bruto deve ser protegido.

O relatório de consulta OOB identifica `matchtype` 0–3, mostra o caminho de entrada correspondente e descreve corretamente que o XUID em `getinfo` é o do host. Os testes desse mapeamento são executados pelo self-test do pipeline Windows.


## Engenharia reversa comparativa de ferramentas Force Host

A investigação comparativa de MW2 Lobby Tools, Scoudcorp/Ultimate, GRIIM e WiiZARDD foi transcrita em [docs/force-host-tools-comparative-analysis.md](docs/force-host-tools-comparative-analysis.md). O código fonte de Ultimate revela um preset adicional com `party_connectTimeout`, `bandwidthtest_enable`, `party_autoTeams`, `party_maxTeamDiff`, `requireOpenNat`, um indicador interno de avaliação do host e o tipo NAT. A referência original MW2 Lobby Tools usa uma configuração diferente, inclusive valor oposto para `requireOpenNat`.

Os parâmetros foram transcritos como **referência semântica somente** em `src/mw2_forcehost_profile.h`, no namespace `legacy_scoud_reference`. Não foram copiados endereços absolutos x86 nem habilitadas gravações no executável Steam x64. GRIIM e WiiZARDD não publicam o código que implementa Force Host; seus INI/README não permitem provar o mecanismo interno. A próxima etapa é localizar e validar os DVARs e seus consumidores no hash Steam x64 exato.


## Auditoria de ferramentas públicas MW2 x64

A auditoria de 2026-12-08 compara ferramentas Force Host legadas, projetos x64 recentes e ferramentas de detecção/bloqueio de host. Conclusão: nenhum aplicativo público encontrado comprova Force Host no Multiplayer Steam x64 atual. Consulte [docs/public-tools-x64-compatibility-audit.md](docs/public-tools-x64-compatibility-audit.md). O Force Host automático permanece bloqueado até existir evidência específica para o hash do executável alvo.


## MW3 Steam x64 — identidade e engenharia reversa

O arquivo `iw5mp.exe` fornecido para esta análise foi perfilado por SHA-256:

```
e4e9531d807bc4b302db61460858ebf11af16a365f235f23688e2a885784b286
```

O diagnóstico MW3 compara o hash do processo em execução com essa identidade. A documentação técnica está em [docs/iw5mp-steam-x64-binary-analysis.md](docs/iw5mp-steam-x64-binary-analysis.md).

Para validar uma cópia local do executável sem iniciá-lo ou alterá-lo:

```powershell
py tools\verify_iw5mp_x64_profile.py "C:\caminho\para\iw5mp.exe"
```

O verificador usa apenas a biblioteca padrão do Python e confere SHA-256, arquitetura, cabeçalho PE, seções e âncoras estáticas do grupo `partymigrate_*`. Ele não analisa memória de processo e não habilita patches.

A análise encontrou evidências estáticas de ranking e avaliação de candidatos durante host migration (ping, upload, CPU e preferência de manter o host). Isso **não comprova** que o mesmo caminho escolha o host inicial do matchmaking público. O Force Host MW3 permanece não validado; o roster/nickname MW3 também ainda não possui parser confirmado.
