# Matriz de engenharia reversa — MW2 Force Host e Lobby

Data da análise: 2026-12-06  
Alvo do projeto: **Call of Duty: Modern Warfare 2 Steam, `iw4mp.exe`, x64**  
Build identificada no computador do usuário: SHA-256 `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`

Este documento separa observações confirmadas nos projetos-fonte, inferências e decisões de compatibilidade. Nenhum código de outro executável é tratado como perfil válido para o alvo Steam x64.

## 1. MW2-Force-Host-main.zip — WiiZARDD

Fonte enviada pelo usuário: `MW2-Force-Host-main.zip`.

**Arquitetura e mecanismo observados**
- Projeto C# WinForms, .NET Framework 4.8, com `PlatformTarget=x86`.
- Procura o processo pelo nome `iw4mp`.
- Usa o endereço absoluto `0x01333D24` como âncora. A rotina lê um inteiro nessa âncora, soma `0xC` e escreve no endereço resultante.
- O timer é configurado para 500 ms. Enquanto ativado, repete a escrita do valor `1`; o botão de desativar interrompe o timer e escreve o valor `4`.
- `SimpleClass` chama `ReadProcessMemory` e `WriteProcessMemory`. O campo `BaseAddress` é obtido do módulo, mas não participa do cálculo dos endereços mostrados nas rotinas de leitura/escrita.
- A implementação não mostra validação de SHA-256/build antes da escrita e não verifica os resultados retornados pelas chamadas de memória.

**Decisão**
- Não copiar `0x01333D24`, o deslocamento `+0xC` ou os valores `1/4`.
- O projeto é evidência de uma técnica antiga de escrita em processo x86; não demonstra compatibilidade com o executável x64 atual.
- O arquivo `MW2 Force Host.zip` interno contém um executável. Ele não foi executado. A revisão do código-fonte não equivale a uma certificação antimalware do binário.

## 2. MW2 Lobby Tools — Scoud (2016)

Fonte enviada pelo usuário: `MW2-Lobby-Tools-master.zip`. Repositório documentado no próprio README como ferramenta para Steam MW2 v1.2.211, com injeção de DLL em `iw4mp.exe`.

**Arquitetura confirmada**
- O projeto Visual C++ declara configurações `Debug|Win32` e `Release|Win32`.
- O código usa assembly inline x86, endereços absolutos, hooks e escrita de memória.
- O README aponta a versão Steam v1.2.211. Isso não identifica o hash x64 do usuário.

**ToggleForceHost observado em `GameManager.cpp`**
Quando `ForceHost` está falso, a rotina executa:
- `party_hostmigration 0`
- `party_connectTimeout 1`
- `party_minplayers 2`
- `requireOpenNat false? ` — **não**: o código chama `SetBoolByName("requireOpenNat", true)`.

Quando `ForceHost` está verdadeiro, a rotina executa:
- `party_hostmigration 1`
- `party_connectTimeout 0`
- `party_minplayers 1`
- `requireOpenNat false`

Os valores acima descrevem exatamente as chamadas encontradas; a interpretação funcional de cada DVAR ainda depende da versão do jogo.

**Patches adicionais**
- `PatchJumps.cpp` altera bytes em endereços absolutos x86, incluindo uma rotina comentada como lógica de migração.
- `HookManager.cpp` instala detours em funções do jogo e observa chamadas DVAR.
- Esses mecanismos alteram código/memória do jogo. Não são parte do scanner somente leitura do nosso projeto.

**Decisão**
- Reutilizar apenas nomes de DVARs e hipóteses funcionais como alvos de pesquisa.
- Não transportar endereços, bytes de patch, assinaturas ou ABI desse projeto para o Steam x64.
- O projeto declara licença MIT em seu código; qualquer reutilização futura de trechos deverá preservar a atribuição e a licença.

## 3. Scoudcorp/Ultimate — reescrita pública

Fonte examinada: [Scoudcorp/Ultimate](https://github.com/Scoudcorp/Ultimate), commit `06bc77ddb58766f346067cb40796fe268b85beb0`.

**Arquitetura confirmada**
- `Ultimate.vcxproj` declara `Debug|Win32` e `Release|Win32`.
- `dvar.h` define `Dvar::FindDvar` em endereço absoluto `0x5BCF30`.
- `party.h` define `Party::g_partyData` em `0x10F9268`.
- As definições e endereços são específicos da build x86 usada pelo autor.

**Lógica de Force Host observada em `Settings.cpp`**
Ao ativar:
- `party_connectTimeout.current.integer = 1`
- `bandwidthtest_enable.current.enabled = false`
- `party_autoTeams.current.enabled = true`
- `party_maxTeamDiff.current.integer = 18`
- `requireOpenNat.current.enabled = false`
- `doWeSuckAsHost = false`
- `natType = NAT_OPEN`

Ao desativar, o código restaura os campos `current` a partir dos respectivos campos `reset` para os DVARs que ele altera. O código consultado não demonstra que os mesmos valores ou estruturas existam na build Steam x64 do usuário.

A classe também guarda uma referência a `partymigrate_timeoutmax`; no toggle consultado, ela não é alterada.

**Decisão**
- É a melhor referência de alto nível para descobrir que parâmetros outros autores associaram ao Force Host.
- Há conflito entre fontes: MW2 Lobby Tools ativa `requireOpenNat=true` durante o toggle; Ultimate usa `false`. Portanto, não devemos assumir que esse DVAR, sozinho, força a eleição do host.
- Nenhum offset ou estrutura do projeto será copiado. Não foi localizado arquivo de licença no caminho raiz examinado; por isso não copiar trechos de código-fonte.

## 4. MW2KT — referência de protocolo e jogadores

Fonte enviada pelo usuário: `MW2KT-master.zip`.

**Campos e enquadramento observados**
- O parser documenta o payload começando pelo marcador `FF FF FF FF 30 "partystate" 00`.
- No objeto `PckPartystate`, o tipo do pacote é lido no offset 20 e `PlayerCount` no offset 21.
- A implementação distingue pacote completo `0x?4`, primeira parte `0x?8` e continuação `0x?9`, olhando o nibble menos significativo.
- A primeira parte usa offset inicial 130 para os registros; a continuação começa no offset 22.
- Os registros incluem nome, SteamID, IP interno/externo, portas, PartyID, nível e prestígio.
- O tamanho descrito para cada registro é 73 ou 74 bytes, mais o nome UTF-8 terminado em NUL.
- Ao combinar partes, a implementação elimina duplicados pelo SteamID.

**Limitações encontradas**
- A leitura da string terminada em NUL não protege todas as leituras de índice contra um buffer malformado/truncado.
- O parser da continuação não reconstitui o IP do host a partir daquele pacote; a classe de jogador recebe `HostIP_ext` nulo nessa via e, portanto, a comparação `IsHost` pode marcar os jogadores da continuação como não-host.
- A lista temporária da primeira parte não é limpa no fluxo consultado, o que pode permitir combinar uma continuação com uma primeira parte antiga.
- O handler usa um deslocamento fixo de 42 bytes para chegar ao payload UDP, assumindo Ethernet + IPv4 sem opções + UDP. Isso não cobre todas as variações de VLAN/IHL.

**Decisão**
- Reutilizar a descrição dos campos e a ideia de deduplicação por SteamID como referência de protocolo.
- Manter o parser atual do Lobby Admin como implementação principal e validar com capturas reais; não transplantar cegamente offsets nem as limitações do parser MW2KT.
- A captura atual do nosso projeto já trata fragmentos IPv4 no caminho de rede e deve continuar sendo a fonte dos bytes de payload.

## 5. GRIIM MW2 Force Host

Fonte pública consultada: [GRIIM-MW2-Force-Host](https://github.com/josh155/GRIIM-MW2-Force-Host).

O repositório consultado expõe `Default.ini` com opções como `InstantForceHost`, `CountdownForceHost`, `MaxClients=18`, `EasyLobbies` e `AntiNoob`. O conteúdo consultado não revela a rotina interna que implementa essas opções. Nomes de configuração não são prova de mecanismo nem de compatibilidade.

## 6. Matriz de reaproveitamento

| Área | Referência mais útil | O que pode ser reaproveitado | O que não pode ser transportado |
|---|---|---|---|
| Nomes de DVAR e hipóteses de Force Host | Ultimate + MW2 Lobby Tools | Lista de parâmetros e pontos a investigar | Endereços, estruturas e valores como regra universal |
| Migração | MW2 Lobby Tools + strings do binário alvo | Nomes e fluxo de pesquisa | Patches de salto x86 e comandos não validados |
| Descoberta de jogadores | MW2KT | Layout documentado, campos e deduplicação por SteamID | Parser sem bounds checks e offsets sem validação |
| Host atual do lobby | MW2KT + captura própria | Comparação de IPs como pista auxiliar | Inferência de host apenas por coincidência de IP em toda situação |
| Force Host em Steam x64 | Scanner e validação do nosso alvo | Somente resultados que casem com o hash exato | Qualquer RVA/offset de IW4x ou de executáveis x86 |

## 7. Segurança e limites da auditoria

- Os ZIPs foram listados e os arquivos-fonte relevantes foram lidos estaticamente; nenhum executável desses arquivos foi iniciado.
- Foram observadas operações de escrita de memória e patches de código nos projetos cuja função é alterar o jogo. Isso é comportamento esperado para essas ferramentas, mas representa risco de crash e incompatibilidade.
- O MW2KT usa `WebClient` para consultar páginas públicas do Steam por HTTP para avatar/país; isso é tráfego de rede visível no código, não evidência por si só de malware.
- Esta análise não é uma certificação antimalware dos executáveis/binários compactados nem substitui análise dinâmica em ambiente isolado.

## 8. Próximo passo técnico

O scanner do Lobby Admin foi ampliado para:
1. procurar strings/DVARs no módulo;
2. verificar referências RIP-relative diretas com Capstone;
3. procurar ponteiros nativos alinhados em páginas legíveis não-executáveis que apontem exatamente para essas strings;
4. procurar, na mesma passagem Capstone, instruções RIP-relative para esses slots (uma indireção);
5. identificar no relatório a versão do scanner, o formato, o commit de origem e o SHA-256 do executável do scanner.

A saída continua sendo triagem estática somente leitura. Uma referência direta ou indireta a uma string não prova leitura do valor do DVAR nem participação na eleição do host. O Force Host para a build Steam x64 permanece sem alvo confirmado até validar função, ABI, estrutura e fluxo de chamadas no hash exato.


## 9. Resultado do relatório automático 2026-12-06 — scanner 2.0.0

Relatório analisado: `MW LOBBY ADMIN - RELATORIO AUTOMATI.txt`, produzido em 2026-12-06 às 15:56:51 (hora local do relatório).

### Proveniência e identidade

- Scanner: `2.0.0 (Capstone + ponteiros indiretos)`, formato 2, commit fonte `82ce0beedd37`.
- SHA-256 do executável do scanner: `782f0d2d36f185b227fcace61480d63140f87586f4b405ee62b2c5e4dd0476ce`.
- Processo alvo: PID 18588, `iw4mp.exe`, SHA-256 esperado confirmado: `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`.
- Base do módulo nesta execução: `0x7ff6a8680000`; imagem `0x952c000`.
- Perfil legado x86 corretamente recusado, sem escrita.

### Roster / tráfego

- Captura Npcap aparece ativa; interface selecionada é Realtek Gaming GbE Family Controller.
- Último `partystate` tem aproximadamente 123,8 segundos de idade.
- O relatório contém apenas dois pacotes `0x?9` acumulados, sem a primeira metade `0x?8` nem pacote completo `0x?4`; 4 jogadores decodificados de um roster parcial, com `PlayerCount=14`.
- Nenhum IP interno dos quatro jogadores coincide com o IPv4 Realtek local `192.168.0.207`.
- Dois SteamIDs distintos compartilham o endpoint público `216.58.199.78:28960`; o aplicativo corretamente mantém o grupo ambíguo em vez de atribuir o endpoint a um único nickname.
- Na janela de 132 s, há 936 bytes enviados pelo PC para esse endpoint, 378 bytes para outro e 45 bytes para outro; o relatório não observou bytes recebidos desses peers. Portanto, não há candidato bidirecional único, e o ranking não identifica host.
- As 49 entradas de sockets Windows são um snapshot; muitas são portas UDP locais vinculadas a `0.0.0.0`, não peers remotos confirmados.

### Novas evidências estáticas do executável x64

- Capstone encontrou 55 referências RIP-relativas diretas a nomes de strings/DVARs; 12 funções .pdata únicas foram associadas; não foi encontrada referência RIP indireta de uma etapa de ponteiro nativo.
- A rotina de registro/inicialização em RVA `+0x10a740` contém 31 referências diretas a DVARs de party, matchmaking e migração. Entre elas estão `party_IAmSelected`, `party_connectTimeout`, `party_minplayers`, `party_maxplayers`, `party_maxTeamDiff`, `bandwidthtest_enable` e os `partymigrate_*`. Isso comprova a associação dos nomes com o caminho de registro/inicialização, não o uso posterior dos valores na eleição de host.
- A rotina em RVA `+0x292600` contém referências diretas a `xblive_privatematch`, `xblive_hostingprivateparty` e `requireOpenNat`. O código prepara `RCX` com o nome de cada DVAR e chama o helper interno em RVA `+0x1b4840`; para `requireOpenNat`, a instrução imediatamente antes da chamada é `mov dl, 1`; para `xblive_hostingprivateparty` e `xblive_privatematch`, o caminho observado prepara `EDX=0`. Isso sugere parâmetros booleanos de registro/default, mas a assinatura e a ABI do helper ainda não estão identificadas. Não tratar isso como prova de valor atual ou de efeito na eleição.
- A string `party_hostmigration` foi encontrada, mas não aparece na lista de referências diretas emitidas pelo código executável neste relatório. `party_host`, `Live_CanHostServer` e `CanHostServer` não foram encontrados como strings pesquisadas.
- `Dvar_FindVar` não foi validado: o hit bruto cruza o limite de uma faixa .pdata e foi corretamente rejeitado como assinatura de função.
- A assinatura de `PartyHost_Frame` é única e coincide com entrada .pdata em RVA `+0x10fe70`; Capstone decodificou 81/81 bytes, 3 CALLs diretos e nenhum operando RIP-relative a string pesquisada dentro da própria rotina. Ela chama `+0x23ca30`, `+0x23ca40` e `+0x23c6b0`.
- A rotina compara `qword ptr [RDI+0x1800]` com `RAX` e testa `dword ptr [RDI+0x1870]` após as chamadas auxiliares. Os papéis dos campos e a estrutura apontada por RDI ainda não estão identificados para este hash x64. Não copiar layout x86 para interpretar esses offsets.
- A cadeia de estrutura comunitária `g_lobbyData` foi rejeitada em tempo de leitura: o primeiro campo observado aponta para a string somente leitura `gameSession`, e não para um objeto SessionData gravável. O probe não leu `publicSlots` nem escreveu memória.

### Interpretação operacional

- O marcador do scanner resolve a ambiguidade dos relatórios anteriores: este relatório foi produzido pelo scanner 2.0.0 esperado.
- O resultado de zero referências indiretas é um resultado limitado da técnica implementada; não exclui ponteiros não alinhados, tabelas de RVA, ponteiros codificados, lookup por hash ou acesso por registrador.
- A mensagem de teste anterior `[FALHOU] Force Host automatico bloqueado` não representava falha do produto: era apenas a constatação de que a automação de escrita permanecia desativada. O gerador de relatório foi ajustado para exibir isso como `[INFO]`, fora da contagem de falhas.
- O scanner agora imprime uma tabela por DVAR com contagens de strings, XREF RIP direto e XREF indireto, evitando que uma seção “sem XREF” fique vazia e ambígua.
- O relatório acrescenta a observação explícita dos acessos a `RDI+0x1800` e `RDI+0x1870`, com ressalva de que os papéis e o layout x64 continuam pendentes.

### Próxima tarefa estática recomendada

Em vez de procurar apenas referências às strings, seguir o retorno dos helpers de registro: cada chamada de registro retorna um ponteiro em RAX, que a rotina `+0x10a740` grava em slots globais RIP-relative. A próxima etapa deve mapear esses slots e procurar referências de código a eles, em particular para `party_IAmSelected`, `requireOpenNat`, `bandwidthtest_enable` e os parâmetros `partymigrate_*`. Isso oferece uma ligação melhor entre “DVAR registrado” e “DVAR efetivamente consultado”, sem modificar o processo. A identidade/ABI dos helpers ainda deve ser provada antes de qualquer uso para hook ou escrita.


## 10. Melhorias planejadas para a versao seguinte

- O scanner correlaciona LEA RCX para nomes de DVAR, CALL direto e armazenamento subsequente de RAX em slot global RIP-relative, com limite de oito instrucoes e cancelamento se RAX/RCX forem sobrescritos.
- Depois identifica referencias RIP-relative do codigo executavel aos slots globais, registrando RVA, instrucao e funcao `.pdata` proprietaria quando disponivel. Isso demonstra referencia ao slot, nao prova isolada de uso na eleicao de host.
- O teste Capstone inclui uma sequencia sintetica de registro para validar o calculo do slot global.
- O botao `SALVAR TXT` exporta o ultimo relatorio completo em UTF-8 com dialogo para escolher local e nome.
- O Force Host x64 fica bloqueado em dois niveis (UI e DLL) enquanto nao houver validacao independente da ABI dos acessores DVAR, semantica/ABI de PartyHost_Frame e layout PartyData/SessionData no SHA-256 exato. O bloqueio impede a instalacao do hook e as escritas associadas.


## 11. Referência x64 adicional — Croella/all-source (2026-12-06)

Fonte consultada no commit [068af9a05514cc42d802f6067d779d0ddd2e5f12](https://github.com/Croella/all-source/commit/068af9a05514cc42d802f6067d779d0ddd2e5f12), em `IW4 CONTROLLER/iw4mp/iw4mp-lobbytools`. O projeto declara configurações x64 e contém uma implementação específica de IW4 multiplayer. Isso torna a fonte mais próxima do alvo do que ferramentas antigas Win32/x86, mas ela não publica o SHA-256 do executável do usuário nem comprova, por si só, que foi compilada contra o mesmo BuildID.

### PartyHost_Frame: correspondência cruzada forte

- [`symbols.h`](https://github.com/Croella/all-source/blob/068af9a05514cc42d802f6067d779d0ddd2e5f12/IW4%20CONTROLLER/iw4mp/iw4mp-lobbytools/common/game/symbols.h) declara a assinatura `44 89 44 24 ? 89 54 24 ? 57` como `PartyHost_Frame`, com protótipo `void(PartyData*, int localControllerIndex, int localClientNum)`.
- O relatório Steam x64 de 2026-12-06 encontra a mesma assinatura uma única vez em RVA `+0x10FE70`, exatamente no início de uma entrada `.pdata` de `0x51` bytes, com `UNWIND_INFO` estruturalmente coerente; Capstone decodifica 81/81 bytes. A coincidência de assinatura, limite de função e tamanho de rotina dá sustentação forte à identificação do candidato e ao protótipo comunitário.
- Ainda não é prova absoluta de identidade entre builds nem de todos os detalhes da ABI. A confirmação final exige observar argumentos/chamadores no alvo exato e comparar a assinatura completa em outra execução do hash conhecido.

### Estratégia de matchmaking publicada (não é garantia de host)

Em [`serenity/partyhost.cpp`](https://github.com/Croella/all-source/blob/068af9a05514cc42d802f6067d779d0ddd2e5f12/IW4%20CONTROLLER/iw4mp/iw4mp-lobbytools/serenity/partyhost.cpp), o wrapper do projeto altera os campos `current` dos DVARs antes de chamar o `PartyHost_Frame` original. No ramo ativado, a fonte define:

- `party_connectTimeout = 0`
- `party_matchedPlayerCount = party_maxplayers`
- `party_searchPauseTime = 0x7FFFFFFF`
- `party_maxTeamDiff = 18`
- `party->session->dyn.publicSlots = party_maxplayers`

No ramo desativado, a fonte atribui `party_connectTimeout = 1000`, `party_matchedPlayerCount = 4`, `party_searchPauseTime = 2000` e `party_maxTeamDiff = 1`. O trecho não restaura explicitamente `publicSlots` ao valor anterior. Esses valores são uma estratégia publicada para influenciar a busca/aceitação de lobby; não provam uma vitória garantida na eleição, e não foram aplicados ao executável do usuário.

A mesma fonte registra `force_host` por `Dvar_RegisterBool` em [`renderer.cpp`](https://github.com/Croella/all-source/blob/068af9a05514cc42d802f6067d779d0ddd2e5f12/IW4%20CONTROLLER/iw4mp/iw4mp-lobbytools/serenity/renderer.cpp). Portanto, `force_host` é um DVAR privado criado pelo mod, não um nome de DVAR stock esperado no `iw4mp.exe`.

### g_svsClientCount: novo sinal candidato, somente leitura

A fonte declara em [`symbols.h`](https://github.com/Croella/all-source/blob/068af9a05514cc42d802f6067d779d0ddd2e5f12/IW4%20CONTROLLER/iw4mp/iw4mp-lobbytools/common/game/symbols.h) uma assinatura de código que contém duas instruções RIP-relative:
- `mov eax, dword ptr [rip+disp32]` em `match+0xA`, resolvendo `g_svsClientCount` com deslocamento em `match+0xC` e fim da instrução em `match+0x10`;
- `lea rdx, [rip+disp32]` em `match+0x10`, resolvendo a base de `g_svsClients` com deslocamento em `match+0x13` e fim em `match+0x17`.

Em [`gscr.cpp`](https://github.com/Croella/all-source/blob/068af9a05514cc42d802f6067d779d0ddd2e5f12/IW4%20CONTROLLER/iw4mp/iw4mp-lobbytools/serenity/gscr.cpp), a função comunitária `gscr::IsHost()` simplesmente retorna `count && *count > 0`. Isso é uma pista de que, naquele projeto/build, o contador foi tratado como indicador de servidor local ativo. Não deve ser convertido automaticamente em “este computador é o host” sem confirmação empírica no MW2 Steam x64, em especial no estado de lobby e no estado de jogo.

O scanner 2.1.0 acrescenta uma verificação read-only dessa âncora: exige ocorrência única, início exato de faixa `.pdata`, assinatura integral dentro da faixa, `UNWIND_INFO` coerente e destino do contador em memória `READWRITE` antes de ler o inteiro. O relatório também resolve e exibe a base de `g_svsClients`, mas não lê os slots da matriz. O contador é marcado como plausível apenas entre 0 e 18. A verificação não instala hooks, não executa funções do jogo e não escreve memória.

### Referências comunitárias rejeitadas ou ainda não validadas

- A assinatura comunitária de `Dvar_FindVar` aparece como hit bruto no alvo, mas começa 10 bytes antes da entrada .pdata seguinte e só tem `0x0A` bytes disponíveis dentro da faixa, enquanto o padrão exige 14. É uma concatenação de duas entradas .pdata e permanece rejeitada; não usar esse endereço nem inferir ABI dele.
- A assinatura comunitária `g_lobbyData` resolve, no relatório do alvo, um slot cujo primeiro campo aponta para a string somente leitura `gameSession`. A cadeia `g_lobbyData -> PartyData -> SessionData` não foi validada; o offset comunitário `SessionData +0x22C` para `publicSlots` está invalidado nessa cadeia e não pode ser lido ou escrito.
- A estrutura `dvar_t` da referência comunitária coloca `current` em `+0x10`, mas a estrutura local não tem prova independente suficiente para esse hash. Nenhum offset de `dvar_t`, `PartyData` ou `SessionData` será usado para escrita até haver confirmação por disassembly e leitura dinâmica controlada.

### Próxima validação

1. Executar o scanner 2.2.0 com `iw4mp.exe` em estados distintos (jogo em execução sem roster, dentro de uma sala com jogadores e lobby com roster completo), mantendo o SHA-256 do executável confirmado.
2. Comparar quantidade de ocorrências, proprietário `.pdata`, UNWIND_INFO e valor read-only de `g_svsClientCount` entre os três estados.
3. Usar a análise de corpos consumidores da versão 2.2.0 para seguir as referências de `party_minplayers`, `party_matchedPlayerCount`, `party_searchPauseTime`, `party_maxTeamDiff` e `party_connectTimeout`; verificar quais instruções realmente desreferenciam o objeto DVAR e quais condições controlam os caminhos.
4. Só então reavaliar layout/ABI e o caminho de eleição inicial do host. O gate Force Host continua fechado.



## 12. Scanner 2.2.0 — disassembly das funções consumidoras de DVAR

A versão 2.2.0 avança do inventário de XREFs para o contexto do código que acessa os slots globais dos DVARs. O scanner continua estritamente read-only e acrescenta estas etapas:

- Agrupa referências RIP-relative a slots DVAR que estejam fora da rotina de registro, usando o início da faixa .pdata proprietária como identidade da função.
- Ordena as funções pelo número de nomes DVAR distintos referenciados e, em seguida, pela quantidade de referências ao slot. O relatório limita a saída às 20 primeiras funções para manter o tamanho controlado.
- Para cada função selecionada, valida a faixa .pdata, o limite de tamanho de 64 KiB e a coerência estrutural do UNWIND_INFO antes de ler e decodificar o corpo completo com Capstone.
- Também decodifica com Capstone o corpo completo de PartyHost_Frame e dos alvos CALL que tenham faixa .pdata única e UNWIND_INFO estruturalmente coerente. Alvos leaf sem faixa .pdata continuam como bytes candidatos, sem expansão presumida de limite.
- Exibe instruções RIP-relative que apontam aos slots DVAR, instruções relevantes adjacentes e chamadas diretas decodificadas sequencialmente. Cada destino de CALL é marcado apenas quanto à existência de uma faixa .pdata única.
- Limita a saída a 48 instruções relevantes e 20 chamadas diretas por função. Falhas de leitura, disassembly incompleto e UNWIND_INFO inválido são reportados, não tratados como sucesso.

### Funções prioritárias já identificadas pelos XREFs do relatório anterior

Os seguintes pontos são inícios de funções .pdata que referenciam slots DVAR, ainda sem semântica atribuída:

| RVA da função | DVARs associados pelos slots |
|---|---|
| +0x10FEE9 | party_minplayers, party_matchedPlayerCount |
| +0x10EBBD | party_minplayers, party_maxTeamDiff |
| +0x111793 | party_searchPauseTime |
| +0x10439D, +0x109B40 | party_connectTimeout |
| +0x261FD0 | party_IAmSelected |

A presença desses XREFs mostra que o código alcança o slot que guarda um ponteiro DVAR. A nova etapa precisa mostrar, no corpo da função, se esse ponteiro é desreferenciado, qual campo é consultado e quais branches/calls são dependentes do valor. Mesmo uma leitura confirmada do campo current não prova, isoladamente, que a rotina decide o vencedor da eleição de host: pode fazer parte de timeout, filtragem, composição de lobby, matchmaking ou migração.

### Interpretação e bloqueios mantidos

- O nome do campo current não é presumido a partir de layouts de IW4x ou de projetos x86. Até a estrutura ser validada no hash exato, o relatório só classifica instruções e offsets observados.
- Um CALL direto identificado por limites de instrução e uma entrada .pdata é uma relação de fluxo estático; não é prova de que aquele callee execute sempre ou tome uma decisão de host.
- A ordem de prioridade serve para escolher quais corpos inspecionar, não é uma classificação funcional automática.
- O scanner não lê nem escreve objetos DVAR por offsets presumidos, não invoca funções do jogo, não instala hook e não altera memória.
- Permanecem pendentes a validação independente da ABI dos acessores DVAR, o layout efetivo PartyData/SessionData/Dvar e o algoritmo de eleição inicial do host. O gate Force Host continua fechado.


## 13. Scanner 2.3.0 — correção dos alvos de registro DVAR

A captura de 2026-12-06 contém um erro de classificação que foi corrigido no scanner 2.3.0.

- A função de inicialização em RVA `+0x292600` contém chamadas diretas para `+0x274840` e `+0x274D50`, além de chamadas para outros helpers. No trecho que registra `requireOpenNat`, a sequência prepara `RCX=&requireOpenNat`, `DL=1` e `R8D=0x2000`, então executa `CALL rel32` cujo destino é `+0x274840`.
- A sonda antiga `+0x1B4840` não é esse destino: ela está dentro da faixa `.pdata` `+0x1B46B4..+0x1B486C`, não no início de uma função. As sondas `+0x1B4D50` e `+0x1B50F0` também eram endereços interiores de outras faixas, não os destinos de chamada vistos no código de inicialização.
- O scanner 2.3.0 substitui essas sondas por `+0x274840`, `+0x274D50`, `+0x2750F0` e `+0x3168B0`, todos agora tratados como candidatos a resolver pela faixa .pdata e pelo UNWIND_INFO do executável exato. O padrão de argumentos do call para `+0x274840` é compatível com o protótipo comunitário de `Dvar_RegisterBool` (`RCX` nome, `DL` valor booleano, `R8W` flags e `R9` descrição); o call para `+0x274D50` prepara `RCX` nome, `EDX` valor padrão, `R8D` mínimo e `R9D` máximo, compatível com `Dvar_RegisterInt`. Isso é uma correspondência de ABI provável, não uma identificação validada até confirmar a entrada `.pdata`, o prólogo e o corpo completo desses destinos no executável exato. O scanner também eleva o limite da listagem de consumidores DVAR de 20 para 40 funções, cobrindo as 37 funções únicas detectadas na captura, inclusive as que antes ficavam fora do relatório.
- O código consumidor em `+0x10EBBD` carrega o ponteiro do slot global de `party_minplayers` e compara uma contagem com o DWORD em `[DVAR+0x10]`. O corpo também referencia `party_maxTeamDiff`. Isso demonstra leitura efetiva de um campo no objeto DVAR nessa função, e não apenas presença da string.
- A função `+0x114090` lê os slots de `partymigrate_cpuBonusThreshold` e `partymigrate_cpuBonusPing`; o relatório mostra a desreferência do campo `+0x10` no fluxo de cálculo. Isso fornece evidência adicional, independente da referência comunitária, de que esse deslocamento contém o valor corrente para esses objetos consultados.
- Essas leituras não validam automaticamente todos os tipos de DVAR nem identificam a eleição inicial do host. A função `+0x10EBBD` ainda precisa ser classificada pelo call graph e pelo contexto de seus chamadores; os consumidores de migração permanecem separados.
- A próxima captura deve ser produzida com scanner 2.3.0 e o mesmo SHA-256 do jogo. O objetivo é inspecionar os corpos completos dos alvos reais `+0x274840` e `+0x274D50`, verificar os chamadores e seguir os DVARs de NAT/seleção sem assumir que um registro de DVAR seja uma rotina de eleição.
- Nenhum endereço foi usado para escrita. O scanner permanece read-only, e o gate de Force Host continua fechado.


### Próximo alvo semântico: party_IAmSelected

O relatório anterior identificava uma referência fora da rotina de registro para o slot de `party_IAmSelected`, associada ao RVA de função `+0x261FD0`, mas essa função não aparecia entre as 20 primeiras selecionadas pelo limite antigo. O scanner 2.3.0 passa a emitir até 40 consumidores (o relatório atual detectou 37), para que essa referência seja examinada junto das rotinas de busca e migração. O nome sugere um estado de seleção, mas não deve ser interpretado como “host eleito”. Referências públicas históricas descrevem `party_IAmSelected` como “jogador atualmente selecionado” nos party feeders/UI, e `party_matchedPlayerCount` como limite de jogadores encontrados antes de revelar nomes reais. `party_maxTeamDiff` é descrito como diferença máxima entre equipes antes de iniciar a partida; `party_searchPauseTime`, como intervalo mínimo entre buscas. Essas descrições são pistas semânticas históricas, não contrato da build Steam x64, mas tornam ainda menos justificável classificar esses DVARs como algoritmo de eleição. Fontes de referência: https://www.gamerconfig.eu/commands/call-of-duty-modern-warfare-2/ e https://www.fcuk.org.uk/forum/mod%27s-general-forum/3538-mw2-full-command-list.


### Reclassificação semântica de party_IAmSelected

A descrição pública histórica de `party_IAmSelected` é estado do jogador selecionado em party feeders/UI, não o vencedor da eleição do host. A função associada ao slot `+0x261FD0` deve, portanto, ser investigada inicialmente como caminho de interface/seleção de jogador. Não é mais uma prioridade de host election sem evidência adicional.


### Fluxo de controle de PartyHost_Frame

O corpo observado de `PartyHost_Frame` (`+0x10FE70..+0x10FEC1`) contém três CALLs diretos e branches condicionais que convergem para o destino `+0x1106D0`. Esse destino fica fora da faixa .pdata de `PartyHost_Frame`, portanto deve ser tratado como outro bloco/função até a tabela .pdata do executável confirmar sua identidade. O scanner 2.3.0 adiciona `+0x1106D0` às sondas de corpo completo para inspecionar sua faixa, UNWIND_INFO, branches e CALLs. Isso é um passo de call-graph; ainda não prova que o destino seja eleição inicial do host.


## 14. Evidência adicional: campos de capacidade da sessão e consumidores

A captura-base anterior (scanner 2.2.0, executável com SHA-256 de referência) contém um achado estático mais forte sobre os campos `+0x228` e `+0x22C` do que a antiga correspondência apenas comunitária:

- A função `+0xFC2DF` obtém diretamente o endereço de dados RIP-relative `+0x94DAAB0` e grava DWORDs em `[base+0x228]` e `[base+0x22C]`. Os valores são calculados a partir de objetos DVAR, incluindo `party_maxplayers`, e de outro objeto consultado via slot global `+0x94D8620`.
- A função `+0xFE232` repete o mesmo padrão de inicialização: grava `+0x228` e `+0x22C` na mesma base global `+0x94DAAB0`, também usando `party_maxplayers` e outro valor DVAR.
- A função `+0x111260` lê os dois campos de um objeto recebido indiretamente por `[rbx]`, soma `[object+0x228] + [object+0x22C]` e usa o resultado em chamadas/contagens posteriores.
- A concordância entre dois inicializadores independentes e um consumidor que soma os campos confirma que os dois offsets são campos inteiros de capacidade/contagem associados a uma estrutura de lobby/sessão. A correspondência de nomes com `privateSlots` e `publicSlots` da estrutura comunitária é plausível, mas ainda não está demonstrada apenas pelos bytes: a ordem semântica dos campos e a identidade do objeto global `+0x94DAAB0` permanecem por provar.
- Esse objeto global é obtido por LEA RIP-relative, portanto `+0x94DAAB0` é a base de dados referenciada pelo código, não o antigo slot `g_lobbyData` `+0xE58680`. Não confundir essas duas cadeias.
- A função `+0x10EBBD` lê `party_minplayers.current` como DWORD em `[DVAR+0x10]`, testa flags booleanas de outros DVARs e chama `+0x1106E0` em um caminho condicional. O destino de branch de `PartyHost_Frame` é `+0x1106D0`, dezesseis bytes antes desse CALL; a proximidade não prova que sejam a mesma função nem o mesmo bloco.
- A função `+0x114090` opera sobre entradas/valores de candidatos e aplica os parâmetros `partymigrate_cpuBonusThreshold` e `partymigrate_cpuBonusPing` em um cálculo com comparações e ponto flutuante. A classificação mais segura continua sendo lógica de pontuação/seleção de candidato à migração, não eleição inicial do host.
- A captura 2.2.0 em `main/relatorios.txt` contém somente 20 dos 37 consumidores DVAR. O scanner 2.4.0 manteve a cobertura ampliada para até 40 e adiciona corpos completos de `+0xFC2DF`, `+0xFE232`, `+0x111260`, `+0x1106E0`, além das sondas anteriores.
- O relatório 2.4.1 deve confirmar as entradas .pdata/UNWIND_INFO dessas funções e expandir os CALLs dos inicializadores para descobrir quem fornece o objeto DVAR consultado em `+0x94D8620`, qual rotina preenche a estrutura e se o objeto em `+0x94DAAB0` é compartilhado com o PartyData recebido por `PartyHost_Frame`.

### Estado da hipótese

Há agora evidência direta de que os campos `+0x228` e `+0x22C` armazenam parcelas de uma capacidade/contagem de lobby e são somados por um consumidor. Isso torna a trilha da estrutura de sessão muito mais promissora para validar o efeito do ajuste `publicSlots` do Force Host comunitário. Ainda não demonstra que alterar esses campos escolhe o host: a ligação entre esse objeto, a eleição inicial e o cabeçalho de host do protocolo precisa ser demonstrada separadamente. Nenhuma escrita foi executada.


## 15. Scanner 2.4.1 — referências de código aos globais da sessão

A investigação dos campos `+0x228/+0x22C` agora precisa separar três perguntas: quem referencia a estrutura global, quem referencia o slot `+0x94D8620` usado pelos inicializadores e em quais funções essas referências aparecem.

O scanner 2.4.1 acrescenta um passe limitado de XREFs RIP-relative para os dois alvos, somente quando o SHA-256 do executável corresponde exatamente ao perfil Steam x64:

- `module.base + 0x94DAAB0`: endereço global embutido no qual os inicializadores observados gravam os campos `+0x228/+0x22C`.
- `module.base + 0x94D8620`: slot global consultado pelos inicializadores, ainda sem identidade semântica confirmada.
- O passe examina somente páginas executáveis legíveis, limita a saída a 64 referências e resolve cada instrução para sua faixa `.pdata` proprietária.
- Para cada alvo, registra bytes da instrução, RVA de origem/destino, faixa `.pdata`, validade estrutural do `UNWIND_INFO` e atributos da página do alvo obtidos por `VirtualQueryEx`.
- Não segue ponteiros, não lê conteúdo arbitrário dos objetos, não chama funções do jogo e não escreve memória.

### Como interpretar a próxima captura

- Referências ao endereço `+0x94DAAB0` dentro de funções de inicialização, teardown ou atualização podem revelar o ciclo de vida do objeto; a instrução e o contexto da função devem ser examinados antes de atribuir significado.
- Referências a `+0x94D8620` podem mostrar se o slot é carregado, substituído ou compartilhado por mais de um caminho. A página de memória não identifica, sozinha, o tipo do objeto.
- Uma referência RIP-relative confirma apenas que uma instrução endereça aquele alvo. Ela não prova que o valor seja um ponteiro, que o objeto seja `PartyData`, nem que os campos sejam especificamente `privateSlots` e `publicSlots`.
- A ausência de referências também não prova ausência de uso: o código pode acessar o endereço por registradores, ponteiros derivados, cópias ou caminhos indiretos não cobertos por esse passe.

O objetivo da captura 2.4.1 é obter um mapa de referências estáticas para os dois globais e então correlacionar seus proprietários `.pdata` com os inicializadores `+0xFC2DF`/`+0xFE232`, o consumidor `+0x111260` e os caminhos de `PartyHost_Frame`. O gate Force Host permanece fechado.


## 16. Scanner 2.4.2 — validação dos XREFs a partir da entrada .pdata

A revisão do método de varredura identificou uma fonte potencial de falsos positivos: uma busca linear em páginas executáveis pode começar em bytes que não são uma fronteira real de instrução, especialmente perto de padding, tabelas embutidas ou regiões de código desalinhadas. Um resultado RIP-relative bruto, isoladamente, não deve ser promovido a referência confirmada.

O scanner 2.4.2 mantém a varredura rápida como triagem, mas aplica uma segunda verificação a cada candidato:

1. Localiza a faixa `.pdata` proprietária da instrução candidata e rejeita faixas ausentes ou ambíguas.
2. Rejeita funções vazias ou maiores que 64 KiB.
3. Exige `UNWIND_INFO` legível e estruturalmente coerente.
4. Lê o corpo completo da função a partir do início exato da faixa `.pdata`.
5. Executa novamente a decodificação x64 a partir dessa entrada e exige que a mesma instrução, no mesmo endereço, volte a apontar para o mesmo alvo RIP-relative.
6. Deduplica os pares instrução/alvo e reporta separadamente candidatas brutas, referências confirmadas e candidatas rejeitadas/não verificadas.

A triagem bruta é limitada a 2.048 candidatos; a verificação por função é limitada a 64 KiB e a 128 referências decodificadas por corpo. Isso reduz falsos positivos de alinhamento sem alegar que uma decodificação linear substitui análise de fluxo de controle completa. O relatório deve ser interpretado como evidência estática corroborada, não como prova semântica do tipo do objeto.

A versão 2.4.2 continua estritamente read-only. Nenhuma rotina do jogo é chamada e nenhum byte de memória do processo é escrito.


## 17. Engenharia reversa dos projetos Force Host de terceiros (código-fonte)

A análise dos arquivos enviados anteriormente encontrou dois mecanismos distintos. Esta é a primeira evidência concreta de alterações usadas por ferramentas de terceiros; não deve ser confundida com prova de compatibilidade com o executável Steam x64 atual.

### 17.1 MW2-Force-Host-main — escrita remota em endereço fixo

Arquivos examinados: `Force_Host_MW2/Form1.cs`, `Force_Host_MW2/SimpleClass.cs` e `Force Host MW2.csproj`.

- O projeto .NET está configurado explicitamente como `x86` (Debug e Release).
- O formulário define `host = 20135204`, isto é, endereço absoluto `0x01333D24`.
- A cada 500 ms, o timer reabre/atualiza o handle de `iw4mp.exe`, lê um DWORD em `0x01333D24`, soma `0x0C` ao valor lido e grava o DWORD `1` nesse endereço calculado por `WriteProcessMemory`.
- O botão OFF faz a mesma leitura e grava o DWORD `4` no endereço calculado.
- Em notação de ponteiro x86, a operação observada é: destino = `*(uint32_t*)0x01333D24 + 0x0C`; ON escreve `1`, OFF escreve `4`.
- Embora `Process_Handle` também obtenha `MainModule.BaseAddress`, o código mostrado não soma essa base ao endereço `0x01333D24`. Portanto, não é um RVA com relocação explícita: é um endereço absoluto fixo.
- O código não verifica o número de bytes efetivamente escritos, não valida o ponteiro calculado, não preserva o valor original e não confirma o estado do host. O OFF grava a constante `4`, não restaura o valor anterior.

**Conclusão:** encontramos o mecanismo de escrita da ferramenta, mas o código-fonte não nomeia o objeto apontado nem o campo em `+0x0C`. Como o programa é x86 e depende de endereço absoluto/pointer de 32 bits, não é seguro converter `0x01333D24` diretamente para o perfil Steam x64 (ASLR, ponteiros de 64 bits e outro layout). O próximo passo correto é identificar a estrutura/campo na build x86 para entender a intenção e, separadamente, localizar o equivalente por evidência na build x64.

### 17.2 MW2 Lobby Tools — comandos internos e DVARs

Arquivos examinados: `GameManager.cpp`, `address.h`, `Memory.cpp` e `MW2 Lobby Tools.vcxproj`.

- O projeto C++ também está configurado como `Win32`; `address.h` contém endereços fixos de estruturas e funções do IW4 MP x86.
- `GameManager::ToggleForceHost()` não altera um campo chamado `party_host`. Ele alterna comandos/DVARs:
  - ao ativar: `party_hostmigration 0`, `party_connectTimeout 1`, `party_minplayers 2`, `requireOpenNat = true`;
  - ao desativar: `party_hostmigration 1`, `party_connectTimeout 0`, `party_minplayers 1`, `requireOpenNat = false`.
- O projeto chama wrappers internos `IW4::CMD::ExecuteSingleCommand`, `IW4::DVAR::SetFromStringByName` e `IW4::DVAR::SetBoolByName`. Portanto, depende de código já carregado no processo e de endereços/ABI da build x86 usada pelo projeto.
- O comentário `FIXME` no método registra que o autor não considerava o toggle OFF confiável. Isso reforça que a sequência é uma estratégia de matchmaking/NAT/migração, não prova de controle direto da eleição inicial.
- O código-fonte também contém outras alterações de memória para recursos não relacionados ao Force Host; elas não devem ser copiadas para nosso scanner.

**Conclusão:** este segundo projeto confirma uma receita de influência sobre a busca e a migração de lobby. Ela é uma hipótese útil para comparar com os DVARs já mapeados no Steam x64, mas os valores x86 não devem ser aplicados automaticamente. Em particular, `party_hostmigration` e `party_connectTimeout` precisam ser validados no alvo exato e em contexto de matchmaking.

### 17.3 Consequência para a investigação Steam x64

As duas ferramentas não fornecem ainda uma implementação x64 pronta:

1. A primeira executa um patch de DWORD por ponteiro fixo x86 (`0x01333D24 -> +0x0C`).
2. A segunda altera quatro controles de matchmaking/NAT/migração através de funções internas de uma build Win32.
3. Nenhuma das duas fontes prova que `g_svsClientCount`, `party_IAmSelected` ou o DVAR `party_host` determine a eleição P2P inicial.
4. O alvo atual continua sendo o executável Steam x64 identificado pelo SHA-256 `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`. Endereços absolutos x86 e layouts comunitários não são transferíveis.

### 17.4 Próxima verificação técnica

A investigação deve agora comparar, sem escrita, a sequência de matchmaking do Steam x64 com os quatro DVARs usados por MW2 Lobby Tools e rastrear o destino de dados correspondente ao ponteiro x86 da primeira ferramenta. O scanner deve registrar valores e referências apenas por leitura; qualquer teste de alteração exige um perfil x64 validado, cópia/restauração comprovada do valor original e confirmação independente do cabeçalho Partystate. Até lá, o gate de runtime permanece fechado.


### 17.5 Cruzamento com o relatório Steam x64 já coletado

O relatório `main/relatorios.txt` do executável Steam x64 permite separar quais partes da receita Win32 ainda têm correspondência no alvo:

| Controle usado pela referência Win32 | Evidência no Steam x64 | Interpretação atual |
|---|---|---|
| `party_hostmigration` | A string aparece uma vez (RVA `+0x659A62B`), mas o passe de XREFs não encontrou referência direta/indireta; não foi inferido slot DVAR. | Não tratar como DVAR editável nem aplicar o comando x86. |
| `party_connectTimeout` | String presente, referência RIP direta e slot DVAR inferido em RVA `+0xE58538`. | Existe no alvo x64; seu efeito exato na eleição ainda não foi demonstrado. |
| `party_minplayers` | String presente, referências RIP e slot DVAR inferido em RVA `+0xE58488`; consumidor em `+0x10EBBD` compara o valor atual com a contagem de jogadores. | Atua em lógica de busca/partida; não é, isoladamente, prova de seleção de host. |
| `requireOpenNat` | Duas strings, referência RIP e inicializador em `+0x292600`; a chamada de registro em `+0x2928B5` recebe `DL=1` antes de chamar `+0x274840`. | DVAR booleano registrado com default `true` nesta build. A semântica operacional e o sentido desejado para Force Host ainda exigem validação. |
| `party_host` | Nome não encontrado no inventário de strings/DVARs do alvo. | Não existe evidência para tentar definir esse nome no executável Steam x64. |

O mesmo relatório registra que referências de terceiros divergem sobre `requireOpenNat`: MW2 Lobby Tools usa `true` ao ativar sua opção, enquanto outra referência pública Scoudcorp/Ultimate descreve `false`. Logo, não escolher um valor com base apenas em uma receita comunitária.

A rotina `+0x292600` inicializa vários controles relacionados a `xblive_privatematch`, `xblive_hostingprivateparty` e `requireOpenNat`; isso é evidência de configuração de privacidade/NAT da party. Ainda não é evidência de que essa rotina execute a eleição inicial do host.

**Resultado do cruzamento:** três controles Win32 têm correspondência nominal no Steam x64 (`party_connectTimeout`, `party_minplayers`, `requireOpenNat`); `party_hostmigration` não foi confirmado como DVAR ativo e `party_host` não foi encontrado. A trilha mais promissora agora é seguir os consumidores x64 desses três slots e determinar em que fase do matchmaking cada um é lido, sem fazer alterações.


### 17.6 Scanner 2.4.3 — rastreamento do slot de requireOpenNat

O disassembly já presente no relatório permite resolver o slot de ponteiro do DVAR `requireOpenNat` sem adivinhar um offset de estrutura:

- Em `+0x2928AC`, o código prepara `RCX=&requireOpenNat` e `DL=1), chama `+0x274840` e, em `+0x2928BA`, armazena o RAX retornado em um slot RIP-relative.
- Recalculando o displacement da instrução de store com seu endereço e tamanho, o destino é RVA `+0x65981C0`. Essa é a localização do slot global que recebe o ponteiro retornado pelo registro; não é o objeto DVAR em si.
- O scanner 2.4.3 inclui esse RVA na varredura RIP-relative limitada e read-only já usada para os globais da sessão. Cada candidato continua exigindo proprietário .pdata, UNWIND_INFO coerente e redissembly desde a entrada da função.
- O objetivo é encontrar os consumidores que carregam o ponteiro do DVAR, suas funções proprietárias e o contexto em que o valor atual é lido. A simples referência ao slot ainda não demonstra que o DVAR participe da eleição de host.

O scanner não escreve no slot, não segue o ponteiro retornado e não altera o valor de `requireOpenNat`. A interpretação dos resultados deve distinguir referências ao slot (ponteiro do DVAR) de acessos ao campo `current` do objeto DVAR.


### 17.7 Confirmação do binário distribuído dentro do projeto

O arquivo `MW2 Force Host.zip` incluído no repositório de terceiros contém `Force Host MW2.exe`. A inspeção estática do cabeçalho PE (sem executar o programa) confirmou:

- Machine: `0x014C` (Intel 386 / PE32).
- Optional Header Magic: `0x010B` (PE32, não PE32+).
- SHA-256 do executável extraído: `6f98d6a857c3d54bc182b25bd5bf8c2d6f5c80e01be2aae25a8340757443acae`.

Isso confirma no binário distribuído a arquitetura x86 já indicada pelo projeto .NET. A rotina com endereço `0x01333D24` não é um caminho x64 oculto: ela pertence a um utilitário PE32 e não pode ser reutilizada como endereço literal no processo Steam x64.


## 18. IW4x x64 funcional — referência principal e correspondência no alvo Steam

### 18.1 Port x64 confirmado

O commit oficial `iw4x/iw4x-client@9c71fabef3bba056863d8b9ac38f10224908ea1b`
(24/11/2026, **Add x64 support**) alterou a compilação para `x64`/`x86_64`.
O código atual define `BASEGAME_NAME = "iw4mp_steam.exe"`, usa ImageBase preferida
`0x140000000` e contém endereços x64 de 64 bits em `Party.cpp` e `Network.cpp`.
A referência passa a ser tratada como uma implementação x64 funcional, não como
uma receita x86 especulativa.

Fontes:
- https://github.com/iw4x/iw4x-client/commit/9c71fabef3bba056863d8b9ac38f10224908ea1
- https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Party.cpp
- https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Network.cpp
- https://github.com/iw4x/iw4x-client/blob/main/src/DllMain.cpp
- https://github.com/iw4x/iw4x-client/blob/main/src/STDInclude.hpp

### 18.2 Correspondência direta já observada no iw4mp.exe do usuário

O relatório do executável Steam, SHA-256
`926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`,
contém uma correspondência de bytes relevante para a receita x64:

- Função consumidora .pdata: RVA `+0x10EBBD` até `+0x10ED71`.
- Em RVA `+0x10EC64`, Capstone decodifica `0F 84 CD 00 00 00`
  (`je +0xCD`).
- O código IW4x x64 escreve `0xEB` no endereço preferido `0x14010EC66`,
  que corresponde ao RVA `+0x10EC66`.
- Portanto, `+0x10EC66` **não é o início de uma instrução**. É o primeiro byte
  do deslocamento rel32 da instrução Jcc que começa em `+0x10EC64`.
  O pré-byte observado é `CD`; a referência troca-o por `EB`. Isso altera
  o destino do branch de `+0x10ED37` para `+0x10ED55`.

A validação antiga do nosso perfil classificava incorretamente `+0x10EC66`
como início de um salto condicional curto. Foi substituída por uma validação
Capstone da instrução completa de seis bytes, do endereço de instrução
`+0x10EC64`, da posição exata do byte a alterar e do pré-byte
`0F 84 CD 00 00 00`.

### 18.3 Receita principal do Party.cpp x64

| Endereço preferido | Ação do IW4x | Função/propósito no comentário-fonte |
|---|---|---|
| `0x140426830` | DWORD = 1 | NAT aberto |
| `0x14010EC66` | byte = `EB` | Alterar o byte baixo do deslocamento rel32 do Jcc |
| `0x140109A69` | 5 bytes NOP | `PartyMigrate_Frame` |
| `0x14010688D` | byte = `EB` | `PartyClient_HostTimedOut` |

A neutralização da migração não força a eleição inicial deste computador.
Ela também significa que, se o host atual cair, a sessão pode terminar em vez
de migrar para outro jogador. O perfil Steam principal guarda os bytes originais
e só restaura uma alteração quando os bytes atuais ainda correspondem aos
bytes escritos por este aplicativo.

### 18.4 Outros pontos x64 descobertos em Party.cpp

A fonte atual do IW4x inclui ainda pontos relacionados a timeout/entrada de lobby:

| RVA | Ação na fonte x64 | Comentário |
|---|---|---|
| `+0x110214` | byte = `EB` | Timeout de membros; no x64 o caminho está inline em `PartyHost_Frame` |
| `+0x107310` | 5 bytes NOP | chamada de `Steam_JoinLobby` que provoca migração |
| `+0x10731F` | byte = `EB` | branch associado à entrada no lobby Steam |

Esses três pontos foram adicionados ao scanner de diagnóstico .pdata/Capstone
como **somente leitura**. Ainda não fazem parte do conjunto de escritas da
opção principal; a próxima saída do scanner deverá confirmar seus bytes,
funções proprietárias e UNWIND_INFO antes de qualquer promoção ao perfil.

A fonte `Network.cpp` contém ainda ajustes do contexto IWNet do IW4x, como
`NET_IsNatPunchReady` retornar true, estado de login/IP detection e desativação
de UPnP. Eles não foram incorporados automaticamente ao perfil Steam: são
uma camada de compatibilidade de rede mais ampla, distinta do DWORD NAT e dos
três pontos de migração em `Party.cpp`.

### 18.5 Prioridade de elegibilidade — Live_CanHostServer

O repositório Scoudcorp/Ultimate contém um detour Win32/x86:
`CanHostServerFunction = bool (*)(int numplayers)`, endereço antigo
`0x5C7430`, e o hook devolve `true`. O projeto está configurado como
`Win32`; esses endereço e ABI não podem ser copiados como endereço x64.

Essa linha fica como **PRIORIDADE 1** de engenharia reversa: localizar a
equivalência x64 da decisão de elegibilidade, possivelmente com nome diferente
ou inline. O inventário de strings do iw4mp.exe não encontrou literalmente
`Live_CanHostServer` nem `CanHostServer`; isso não prova inexistência da
lógica, mas impede um hook por nome/endereço adivinhado.

O perfil NAT aberto + bloqueio de migração fica como **PRIORIDADE 2** e já
possui um pré-byte de branch diretamente confirmado no relatório Steam.
As duas prioridades são complementares, mas não equivalentes: elegibilidade
positiva permite hospedar; NAT aberto melhora a condição de conectividade;
bloqueio de migração conserva o host escolhido, mas nenhum destes sozinho
garante a eleição inicial.

### 18.6 Proteções de runtime e ASLR

- O hash do arquivo continua exigindo correspondência exata com o SHA-256 acima.
- `SizeOfImage` esperado: `0x952C000`.
- A ImageBase do cabeçalho PE é validada contra a base preferida
  `0x140000000` ou, se refletida pelo loader/fixture, contra a base viva
  reportada por `MODULEINFO`.
- Todos os endereços de runtime são calculados como
  `module.base + RVA`; VA preferida não é reutilizada como VA do processo.
- Cada patch precisa pertencer a uma única função .pdata, ter UNWIND_INFO
  estruturalmente válido e passar na validação específica da instrução/pré-byte.
- O perfil pergunta confirmação explícita antes de escrever; o cancelamento
  não altera memória.
- Os pontos extras `+0x110214`, `+0x107310` e `+0x10731F` permanecem
  somente leitura até a confirmação correspondente no scanner.


### 18.7 Função x64 concreta do IW4x: NET_IsNatPunchReady

A implementação atual de `src/Components/Modules/Network.cpp` executa:

```cpp
Utils::Hook::Set<std::array<std::uint8_t, 3>>(
    0x1401B2500, {0xB0, 0x01, 0xC3}); // NET_IsNatPunchReady: mov al, 1; ret
```

Isso corresponde a RVA `+0x1B2500` com ImageBase preferida `0x140000000`.
O stub `B0 01 C3` devolve `true` pelo registrador AL. A explicação do código
IW4x é específica: o cliente x64 espera login IWNet e conclusão do NAT punch
antes de liberar o caminho `xrequirelivesignin`; o IW4x força essa verificação
a estar pronta porque esse handshake não chega no ambiente IW4x.

**Distinção essencial:** `NET_IsNatPunchReady` não é `Live_CanHostServer`.
A primeira informa que a etapa de NAT punch está pronta; não escolhe o host
nem substitui o algoritmo de elegibilidade/election. O código atual do IW4x
não contém a função literal `Live_CanHostServer` ou `CanHostServer`.
A opção Scoudcorp `CanHostServerDetour` é uma referência diferente, Win32/x86,
cujo corpo devolve `true`.

A estratégia principal do nosso aplicativo passa a reproduzir, na ordem:
1. `NET_IsNatPunchReady` -> `B0 01 C3` (IW4x Network.cpp, x64).
2. DWORD de estado NAT em `+0x426830` -> `1` (IW4x Party.cpp).
3. Os três patches de migração em `+0x10EC66`, `+0x109A69` e `+0x10688D`
   (IW4x Party.cpp).

O novo patch `NET_IsNatPunchReady` exige SHA-256 exato do executável, RVA dentro
da imagem, proteção de página executável e validação Capstone de que os três
bytes a substituir são uma sequência de instruções inteiras. Se existir uma
entrada .pdata para a função, ela deve começar exatamente no RVA e apresentar
UNWIND_INFO válido. Funções leaf x64 podem não possuir .pdata; nesse caso o
aplicativo usa uma janela executável no RVA de origem e exige que Capstone
decodifique os três bytes inteiros, sem cortar uma instrução. Os bytes originais
são guardados para restauração condicional.

O scanner somente leitura agora inclui `+0x1B2500`, produz janela de bytes e
disassembly mesmo quando o destino é uma função leaf sem entrada .pdata.
Também examina os três pontos x64 adicionais de timeout/Steam lobby, sem
escrevê-los.

Fontes:
- https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Network.cpp
- https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Party.cpp
- https://github.com/Scoudcorp/Ultimate


### 18.8 Dvar_SetPartyHost: atualização do indicador, não eleição inicial

O código atual `src/Components/Modules/Dvar.cpp` acrescenta duas rotinas:

```cpp
void Dvar::Dvar_SetPartyHost(const Game::dvar_t* dvar, bool value)
{
    Game::Dvar_SetBool(dvar, value);
    Game::Dvar_SetBool(Game::party_host, true);
}

void Dvar::Dvar_ClearPartyHost(const Game::dvar_t* dvar, bool value)
{
    Game::Dvar_SetBool(dvar, value);
    Game::Dvar_SetBool(Game::party_host, false);
}
```

O comentário do próprio código explica que o x64 compila para fora o DVAR
`party_host` e o código original que o atualiza. O IW4x registra de volta
`party_host` como `DVAR_ROM` e intercepta três chamadas:
- `0x1401122DF` (RVA `+0x1122DF`): `PartyHost_StartParty`, marca o estado como host.
- `0x140111DB8` (RVA `+0x111DB8`): caminho de migração, marca o estado como host.
- `0x14010C1DC` (RVA `+0x10C1DC`): `Party_StopParty`, limpa o estado de host.

Isso é **uma confirmação posterior de estado**. O hook é chamado no fluxo
quando o jogo já começou a hospedar a party ou recebeu uma migração; não é
uma função que escolhe nosso computador na eleição inicial. Recriar apenas
`Dvar_SetPartyHost` ou gravar `party_host=true` no Steam não cria o lobby
nem altera a escolha do host. Portanto essa rotina não foi adicionada ao
perfil de Force Host. Os três callsites foram acrescentados ao scanner
somente leitura para comparar o fluxo do IW4x com o executável Steam x64.

Fonte: https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Dvar.cpp
Fonte: https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Party.cpp
