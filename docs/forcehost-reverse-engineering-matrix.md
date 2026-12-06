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
