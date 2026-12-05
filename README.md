[README.md](https://github.com/user-attachments/files/35911989/README.md)
# MW Lobby Admin Roni — C++ / Windows

Captura UDP (28960 / 27014–27016), nicks via **partystate**, Force Host externo com **pattern scan + resolução RIP** de globais (dvar*).

## Force Host 64-bit (Steam vanilla)

Offsets absolutos antigos (ex. `133A5A4`) **não funcionam** no `iw4mp.exe` x64.

### AOBs recomendados (analisados nos bins)

**MW2 (`iw4mp.exe`) — xblive_hostingprivateparty:**
```
45 33 C0 48 8D 0D ?? ?? ?? ?? 33 D2 E8 ?? ?? ?? ?? 4C 8D 0D
```

**MW3 (`iw5mp.exe`) — xblive_hostingprivateparty:**
```
45 33 C0 48 8D 0D ?? ?? ?? ?? 33 D2 E8 ?? ?? ?? ?? 4C 8D 0D
```
(mesmo formato; o scan resolve o global em runtime)

### O que o scan faz agora (somente leitura)

1. Localiza o AOB no módulo principal.
2. Confere e decodifica os operandos RIP-relative das instruções `LEA RCX`, `CALL rel32` e `LEA R9` da âncora conhecida.
3. Mostra os destinos calculados, bytes em memória e prévia ASCII quando legível.
4. Lista referências `48 89 05` próximas ao Hit, com o VA do global, seu valor de ponteiro e uma prévia da memória apontada.
5. Busca nomes ASCII de DVARs/rotinas (`xblive_hostingprivateparty`, `party_hostmigration`, `requireOpenNat`, `Live_CanHostServer` etc.) no módulo e informa os endereços/RVAs encontrados.
6. Copia um relatório completo com SHA-256 do executável, arquitetura, base e RVA dos endereços.

**Importante:** o relatório do executável Steam x64 mostrou que o AOB encontrado aponta para `com_statmon` e uma descrição sobre Streaming SIMD Extensions. Portanto, essa ocorrência é uma âncora de registro/configuração, não evidência de `xblive_hostingprivateparty`. O scanner agora busca os nomes dos DVARs e da função de host diretamente no módulo. `48 89 05` próximo ao Hit continua sendo apenas uma heurística e pode produzir falsos positivos. Uma LEA ou uma string chamada `xblive_hostingprivateparty` também não prova que o endereço seja o controle que escolhe o host. Não use os candidatos como endereços de escrita, não aplique `ptr+12` por suposição e não trate um scan bem-sucedido como Force Host ativo. A gravação automática continua bloqueada até confirmar semântica, tipo, layout e build exatos do executável.

### O que as referências públicas realmente demonstram

- O projeto [MW2 Lobby Tools](https://github.com/Scoudcorp/MW2-Lobby-Tools) alterna `party_hostmigration`, `party_connectTimeout`, `party_minplayers` e `requireOpenNat`. No código, `requireOpenNat` é alterado por `IW4::DVAR::SetBoolByName`, não por um simples comando de console. Isso explica por que a linha `set requireOpenNat 1` pode não funcionar.
- O projeto [Ultimate](https://github.com/Scoudcorp/Ultimate/blob/master/Ultimate/src/hook/party/CanHostServerDetour.cpp) mostra outra abordagem: um detour de `Live_CanHostServer` cujo hook retorna `true`. A referência usa o endereço fixo `0x5C7430`, específico do binário antigo; ele não deve ser transportado para o executável x64 atual.
- Portanto, o DVAR `xblive_hostingprivateparty` deve ser tratado como indicador/estado de hospedagem, não como prova de que encontramos a rotina de seleção de host. A investigação do binário atual precisa localizar e validar a rotina equivalente a `CanHostServer`, separadamente do estado do DVAR.


## Nicks

Extraídos de payloads `partystate` (método MW2sa / RE pública).

## Build

Qt 6 + Npcap SDK + CMake, x64. Execute como Administrador.


## Development branch: player detection and safe host status

This branch introduces a conservative UI and packet-processing pass:

- The main table now contains only **confirmed** player records and has four columns: Nickname, IP, Port, Host.
- Unidentified network endpoints are kept in internal counters rather than displayed as players.
- The CSV export now matches the four visible columns.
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

The application now has **Diagnosticar perfil legado**. It is read-only and reports executable path/file SHA-256, process architecture, image base/size, SHA-256 of executable sections as loaded in memory, whether the legacy pointer slot is in the expected x86 image, the pointer currently stored there, and the readability/writability/current value of the `+12` field. The in-memory code hash helps identify the actual game build when a Steam wrapper changes the on-disk executable. It never writes to the game. **The automatic Force Host remains disabled** until the exact `iw4mp.exe` hash and layout have been validated. Run the game, click this diagnostic button, and share the copied report to proceed with the correct profile.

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
- O parser preserva separadamente o byte `PlayerCount` do cabeçalho e a quantidade de registros decodificados. A interface inclui **Copiar diagnostico dos jogadores**, com tipo do pacote, contagem bruta, registros do pacote, lista combinada após 0x?8/0x?9 e a relação dos jogadores.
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
