[README.md](https://github.com/user-attachments/files/35893774/README.md)
# MW Lobby Admin Roni — C++ / Windows

Captura endpoints UDP do MW2 (portas 28960 / 27014–27016), extrai **nicks reais** de pacotes `partystate` e inclui Force Host externo com pattern scan.

## Captura de nicks (partystate)

Método baseado na engenharia reversa pública e no comportamento do `MW2sa.exe`:

- Escuta UDP nas portas do jogo (Npcap/Npcap)
- Detecta payloads de party / `partystate` (marcadores OOB, strings e heurística de estrutura)
- Extrai nomes no layout documentado:
  - `playerID` (1 byte) + padding (3) + `playerName` null-terminated
  - Remove códigos de cor do motor (`^0`…`^9`)
- Preenche a coluna **Nick** na tabela (e no CSV)

Os nicks só aparecem quando o tráfego de lobby/party carrega `partystate` (ao entrar em lobby, atualizar party, etc.). Até lá a coluna mostra `-`.

## Force Host

- Offset manual (legado 32-bit; inválido no Steam vanilla 64-bit pós-set/2026)
- **Pattern scan (AOB)** no módulo principal do `iw4mp.exe`
- Opção `ptr+12` (lógica clássica)

## Outros

- Bloqueio de IP no Firewall do Windows
- Exportação CSV (inclui Nick)

## Compilação

Qt 6 Widgets, Npcap SDK, CMake, VS 2022 x64.

```powershell
cmake -S . -B build -G Ninja `
  -DNPCAP_INCLUDE_DIR="C:\NpcapSDK\Include" `
  -DNPCAP_LIBRARY="C:\NpcapSDK\Lib\x64\wpcap.lib" `
  -DPACKET_LIBRARY="C:\NpcapSDK\Lib\x64\Packet.lib"

cmake --build build --config Release
```

Execute como Administrador para captura e firewall.

## Aviso

Uso apenas em redes/dispositivos que você administra. Manipular memória ou automatizar ações em jogos online pode violar os termos de serviço.
