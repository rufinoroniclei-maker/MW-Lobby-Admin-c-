
[README.md](https://github.com/user-attachments/files/35586007/README.md)
# MW Lobby Admin Roni — C++ / Windows

Aplicativo Windows x64 em C++17, Qt 6 Widgets e Npcap para observar tráfego UDP nas portas 28960 e 27014–27016.

## O que esta versão faz

- Interface gráfica Qt 6 com tabela, pesquisa e painel de atividade.
- Captura de pacotes UDP IPv4 Ethernet usando Npcap.
- Tentativa de identificação automática de nickname procurando tokens ASCII imprimíveis nos payloads UDP.
- Exportação da lista observada para CSV.
- Criação/remoção de regras de bloqueio de entrada e saída no Firewall do Windows para o IP selecionado.

## Limitações importantes

- A identificação de nickname é **heurística**: o programa procura sequências ASCII plausíveis nos payloads UDP e mantém o último nome encontrado para aquele IP/porta. O protocolo pode transportar dados binários, comprimidos ou criptografados, ou não incluir nickname nesses pacotes. Portanto, pode não encontrar nomes ou sugerir um texto que não seja nickname. Para uma identificação confiável, precisamos validar a lógica com uma captura PCAP de uma partida real e, se necessário, conhecer o formato do protocolo.
- A captura seleciona a primeira interface Npcap disponível. Em computadores com várias interfaces, isso pode não ser a interface usada pelo jogo.
- A captura atual trata Ethernet IPv4 e uma VLAN; não trata IPv6, loopback Npcap nem todos os encapsulamentos.
- O programa não injeta, altera ou interrompe pacotes do jogo.
- Regras do Firewall exigem que o aplicativo seja executado como Administrador. O status só é atualizado após a operação do `netsh` retornar sucesso.

## Dependências para compilação local

- Windows 10/11 x64
- Visual Studio 2022 com Desktop development with C++
- CMake 3.21+
- Qt 6.5+ (MSVC 2022 64-bit)
- Npcap instalado e Npcap SDK disponível

Configure informando os caminhos do SDK:

```powershell
cmake -S . -B build -G Ninja `
  -DNPCAP_INCLUDE_DIR="C:\NpcapSDK\Include" `
  -DNPCAP_LIBRARY="C:\NpcapSDK\Lib\x64\wpcap.lib" `
  -DPACKET_LIBRARY="C:\NpcapSDK\Lib\x64\Packet.lib"
cmake --build build --config Release
windeployqt --release --compiler-runtime build\MW-Lobby-Admin-Roni.exe
```

## GitHub Actions

O workflow `.github/workflows/windows.yml` compila o projeto em `windows-latest` e publica o executável e as DLLs Qt como artifact. Abra a aba **Actions**, selecione a execução concluída e baixe `MW-Lobby-Admin-Roni-Windows-x64`.

## Npcap no computador de destino

O executável depende do Npcap instalado no Windows. O pacote do aplicativo não inclui o driver Npcap. Instale o Npcap pelo site oficial antes de iniciar a captura.

## Aviso

Use a captura e as regras de firewall somente em redes e dispositivos que você tem autorização para administrar.
