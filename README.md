[README.md](https://github.com/user-attachments/files/35632071/README.md)
# MW Lobby Admin Roni — C++ / Windows

Aplicativo Windows x64 em C++17, Qt 6 Widgets e Npcap para observar endpoints remotos em tráfego UDP que utiliza as portas 28960 e 27014–27016.

## O que esta versão faz

- Interface gráfica Qt 6 com tabela, pesquisa e painel de atividade.
- Captura de pacotes UDP IPv4 sobre Ethernet usando Npcap.
- Identificação do endpoint remoto com base na porta de jogo observada, inclusive quando a porta remota do host é diferente (por exemplo, 30000).
- Exportação dos endpoints observados para CSV.
- Criação e remoção de regras de bloqueio de entrada no Firewall do Windows para o IP selecionado.

## Limitações importantes

- **Endpoint observado não significa jogador confirmado.** Um endereço remoto pode ser host, servidor, relay ou outro endpoint de rede.
- Esta versão não identifica automaticamente se o tráfego pertence ao MW2 2009 ou ao MW3.
- A extração de nicknames está desativada intencionalmente. Não é seguro tratar sequências ASCII aleatórias em payloads binários como nomes de jogadores. Decodificadores específicos de MW2 e MW3 ainda precisam ser implementados e validados com capturas reais.
- A captura atual trata Ethernet IPv4 e UDP. Não trata VLAN, IPv6, loopback Npcap nem fragmentação IPv4.
- O filtro de captura observa UDP nas portas 28960 e 27014–27016. Jogos/servidores que usem outras portas podem não aparecer.
- A captura não injeta, altera ou interrompe pacotes do jogo.
- As regras de Firewall exigem que o aplicativo seja executado como Administrador. O bloqueio implementado é de entrada (`dir=in`), não de entrada e saída.
- A lista de interfaces é preenchida pelo Npcap; selecione a interface efetivamente usada pelo jogo.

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
