[README.md](https://github.com/user-attachments/files/35648045/README.md)
# MW Lobby Admin Roni — C++ / Windows

Aplicativo Windows x64 em C++17, Qt 6 Widgets e Npcap para observar endpoints remotos em tráfego UDP que utiliza as portas 28960 e 27014–27016, com Force Host externo (sem injeção de DLL).

## O que esta versão faz

- Interface gráfica Qt 6 com tabela, pesquisa e painel de atividade.
- Captura de pacotes UDP IPv4 sobre Ethernet usando Npcap.
- Identificação do endpoint remoto com base na porta de jogo observada, inclusive quando a porta remota do host é diferente (por exemplo, 30000).
- **Contagem de pacotes** (entrada / saída) e indicação de **direção** (Entrada, Saída ou Bidirecional) por endpoint.
- Exportação dos endpoints observados para CSV (inclui contadores e direção).
- Criação e remoção de regras de bloqueio de entrada no Firewall do Windows para o IP selecionado.
- **Force Host externo**: escreve na memória do processo do jogo via `WriteProcessMemory` (sem injetar DLL). Offset e valor configuráveis. Usa a mesma lógica do projeto MW2-Force-Host (escrita direta + variante ponteiro+12).

## Limitações importantes

- **Endpoint observado não significa jogador confirmado.** Um endereço remoto pode ser host, servidor, relay ou outro endpoint de rede.
- Esta versão não identifica automaticamente se o tráfego pertence ao MW2 2009 ou ao MW3.
- A extração de nicknames permanece desativada. Não é seguro tratar sequências ASCII aleatórias em payloads binários como nomes de jogadores. Decodificadores específicos de MW2 e MW3 ainda precisam ser implementados e validados com capturas reais.
- A captura atual trata Ethernet IPv4 e UDP. Não trata VLAN, IPv6, loopback Npcap nem fragmentação IPv4.
- O filtro de captura observa UDP nas portas 28960 e 27014–27016. Jogos/servidores que usem outras portas podem não aparecer.
- A captura em si não injeta, altera ou interrompe pacotes do jogo.
- O **Force Host** altera memória do processo do jogo. O offset padrão (`133A5A4`) veio de uma versão antiga do MW2 e **quase certamente não funciona** em builds atuais. Ajuste o offset para a sua versão.
- As regras de Firewall e o Force Host exigem que o aplicativo seja executado como **Administrador**.
- A lista de interfaces é preenchida pelo Npcap; selecione a interface efetivamente usada pelo jogo.

## Force Host — uso

1. Execute o programa **como Administrador**.
2. Inicie o multiplayer do jogo (`iw4mp.exe` ou o nome que você configurar).
3. No painel "Force Host", confirme o nome do processo e o offset (hex).
4. Clique em **Ativar Force Host**.
5. O status mostra o PID se o processo foi encontrado.
6. Clique de novo para desativar.

O valor escrito padrão é `1` (como no tool antigo). Você pode alterar no spin box.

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

Use a captura, as regras de firewall e o Force Host somente em redes e dispositivos que você tem autorização para administrar. Manipular memória de jogos online viola os termos de serviço da maioria dos títulos.
