# IW4x Dedicated Server Manager — arquitetura e escopo

## Decisão de linguagem

O projeto permanece em C++ e passa de C++17 para C++20. A decisão segue a base pública do IW4x, que usa C++ e documenta builds C++20, e atende à integração com Win32, Qt, sockets e estruturas binárias x64. Não há benefício em reescrever a aplicação em C# ou Rust nesta etapa: a GUI já é Qt/C++, e a interoperabilidade com o processo Windows é mais direta em C++.

## Limite técnico importante

O MW2 Steam original não se transforma em servidor dedicado apenas por iniciar o executável com um argumento. O modo \`-dedicated\` é implementado pelo runtime IW4x e depende dos componentes, arquivos de jogo, scripts e configurações desse projeto. Este repositório não deve copiar nem redistribuir executáveis, DLLs, fastfiles ou assets proprietários.

A primeira entrega funcional é um gerenciador que inicia uma instalação IW4x local já existente, com parâmetros equivalentes ao script oficial \`DedicatedServer.bat\`. Ele não injeta código no processo Steam, não altera memória, não tenta simular eleição P2P e não baixa/atualiza binários automaticamente.

## Componentes alvo

- **IW4xServerManager**: valida uma instalação local, configura os argumentos de processo, inicia/encerra \`iw4x.exe -dedicated\` e encaminha stdout/stderr à interface.
- **ServerConfig**: valida os parâmetros de servidor e mantém o arquivo \`userraw/server.cfg\` sob controle do usuário.
- **ServerMonitor**: estado do processo, uptime, saída de log e código de encerramento.
- **RConClient**: futura interface administrativa remota. Deve usar autenticação configurada pelo operador, timeout, limites de taxa e nunca registrar senha em log.
- **LobbyObserver**: parser de \`partystate\` MW2 e parser OOB IW4x, com identificação da origem e protocolo separados.
- **SteamX64Diagnostics**: scanner somente leitura para o executável Steam original. Não compartilhar offsets/hooks com o runtime IW4x.
- **GameRuntimeAdapter**: futura camada explícita para integração de engine; qualquer hook exige perfil por hash, validação de ABI, rollback e testes offline.

## Primeira implementação

\`src/iw4x_server_manager.h/.cpp\` implementa a execução local do servidor dedicado IW4x. O gerenciador:

1. exige um \`iw4x.exe\` existente na pasta escolhida;
2. exige o arquivo \`userraw/<config>.cfg\` já existente;
3. valida porta e nome do arquivo de configuração;
4. passa argumentos separados a \`QProcess\` (sem montar uma linha de comando shell);
5. inicia com \`-dedicated\`, \`sv_lanonly\`, \`net_port\`, \`+exec\`, \`logfile\`, \`party_enable 0\` e, opcionalmente, \`+map_rotate\`;
6. encaminha stdout/stderr e permite encerramento normal, com fallback de encerramento forçado após cinco segundos.

O gerenciador não sobrescreve o arquivo de configuração, não solicita privilégios administrativos e não altera o firewall/roteador. Para servidor público, o operador precisa configurar portas e regras de rede no Windows/roteador conforme sua infraestrutura.

## Próximas etapas

1. Integrar o gerenciador à GUI Qt (seleção da pasta IW4x, porta, LAN/público, config e console de logs).
2. Adicionar testes automatizados de validação e de construção de argumentos.
3. Implementar leitura/validação de \`server.cfg\` sem apagar opções desconhecidas.
4. Implementar RCon apenas após revisar o protocolo e o modelo de autenticação.
5. Reutilizar os parsers atuais para observar clientes, mas manter o roster do servidor autoritativo quando houver uma fonte de servidor.
6. Estudar Party Server/Lobby Server IW4x separadamente do Dedicated Match Server.
7. Manter o caminho Force Host Steam x64 bloqueado até a análise do caminho de eleição inicial estar completa.

## Referências

- IW4x source/build: https://github.com/iw4x/iw4x-client
- IW4x server types and setup: https://docs.iw4x.io/hosting/server-hosting/
- Official dedicated startup script: https://github.com/iw4x/iw4-server-configs/blob/main/DedicatedServer.bat
