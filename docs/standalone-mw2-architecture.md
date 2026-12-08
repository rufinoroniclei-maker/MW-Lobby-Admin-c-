# Arquitetura standalone — MW Lobby Admin

## Objetivo

Entregar o MW Lobby Admin como um aplicativo Windows independente, sem exigir IW4x, `iw4x.exe`, `iw4x.dll`, launcher ou runtime de terceiros. O alvo primário é o executável original MW2 Steam x64 (`iw4mp.exe`), identificado por perfil de build e hash.

O código-fonte do IW4x será usado somente como referência técnica para compreender funções, estados, protocolos e fluxos de lobby/servidor. Não serão carregados componentes do IW4x nem copiados seus endereços de memória para o binário Steam.

## Linguagem e distribuição

- **C++** continua sendo a linguagem principal: a base existente é C++/Qt, e a integração com Win32, processos x64, sockets, memória e captura de rede é nativa.
- Manter o padrão de linguagem já suportado pelo projeto até que uma necessidade concreta justifique elevar a versão. C++20 pode ser adotado após o build e os testes da base, mas não é requisito para a arquitetura standalone.
- Qt é a camada de interface; CMake é o sistema de build.
- O produto final desejado é um único `MW-Lobby-Admin.exe` distribuível. Dependências de runtime devem ser ligadas estaticamente ou empacotadas de forma controlada. Não depender de `iw4x.exe`, `iw4x.dll` nem de um launcher externo.
- O projeto não redistribui executáveis, DLLs, fastfiles ou outros assets proprietários do jogo.

## Arquitetura proposta

### 1. Aplicativo e detecção do jogo
- Detectar `iw4mp.exe` e identificar a build pelo SHA-256, arquitetura e tamanho da imagem.
- Recusar perfis desconhecidos; nunca aplicar offsets apenas pelo nome do processo.
- Exibir estado de processo, versão, base do módulo e perfil reconhecido.

### 2. Runtime adapter Steam x64
- Camada isolada para leitura e, somente após validação, alteração de estado do processo original.
- Todas as operações de escrita devem ter pré-condições, bytes originais guardados, confirmação do resultado e rollback.
- Hooks exigem validação de assinatura única, limites do módulo, ABI, unwind, threads e caminho de restauração.
- Nenhum RVA/VA do IW4x será usado como endereço Steam.

### 3. Lobby / Party
- Reconstituir os fluxos originais do MW2: início de party, membros, host atual, host potencial, contagem, estados e encerramento.
- Separar eleição inicial de host, manutenção do host e migração. Bloquear migração não equivale a vencer a eleição inicial.
- Usar os offsets e estruturas de PartyData como hipóteses até confirmação dinâmica na build Steam.

### 4. Rede e NAT
- Captura passiva UDP com suporte a diferentes portas, VLAN, IP options e fragmentação.
- Parser com validação de comprimento, sessão, sequência e timeout; não assumir que todo tráfego de lobby usa uma única porta.
- Diagnóstico de NAT e conectividade sem alterar o roteador ou firewall automaticamente.
- Consultas OOB ativas somente com ação explícita do usuário.

### 5. Jogadores
- Combinar roster interno do jogo, mensagens PartyState e endpoints de rede.
- Distinguir SteamID/XUID confirmado, nickname, endereço observado e identidade inferida.
- Mostrar nível de confiança e origem de cada campo; IP externo compartilhado por NAT não identifica sozinho o host.

### 6. Host e estabilidade
- Primeiro identificar e reproduzir o processo de eleição original do host.
- Depois avaliar mecanismos de manutenção da autoridade local e prevenção de migração indesejada.
- Só disponibilizar Force Host quando o perfil da build, pré-condições, transições e rollback estiverem comprovados.
- Não prometer servidor dedicado enquanto o processo ainda for uma partida P2P cujo host é um cliente.

### 7. Servidor dedicado standalone (pesquisa separada)
Um servidor dedicado verdadeiro para o protocolo/cliente MW2 Steam original não é criado simplesmente por abrir uma porta, definir um DVAR ou impedir migração. Ele exige um runtime servidor que implemente handshake, autenticação/sessão, protocolo de rede, sincronização de estado, lógica de jogo, mapas e demais recursos compatíveis.

Esse runtime será um projeto separado e incremental, iniciado por análise documental e testes offline. Não será apresentado como funcional até que clientes Steam originais consigam conectar, jogar e completar uma partida de teste. O executável MW Lobby Admin poderá gerenciar esse runtime quando existir; não dependerá do IW4x.

## Módulos de software

- `ProcessDiscovery`: enumeração e identificação de processos/builds.
- `SteamX64Profile`: assinaturas, RVAs e estruturas validadas por hash.
- `MemoryDiagnostics`: leitura somente leitura e relatórios.
- `RuntimeAdapter`: operações de escrita/hook com transação e rollback, protegidas por perfil.
- `PartyStateParser`: decodificação e correlação do roster.
- `NetworkCapture`: captura e reassemblagem segura de datagramas.
- `HostElectionAnalysis`: grafo de chamadas e estados potentialHost/currentHost/areWeHost.
- `SessionMonitor`: estado, telemetria e exportação.
- `StandaloneServer`: futuro runtime dedicado independente, sem código executável do IW4x.

## Critérios de aceitação

1. A aplicação inicia sem IW4x instalado e sem `iw4x.exe` ou `iw4x.dll`.
2. Detecta apenas builds Steam x64 explicitamente suportadas.
3. Diagnósticos passivos não escrevem na memória do jogo.
4. Toda alteração de memória tem rollback verificável e registro de bytes antes/depois.
5. PartyState e roster são testados com PCAPs de referência, incluindo pacotes truncados e fragmentados.
6. Force Host não é habilitado apenas por analogia com IW4x; precisa de prova do caminho de eleição Steam.
7. Qualquer servidor dedicado standalone só é declarado compatível após teste real com cliente MW2 Steam original.

## Evidências e referências internas

A análise já registrada em `docs/iw4x-x64-party-session-reverse-engineering.md` contém os offsets de referência, chamadas PartyHost_Frame, consumidores de DVAR, diferenças entre Party Server e Dedicated Server e limitações da migração IW4x. Essas evidências devem orientar a pesquisa, mas não substituem validação no binário Steam.
