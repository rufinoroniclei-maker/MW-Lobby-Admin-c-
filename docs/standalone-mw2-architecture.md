# Arquitetura standalone — MW Lobby Admin

## Objetivo principal confirmado

Entregar o MW Lobby Admin como um aplicativo Windows independente que acompanha e controla externamente o jogo original MW2 Steam x64 (`iw4mp.exe`). O jogo continua executando a partida; o nosso EXE fornece monitoramento, diagnóstico e controles próprios de lobby/host.

Não usar, iniciar, carregar ou depender de IW4x, `iw4x.exe`, `iw4x.dll`, launcher ou runtime de terceiros. O código-fonte do IW4x será exclusivamente uma referência técnica para compreender comportamentos e algoritmos.

O escopo principal não é criar um servidor dedicado autônomo. O alvo é administrar a sessão P2P criada pelo próprio jogo Steam, incluindo identificar o host, entender a eleição inicial, monitorar jogadores e, quando comprovado, controlar o estado do host.

O código-fonte do IW4x será usado somente como referência técnica para compreender funções, estados, protocolos e fluxos de lobby/servidor. Não serão carregados componentes do IW4x nem copiados seus endereços de memória para o binário Steam.

## Linguagem e distribuição

- **C++** continua sendo a linguagem principal: a base existente é C++/Qt, e a integração com Win32, processos x64, sockets, memória e captura de rede é nativa.
- Manter **C++17**, já configurado e usado pela base. C++17 é plenamente adequado para Win32 x64, Qt, sockets, captura Npcap e integração de processo; elevar para C++20 não entrega benefício funcional necessário neste estágio.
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

### 7. Limite do escopo
Não desenvolver um servidor dedicado independente nesta linha principal. O programa administra o processo de jogo original e a sessão P2P do MW2 Steam. Não prometer que abrir portas, alterar NAT ou bloquear migração transforma o cliente em servidor dedicado.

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
