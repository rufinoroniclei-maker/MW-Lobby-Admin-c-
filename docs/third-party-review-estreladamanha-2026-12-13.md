# Revisão comparativa — Estrela-da-manh- e MW Lobby Admin

Data: 2026-12-13  
Repositório analisado: https://github.com/rufinoroniclei-maker/Estrela-da-manh-  
Commit analisado: `f8c443f16ef5ccdadff82e1d7240122c5c50a80a`  
Branch de destino: `feature/standalone-mw2-tool`

## Decisão executiva

A revisão encontrou uma ideia arquitetural aproveitável — separar captura, parser de protocolo e acesso à memória —, mas não encontrou uma implementação de Force Host que seja segura ou tecnicamente demonstrada para o nosso alvo. A maior parte das heurísticas do projeto comparado é menos confiável que o código já existente no MW Lobby Admin.

Foi aplicada somente a melhoria arquitetural: o parser OOB do IW4x foi extraído de `src/main.cpp` para `src/iw4x_oob_protocol.h` e `src/iw4x_oob_protocol.cpp`. As chamadas e os self-tests existentes foram preservados.

## O que foi aproveitado

- Separação do parser OOB em módulo próprio, reduzindo o acoplamento com a janela Qt.
- Manutenção das rotinas de parsing como funções determinísticas, reutilizáveis tanto na captura passiva quanto na consulta explícita `getinfo/getstatus`.
- Inclusão dos novos arquivos no CMake.

## O que não foi copiado — e por quê

| Técnica do projeto comparado | Avaliação |
|---|---|
| Aplicar o mesmo parser `partystate` a MW2 e MW3 | Incorreto: os protocolos não foram demonstrados como iguais. Nosso código mantém o parser MW2 restrito a MW2. |
| Procurar sequências ASCII plausíveis e tratá-las como gamertags | Heurística sujeita a falsos positivos. Uma string encontrada na memória não prova que seja nick ativo nem que pertença a determinado IP. |
| Associar o único nick encontrado ao endpoint remoto do pacote | Correlação insuficiente; não prova identidade, slot, sessão ou direção. |
| Considerar o primeiro membro decodificado como host | Não é uma regra de protocolo. Nosso parser usa os campos explícitos de host anunciados pelo pacote MW2 e mantém estados desconhecidos quando faltam evidências. |
| Gravar valores em estruturas de memória assumidas e repetir a escrita por timer | Não há validação suficiente de hash, ABI, tipo, layout ou semântica. Isso pode corromper o processo e não prova eleição de host. |
| Declarar sucesso porque o workflow compilou | Compilação não prova comportamento em jogo. Nosso workflow também executa `--self-test`. |

## Proteções e capacidades que nosso projeto já possui

- Validação do tipo de enlace Npcap, incluindo Ethernet/VLAN e formatos raw/loopback suportados.
- Validação do tamanho declarado no IPv4 e UDP, com remontagem IPv4 limitada e rejeição de sobreposição/truncamento.
- Parser MW2 `partystate` separado do tráfego MW3.
- Deduplicação e montagem de partes do roster por identidade disponível no protocolo, sem assumir que o primeiro registro seja o host.
- Consulta OOB `getinfo/getstatus` com validação do endpoint de origem e do challenge.
- Parsing de `statusResponse`, InfoString e roster textual score/ping/nickname.
- Reconhecimento e validação estrutural do envelope protobuf `playlistResponse` e do hash Jenkins, sem executar ou injetar playlists.
- Testes de regressão executados pelo pipeline Windows x64.

## Force Host: conclusão técnica

O código do projeto comparado não fornece uma base confiável para implementar Force Host no nosso `iw4mp.exe` Steam x64. As gravações de memória examinadas não validam o executável por hash e não demonstram a estrutura ou o significado dos campos escritos.

A pesquisa IW4x já registrada neste repositório distingue mecanismos diferentes:

1. elegibilidade e seleção inicial do host;
2. prontidão de NAT punch e tipo NAT anunciado;
3. manutenção do host atual;
4. migração/failover após a perda do host;
5. aceitação/handshake de clientes externos em um host IW4x.

Os patches de NAT e migração documentados no código IW4x não provam, isoladamente, que o cliente Steam será escolhido como host. O marcador `party_host` também é atualizado depois que o processo já entrou no caminho de hospedagem; não é o algoritmo de eleição inicial.

**Decisão:** não habilitar novos patches de memória nem promover o perfil a Force Host funcional sem confirmar no hash exato do executável Steam o fluxo de elegibilidade, a ABI, as estruturas e os consumidores dos campos. Preservar snapshot, confirmação e rollback para qualquer experimento futuro.

## Próximas linhas de pesquisa

### MW2 Steam x64

- Rastrear todos os chamadores e consumidores de `PartyHost_Frame`.
- Seguir produtores e leitores de `potentialHost`, `currentHost`, `party_IAmSelected` e dos DVARs de matchmaking.
- Encontrar a decisão que promove um candidato a host inicial, sem confundi-la com migração.
- Confirmar o equivalente funcional de `Live_CanHostServer` (a referência pública x86 não pode ser transportada para x64).
- Validar mudanças em duas máquinas e em lobbies controlados, com captura antes/depois.

### MW3 Steam x64

- Continuar com módulo experimental separado.
- Não reutilizar offsets ou o parser MW2.
- Capturar PCAPs MW3 Steam x64 com roster conhecido; sem esses dados, não criar parser de nomes nem declarar host.

## Arquivos alterados nesta etapa

- `src/iw4x_oob_protocol.h` — declarações e tipo de jogador de status.
- `src/iw4x_oob_protocol.cpp` — parser OOB, InfoString e roster textual.
- `src/main.cpp` — passa a incluir o módulo, preservando os pontos de chamada.
- `CMakeLists.txt` — inclui o novo módulo na compilação.

Nenhum arquivo da branch `main` foi alterado. Nenhuma gravação de memória do jogo foi executada nesta etapa.
