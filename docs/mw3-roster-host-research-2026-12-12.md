# MW3 Steam x64 — pesquisa de roster, nicknames e host

Data: 2026-12-12  
Branch de trabalho: `feature/standalone-mw2-tool`  
Escopo: pesquisa pública e auditoria estática do código existente. Nenhum patch foi aplicado ao executável do jogo.

## Estado confirmado no aplicativo

- MW2 permanece como implementação de referência funcional: captura, parser MW2 `partystate`, roster e identificação do host.
- MW3 é reconhecido pelo processo `iw5mp.exe`.
- O código atual classifica endpoints MW3 como candidatos após três datagramas, quando a direção e a porta-alvo são conhecidas. O rótulo é explicitamente `Endpoint MW3 (identidade não confirmada)`.
- O parser MW2 é deliberadamente separado e não deve ser executado sobre pacotes MW3.
- O perfil do executável MW3 analisado é identificado pelo SHA-256 `e4e9531d807bc4b302db61460858ebf11af16a365f235f23688e2a885784b286`. O fingerprint é específico daquele arquivo; qualquer atualização exige novo perfil.

## Pesquisa de projetos públicos ativos

### 1. MW32011NCP — engenharia reversa nativa do MW3 x64

Projeto: https://github.com/k8se10/MW32011NCP

O projeto mantém uma linha própria de engenharia reversa para `iw5mp.exe` x64, separada de `iw5sp.exe`. Sua documentação pública descreve análise estática com Ghidra, busca de strings, referências globais, callers e decompilação, com política explícita de não transportar endereços x86 para o binário x64. A documentação também deixa claro que o suporte Multiplayer ainda é parcial e que a linha multiplayer não oferece, por enquanto, um parser de roster/nickname pronto para reutilização.

Uso para este projeto:
- referência metodológica para trabalhar por hash/build, rastrear callers e referências a globais;
- não copiar offsets, assinaturas ou layouts de SP para MP;
- não assumir que os hooks de controle ou os patches de segurança do projeto implementem a leitura de roster;
- não incorporar código sem revisar licença, dependências e compatibilidade.

Referências:
- https://github.com/k8se10/MW32011NCP
- https://github.com/k8se10/MW32011NCP/blob/main/re_notes/iw5mp_x64.md
- https://github.com/k8se10/MW32011NCP/blob/main/re_notes/x64_migration/README.md

### 2. bgIW5 — multiplayer/matchmaking LAN com nomes

Projeto: https://bgamer.dev/projects/iw5/

A versão 1.1.0, publicada em 2026-11-05, declara suporte à versão Steam MW3 2.0 build 15 x64, incluindo partidas privadas, parties, convites, matchmaking e nomes de jogadores nos lobbies. É a evidência pública mais diretamente relacionada ao resultado funcional desejado.

Limitação importante: o fornecedor declara que o código-fonte não está publicado. Portanto, a página comprova a existência de uma implementação funcional no ambiente LAN do próprio bgIW5, mas não revela o formato de pacotes nem permite copiar um parser. O sistema usa um serviço/hostmode próprio; os nomes exibidos podem vir do backend/protocolo LAN do bgIW5 e não necessariamente do protocolo público Steam/P2P que este aplicativo captura.

Referência:
- https://bgamer.dev/projects/iw5/

### 3. Resultado da comparação

Não foi localizada, nas fontes públicas examinadas, uma implementação aberta e comprovadamente funcional de parser de roster para o tráfego público Steam MW3 x64 que possa ser portada diretamente para este aplicativo.

O bgIW5 é uma referência de comportamento funcional, mas fechada. O MW32011NCP é uma referência aberta de engenharia reversa do binário atual, mas não publica um decodificador de roster MW3. A abordagem correta é combinar a metodologia estática do segundo com capturas controladas do primeiro ambiente-alvo (Steam/P2P) — sem presumir que seus protocolos sejam iguais.

## Auditoria do código atual

Arquivo principal: `src/main.cpp`.

O estado atual:
- `GameKind::MW3` é reconhecido pelo processo `iw5mp.exe`.
- `isMw3Port()` considera a faixa UDP primária 3074–3200 e a faixa de peers 30000–30150.
- `shouldDisplayMw3PeerCandidate()` exige direção conhecida, porta-alvo, endpoint válido e pelo menos três pacotes.
- Essa lógica apenas mostra candidatos de rede. Não cria identidade de jogador e não marca host.
- `hasMw2PartystateMarker()` e `parsePartystatePayload()` pertencem ao protocolo MW2; o código corretamente não aplica esse parser ao MW3.
- O perfil `src/mw3_steam_x64_profile.h` mantém `kInitialHostElectionValidated=false` e `kForceHostRuntimeValidated=false`.

## Engenharia reversa já disponível para o binário MW3 analisado

O relatório `docs/iw5mp-steam-x64-binary-analysis.md` identifica o PE x64 e mapeia um grupo de variáveis `partymigrate_*`, funções comparadoras e um laço de avaliação de candidatos durante migração.

O achado permite reconhecer um caminho de seleção do melhor candidato durante **host migration**. Não prova que esse caminho seja usado na eleição inicial do host do matchmaking público. Por isso:
- não usar `partymigrate_*` como prova de host atual;
- não declarar host a partir de maior tráfego, menor ping, primeiro endpoint ou porta;
- não ativar Force Host nem escrever em memória;
- manter host como desconhecido até obter um campo de protocolo/estado cuja semântica seja confirmada por rastreamento de fluxo e validação independente.

## Plano de implementação baseado em evidências

### Fase A — telemetria de captura MW3 (sem alterar MW2)

1. Capturar uma sessão privada Steam MW3 x64 desde antes de entrar no lobby até o início da partida e uma segunda captura com saída/entrada de jogadores.
2. Salvar PCAPs com tráfego IPv4/IPv6 quando disponível, timestamps e metadados de direção; sanitizar IPs públicos antes de compartilhar.
3. Agrupar datagramas por endpoint, direção, comprimento, intervalo, prefixos/IDs binários e sequência temporal.
4. Comparar duas sessões controladas alterando somente uma variável por vez (por exemplo, entrada de um segundo jogador), procurando campos que mudam de forma repetível.
5. Não interpretar strings isoladas como comandos de protocolo sem caller/consumer ou correlação de captura.

### Fase B — parser experimental isolado

1. Criar um módulo `mw3_roster_parser` separado do parser MW2.
2. Implementar primeiro apenas framing, limites, fragmentação, sequência e validação de comprimento, com rejeição de pacotes malformados.
3. Acrescentar campos de identidade somente quando offsets e codificação forem sustentados por múltiplas capturas e, idealmente, por correlação com a interface/estado do jogo.
4. Usar identidade estável (ID/XUID/SteamID validado) para deduplicação; nunca deduplicar apenas pelo nickname ou IP público compartilhado por NAT.
5. Manter o parser atrás de uma feature flag experimental até passar os testes de regressão com PCAPs anonimizados.

### Fase C — host

1. Distinguir endpoint de rede, peer, relay, host anunciado e host efetivo.
2. Rastrear o campo de host a partir de uma mensagem/estrutura confirmada; verificar mudanças em migração.
3. Exigir confirmação independente antes de exibir o indicador Host.
4. Manter `Unknown` em qualquer caso ambíguo, incluindo salas gerenciadas por IW4x ou ferramentas de Force Host.

### Fase D — regressão e entrega

- Testes sintéticos de framing, truncamento, fragmentação, reordenação, duplicação, nickname UTF-8, SteamID e colisão NAT.
- Testes de PCAP de referência para MW2 e MW3.
- Pipeline Windows x64 deve compilar e executar `--self-test`.
- Confirmar que nenhuma alteração MW3 afeta o roster/host MW2.
- Publicar artefato somente após CI verde; não chamar parser experimental de validado sem teste em jogo.

## Evidência necessária para avançar agora

O próximo insumo indispensável é um PCAP de uma sessão **MW3 Steam x64**, capturado com o aplicativo ou Wireshark desde antes de entrar no lobby. Idealmente:
- uma sessão privada com pelo menos dois jogadores conhecidos;
- uma captura adicional após um jogador entrar ou sair;
- o relatório diagnóstico do aplicativo na mesma sessão;
- nomes/ordem observados na tela do jogo, anotados manualmente;
- sem expor publicamente IPs, SteamIDs ou tokens.

O PCAP MW2 modificado anteriormente não substitui uma captura MW3. Sem tráfego MW3 de referência, adicionar offsets ou um parser baseado em suposição seria regressão provável, não melhoria verificável.

## Decisão técnica

A melhoria imediata segura é manter MW2 intocado e avançar MW3 por telemetria e parser independente, guiado por capturas. As fontes públicas atuais não fornecem um parser Steam MW3 x64 aberto que justifique transplantar um formato pronto. O projeto não deve inventar nicks ou host a partir de endpoints.
