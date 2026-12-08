# Plano de captura runtime somente leitura — IW4x x64 x Steam x64

Data: 2026-12-06

## Evidência atual do alvo

O relatório relatorios.txt na main (SHA do blob 9bddc9589bd42f27cdb5894a2d69783c23fca32b) descreve:
- processo iw4mp.exe, x64, SHA-256 926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492;
- captura Npcap ativa na interface Realtek;
- nenhum pacote partystate observado na sessão;
- Force Host bloqueado porque ABI/acessores DVAR/layout PartyData/SessionData não foram validados.

Consequência: este relatório não contém bytes atuais das janelas de instrução nem amostras de estado em uma sessão com jogadores. Não permite liberar hook ou escrita.

## Referência IW4x x64: distinções necessárias

O código oficial atual contém comentários explícitos de que certos caminhos são inlined no x64:
- PartyHost_TimeoutMembers é tratado dentro de PartyHost_Frame (referência de patch IW4x em VA 0x140110214);
- duas cópias de lógica associada a party/host key são tratadas em PartyHost_StartParty (VA 0x1401123E4 e 0x140112610, com operação adicional em 0x140112611);
- o teste de bad host está inlined no chamador (VA 0x14023A4EF);
- PartyMigrate_HandlePacket é substituída em VA 0x1401152E0.

Esses VAs pertencem à imagem de referência IW4x. Não são RVAs do Steam e não devem ser convertidos ou escritos sem mapeamento independente. O código IW4x também contém alterações de inicialização/dedicated-server que não equivalem à eleição inicial de host em uma party P2P.

## Captura proposta no Steam — somente leitura

Para cada alvo identificado por assinatura ou referência cruzada no Steam, registrar:

1. Identidade: PID, caminho, SHA-256, base do módulo, tamanho da imagem e timestamp da captura.
2. Localização: RVA, VA calculado, seção PE, início/fim da função .pdata, unwind info e limites de leitura.
3. Bytes: pelo menos 32 bytes antes e 64 depois do endereço candidato, sem ultrapassar a região legível; registrar também os bytes brutos em hexadecimal.
4. Decodificação: instruções x64 com endereço, tamanho, bytes, mnemônico e operandos. A janela deve começar no limite real da instrução; se isso não puder ser demonstrado, marcar como inconclusiva.
5. Referências: xrefs de leitura/escrita para DVARs conhecidos, chamadas diretas e indiretas, destinos de branches e acessos RIP-relative.
6. Runtime: amostrar apenas ponteiros/campos cuja cadeia tenha sido validada, registrando endereço, tipo presumido, valor e proteção da página. Não seguir ponteiro nulo, não canônico, desalinhado ou fora de região comprometida/legível.
7. Rede: capturar cabeçalho e payload de partystate ?4/?8/?9, timestamp, endpoint local/remoto e associação ao PID quando possível; remover dados pessoais desnecessários do relatório.
8. Estado do host: registrar separadamente host anunciado no protocolo, identidade local, host ID da sessão se decodificado e indicadores do servidor local. Nenhum contador isolado deve ser tratado como prova de eleição.

## Alvos prioritários de análise

- Steam PartyHost_Frame (relatório histórico: RVA +0x10FE70): confirmar novamente assinatura, fronteira de função e chamadas auxiliares.
- Consumidor de matchmaking que referencia party_minplayers, party_matchedPlayerCount, party_searchPauseTime, party_maxTeamDiff e party_connectTimeout: mapear a rotina inteira e a origem dos valores, sem presumir que os DVARs causem eleição.
- Referências ao host ID e às estruturas lobby/session: procurar equivalentes semânticos dos símbolos x86 do Scoud, sem reutilizar endereços x86.
- Endereço global x86 do WiiZARDD (0x01333D24) e campo +12: tratar apenas como pista semântica; o código antigo não nomeia o campo e não salva o valor original.

## Critérios de conclusão

Um alvo só pode ser classificado como identificado quando houver concordância entre assinatura/bytes, limites de instrução, .pdata/unwind, xrefs e comportamento observado. Um campo de estrutura só pode ser nomeado após confirmar a cadeia de ponteiros e observar valores em pelo menos dois estados de sessão comparáveis.

Este documento não implementa hooks nem escreve na memória do jogo. O modo Force Host permanece desabilitado até que a evidência acima exista e um plano transacional de restauração seja testado.
