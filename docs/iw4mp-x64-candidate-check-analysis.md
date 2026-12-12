# MW2 Steam x64 — análise do teste de candidato local

## Escopo e binário

Análise estática do arquivo `iw4mp.exe` fornecido nesta conversa. A verificação não executa o jogo nem altera o arquivo.

- SHA-256: `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`
- Tamanho: 6.254.136 bytes
- PE: AMD64 / PE32+
- Timestamp PE: `0x6AAAA25A`
- ImageBase: `0x140000000`
- SizeOfImage: `0x0952C000`

## Evidências no código

| Item | RVA | Evidência |
|---|---:|---|
| Entrada da rotina candidata | `0x112AC0` | Prólogo x64 presente; entrada coberta por .pdata |
| Fim da faixa .pdata | `0x112C29` | Registro RUNTIME_FUNCTION único |
| Teste IPv4 loopback da rotina candidata | `0x112BFB` | Assinatura completa, uma ocorrência em .text |
| Branch alterável pelo bridge | `0x112BFE` | Byte original `75 12` (JNZ curto) |
| Destino do branch | `0x112C12` | `mov al,1` (retorno de candidato aceito) |
| CALL direto para a rotina candidata | `0x292FAE` | Único CALL rel32; caller coberto por .pdata |
| Caller | `0x292E10–0x29307C` | Em caso de sucesso chama duas vezes a rotina de cópia em `0x111DE0` |
| Handler `newlobbyinfo` | `0x104680` | Par de dispatch table em `.rdata` associa a string ao handler |
| Segundo filtro loopback | `0x104966` | Fragmento .pdata `0x10479F–0x104AA4`, encadeado ao handler `newlobbyinfo` |
| Branch do segundo filtro | `0x10499C` | `0F 84 F2 00 00 00`; destino `0x104A94` (caminho de rejeição) |
| PartyHost_Frame (assinatura) | `0x10FE70` | Assinatura única e entrada .pdata válida; faixa inicial `0x10FE70–0x10FEC1` |

O prólogo de 20 bytes aparece em 22 posições do .text; por isso, ele **não** é tratado como assinatura globalmente única. A identificação exige a posição exata, o proprietário .pdata, a assinatura loopback única na mesma faixa e o CALL direto conhecido.

A faixa inicial de PartyHost_Frame não deve ser confundida com o corpo inteiro: o código x64 usa fragmentos/funclets posteriores com registros .pdata separados. A assinatura identifica a entrada; não substitui a análise de todos os caminhos da função.

## Comparação com a referência pública x64

A referência [Wiizard/zw3-client — gameexe.ps1](https://github.com/Wiizard/zw3-client/blob/dev/scripts/gameexe.ps1) registra para seu `iw4mp.exe` versão `2.0.13` o MD5 `FC9BF305BC9F9873CB836D64934AEA33`. O arquivo fornecido para esta análise tem MD5 `b097bd93dea449ed73c59a20c9eb4b55` e SHA-256 `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`.

Portanto, os binários **não são idênticos**. A coincidência da rotina candidata, do prólogo, do teste loopback e do deslocamento da instrução permite usar o código público como apoio semântico para o nome `PartyHost_TestPotentialHost`, mas não autoriza copiar outros RVAs, pré-imagens ou patches da referência para o executável enviado. Cada patch adicional exige prova no binário exato.

## Caminho de chamada e cópia do candidato

O CALL em `0x292FAE` está dentro da função `0x292E10–0x29307C`. Nesse fluxo, o jogo prepara dois objetos globais de party (referenciados no código em `0x140E58680` e `0x140E5AAB0`) e chama a rotina candidata. Se ela retorna sucesso, o caller chama duas vezes a rotina em `0x111DE0`, uma para cada objeto, copiando o registro de candidato de 0x60 bytes para os blocos de estado. Se retorna falha, segue pelo caminho de limpeza/retorno falso.

A função `0x292E10–0x29307C` também tem um único chamador direto identificado: a função superior `0x291C76–0x291DE7`, com CALL em `0x291D38`. Nesse caminho, o chamador passa `EDX=0`; a função intermediária preserva esse índice e chama a rotina candidata com `EDX=0` e `R8D=0`. O retorno booleano é armazenado e controla um caminho de sucesso/retorno ou um caminho alternativo de falha. Não há um laço visível nesse caller percorrendo todos os registros para compará-los.

Isso comprova que o teste é uma porta de elegibilidade/registro em um caminho de inicialização da party, e que o caminho observado avalia um registro específico de índice zero. **Não** comprova que a rotina compare todos os candidatos, calcule pesos de NAT/ping, ordene uma lista completa ou escolha o vencedor da eleição pública. O registro consultado está na tabela apontada por `PartyData + 0x100`; seu stride observado é `0x60` bytes.

## Timeout de membro observado no fluxo de party

Uma assinatura da referência pública `memberTimeoutTest` também ocorre uma única vez no binário enviado, em RVA `0x11033A` (a referência `zw3-client` indica `0x11022A`; deslocamento `+0x110`). O branch associado está em `0x110344`, bytes `7E 17` (`JLE`) e salta para `0x11035D`. A faixa .pdata proprietária é `0x110305–0x110640`, unwind RVA `0x3E1B28`.

O trecho:
- percorre 18 slots, incrementando o índice e avançando `0xE0` bytes por membro;
- verifica o status do membro e chama um helper usando o ponteiro em `PartyMember + 0xB0`;
- calcula a diferença entre o contador atual e o timestamp/campo em `PartyMember + 0x34`;
- compara com `0x2EE0` (12.000 ms);
- quando o limite é ultrapassado, escreve `1` no byte de status do membro e chama a rotina em RVA `0x1110A0`.

Isso caracteriza um caminho de timeout/limpeza de membro, não a pontuação da eleição inicial. O byte `JLE` em `0x110344` não é alterado pelo projeto. Embora a referência pública inclua esse caminho no seu conjunto de patches de party/host, não é correto inferir que impedir o timeout faça o cliente local vencer a eleição.

A referência também lista outros testes de host/Steam-lobby em offsets próprios. As assinaturas exatas `badHostTest`, `hostTimedOutTest`, `hostSteamLobbyTests`, `hostLobbyIdTest` e `assignedTeamsPrivateTest` da revisão pública consultada não aparecem no `.text` do executável fornecido. Não foram transplantadas nem usadas como alvos de escrita.

## Segundo filtro: handler `newlobbyinfo`

O dispatch table em `.rdata` contém o par (string `newlobbyinfo`, função `0x140104680`) em RVA `0x369230`. O handler possui uma continuação/fragmento de código com RVA `0x10479F–0x104AA4`; seu `UNWIND_INFO` usa `UNW_FLAG_CHAININFO` e aponta para a entrada principal `0x104680–0x10479F`.

O início do handler lê o campo em `PartyData + 0x1808` e sai imediatamente quando esse valor é diferente de zero. A referência pública x64 [Wiizard/zw3-client — Party.cpp](https://github.com/Wiizard/zw3-client/blob/dev/src/Components/Modules/Party.cpp) identifica `0x1808` como `areWeHost` e `0x1814` como `partyInParty`. Essa correlação de offsets indica que o handler `newlobbyinfo` evita processar a mensagem quando o cliente local já é host; o EXE Steam analisado não contém símbolos privados, portanto os nomes são uma atribuição por correspondência com a referência, não nomes recuperados do próprio binário.

Dentro da continuação há outra verificação do endereço remoto. Ela compara os quatro octetos com `127.0.0.1`; no branch em RVA `0x10499C`, a instrução `JE` leva ao caminho de rejeição em `0x104A94`. A assinatura completa do teste começa em `0x104966` e ocorre uma única vez no `.text`.

Esse filtro pertence ao tratamento de `newlobbyinfo` do caminho cliente, não ao teste candidato em `0x112AC0`. Ele demonstra que o binário tem pelo menos dois caminhos distintos que rejeitam o endereço literal loopback, mas o segundo está num handler de atualização de informações recebido por clientes não-host. Não há evidência de que ele participe da eleição inicial. O bridge atual **não** altera o filtro de `newlobbyinfo`: modificar esse handler poderia quebrar o recebimento/validação de mensagens de lobby sem ajudar a seleção do host. O verificador confirma sua presença, pré-imagem, destino e vínculo .pdata, mas apenas relata esse filtro.

## Semântica do branch

A rotina compara os quatro bytes do endereço com `127.0.0.1`. Os desvios condicionais passam pelo teste quando o endereço é diferente; o caminho de rejeição só é alcançado quando os quatro bytes correspondem exatamente a `127.0.0.1`.

O patch experimental troca somente o byte do branch em `0x112BFE` de `75` para `EB`. Como esse é o primeiro `JNZ` da cadeia, o desvio passa diretamente para o retorno de sucesso antes de comparar os outros três octetos. O filtro original rejeita somente o endereço literal `127.0.0.1`, mas o patch passa a aceitar **qualquer endereço da faixa IPv4 `127.0.0.0/8`** nesse ponto. Os outros endereços já passavam por esse trecho.

O bridge atual:
- exige o SHA-256 exato antes de operar;
- procura a assinatura loopback única em seção executável;
- valida que a assinatura pertence à faixa .pdata esperada e que o prólogo começa na entrada;
- confere a pré-imagem do branch antes de escrever;
- altera um único byte e restaura a proteção da página;
- ao desativar, exige encontrar o byte de patch e restaura `75`;
- recusa sobrescrever um byte inesperado.

## O que isso não prova

Este é um teste de elegibilidade local correlacionado com a rotina `PartyHost_TestPotentialHost` de uma referência pública x64. A correspondência de bytes e fluxo é forte, mas o executável enviado não contém símbolos privados que confirmem o nome da função.

O patch **não**:
- limita a exceção a `127.0.0.1`: por ignorar as comparações seguintes, passa qualquer `127.x.x.x` nesse filtro;
- escolhe a máquina vencedora da eleição inicial;
- altera pesos de ping, NAT, conectividade, upload ou qualidade;
- desativa a migração de host;
- altera Steam matchmaking, descoberta de lobbies ou sinalização;
- garante que o processo local se torne host em partida pública.

O caller direto encontrado testa o retorno da rotina e só então prossegue por outro caminho; a pontuação/ordenação completa de candidatos ainda precisa ser reconstruída. PartyHost_Frame também não é, isoladamente, a prova da eleição inicial.

## Próximos alvos de engenharia reversa

1. Reconstruir os leitores/escritores dos registros candidatos e os helpers posteriores à rotina em `0x111DE0`.
2. Descobrir se o filtro independente de `newlobbyinfo` afeta apenas a atualização de endereço/estado ou se é alcançado no caminho de criação de host local.
3. Localizar e mapear os consumidores dos dados de candidato: endereço, NAT, conectividade, medições de ping/bandwidth e critérios de descarte.
4. Separar os fluxos de host inicial, host migration e simples elegibilidade; o caller observado ainda não revela a ordenação completa.
5. Somente depois avaliar um Force Host que afete a seleção real. Não copiar RVAs x86, nem RVAs de IW4x, para este executável Steam x64.

## Verificação reproduzível

O script [`tools/verify_iw4mp_x64_host_profile.py`](../tools/verify_iw4mp_x64_host_profile.py) verifica o hash, PE, assinaturas, proprietário .pdata, branch, destino e CALL direto. Uso:

```powershell
python tools\verify_iw4mp_x64_host_profile.py "C:\caminho\iw4mp.exe"
```

Resultado esperado para este binário: `PASSOU: verificação estrutural somente-leitura.`

O script não injeta DLL, não escreve na memória do jogo e não prova o resultado de uma partida real.
