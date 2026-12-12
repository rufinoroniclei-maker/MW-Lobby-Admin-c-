# MW3 Steam x64 — detecção de endpoints, roster e host

## Estado da referência pública

O MW3 Steam recebeu uma atualização de arquitetura x86 para x64 em 3 de setembro de 2026. O `iw5mp.exe` atual é um binário diferente das versões x86 anteriores; RVAs, padrões e estruturas x86 não podem ser reutilizados sem nova análise.

Referências de pesquisa:
- [MW32011NCP — notas de engenharia reversa do iw5mp x64](https://github.com/k8se10/MW32011NCP/blob/main/re_notes/iw5mp_x64.md)
- [MW32011NCP — repositório](https://github.com/k8se10/MW32011NCP)
- [bgIW5 — documentação e downloads](https://www.bgamer.dev/projects/iw5/)
- [SteamDB — atualização do MW2 em 3 de setembro de 2026](https://steamdb.info/patchnotes/24718521/) (referência de calendário da mudança de plataforma da família de jogos; não é a fonte de endereços IW5)

As notas públicas de `iw5mp_x64.md` concentram-se em entrada, teclado/controle e movimento. Não apresentam reconstrução validada do roster de lobby, eleição inicial de host ou migração para a build atual. O material é estático e não fornece uma base que autorize hooks ou escritas de memória no executável do usuário.

## Portas e a captura

A documentação do bgIW5 descreve um serviço LAN/modificado, com portas próprias para login, lista de amigos e descoberta. Ela também diferencia tráfego do jogo em UDP 3074 e informa que essa porta pode mudar para a próxima disponível quando estiver ocupada. Essas portas do serviço LAN **não** devem ser assumidas como a tabela oficial do matchmaking Steam.

O projeto passou a usar uma fonte adicional para a captura:
- consulta periódica (monitor do processo, a cada 1,5 s) da tabela UDP IPv4 do Windows;
- filtra os sockets por PID de `iw5mp.exe`;
- usa as portas locais realmente vinculadas ao processo em conjunto com as faixas de fallback;
- mantém a captura atual em IPv4 UDP e na interface Npcap/Realtek selecionada.

O uso da tabela UDP é observacional: um socket local pertencente ao jogo indica que a porta está ligada ao processo, não que cada datagrama nela seja um jogador humano.

## O que a tabela MW3 representa hoje

A tabela pode exibir um endpoint depois de tráfego UDP recorrente em porta associada ao processo e com direção remota conhecida. O rótulo é deliberadamente “Endpoint MW3 (identidade não confirmada)”.

Esse endpoint pode ser:
- um peer de jogador;
- um relay ou serviço de rede;
- tráfego auxiliar da partida;
- um endpoint compartilhado por mais de uma identidade.

O projeto ainda não decodifica o roster MW3. Logo, não apresenta nickname, SteamID individual ou indicação de HOST a partir de volume de pacotes, ordem das linhas ou porta. Esses dados precisam vir de um formato de roster validado ou de uma fonte explícita e correlacionada.

## Referência LAN x64 atual: bgIW5

A documentação pública do [bgIW5 v1.1.0](https://bgamer.dev/projects/iw5/) informa suporte à versão Steam 2.0 build 15 x64, com partidas privadas, parties, convites, lista de amigos e matchmaking **em LAN**. O mecanismo Hostmode é um serviço local: a página o separa do tráfego do jogo e informa que ele também responde ao login da versão Steam por TCP 3080.

A tabela de rede publicada para esse serviço distingue:
- UDP 3074: tráfego de jogo entre jogadores; se a porta estiver ocupada, o jogo escolhe a próxima livre.
- UDP 3078: detecção de endereço do jogo no host.
- TCP 3078: serviço online local do jogo.
- UDP 3079: descoberta de hosts na LAN.
- TCP 3079: serviço bgIW5 (amigos, convites, sincronização de estatísticas).
- TCP 3080: login da versão Steam atendido pelo Hostmode.
- UDP 27950: lista de servidores dedicados.

Essas portas são documentadas para o cenário bgIW5/Hostmode. **Não** devem ser tratadas como uma especificação completa do matchmaking vanilla da Steam. O código-fonte do bgIW5 não está publicado na página; portanto, a documentação pública não revela o mecanismo interno de autenticação, a construção das mensagens nem qualquer algoritmo de eleição de host.

A documentação também confirma que a porta UDP de jogo pode mudar quando 3074 já estiver ocupada. Isso dá suporte à melhoria implementada no MW Lobby Admin: consultar a tabela UDP IPv4 do Windows e obter as portas que pertencem ao PID real de `iw5mp.exe`, em vez de assumir 3074 como porta local fixa. A tabela de sockets confirma propriedade do processo, mas não identifica, por si só, um jogador humano.

O modo Hostmode do bgIW5 reúne jogadores que usam a mesma LAN service; ele não é evidência de um Force Host que vença a eleição do matchmaking público da Activision/Steam. Deve ser tratado como uma referência de rede local separada.

Referências:
- [bgIW5 v1.1.0 — LAN setup, capacidade e portas](https://bgamer.dev/projects/iw5/)
- [SteamDB depot 42691 — MW3 Multiplayer Binaries](https://steamdb.info/depot/42691/manifests/)
- [MW32011NCP — notas x64 do iw5mp](https://github.com/k8se10/MW32011NCP/blob/main/re_notes/iw5mp_x64.md)
- [MW32011NCP — status multiplayer e aviso VAC](https://github.com/k8se10/MW32011NCP)

## Force Host MW3

Não há implementação de Force Host MW3 nesta revisão. O executável `iw5mp.exe` foi fornecido e passou por análise estática específica; foram encontradas evidências fortes de avaliação de candidatos durante host migration, mas não foi provado que esse código escolha o host inicial do matchmaking público. Nenhum endereço do MW2, IW4x ou MW3 x86 foi copiado para o MW3 x64.

Para avançar tecnicamente, a próxima etapa é correlacionar os callers das rotinas de migração com a eleição inicial e validar o formato do roster em capturas privadas. O arquivo fornecido, sua identidade, a análise de DVARs de migração e as ressalvas estão em [análise estática do iw5mp.exe x64](iw5mp-steam-x64-binary-analysis.md).

## Limitações e segurança

- O coletor atual captura IPv4 UDP; portas UDP IPv6 não são misturadas ao classificador IPv4.
- Uma porta vinculada ao PID não prova identidade de usuário.
- Portas documentadas para mods/LAN não provam o fluxo oficial do Steam.
- Alterar memória ou injetar DLL em um jogo com anti-cheat pode violar regras do serviço e causar bloqueios. O projeto não implementa bypass de anti-cheat.
- Ainda é necessário um teste real controlado, preferencialmente em partida privada, para confirmar a detecção de endpoints e o formato do roster.



## Ajuste de classificação de portas após análise do executável

O fingerprint do binário analisado agora é incluído no relatório MW3. A comparação utiliza o SHA-256 integral e identifica explicitamente quando o executável em execução é diferente do arquivo perfilado.

Também foi corrigida a correlação de porta dinâmica: uma porta obtida da tabela UDP pertence ao lado local do socket e só é usada para classificar datagramas quando o IP desse lado coincide com um endereço local conhecido. Se os IPs locais não puderem ser associados, a porta dinâmica não é usada para adivinhar direção; o fallback usa apenas as faixas conhecidas. Isso evita uma colisão em que um peer remoto utiliza, por coincidência, o mesmo número de uma porta local do jogo.

Os testes de regressão cobrem a porta dinâmica no lado local, a rejeição da mesma porta quando aparece somente no lado remoto, e a manutenção do fallback de porta conhecida.
