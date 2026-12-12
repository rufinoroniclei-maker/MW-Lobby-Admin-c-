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

## Force Host MW3

Não há implementação de Force Host MW3 nesta revisão. O executável `iw5mp.exe` do usuário não foi fornecido nesta sessão, e a referência pública consultada não revela as rotinas de host election da build Steam atual. Nenhum endereço do MW2, IW4x ou MW3 x86 foi copiado para o MW3 x64.

Para avançar tecnicamente serão necessários o binário exato `iw5mp.exe`, seu SHA-256, mapeamento de .pdata, assinaturas únicas, análise de xrefs/callers, identificação dos dados de sessão e uma reprodução em lobby privado. Só depois será possível criar um parser de roster ou um patch com pré-imagem/rollback específicos.

## Limitações e segurança

- O coletor atual captura IPv4 UDP; portas UDP IPv6 não são misturadas ao classificador IPv4.
- Uma porta vinculada ao PID não prova identidade de usuário.
- Portas documentadas para mods/LAN não provam o fluxo oficial do Steam.
- Alterar memória ou injetar DLL em um jogo com anti-cheat pode violar regras do serviço e causar bloqueios. O projeto não implementa bypass de anti-cheat.
- Ainda é necessário um teste real controlado, preferencialmente em partida privada, para confirmar a detecção de endpoints e o formato do roster.

