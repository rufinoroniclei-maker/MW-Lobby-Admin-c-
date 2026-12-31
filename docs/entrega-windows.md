# MW Lobby Admin para Windows x64

O desenvolvimento continua em `feature/standalone-mw2-tool`. Extraia o ZIP inteiro em uma pasta com permissão de escrita. Abra `MW-Lobby-Admin-Roni.exe` mantendo as DLLs e a pasta `platforms` ao lado dele. Se faltar MSVCP140.dll ou VCRUNTIME140.dll, há um instalador `vc_redist.x64.exe` no ZIP. A captura de rede depende do Npcap e da interface Realtek aceita pelo projeto.

## MW3 Steam

A identificação direta de nicks e host nas partidas públicas da Steam continua pendente. O cabeçalho mostra o estado da captura e o número de datagramas UDP com a porta 3074 na origem, no destino ou em ambos. A contagem inclui outros aplicativos. Um endereço observado pode ser de um serviço ou relay. O volume, a ordem das linhas e as portas não comprovam o papel de host nem o uso de Force Host.

Em caso de falha inicial, a captura automática do MW3 pode repetir a abertura da interface até três vezes, com intervalos mínimos de 3, 6 e 12 segundos. A parada manual é respeitada. O relatório do jogo atual distingue um arquivo ausente, inválido, expirado, com data futura ou anterior à sessão de uma lista válida e vazia. O texto também indica se houve atividade recente de replays em main/demo. Somente metadados de diretório são consultados, sem abrir as gravações.

### Lista de sessão compatível com MW3sa

O [cliente web histórico](https://gist.github.com/Bluscream/4442c0bb41b0369d4d1d51d7840c1244) recebia uma resposta JSON com a lista de jogadores. O aplicativo consegue ler uma cópia local desse tipo de resposta. Essa compatibilidade se limita aos campos de apresentação. Não há evidência de que o MW3 Steam ou o MW3SA 1.0.3 produza o arquivo abaixo. O ZIP não contém um serviço que o forneça.

Quando detecta o MW3, o aplicativo acompanha `mw3/state.json` na pasta do executável se uma integração local o atualizar. A integração deve publicar a lista completa após a detecção do jogo, renovar o arquivo em menos de 30 segundos mesmo sem alterações e publicar uma lista vazia ao sair da sala. O leitor verifica a fonte a cada 1,5 segundo. Uma troca de processo, um arquivo antigo, ausente ou inválido descarta os dados da sessão. Use **Diagnóstico → MW3 | Limpar lista e parar leitura nesta sessão** para interromper a leitura.

Exemplo sintético do formato compatível

```json
{"success":true,"players":[{"name":"Lua"},{"name":"Sol","host":true}]}
```

A lista aceita até 64 registros, cada um com nome de até 64 caracteres após a limpeza. O limite do arquivo é 256 KiB. Somente um marcador booleano de host em uma única linha identifica o host informado pela fonte. Um marcador global não escolhe um jogador. Dois indicadores simultâneos deixam o host ambíguo. Nomes repetidos permanecem separados. Os dados de rede não são associados aos nomes da lista.

### Fontes locais e relatórios

**Diagnóstico → MW3 | Acompanhar estado local ou log de servidor** permite escolher uma fonte local. Com o jogo fechado, um JSON pode ser revisado como registro histórico. Um log UTF-8 de servidor próprio de até 4 MiB permite acompanhar entradas, mudanças de equipe e saídas. O log não confirma o host.

**Diagnóstico → Relatório do jogo atual** copia e grava o TXT na pasta `diagnostics` do diretório de trabalho. A exportação CSV inclui a origem dos nomes e a marcação de host da fonte. O filtro da interface preserva a lista completa nas exportações. O TXT da captura ampla omite os nomes da fonte local. Mantenha os relatórios e capturas em local privado.

## Compatibilidade e testes

As versões [cf81336](https://github.com/rufinoroniclei-maker/MW-Lobby-Admin-c-/commit/cf81336151bf2bbddb2dfa16ccd34da6dc7c012d) e [1af1618](https://github.com/rufinoroniclei-maker/MW-Lobby-Admin-c-/commit/1af1618359eb9f1305c877832832c01d0266fd73) usavam o leitor de sessão apenas para MW2. O leitor MW2 permanece separado. O MW3 segue a mesma lógica de atualizar a lista completa, descartar a sessão anterior e exigir uma indicação de host sem ambiguidade.

O GitHub Actions executa o autoteste do pacote final no Windows, com casos sintéticos de troca de host, saída de jogadores, nomes repetidos, arquivo truncado, recuperação, troca de sessão e exportação. Esses testes não demonstram a disponibilidade da lista na Steam.

## Como conferir a porta 3074 no diagnóstico do MW3

A captura ampla conta datagramas da interface inteira. O TXT separa os que usam a porta 3074 somente no computador, somente na outra ponta ou nas duas pontas. Se apenas uma ponta usa 3074 e o IPv4 da interface não permite determinar o lado, o registro fica em **lado indeterminado**. O par local 3074 e remoto 3075 já faz parte de **só local**.

Os totais de interface incluem pacotes sem ponta local identificável, entre endereços locais e sem dados. Essas categorias podem coincidir. A tabela de conexões exige dados e uma direção utilizável. O volume em cada porta não identifica a pessoa que hospeda a partida.

O diagnóstico UDP e o diagnóstico do [leitor de lobby Steam](../mw3/LEIA-ME.md) têm origens diferentes. O PCAP não inclui as chamadas locais entre aplicativos. Confira a revisão no TXT antes de comparar os resultados.

### Host provável por tráfego no MW3

O indicador acompanha os datagramas com dados que usam a porta **local** UDP 3074, com direção determinada pelo IPv4 da interface. Todas as portas remotas participam. O aplicativo mostra “porta remota alternativa” quando a conexão que lidera usa outra porta na ponta remota. Essa indicação por si só não comprova Force Host.

A comparação exige uma única conexão com o maior número de pacotes enviados e o maior número de pacotes recebidos, com pelo menos três pacotes em cada sentido. Empates ou líderes diferentes deixam o resultado inconclusivo. O TXT informa também se a mesma conexão liderou nos bytes de envio e recebimento.

O indicador ao vivo usa o segundo atual e os 14 segundos anteriores, com o horário de captura de cada pacote. Ao parar, o programa processa as atualizações pendentes e mantém a janela final no relatório. O TXT compara a janela e a captura completa separadamente. A indicação é estatística e não atribui um nick nem modifica a marcação de host fornecida pela lista da sala.

O relatório usa NAT aberto e UDP 3074 aberta como critérios de elegibilidade local definidos para o projeto. Registra se o processo do MW3 está vinculado à porta local. O tipo de NAT e a acessibilidade externa dessa porta ficam sem medição. O aplicativo não muda a configuração de rede.

### Leitura opcional da Steam no aplicativo principal

O MW-Lobby-Admin-Roni acompanha o mesmo [diagnóstico local da Steam](../mw3/LEIA-ME.md) do monitor separado. O leitor aceita registros novos após detectar o MW3. Ele não ativa o registro nem altera a Steam. A disponibilidade de uma lista completa no cliente público ainda precisa de validação. O aplicativo segue monitorando o tráfego mesmo sem esse arquivo.

Uma lista local atual tem prioridade, inclusive quando informa uma sala vazia. Se não houver uma fonte local atual, o aplicativo pode mostrar uma lista completa do lobby Steam. Nomes do lobby ficam separados dos endereços da captura. Uma sala parcialmente enumerada não fornece nomes. Ao sair do lobby, os nomes dessa fonte são descartados. A escolha manual de um arquivo ou a interrupção da leitura encerra o monitor automático da Steam nessa sessão.

Os dois diagnósticos de rede mostram o estado do leitor e a quantidade de nomes. Esses campos não incluem nomes nem identificadores. O relatório detalhado do jogo pode incluir a lista em outra seção e a captura ampla contém informações de rede. Mantenha os arquivos privados.

### Histórico do MW3 durante uma captura

O TXT separa períodos quando os horários de dois pacotes consecutivos com dados na UDP 3074 local diferem por pelo menos 10 segundos. Um período só aparece quando pelo menos uma conexão tem três ou mais pacotes em cada sentido. O relatório mostra até 12 períodos recentes, seus horários, totais e, quando há um líder único em envio e recebimento, os volumes desse líder. Uma indicação de repetição se refere apenas à conexão dominante de dois períodos consecutivos. Uma pausa de rede pode ocorrer sem troca de sala.

O cabeçalho distingue a janela móvel de 15 segundos do histórico. Mesmo após um intervalo sem tráfego, o último período permanece no relatório até o início de outra captura ou a troca de sessão. Os pacotes unidirecionais e os atrasados anteriores ao início do período atual continuam nos totais da captura. Os totais de um período contam cada pacote uma única vez.

O leitor da Steam exibe o progresso das posições e dos nicks no cabeçalho e nos diagnósticos. Consultas repetidas à contagem de membros preservam posições pendentes da mesma lista. A contagem sozinha não mantém a lista viva. Quando uma nova leitura começa na posição inicial após uma enumeração completa, o monitor aguarda a nova lista para evitar misturar jogadores. O leitor continua dependendo de uma fonte local. Ele não ativa a geração de arquivos da Steam.

## Minha sala MW3

O painel administra um servidor dedicado local do MW3 Steam de 2011, sem ranking. Funciona de forma independente do monitor e do placar. O servidor hospeda a partida. A escolha do host das salas públicas continua a cargo do jogo.

1. Clique em **Minha sala MW3**. Se precisar do servidor, **Instalar pela Steam** abre a ferramenta 42750 mediante confirmação. Depois da instalação clique em **Atualizar** ou selecione a pasta com o arquivo iw5mp_server.exe.
2. Escolha um nome, um modo .dsr e um dos 16 mapas básicos. **Iniciar sala** pede confirmação para criar uma playlist inédita mwla_*.dspl junto à receita em admin ou players2 e executar o servidor. Cada nova playlist repete o mapa inicial. Os arquivos existentes são preservados. O servidor pode ficar público conforme sua configuração. O painel não abre portas nem altera o firewall.
3. Se já iniciou o servidor, escolha **Conectar**. Mantenha só uma instância local do servidor. Para jogar, entre pelo navegador de servidores do MW3. A visibilidade depende da configuração do servidor e da rede.
4. **Aplicar mapa** envia a troca imediata sem reescrever a playlist. **Reiniciar rodada** reinicia o mapa. **Anunciar** envia uma frase curta sem acentos. O envio do comando não confirma a execução. Confira no console e acompanhe o mapa informado pelo servidor.
5. Com o painel aberto e conectado, a aplicação consulta status a cada cinco segundos nos controles de texto compatíveis do console. O painel mostra mapa e nicks. Na falta de uma resposta atual do console, o painel procura um único game_mp.log ou games_mp.log recente em main, scripts, logs ou admin. Essa lista parcial fica identificada, inclusive com o cliente e o servidor abertos juntos. Dados automáticos expiram após 12 segundos. Quando o console é incompatível, é possível copiar comandos. Para visualizar uma lista manual por até 30 segundos, digite status no console, copie o bloco da linha do mapa até o último jogador e clique em **Ler status copiado**. O texto original pode conter dados pessoais. Mantenha-o privado.
6. **Desconectar** interrompe o controle. Fechar o painel pausa as consultas e deixa o servidor rodando. **Encerrar sala** pede confirmação antes de enviar quit.

Os testes automatizados usam uma instalação temporária e uma janela de console simulada no Windows. A compatibilidade do console real e a entrada de jogadores dependem da instalação da Steam.
