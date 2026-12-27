# MW Lobby Admin | Entrega para Windows x64

A linha de desenvolvimento é `feature/standalone-mw2-tool`. A integração na `main` depende de teste em jogo. Os responsáveis abaixo são funções dos agentes de IA que trabalharam nesta entrega.

| Responsável | Entrega | Critério de aceite |
|---|---|---|
| Liderança e programação | Integrar a interface Qt, os relatórios e a lista de jogadores | O pacote do Windows inicia o autoteste e retorna código zero. |
| Análise e engenharia reversa do aplicativo | Rastrear o fluxo de dados entre o leitor, a tabela e a exportação. Implementar a leitura de logs | Duas entradas com nomes iguais em slots diferentes continuam distintas. Uma saída atrasada não apaga o novo ocupante. |
| Pesquisa | Distinguir fontes de nomes e evidências de host | Cada nome tem uma origem verificável. O tráfego e a posição no placar não atribuem host. |
| Qualidade e programação de testes | Validar TXT, CSV e regressões de interface | Uma falha ao gravar gera aviso. Nenhuma linha de tráfego pendente é exportada como apelido. |

## Como usar

Extraia todo o ZIP em uma pasta com permissão de escrita e abra `MW-Lobby-Admin-Roni.exe`. Se o Windows informar que falta MSVCP140.dll ou VCRUNTIME140.dll, execute o instalador da Microsoft `vc_redist.x64.exe` incluído no ZIP e tente de novo. Mantenha as DLLs e a pasta `platforms` ao lado dele. A captura de rede depende do Npcap e da interface Realtek aceita pelo projeto. A leitura de nomes locais funciona sem captura.

### Placar salvo, inclusive com o jogo fechado

No botão **Diagnóstico**, escolha **MW3 | Abrir placar salvo**. Selecione um PNG, JPG ou BMP de até 32 MiB e 20 megapixels. Arraste o mouse sobre a coluna de nomes da primeira equipe, depois sobre a da segunda, sem pontos, ícones nem títulos. Use **Limpar áreas** para refazer a seleção. Para uma imagem já recortada, use **Ler imagem inteira**. A opção **Realçar letras claras sobre fundo irregular** começa ativada em imagens de pelo menos 800 pixels de largura. Desmarque se as letras forem escuras ou se perder detalhes. Compare os recortes originais com o texto ao lado e o total de linhas antes de confirmar. Uma contagem correta ainda pode conter letras trocadas. A leitura preserva nomes repetidos. Se uma das áreas falhar, a lista anterior permanece até uma nova leitura bem-sucedida ou limpeza manual.

O programa reaproveita as áreas na próxima imagem da mesma resolução dentro da sessão. Confira a prévia antes de ler. Ao limpar a lista ou trocar de jogo ou processo, a seleção é descartada. A imagem não é enviada a um serviço. Sem o jogo aberto, **Relatório da lista local (TXT)** salva a lista confirmada com origem e horário. O CSV e o TXT incluem os nomes mesmo quando a busca oculta linhas.

O TXT ao lado de um PCAP do MW3 mostra a contagem de datagramas UDP válidos com porta 3074 em uma ou em ambas as pontas, sem contar duas vezes o mesmo datagrama. Inclui outros aplicativos. A lista local aparece apenas como resumo, sem acrescentar apelidos ao PCAP ou ao TXT de captura. As portas não identificam o host.

### Outras fontes de nomes e diagnóstico

1. No MW3, use **Win+Shift+S** e recorte só a coluna de apelidos, sem pontuações, ícones ou título. No aplicativo, abra **Diagnóstico → MW3 | Ler imagem do placar**. Revise os caracteres, retire linhas extras e confirme. Use **Colar nomes do placar** se preferir texto. Repita quando mudar de sala. A leitura ocorre no PC e exige a pasta `ocr` do ZIP. O aplicativo lê a imagem da área de transferência apenas por comando, sem gravá-la em arquivo ou enviá-la a um serviço. A Ferramenta de Captura do Windows pode guardar sua própria cópia.
2. Para servidor próprio, use **Acompanhar log de servidor próprio**. Selecione um arquivo local UTF-8 de até 4 MiB com eventos compatíveis. A cada 1,5 segundo o programa verifica se o conteúdo mudou, mesmo se o tamanho e a data forem iguais. Se o log desaparecer ou um registro estiver incompleto, a lista é apagada e a leitura recomeça quando o arquivo reaparecer ou for atualizado.
3. **Limpar lista e parar leitura** remove os nomes locais. A troca de processo ou jogo também limpa a lista. Ao exportar o CSV do MW3, veja a coluna Origem. Os nomes locais ficam sem IP, porta e host. As linhas UDP ficam sem nome.
4. Com o jogo aberto, **Diagnóstico → Relatório do jogo atual** copia o texto e tenta salvar um TXT em `diagnostics` no diretório de trabalho. A janela informa o caminho ou o motivo da falha. Revise os dados pessoais, caminhos, nomes e endereços antes de compartilhar um relatório. Não publique relatórios brutos.

Exemplo sintético de log compatível com dois jogadores no fim da leitura

```text
0:00 InitGame: mp_test
0:01 J;abc;2;Lobo Azul
0:02 J;def;5;Sol
0:03 Q;abc;2;Lobo Azul
0:04 J;ghi;2;Lua
```

A lista esperada é Lua e Sol. A leitura depende de um histórico de entradas e saídas. Não há garantia de que o cliente Steam gere esse log. A lista obtida do placar é uma fotografia do instante da cópia. O filtro visual preserva a lista completa na exportação.

## Referências e limites da leitura

- A análise do [IW4MAdmin](https://github.com/RaidMax/IW4M-Admin/blob/2500682eba50f18b12d32800de581680da2c2369/Application/EventParsers/BaseEventParser.cs) e do [BigBrotherBot](https://github.com/BigBrotherBot/big-brother-bot/blob/b7b7eb6b4a19acbc4fe60e15f2f13d68b32e3455/b3/parsers/cod.py) orientou a compatibilidade dos logs de servidor. O leitor aceita horários em segundos ou minutos e segundos, J para entrada, JT para equipe e Q para saída. Uma linha como `121 JT;abc;2;allies;Lua` contém o nome e o slot. Não identifica um host. Um erro de formato na rodada anterior deixa de bloquear a seguinte após o marcador de mapa.
- O [Scoreboard Reader](https://github.com/Apl0x/VALORANT_scoreboard_reader/blob/fc24541a8fef6bfcd251282d3d7fca3791bd17be/scoreboard_reader.py) é uma referência de leitura por recorte em outro jogo. A implementação recebe até duas colunas selecionadas pelo usuário e dispensa coordenadas fixas. Não houve portabilidade de código de jogo. O mecanismo é [Tesseract 5](https://github.com/charlesw/tesseract/tree/b5329d5be92fa670031d94c3875f879651a01f55/src/Tesseract/x64) com [Leptonica](https://github.com/DanBloomberg/leptonica/tree/1.82.0) e o modelo [eng do tessdata_fast](https://github.com/tesseract-ocr/tessdata_fast/tree/87416418657359cb625c412a48b6e1d6d41c29bd). Licenças na pasta `ocr`. Símbolos, acentos, letras parecidas e nomes estilizados podem exigir correção. Os testes usam texto sintético, fundos claro e escuro e um placar de duas equipes com 12 entradas, nomes repetidos e pontuação fora das áreas em PNG, JPG e BMP.
- A indicação de host continua desconhecida no MW3. A [API da Steam](https://partner.steamgames.com/doc/api/ISteamMatchmaking) trata o dono do lobby e o servidor separadamente. Não há ligação dos nomes lidos com endereços da tabela. A porta pública e o volume de pacotes não provam Force Host.

## Validação de campo pendente

- MW2 em uma sala de 12 participantes. Comparar apelidos e total com o placar no mesmo instante. Verificar atualização após saída e retorno. Uma lista com 10 de 12 deve indicar leitura parcial. O autoteste simula 12 registros já decodificados, dois sem endereço. Ele não recupera registros ausentes do pacote.
- MW3 Steam em sala pública. Verificar nomes do placar e mudanças de sala. Só considerar a detecção automática concluída quando nomes, entradas, saídas e troca de host forem confirmados por uma fonte independente em partidas reais.
- MW3 em servidor próprio. Validar o formato e a atualização com um log real. O servidor da partida e o dono de uma sala Steam podem ser entidades distintas.
- Sem comprovação de eleição de host, o Force Host continua fora dos critérios aprovados. O controle experimental existente no MW2 não representa garantia de hospedagem.

Para repetir as verificações locais no Windows, execute no PowerShell, na pasta do EXE

```powershell
$teste = Start-Process -FilePath .\MW-Lobby-Admin-Roni.exe -ArgumentList '--self-test' -PassThru -Wait
$teste.ExitCode
```

O código zero indica aprovação das verificações offline. Em caso de falha, consulte `partystate-self-test-failure.txt` se o arquivo tiver sido gerado.
