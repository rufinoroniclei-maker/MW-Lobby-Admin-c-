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

1. No MW3, abra **Diagnóstico**. Para partida pública, escolha **Colar nomes do placar**. Cole só a coluna de apelidos, um por linha. Você pode extrair o texto com a Ferramenta de Captura do Windows. Confira os nomes e substitua a lista quando mudar de sala.
2. Para servidor próprio, use **Acompanhar log de servidor próprio**. Selecione um arquivo local UTF-8 de até 4 MiB com eventos compatíveis. O programa verifica alterações de tamanho e data a cada 1,5 segundo. Se o log desaparecer ou um registro estiver incompleto, a lista é apagada e a leitura recomeça quando o arquivo reaparecer ou for atualizado.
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

A lista esperada é Lua e Sol. A leitura depende de um histórico de entradas e saídas. Não há garantia de que o cliente Steam gere esse log. A lista colada representa apenas o instante da cópia.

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
