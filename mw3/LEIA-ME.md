# MW3 Lobby Admin para Windows x64

Extraia todo o ZIP em uma pasta e abra **MW3-Lobby-Admin.exe**. Mantenha as DLLs e as subpastas ao lado dele. Caso o Windows informe a falta do runtime do Visual C++, use o instalador oficial vc_redist.x64.exe incluído. O monitor funciona sem Npcap e sem leitura do placar.

## O que aparece no monitor

O aplicativo detecta o processo local iw5mp.exe ou iw5mp_server.exe e procura registros atualizados a cada 1,5 segundo. O monitor só considera arquivos gravados após detectar a sessão. Ele remove a lista ao fechar o jogo ou depois de 30 segundos sem uma gravação. Se houver dois processos ou registros concorrentes, o monitor evita atribuir os dados à sala errada.

O **cliente Steam do MW3 de 2011 em sala pública** pode ficar sem uma lista. Não há um provedor de jogadores de salas públicas incluído. Abrir o jogo, por si só, não fornece nomes nem identifica o host.

- Para um servidor local compatível, são aceitos games_mp.log e game_mp.log nas pastas main e scripts da instalação. O leitor procura o último início ou fim de partida nos 4 MiB finais do arquivo em UTF-8. Usa linhas completas dos eventos J, JT e Q. As entradas e saídas registradas podem cobrir só parte da sala. O nome do servidor, o mapa e o modo aparecem quando constam do registro.
- O campo HOST depende de indicação explícita e única em uma lista publicada por um provedor externo compatível. Se já houver um provedor que atualize mw3/state.json ao lado do aplicativo, a lista recente tem prioridade. O jogo não precisa ser configurado para criar esse arquivo. A porta da conexão e o nome do servidor não identificam um jogador como host.
- **Revisar arquivo** abre uma cópia estática dos dados de um log compatível ou de uma lista JSON externa. Para encerrar a revisão, clique em **Voltar ao monitor**.
- **Exportar CSV** salva todos os nomes exibidos na lista completa, inclusive os que a busca esconde. **Diagnóstico TXT** salva localmente o estado do monitor e a contagem sem listar os nicks. A janela informa onde o arquivo foi gravado.

## Verificação da versão

O arquivo SHA256SUMS.txt registra o hash do executável. O comando MW3-Lobby-Admin.exe --self-test verifica a janela, a troca de fonte, as listas e as exportações com arquivos temporários. Os testes são locais e não validam uma partida online.

## Integração experimental com o diagnóstico da Steam

A versão de desenvolvimento acompanha as linhas novas de um registro de diagnóstico da Steam já existente durante a execução do iw5mp.exe. Não ativa a geração desse registro nem altera a configuração da Steam. O log é opcional e pode conter informações sensíveis. Mantenha-o privado.

O leitor procura uma contagem da sala, os membros de cada posição e seus nomes. Uma enumeração parcial ou com mais de 30 segundos não apresenta nomes. A indicação de dono do lobby aparece separada. O papel de host local exige que o mesmo servidor seja informado pela instância local e anunciado na sala, com o usuário local na lista. Um host remoto permanece desconhecido. A interface distingue a lista do lobby da composição de uma partida.

O formato das chamadas foi modelado com base na [documentação de diagnóstico da Valve](https://partner.steamgames.com/doc/sdk/api/debugging). A cobertura das chamadas na versão do MW3 em uso depende de validação real. Os testes usam registros sintéticos. A integração não publica os registros, os identificadores internos ou os demais campos das chamadas.

O diagnóstico TXT deste leitor inclui a revisão e distingue monitor inativo, arquivo indisponível, leitura interrompida, ausência de novos dados e listas completas ou incompletas. Um campo indica se o dono do lobby é conhecido. Outro registra a evidência sobre o host. Os campos de diagnóstico omitem nomes, caminhos, identificadores, endereços e linhas do registro. A exportação CSV continua contendo os nomes.
