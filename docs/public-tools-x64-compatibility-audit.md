# Auditoria de ferramentas públicas: MW2 Multiplayer Steam x64

Data da auditoria: 2026-12-08

## Escopo exato

Alvo deste projeto: Modern Warfare 2 (2009) Multiplayer, executável Steam `iw4mp.exe`, x64, SHA-256 esperado `926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`.

Pergunta auditada: existe na internet um aplicativo atualizado, com evidência pública verificável, que implemente Force Host para o Multiplayer Steam x64 atual e revele seu mecanismo de funcionamento?

## Conclusão objetiva

**Nesta auditoria, não foi encontrado um aplicativo público que satisfaça simultaneamente os quatro critérios:**
1. Force Host explicitamente destinado ao MW2 Multiplayer de 2009;
2. compatibilidade demonstrada com o executável Steam x64 atual;
3. evidência de funcionamento nessa build (release/teste reproduzível/documentação específica);
4. implementação técnica auditável que permita transcrever o mecanismo.

Isso não prova que não exista ferramenta privada, paga, distribuída em comunidades fechadas ou não indexada. Significa que os projetos públicos encontrados não demonstram essa combinação. Nenhuma função de Force Host x64 deve ser marcada como implementada com base neles.

## Aplicativos e projetos examinados

### 1. Scoudcorp / MW2 Lobby Tools

Fonte: https://github.com/Scoudcorp/MW2-Lobby-Tools

O README declara Force Host, ferramentas de administração de lobby e suporte à versão Steam do Multiplayer identificada como v1.2.211. A instalação descrita é compilar a DLL e injetá-la em `iw4mp.exe`. O README também direciona para a reescrita Ultimate.

Classificação: **Force Host documentado; versão/arquitetura atual x64 não demonstrada**. A documentação é histórica e não afirma suporte ao executável x64 atual de dezembro de 2026. Não tratar como binário compatível com o alvo atual.

### 2. Scoudcorp / Ultimate

Fontes:
- https://github.com/Scoudcorp/Ultimate
- https://github.com/Scoudcorp/Ultimate/blob/master/Ultimate/src/settings/Settings.cpp
- https://github.com/Scoudcorp/Ultimate/blob/master/Ultimate/src/settings/Settings.h
- https://github.com/Scoudcorp/Ultimate/blob/master/Ultimate/Ultimate.vcxproj

O código-fonte do toggle Force Host é público. Quando ativado, altera:
- `party_connectTimeout.current.integer = 1`;
- `bandwidthtest_enable.current.enabled = false`;
- `party_autoTeams.current.enabled = true`;
- `party_maxTeamDiff.current.integer = 18`;
- `requireOpenNat.current.enabled = false`;
- `*doWeSuckAsHost = false`;
- `*natType = NAT_OPEN`.

Ao desativar, restaura os cinco DVARs a partir de seus campos `.reset`, mas não restaura explicitamente os dois campos internos de host/NAT. O cabeçalho usa endereços absolutos baixos, por exemplo `0x6427E66` e `0x85CCC0`.

**Compatibilidade comprovada pelo próprio projeto: Win32.** O `.vcxproj` declara somente `Debug|Win32` e `Release|Win32`, e define `WIN32`. O código contém ponteiros/estruturas de 32 bits. Portanto, esse Force Host não é uma implementação x64 pronta para transplantar.

Classificação: **mecanismo de Force Host auditável, mas legado x86; incompatível como implementação direta no alvo x64**. O projeto pode ser usado como referência semântica dos parâmetros, não como módulo executável para o alvo.

### 3. josh155 / GRIIM MW2 Force Host

Fontes:
- https://github.com/josh155/GRIIM-MW2-Force-Host
- https://github.com/josh155/GRIIM-MW2-Force-Host/blob/master/Default.ini

O repositório publica um executável fechado e um INI. O README só instrui manter os dois na mesma pasta. O INI contém:
- `InstantForceHost=1`;
- `CountdownForceHost=0`;
- `AntiNoob=1`;
- `EasyLobbies=1`;
- `MaxClients=18`;
além de opções de gameplay.

O repositório não publica o código que implementa o toggle, nem identifica no README a arquitetura, o hash/versão do executável de jogo compatível ou um procedimento de teste reproduzível na build Steam x64 atual.

Classificação: **executável fechado; mecanismo e compatibilidade x64 não verificáveis**. Os nomes do INI não demonstram quais variáveis, hooks ou rotinas são alterados.

### 4. WiiZARDD / MW2 Force Host

Fonte: https://github.com/WiiZARDD/MW2-Force-Host

O material público anuncia criação/mesclagem automática de lobbies e Force Host, mas não fornece implementação auditável que demonstre compatibilidade com o executável Steam x64 atual. Não há base pública suficiente para transcrever os endereços, funções ou alterações internas.

Classificação: **alegação de funcionalidade sem prova pública de compatibilidade x64 atual**.

### 5. stxlvn / Modern Warfare 2 Enhanced

Fontes:
- https://github.com/stxlvn/mw2_enhanced
- https://github.com/stxlvn/mw2_enhanced/releases

É o projeto recente mais relevante encontrado para a build atual x64 do MW2 Steam. As releases distinguem explicitamente o pacote atual 64-bit Steam do pacote x86 antigo. O README descreve resolução de endereços por assinaturas, hooks, UPnP, Steam relay, hospedagem e ingresso de sessões.

**Mas seu escopo é Campaign Co-op / Special Ops, não Force Host no Multiplayer público.** O README instrui o host a abrir Campaign → co-op e o parceiro a entrar por convite Steam ou endereço. Não afirma controlar a eleição do host de uma partida pública Multiplayer. O próprio README separa o menu Multiplayer original do fluxo de co-op.

Classificação: **projeto recente e x64 real, mas função diferente**. Não copiar seu código de rede/co-op como se fosse Force Host do Multiplayer. Sua abordagem de identificação de endereços por assinatura pode ser estudada como técnica de compatibilidade x64, sem reutilizar hooks de outro subsistema.

### 6. Deformed / MW2 Host Blocker v1.0

Fonte: https://deformed.gg/tools/mw2-host-blocker/

A página anuncia um aplicativo Windows x64. Ele observa o tráfego de uma partida em andamento, identifica o endpoint que envia mais dados e cria regras do Windows Firewall para bloquear esse host. A própria documentação diz que não modifica MW2, não injeta no processo e não lê memória. Requer privilégios de administrador.

Classificação: **x64 e funcionalidade de rede documentadas, mas é Host Blocker, não Force Host**. Não elege o usuário como host; bloqueia localmente um host já detectado para evitar reencontro. Não transcrever como mecanismo de eleição.

### 7. bgIW4 v2.0.0

Fonte: https://www.bgamer.dev/projects/iw4/

O projeto fornece host/ingresso por LAN e VPN, sem master server, mas a release v2.0.0 declara Windows x86 e informa que o Steam atual não é suportado. A página descreve explicitamente que Find Game/matchmaking não é suportado e que Hostmode não é necessário para o modo LAN.

Classificação: **LAN host/join alternativo, não Force Host em matchmaking público; build x86 antiga e sem suporte à Steam atual**.

## Matriz final

| Projeto | Force Host | x64 atual comprovado | Código auditável | Serve como implementação direta |
|---|---|---|---|---|
| MW2 Lobby Tools | Sim, declarado | Não | Sim, parcialmente | Não |
| Scoudcorp Ultimate | Sim, implementado | Não; Win32 explícito | Sim | Não |
| GRIIM | Sim, declarado no produto/INI | Não verificável | Não | Não |
| WiiZARDD | Sim, anunciado | Não verificável | Não | Não |
| MW2 Enhanced | Não para MP público; co-op | Sim, para o jogo x64 atual | Sim | Não para Force Host MP |
| MW2 Host Blocker | Não; bloqueia host detectado | Sim | Mecanismo descrito, binário fechado | Não |
| bgIW4 | Não; host/join LAN | Não; x86 e Steam atual não suportado | Parcial | Não |

## Alterações adotadas no MW Lobby Admin

- Preservar o scanner de host, captura de tráfego e análise de DVARs como recursos de observação.
- Manter o Force Host automático bloqueado para o hash Steam x64 alvo.
- Não incorporar binários fechados (GRIIM/WiiZARDD) nem baixar/executar executáveis de terceiros.
- Não copiar endereços x86 do Ultimate para o processo x64.
- Não integrar o MW2 Host Blocker como se fosse Force Host; sua ação é bloquear IPs e exige administrador.
- Usar o MW2 Enhanced somente como referência técnica independente de resolução de endereços x64 por assinaturas, sem misturar o subsistema Campaign Co-op com Multiplayer.
- Não apresentar presets legados como solução funcional para a versão atual.

## Evidência que falta para declarar Force Host x64 funcional

Para este executável específico, seria necessária uma referência pública ou análise reproduzível que mostre:
1. a rotina x64 que decide a elegibilidade/escolha do host inicial no Multiplayer;
2. os consumidores reais dos campos de NAT, bandwidth e qualidade do host;
3. as alterações exatas realizadas pela ferramenta compatível;
4. uma versão identificada por hash e arquitetura;
5. um teste em lobby público Steam x64 mostrando o próprio processo como host e tráfego P2P chegando aos demais jogadores.

Até que essa evidência exista, a conclusão correta é **“nenhum aplicativo público compatível comprovado encontrado nesta auditoria”**, e não “Force Host x64 implementado”.
