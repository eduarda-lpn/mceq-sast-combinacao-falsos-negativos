# Correções para o artigo (verificação final contra o roteiro)

Data da verificação: 07/12/2026. Referência: `docs/Roteiro_do_trabalho_Final.pdf`.
Arquivo corrigido: `Artigo/latex/artigo.tex` (versão final). A versão Word (`Artigo_MCEQ12576.docx`) **não** foi alterada.

## 1. O que foi conferido e já estava de acordo

| Item do roteiro | Situação |
|---|---|
| R4 – dados só de base pública, sem coleta nem execução de ferramentas | OK: pacote de Lipp et al. no Zenodo (DOI 10.5281/zenodo.6584404, v1.0.1, CC BY 4.0, acesso em 02/11/2026). |
| Seção 3.1 – tipo de estudo declarado; sem afirmação causal sobre fator não atribuído | OK: "experimento publicado" (igual ao protocolo); classe CWE tratada só como associação. |
| Seção 6 – hipótese testada por completo | OK: descritiva (Tabela 1), McNemar exato unilateral com α fixado antes, p-valor e decisão, efeito em p.p. com IC 95% de Newcombe, figura com IC, interpretação prática (ganho × custo de triagem). |
| H0/H1 do artigo = protocolo de 02/11/2026 e adendo (09/11 e 16/11) | OK: mesmas hipóteses, α, testes, IC e bootstrap (`default_rng(2026)`). |
| Ameaças nos quatro tipos | OK (conclusão, interna, construção, externa). |
| Limitações e próximos passos | OK (Seções 5 e 6). |
| Declaração de Uso de IA, sem número, logo antes das Referências | OK. |
| Conteúdo de exemplo do template | OK: sem WOODSTOCK, DOI fictício, copyright, "ACM Reference Format" (`nonacm`, `printacmref=false`) nem textos/referências de exemplo. |
| Figura (eixos, unidades, legenda, zero marcado) | OK: gráfico de pontos com IC, eixo começando em 0, linha de ganho zero. |
| Reprodutibilidade (Seção 8) | OK: o pipeline (`Marco-3/src/analise.py limpar/descrever`, `Marco-4/src/inferencia.py`) foi reexecutado do zero em 07/12/2026 e todos os números do artigo se repetiram; `validar_estatisticas.py` passou. Única diferença: o 16º dígito decimal de um IC exploratório (26,563693015049942 contra 26,56369301504994), sem efeito no texto. A figura do artigo é idêntica à de `Marco-4/figuras/fig3_artigo_ganho.png`. |
| Todos os números do texto | OK: conferidos um a um com `Marco-4/tabelas/resumo_inferencia.json`, `t11_exploratorias.csv` e `Marco-3/tabelas/t1..t5`. |

## 2. O que foi corrigido no `artigo.tex`

| # | Problema encontrado | Regra | Correção |
|---|---|---|---|
| 1 | O Resumo e as Palavras-chave em português eram parágrafos soltos (`\noindent\textbf{Resumo.}`) depois do título, fora da estrutura da classe: não recebiam o cabeçalho de seção da acmart como o *Abstract*. | R9 ("Resumo", "Palavras-chave", "Referências") e template | Seguindo o template (título e *abstract* em inglês, depois o idioma do artigo): o Resumo passou para o ambiente `translatedabstract{portuguese}` (cabeçalho "Resumo") e as palavras-chave para `\translatedkeywords{portuguese}` (cabeçalho "Palavras-chave", definido no preâmbulo porque a acmart não traduz "Keywords" para o português). A ordem impressa fica: Abstract, Resumo, Keywords, Palavras-chave. O corpo segue em português (`\selectlanguage{portuguese}`), então a bibliografia sai como "Referências". |
| 2 | Título e `\documentclass`. | Template | Mantidos como no template: título em inglês (`\title`) e, logo abaixo, o título em português (`\translatedtitle{portuguese}`); linhas `VERSAO DE AVALIACAO` (comentada) e `VERSAO FINAL` iguais às do template. |
| 3 | Blocos de comentário do template ausentes no artigo. | Template | Cada parte (título, autores, resumo, palavras-chave, seções, Disponibilidade, Declaração de IA, Referências) ganhou o bloco de comentário no estilo do template, indicando o que o roteiro exige nela e a seção correspondente do template (por exemplo, "Ameaças à validade" ocupa o lugar de "Discussão" e "Disponibilidade de dados e código" o de "Agradecimentos", como o roteiro permite). Os nomes das seções seguem o roteiro (Seção 5), não os do template. |
| 4 | O curso ("Engenharia de Software, Escola Politécnica") estava em `\streetaddress`, que o formato `sigconf` **não imprime**. | Seção 5 (autores: nomes, curso, PUC-Campinas, e-mails) | Passou para `\department`, que é impresso. |
| 5 | E-mail da Jhenifer como `[e-mail]`. | Seção 5 | Preenchido. |
| 6 | Link do vídeo como `[link do vídeo]` em dois lugares. | R5, Seção 7 | Centralizado na macro `\linkvideo` (no topo do arquivo); falta só colar o link uma vez. **Pendente da equipe.** |
| 7 | Link do repositório em texto simples. | Seção 8 | Virou link clicável (`\url`) via macro `\linkrepo`. |
| 8 | Fração dos FN recuperada, *h* de Cohen, bootstrap da diferença de ganhos e poder do Fisher eram análises fora do protocolo, mas apareciam dentro dos parágrafos confirmatórios sem rótulo, e não entravam na contagem da Seção 4.1. | Seção 9 (análises fora do protocolo rotuladas como exploratórias; relatar quantas análises foram feitas) | Cada uma ganhou o rótulo "complemento exploratório" no texto, e a Seção 4.1 passou a contá-las (2 testes confirmatórios; 10 estimativas exploratórias com 1 p-valor; 4 complementos descritivos). |
| 9 | O adendo (item f) previa exploratórias que não foram feitas (cenário S1-2 e análise com a CVE excluída), sem registro no artigo. | Seção 9 (honestidade; não ocultar o que foi planejado) | A Seção 4.1 declara que essas duas não foram feitas. |
| 10 | Ameaça externa sem mitigação (o roteiro pede "o que foi feito para mitigar cada uma"). | Seção 5 (Ameaças à validade) | Acrescentada a mitigação (escopo declarado, sem generalização). |
| 11 | O Magma era citado nas ameaças sem ter sido apresentado no Método. | Seção 5 (Método: como os dados foram medidos) | O Método agora diz que 7 programas vêm do benchmark Magma v1.1, mais binutils e ffmpeg (como no protocolo). |
| 12 | Charoenwet et al.: "319 CVEs" e "detectam 78%". O artigo original fala em 319 vulnerabilidades e em commits com alerta em função vulnerável. | Seção 9 (números verificáveis) | Corrigido para "319 vulnerabilidades" e "emitem alerta em função vulnerável de 78% dos commits, contra 52% do Flawfinder sozinho" (conferido no texto do artigo, arXiv 2407.12241). |
| 13 | Referência de Charoenwet et al. citava só o arXiv. | Seção 5 (referências corretas e verificáveis) | Trocada pela versão publicada: ISSTA 2024, ACM, p. 691–703, DOI 10.1145/3650212.3680313. |
| 14 | Referência de Dalaq et al. sem páginas nem DOI. | Seção 5 | Acrescentados p. 162–168 e DOI 10.1145/3727967.3756838 (autores conferidos no repositório da KFUPM). |
| 15 | Referências cruzadas escritas à mão ("Seção 4.1", "Seção 3", "Tabela 1", "Figura 1"). | Forma | Trocadas por `\ref`, para não quebrarem se a numeração mudar. |
| 17 | Cabeçalho das páginas trazia à esquerda "MCEQ 12576 — Projeto Final / PUC-Campinas, 2º semestre de 2026", que nem o roteiro nem o template exigem. | Seção 5.1 (template limpo) | Lado esquerdo do cabeçalho deixado vazio (`\newcommand{\cotbEventInfo}{}`); o nome das autoras continua à direita. |
| 18 | A Introdução não dizia explicitamente por que o problema importa em ES. | Seção 5 (Introdução: "problema e por que importa em ES") | Frase nova: uma vulnerabilidade sem alerta chega ao produto, e cada função a mais sinalizada é tempo de triagem do revisor. |
| 19 | Hipótese secundária (interação) escrita só em palavras. | Seção 3.3 (H0/H1 na notação µA/µB) | Escrita como H0′: (µA − µB)₆₆₄ = (µA − µB)demais; H1′: ≠ (igual ao protocolo). |
| 20 | O Método não justificava o teste unilateral. | Seção 5 (Método: teste, α e justificativa da escolha) | Acrescentado: "é unilateral porque H1 tem direção definida no protocolo". |
| 16 | Declaração de IA não citava esta etapa de verificação e correção. | Seção 9.1 (indicar ferramenta e etapa) | Acrescentada a etapa (v). |

Também foram atualizados `Artigo/README.md` (o LaTeX é a versão final; o PDF de prévia citado não existia), a linha do `Artigo/` no `README.md` da raiz e o `Marco-5/Checklist_Entrega.md`.

## 3. Referências conferidas

- Lipp et al. (ISSTA 2022, p. 544–555, DOI 10.1145/3533767.3534380): o resumo confirma 47% a 80% de FN por ferramenta e 30% a 69% ao combinar.
- Charoenwet et al. (ISSTA 2024): 815 VCCs, 92 projetos, 5 ferramentas, Flawfinder 52%, combinação 78%. Confere.
- Dalaq et al. (EASE 2025): os 5 autores conferem; a conclusão "no one SAST solution is best at everything" confere.
- Stefanović et al. (DAAAM 2020, DOI 10.2507/31st.daaam.proceedings.078; PDF aberto em http://www.daaam.info/Downloads/Pdfs/proceedings/proceedings_2020/078.pdf): autores, evento e p. 565–573 conferem. "22 estudos primários" confere (Seção 3.2: "Finally, 22 primary studies are included in the literature review"), e a conclusão também (RQ4, Seção 5: "no tool can detect all defects [...] while a combination of certain tools can solve the presented problem").
- Newcombe (1998a, 1998b), Kampenes et al. (2007), Cohen (1988), Montgomery e Runger (2018) e Wasserstein e Lazar (2016): dados bibliográficos corretos (os quatro últimos constam da bibliografia do próprio roteiro).

## 4. O que ainda depende da equipe (não dá para fazer pelo repositório)

1. **Link do vídeo**: colar em `\newcommand{\linkvideo}{...}`. Vídeo no YouTube como "não listado", até 10:00, com as duas apresentando partes identificadas; testar o link em janela anônima (R5, R6).
2. **Compilar e contar as páginas**: não há LaTeX instalado nesta máquina, então o PDF não foi gerado aqui. Compilem (Overleaf ou `pdflatex` 2×) e confirmem **no máximo 4 páginas** com as referências (R2, R10). O *abstract* em inglês é exigido pelo template, mas o roteiro o considera opcional "se couber" (R9): se passar de 4 páginas, o primeiro corte é retirar o ambiente `abstract` em inglês e o `\keywords` em inglês (e deixar o Resumo no lugar do *abstract*), depois encurtar a Seção 4.1.
3. **Template**: o R2 fala no template Word (`template_relatoriofinal.docx`). Vocês optaram pelo template LaTeX da ACM (mesmo estilo). Se o professor exigir o Word, repliquem estas correções no `.docx`.
4. Confirmar que o repositório no GitHub está público e que alguém de fora reexecuta e obtém os mesmos números (recomendação da Seção 8).
5. Conferir o e-mail preenchido para a Jhenifer (se preferirem o e-mail institucional, troquem em `\email{...}`).
