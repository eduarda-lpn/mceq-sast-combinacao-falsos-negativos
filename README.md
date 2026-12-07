# Combinação de analisadores estáticos e falsos negativos em CVEs reais em C

MCEQ 12576 – Métodos de Computação Experimental e Quantitativa – PUC-Campinas – 2º semestre de 2026
Equipe: Eduarda Luiza Pinheiro Nepomuceno (RA 24002529); Jhenifer Laís Barbosa (RA 24014979).

**Pergunta.** Em programas C reais com CVEs conhecidas, a combinação de seis analisadores estáticos tem taxa de falsos
negativos menor que a do melhor analisador sozinho (CommSCA)? A diferença muda entre CWE-664 e as demais classes?

**Resultado principal (preliminar).** A combinação detectou 30 CVEs a mais que o CommSCA, sem perder nenhuma: FN de 42,2% para
26,6%, diferença de 15,6 p.p. (IC 95% de Newcombe [10,4; 20,8]; McNemar exato unilateral, p = 9,3 × 10⁻¹⁰). A interação com a
classe CWE não foi detectada (Fisher, p = 0,31), mas o teste tem pouco poder. Detalhes e limites: `Artigo/` e `Marco-4/`.

## Dados (públicos)
Pacote de replicação de Lipp, Banescu e Pretschner (ISSTA 2022): Zenodo, DOI 10.5281/zenodo.6584404 (v1.0.1), cópia em
github.com/tum-i4/sast-tool-evaluation-artifacts (commit 078f4b1); licença CC BY 4.0 / Apache-2.0; acesso em 02/11/2026.
Os dados brutos ficam em `Marco-2/dados/brutos/` e **nunca são editados**. Não executamos nenhum analisador (regra R4).

## Como reexecutar tudo (do zero até os números e figuras do artigo)
Requisitos: Python 3 (testado em Python 3.14, Windows 11). No Windows use `py` no lugar de `python`.
```bash
pip install -r requirements.txt

cd Marco-3
python src/analise.py baixar       # só baixa o que faltar e confere o SHA-256 dos dados brutos
python src/analise.py limpar       # dados/limpos/*.csv, diário de limpeza e conferências com os CSV dos autores
python src/analise.py descrever    # tabelas t1..t5 e Figura 1 (descritiva)

cd ../Marco-4
python src/inferencia.py           # testes, IC, bootstrap, exploratórias: tabelas t6..t11, fig2 e fig3 (artigo)
python testes/validar_estatisticas.py   # confere as funções estatísticas (McNemar, Wilson, Newcombe, Fisher, bootstrap)
```
- A semente é fixa (`default_rng(2026)`): duas execuções seguidas geram arquivos idênticos.
- `Marco-4/tabelas/conferencia_numeros.txt` lista os números-chave do artigo para comparar com a sua execução.
- Arquivos de texto gerados no Windows usam fim de linha CRLF; no Linux/macOS o conteúdo é o mesmo com LF.
- **Teste final (recomendado):** uma pessoa de fora da equipe clona o repositório, segue estes passos e confere os números
  de `conferencia_numeros.txt` com os do artigo.

## Organização por marco
| Pasta | Encontro | O que contém |
|---|---|---|
| `docs/` | – | Roteiro do professor, Ficha de Hipótese (Atividade 1) e Atividade 2 (revisões) |
| `Marco-1/` | 27/10 | Exercício 6 aplicado ao projeto + 3 fontes de dados candidatas |
| `Marco-2/` | 03/11 | Protocolo de 1 página, base escolhida e baixada (`dados/brutos/`), proveniência e lista de variáveis |
| `Marco-3/` | 10/11 | Script brutos → limpos (`src/analise.py`), descritiva + Figura 1, desenho, adendo ao protocolo |
| `Marco-4/` | 17/11 | Hipótese principal testada (McNemar exato, p-valor, efeito, IC), interação, bootstrap por programa, exploratórias, rascunho de Método e Resultados (`src/inferencia.py`) |
| `Marco-5/` | 24/11 | Roteiro do vídeo com a divisão de partes e checklist de entrega |
| `Artigo/` | 01/12 | Artigo final no template ACM (`latex/artigo.tex`; versão Word anterior) e `correcoes_para_artigo.md` |

## Uso de IA
Utilizamos o Claude (Anthropic) para revisar a consistência dos documentos e do código, gerar e revisar `Marco-4/src/inferencia.py` e
seus testes, redigir rascunhos de texto e montar o artigo nos templates. Todos os números, tabelas e figuras vêm da execução do código
deste repositório pela equipe, e os autores revisaram e assumem a responsabilidade pelo conteúdo (ver a Declaração no artigo).
