# Marco 4 – Hipótese principal testada, Método e Resultados (encontro de 17/11/2026)

MCEQ 12576 – PUC-Campinas – 2º semestre de 2026 – Projeto Final
Equipe: Eduarda Luiza Pinheiro Nepomuceno (RA 24002529); Jhenifer Laís Barbosa (RA 24014979).

O roteiro (Seção 2) pede para 17/11: **(i)** hipótese principal testada, com teste, p-valor, tamanho de efeito e IC;
**(ii)** rascunho das seções Método e Resultados; **(iii)** dúvidas concretas sobre pressupostos e interpretação.

| Entregável | Onde |
|---|---|
| Documento do marco (quadro da atividade, testes, pressupostos, exploratórias, rascunhos, dúvidas) | `Marco4_Hipotese_Metodo_Resultados.docx` |
| Script de inferência (lê os dados limpos do Marco 3) | `src/inferencia.py` |
| Validação das funções estatísticas | `testes/validar_estatisticas.py` |
| Tabelas t6 a t11 e `resumo_inferencia.json` | `tabelas/` |
| Figura 2 (ganho de detecção com IC 95%) e a versão de uma coluna usada no artigo | `figuras/fig2_ganho_deteccao.png`, `figuras/fig3_artigo_ganho.png` |

## Pergunta e plano (protocolo de 02/11/2026 e Adendo)
Em programas C reais com CVEs conhecidas, a combinação dos seis analisadores estáticos (B) tem taxa de falsos
negativos menor que a do melhor analisador sozinho (A = CommSCA)? A diferença muda entre CWE-664 e as demais classes?

Plano confirmatório (nada foi alterado depois de ver os dados):
- **Principal:** McNemar exato unilateral, α = 0,05, 192 pares de CVEs. Efeito: μA − μB em p.p. com IC 95% de
  Newcombe (proporções pareadas) e número de CVEs a mais detectadas.
- **Interação:** Fisher exato bilateral, α = 0,05; diferença de proporções e odds ratio com IC 95%.
- **Alternativo:** bootstrap por programa, 10.000 reamostras, `default_rng(2026)`.
- **Exploratório (sem decisão de significância):** sem ffmpeg, uma ferramenta a menos por vez (inclui sem Cppcheck)
  e totais publicados pelos autores.

## Como reexecutar (de dentro de `Marco-4/`)
Pré-requisito: dados limpos do Marco 3 (`python src/analise.py limpar` e `descrever`, de dentro de `Marco-3/`).
```bash
pip install -r ../Marco-3/requirements.txt
python src/inferencia.py                  # t6..t11, resumo_inferencia.json, conferencia_numeros.txt, fig2 e fig3
python testes/validar_estatisticas.py     # confere as funções estatísticas
```
O script lê `../Marco-3/dados/limpos/` e, só para a sensibilidade com os totais dos autores,
`../Marco-2/dados/brutos/sca_data_1.csv` e `sca_data_2.csv`. Duas execuções seguidas dão arquivos idênticos.

## Resultados em uma linha (conferir com a sua execução)
A combinação detectou 30 CVEs a mais que o CommSCA, sem perder nenhuma (c = 0 por construção): FN de 42,2% para 26,6%,
diferença de 15,6 p.p. (IC 95% de Newcombe [10,4; 20,8]; McNemar exato, p = 9,3 × 10⁻¹⁰). A interação com a classe
CWE não foi detectada (Fisher, p = 0,31), mas o teste tem pouco poder.

## Saídas
- `t6_teste_principal.csv` – tabela pareada, p-valor, efeito, IC, complementos descritivos.
- `t7_interacao_cwe.csv` e `t7b_interacao_fisher.csv` – ganho por classe e teste da interação.
- `t8_bootstrap_por_programa.csv` – IC do alternativo.
- `t9_pressupostos_por_programa.csv` – estrutura por programa (independência dos pares).
- `t10_poder_interacao.csv` – poder exato do Fisher (análise de sensibilidade).
- `t11_exploratorias.csv` – análises exploratórias, rotuladas como tal.
- `conferencia_numeros.txt` – números-chave em texto, com vírgula decimal, para comparar com o documento.

## Limites e transparência
- Como B contém A, c = 0 e o p-valor do McNemar é 0,5^b: pouco informativo. A interpretação se apoia no efeito e no IC.
- O recálculo por CVE fica acima dos totais publicados (A: 111 contra 101; B: 141 contra 135); ver Marco 3 e Adendo (g).
- Complementos descritivos fora do protocolo (declarar no Adendo): fração dos FN de A recuperada, h de Cohen,
  bootstrap da diferença de ganhos entre classes e sensibilidade do poder do Fisher.
- Não feito: cenário S1-2 (exploratório do Adendo f).
