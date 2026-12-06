# Artigo final – MCEQ 12576

Título: *Combinar analisadores estáticos reduz falsos negativos? Evidências de 192 CVEs reais em C*

| Arquivo | Para que serve |
|---|---|
| `Artigo_MCEQ12576.docx` | **Versão oficial**: template ACM em Word (`template_relatoriofinal.docx`), em português, preenchido. |
| `Artigo_MCEQ12576_PREVIA_fontes_substitutas.pdf` | Prévia só para ver o conteúdo. Foi gerada sem as fontes do template (Linux Libertine/Biolinum), então a aparência e a paginação diferem um pouco. **Não entregue este PDF.** |
| `latex/artigo.tex` (+ `acmart.cls`, `ACM-Reference-Format.bst`, `fig3_artigo_ganho.png`) | Mesmo conteúdo no template LaTeX (acmart). |

## Como gerar o PDF de entrega (versão Word)
1. Instale as fontes do template (Linux Libertine e Linux Biolinum), se ainda não estiverem no computador.
2. Abra `Artigo_MCEQ12576.docx` no Word e preencha os campos entre colchetes (procure por `[`): e-mails, link do vídeo (2 lugares), link do repositório.
3. Confirme o texto da Declaração de Uso de IA.
4. Arquivo > Salvar como > PDF. **Confira que o PDF tem no máximo 4 páginas**, incluindo as referências (R10: não altere fonte, tamanho, margens nem espaçamento do modelo).
5. Se passar de 4 páginas: encurte o texto (por exemplo, a Seção 4.1 ou os "Complementos descritivos" do Método), nunca a formatação.

## Versão LaTeX (opcional)
Compile no Overleaf ou localmente: `pdflatex artigo`, de novo `pdflatex artigo` (o arquivo usa `thebibliography`, sem BibTeX). Os idiomas `portuguese` e `spanish` do `\documentclass` exigem o pacote `babel` com português (já incluído no Overleaf).
O template LaTeX pede título e *abstract* em inglês; por isso essa versão traz o título nos dois idiomas, o *abstract* em inglês e o **Resumo** em português logo depois (regra R9 do roteiro).
Escolham **uma** versão para entregar; as duas têm o mesmo conteúdo e os mesmos números.

## De onde vêm os números
Todos os números, tabelas e a figura vêm de `Marco-4/src/inferencia.py` (arquivo `Marco-4/tabelas/resumo_inferencia.json`). Se rodarem de novo e algum número mudar, atualizem o texto.
