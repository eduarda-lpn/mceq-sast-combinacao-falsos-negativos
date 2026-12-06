"""
MCEQ 12576 - PUC-Campinas - Projeto Final - Marco 4 (encontro de 17/11/2026)
Hipotese principal testada: teste, p-valor, tamanho de efeito e IC (+ interacao, teste alternativo,
verificacao de pressupostos e analises exploratorias rotuladas).

Entrada (somente leitura):
    ../Marco-3/dados/limpos/cve_por_estrategia.csv   (1 linha por CVE; saida de `analise.py limpar`)
    ../Marco-3/dados/limpos/funcoes_marcadas.csv
    ../Marco-2/dados/brutos/sca_data_1.csv, sca_data_2.csv   (totais publicados, so p/ sensibilidade)
Saida: tabelas/t6..t11, tabelas/resumo_inferencia.json e figuras/fig2_ganho_deteccao.png

Rodar de dentro de Marco-4/:   python src/inferencia.py

PLANO CONFIRMATORIO (protocolo de 02/11/2026; Adendo de 09/11 e 16/11) - nada aqui o altera:
  - H0: muA = muB; H1 (unilateral): muB < muA  (FN da combinacao dos 6 menor que a do melhor individual).
  - Principal: McNemar exato unilateral, alfa = 0,05. Efeito: muA - muB em p.p. com IC 95% de Newcombe
    (proporcoes pareadas) e n.o de CVEs a mais detectadas.
  - Interacao (secundaria): Fisher exato bilateral, alfa = 0,05, sobre a proporcao de CVEs que A perde e B
    acha, CWE-664 x demais; diferenca de proporcoes e odds ratio com IC 95%.
  - Alternativo: bootstrap por programa, 10.000 reamostras, default_rng(2026).
Todo o resto (sem ffmpeg, sem Cppcheck, uma ferramenta a menos, totais dos autores) e EXPLORATORIO:
so estimativas com IC, sem decisao de significancia.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats
from scipy.stats.contingency import odds_ratio

RAIZ = Path(__file__).resolve().parent.parent                 # .../Marco-4
M3 = RAIZ.parent / "Marco-3" / "dados" / "limpos"
BRUTOS = RAIZ.parent / "Marco-2" / "dados" / "brutos"
TABS, FIGS = RAIZ / "tabelas", RAIZ / "figuras"

SEMENTE = 2026
N_BOOT = 10_000
ALFA = 0.05
Z = 1.959963984540054                                          # quantil 97,5% da normal
FERRAMENTAS = ["flawfinder", "cppcheck", "infer", "codechecker", "codeql", "commsca"]
NOMES = {"flawfinder": "Flawfinder", "cppcheck": "Cppcheck", "infer": "Infer",
         "codechecker": "CodeChecker", "codeql": "CodeQL", "commsca": "CommSCA"}


# ----------------------------------------------------------------------------
# Estatistica (funcoes puras; validadas em testes/validar_estatisticas.py)
# ----------------------------------------------------------------------------
def wilson(k, n, z=Z):
    """IC de Wilson para uma proporcao k/n."""
    if n == 0:
        return (np.nan, np.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (c - h, c + h)


def newcombe_pareado(a, b, c, d, z=Z):
    """IC de Newcombe (1998, metodo 10) para a diferenca de proporcoes PAREADAS pB - pA.
    Tabela: a = ambas detectam; b = so B; c = so A; d = nenhuma.  Devolve (diferenca, L, U)."""
    n = a + b + c + d
    pA, pB = (a + c) / n, (a + b) / n
    lA, uA = wilson(a + c, n, z)
    lB, uB = wilson(a + b, n, z)
    delta = pB - pA
    A_ = (a + b) * (c + d) * (a + c) * (b + d)
    B_ = a * d - b * c
    if B_ > n / 2:
        C_ = B_ - n / 2
    elif B_ >= 0:
        C_ = 0.0
    else:
        C_ = B_
    phi = C_ / np.sqrt(A_) if A_ > 0 else 0.0
    L = delta - np.sqrt((pB - lB) ** 2 + (uA - pA) ** 2 - 2 * phi * (pB - lB) * (uA - pA))
    U = delta + np.sqrt((uB - pB) ** 2 + (pA - lA) ** 2 - 2 * phi * (uB - pB) * (pA - lA))
    return delta, L, U


def newcombe_independente(k1, n1, k2, n2, z=Z):
    """IC de Newcombe (metodo 10 nao pareado, score hibrido) para p1 - p2 (grupos independentes)."""
    p1, p2 = k1 / n1, k2 / n2
    l1, u1 = wilson(k1, n1, z)
    l2, u2 = wilson(k2, n2, z)
    d = p1 - p2
    return d, d - np.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2), d + np.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)


def mcnemar_exato_unilateral(b, c):
    """P(X >= b), X ~ Binomial(b + c, 0,5): H1 = o lado 'so B' ocorre mais que o 'so A'."""
    n = b + c
    return 1.0 if n == 0 else float(stats.binomtest(b, n, 0.5, alternative="greater").pvalue)


def cohen_h(p1, p2):
    """h de Cohen entre duas proporcoes (magnitude padronizada, complementar)."""
    return 2 * np.arcsin(np.sqrt(p1)) - 2 * np.arcsin(np.sqrt(p2))


def tabela_pareada(a_det, b_det):
    a_det, b_det = np.asarray(a_det, bool), np.asarray(b_det, bool)
    return (int((a_det & b_det).sum()), int((~a_det & b_det).sum()),
            int((a_det & ~b_det).sum()), int((~a_det & ~b_det).sum()))


def resumo_pareado(a_det, b_det):
    """Contagens, diferenca A - B nas taxas de FN (= pB - pA nas de deteccao) e IC de Newcombe."""
    a, b, c, d = tabela_pareada(a_det, b_det)
    n = a + b + c + d
    delta, L, U = newcombe_pareado(a, b, c, d)
    return {"n": n, "ambas": a, "so_B": b, "so_A": c, "nenhuma": d,
            "det_A": a + c, "det_B": a + b,
            "fn_A_pct": 100 * (1 - (a + c) / n), "fn_B_pct": 100 * (1 - (a + b) / n),
            "ganho_pp": 100 * delta, "ic95_inf_pp": 100 * L, "ic95_sup_pp": 100 * U}


def fisher_interacao(b1, n1, b2, n2):
    """Fisher exato bilateral para [[b1, n1-b1], [b2, n2-b2]] + OR condicional e diferenca (Newcombe)."""
    tab = np.array([[b1, n1 - b1], [b2, n2 - b2]])
    p = float(stats.fisher_exact(tab, alternative="two-sided")[1])
    orr = odds_ratio(tab, kind="conditional")
    lo, hi = orr.confidence_interval(0.95)
    dif, dl, du = newcombe_independente(b1, n1, b2, n2)
    return {"tabela": tab.tolist(), "p_fisher_bilateral": p, "odds_ratio": float(orr.statistic),
            "or_ic95_inf": float(lo), "or_ic95_sup": float(hi),
            "dif_prop_pp": 100 * dif, "dif_ic95_inf_pp": 100 * dl, "dif_ic95_sup_pp": 100 * du}


# ----------------------------------------------------------------------------
# Analise
# ----------------------------------------------------------------------------
def principal(cve):
    r = resumo_pareado(cve["det_melhor_individual"], cve["det_combinada"])
    p = mcnemar_exato_unilateral(r["so_B"], r["so_A"])
    pA, pB = r["det_A"] / r["n"], r["det_B"] / r["n"]
    fn_A = r["n"] - r["det_A"]
    lo, hi = stats.binomtest(r["so_B"], fn_A).proportion_ci(0.95, method="exact") if fn_A else (np.nan, np.nan)
    r.update({"p_mcnemar_exato_unilateral": p, "alfa": ALFA,
              "decisao": "rejeita H0" if p < ALFA else "nao rejeita H0",
              "cohen_h": float(cohen_h(pB, pA)),
              "fracao_FN_de_A_recuperada_pct": 100 * r["so_B"] / fn_A,
              "fracao_FN_recuperada_ic95_inf": 100 * lo, "fracao_FN_recuperada_ic95_sup": 100 * hi})
    return r


def por_classe(cve):
    saida = {}
    for nome, g in [("Todas", cve)] + list(cve.groupby("classe")):
        saida[nome] = resumo_pareado(g["det_melhor_individual"], g["det_combinada"])
    return saida


def interacao(cl):
    b664, n664 = cl["CWE-664"]["so_B"], cl["CWE-664"]["n"]
    bd, nd = cl["Demais"]["so_B"], cl["Demais"]["n"]
    return fisher_interacao(b664, n664, bd, nd)


def bootstrap_por_programa(cve):
    """Reamostra PROGRAMAS (com reposicao) e recalcula, a cada vez, o ganho agregado (A - B nas taxas de
    FN) e a diferenca de ganhos CWE-664 - demais. Semente: default_rng(2026), uma unica fila."""
    progs = sorted(cve["programa"].unique())
    M = np.zeros((len(progs), 9))
    for i, p in enumerate(progs):
        g = cve[cve["programa"] == p]
        g6, gd = g[g["classe"] == "CWE-664"], g[g["classe"] == "Demais"]
        M[i] = [len(g), g["det_melhor_individual"].sum(), g["det_combinada"].sum(),
                len(g6), g6["det_melhor_individual"].sum(), g6["det_combinada"].sum(),
                len(gd), gd["det_melhor_individual"].sum(), gd["det_combinada"].sum()]
    rng = np.random.default_rng(SEMENTE)
    idx = rng.integers(0, len(progs), size=(N_BOOT, len(progs)))
    S = M[idx].sum(axis=1)                                         # (N_BOOT, 9)
    n, A, B, n6, A6, B6, nd, Ad, Bd = S.T
    ganho = 100 * (B - A) / n
    with np.errstate(divide="ignore", invalid="ignore"):
        dif = 100 * (B6 - A6) / n6 - 100 * (Bd - Ad) / nd
    return {"n_reamostras": N_BOOT, "semente": SEMENTE, "n_programas": len(progs),
            "ganho_media_pp": float(ganho.mean()),
            "ganho_ic95_inf_pp": float(np.percentile(ganho, 2.5)),
            "ganho_ic95_sup_pp": float(np.percentile(ganho, 97.5)),
            "prop_reamostras_ganho_le_0": float((ganho <= 0).mean()),
            "dif_ganhos_664_menos_demais_media_pp": float(np.nanmean(dif)),
            "dif_ganhos_ic95_inf_pp": float(np.nanpercentile(dif, 2.5)),
            "dif_ganhos_ic95_sup_pp": float(np.nanpercentile(dif, 97.5)),
            "prop_reamostras_dif_le_0": float(np.nanmean(dif <= 0)),
            "reamostras_sem_alguma_classe": int(np.isnan(dif).sum())}


def pressupostos(cve, fun):
    """Pressupostos do McNemar exato: pares independentes. Mostra a estrutura que ameaca isso."""
    linhas = []
    for p, g in cve.groupby("programa"):
        r = resumo_pareado(g["det_melhor_individual"], g["det_combinada"])
        linhas.append({"programa": p, "n_cve": r["n"], "det_A": r["det_A"], "det_B": r["det_B"],
                       "so_B (b)": r["so_B"], "so_A (c)": r["so_A"], "ganho_pp": round(r["ganho_pp"], 1),
                       "pct_das_192": round(100 * r["n"] / len(cve), 1)})
    t = pd.DataFrame(linhas)
    soma_refs = int(cve["n_func_afetadas"].sum())
    n_vuln = int(fun["vulneravel"].sum())
    info = {"soma_funcoes_afetadas_por_cve": soma_refs, "funcoes_vulneraveis_distintas": n_vuln,
            "maior_programa": t.sort_values("n_cve").iloc[-1]["programa"],
            "maior_programa_pct": float(t["pct_das_192"].max()),
            "ganho_min_pp": float(t["ganho_pp"].min()), "ganho_max_pp": float(t["ganho_pp"].max()),
            "programa_ganho_min": t.sort_values("ganho_pp").iloc[0]["programa"],
            "programa_ganho_max": t.sort_values("ganho_pp").iloc[-1]["programa"]}
    return t, info


def poder_interacao(n1, n2, p2, deltas):
    """Poder EXATO do Fisher bilateral (alfa = 0,05) para n1 x n2 e p1 = p2 + delta (enumera todas as
    tabelas possiveis; sem sorteio). Analise de sensibilidade, nao 'poder observado'."""
    rej = np.zeros((n1 + 1, n2 + 1), bool)
    for x1 in range(n1 + 1):
        for x2 in range(n2 + 1):
            rej[x1, x2] = stats.fisher_exact([[x1, n1 - x1], [x2, n2 - x2]])[1] < ALFA
    x1, x2 = np.arange(n1 + 1), np.arange(n2 + 1)

    def poder(p1):
        return float((stats.binom.pmf(x1, n1, p1)[:, None] * stats.binom.pmf(x2, n2, p2)[None, :] * rej).sum())
    linhas = [{"p_demais": round(p2, 4), "delta_pp": round(100 * d, 1), "p_664": round(p2 + d, 4),
               "poder_fisher": round(poder(p2 + d), 3)} for d in deltas]
    grade = np.arange(0.005, 0.40, 0.005)
    dmd = next((float(d) for d in grade if poder(p2 + d) >= 0.80), np.nan)
    return pd.DataFrame(linhas), dmd


def _linha(rotulo, a_det, b_det):
    r = resumo_pareado(a_det, b_det)
    return {"analise": rotulo, "n": r["n"], "det_A": r["det_A"], "det_B": r["det_B"],
            "so_B (b)": r["so_B"], "so_A (c)": r["so_A"], "fn_A_pct": round(r["fn_A_pct"], 1),
            "fn_B_pct": round(r["fn_B_pct"], 1), "ganho_pp": round(r["ganho_pp"], 1),
            "ic95_inf_pp": round(r["ic95_inf_pp"], 1), "ic95_sup_pp": round(r["ic95_sup_pp"], 1)}


def exploratorias(cve):
    """Analises FORA do plano confirmatorio: estimativas e IC, sem decisao de significancia."""
    linhas = []
    sem = cve[cve["programa"] != "ffmpeg"]
    linhas.append(_linha("sem ffmpeg", sem["det_melhor_individual"], sem["det_combinada"]))
    for f in FERRAMENTAS:                                         # retirada de uma ferramenta por vez (inclui "sem Cppcheck")
        resto = [g for g in FERRAMENTAS if g != f]
        linhas.append(_linha(f"B sem {NOMES[f]}", cve["det_melhor_individual"], cve[[f"det_{g}" for g in resto]].any(axis=1)))
    return pd.DataFrame(linhas)


def sensibilidade_autores(melhor):
    """Mesma comparacao com os TOTAIS PUBLICADOS pelos autores (S1-1). Como a combinacao contem A,
    o total publicado ja fixa a tabela pareada: c = 0 e b = B - A."""
    s1 = pd.read_csv(BRUTOS / "sca_data_1.csv")
    s1 = s1[s1["Scenario"].str.contains("S.1-1", regex=False)].copy()
    s1["Analyzer_Comb"] = s1["Analyzer_Comb"].str.lower()
    seis = [a for a in s1["Analyzer_Comb"].unique() if set(a.split("-")) == set(FERRAMENTAS)][0]
    s2 = pd.read_csv(BRUTOS / "sca_data_2.csv")
    s2 = s2[s2["Scenario"].str.contains("S.1-1", regex=False)].copy()
    s2["Analyzer_Comb"] = s2["Analyzer_Comb"].str.lower()
    s2["classe"] = np.where(s2["HL_CWE_ID"].astype(str) == "664", "CWE-664", "Demais")
    linhas, so_B = [], {}
    grupos = [("Todas", s1)] + [(c, s2[s2["classe"] == c]) for c in ("CWE-664", "Demais")]
    for nome, g in grupos:
        n = int(g[g["Analyzer_Comb"] == melhor]["N_All_CVEs"].sum())
        A = int(g[g["Analyzer_Comb"] == melhor]["N_Detected_CVEs"].sum())
        B = int(g[g["Analyzer_Comb"] == seis]["N_Detected_CVEs"].sum())
        delta, L, U = newcombe_pareado(A, B - A, 0, n - B)
        so_B[nome] = (B - A, n)
        linhas.append({"analise": f"totais dos autores: {nome}", "n": n, "det_A": A, "det_B": B,
                       "so_B (b)": B - A, "so_A (c)": 0, "fn_A_pct": round(100 * (1 - A / n), 1),
                       "fn_B_pct": round(100 * (1 - B / n), 1), "ganho_pp": round(100 * delta, 1),
                       "ic95_inf_pp": round(100 * L, 1), "ic95_sup_pp": round(100 * U, 1)})
    inter = fisher_interacao(so_B["CWE-664"][0], so_B["CWE-664"][1], so_B["Demais"][0], so_B["Demais"][1])
    return pd.DataFrame(linhas), inter


def figura(cl, boot, expl, aut_df, princ):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    ex = expl.set_index("analise")
    au = aut_df.set_index("analise")

    def lin(rot, g, L, U, grupo, marca="o"):
        return (rot, g, L, U, grupo, marca)
    rf = "B sem Cppcheck"
    linhas = [
        lin(f"Todas (n={cl['Todas']['n']})", cl["Todas"]["ganho_pp"], cl["Todas"]["ic95_inf_pp"], cl["Todas"]["ic95_sup_pp"], "conf"),
        lin("Todas, bootstrap por programa", princ["ganho_pp"], boot["ganho_ic95_inf_pp"], boot["ganho_ic95_sup_pp"], "conf", "s"),
        lin(f"CWE-664 (n={cl['CWE-664']['n']})", cl["CWE-664"]["ganho_pp"], cl["CWE-664"]["ic95_inf_pp"], cl["CWE-664"]["ic95_sup_pp"], "conf"),
        lin(f"Demais (n={cl['Demais']['n']})", cl["Demais"]["ganho_pp"], cl["Demais"]["ic95_inf_pp"], cl["Demais"]["ic95_sup_pp"], "conf"),
        lin(f"Sem ffmpeg (n={int(ex.loc['sem ffmpeg', 'n'])})", ex.loc["sem ffmpeg", "ganho_pp"], ex.loc["sem ffmpeg", "ic95_inf_pp"], ex.loc["sem ffmpeg", "ic95_sup_pp"], "expl"),
        lin("B sem Cppcheck", ex.loc[rf, "ganho_pp"], ex.loc[rf, "ic95_inf_pp"], ex.loc[rf, "ic95_sup_pp"], "expl"),
        lin("Totais publicados dos autores", au.loc["totais dos autores: Todas", "ganho_pp"], au.loc["totais dos autores: Todas", "ic95_inf_pp"], au.loc["totais dos autores: Todas", "ic95_sup_pp"], "expl"),
    ]
    fig, ax = plt.subplots(figsize=(7.4, 4.0))
    y = np.arange(len(linhas))[::-1]
    cores = {"conf": "#1f77b4", "expl": "#7f7f7f"}
    for yi, (rot, g, L, U, grupo, marca) in zip(y, linhas):
        ax.hlines(yi, L, U, color=cores[grupo], lw=2)
        ax.plot(g, yi, marca, color=cores[grupo], ms=7, zorder=3)
        ax.text(U + 0.6, yi, f"{g:.1f} [{L:.1f}; {U:.1f}]", va="center", fontsize=8)
    ax.axvline(0, color="black", lw=1)
    ax.axhline(len(linhas) - 4.5, color="#cccccc", lw=0.8, ls="--")
    ax.set_yticks(y, [l[0] for l in linhas], fontsize=9)
    ax.set_xlim(-1, 36)
    ax.set_xlabel("Ganho de detecção da combinação sobre o CommSCA\n(pontos percentuais; IC 95%)", fontsize=9)
    ax.set_title("Ganho da combinação dos 6 em relação ao melhor individual (S1-1)", fontsize=10)
    ax.set_ylim(-0.7, len(linhas) - 0.3)
    ax.text(35.5, len(linhas) - 0.62, "confirmatório (plano do protocolo)", color=cores["conf"], ha="right", fontsize=8)
    ax.text(35.5, len(linhas) - 4.62, "exploratório", color=cores["expl"], ha="right", fontsize=8)
    fig.tight_layout()
    fig.savefig(FIGS / "fig2_ganho_deteccao.png", dpi=200)


def figura_artigo(cl, boot, expl, aut_df, princ):
    """Figura de uma coluna (3,4 x 2,3 pol.) para o artigo: ganho de deteccao com IC 95%, virgula decimal."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    def v(x):
        return f"{x:.1f}".replace(".", ",")
    ex = expl.set_index("analise")
    au = aut_df.set_index("analise")
    linhas = [
        (f"Todas (n = {cl['Todas']['n']})", cl["Todas"]["ganho_pp"], cl["Todas"]["ic95_inf_pp"], cl["Todas"]["ic95_sup_pp"], "conf", "o"),
        ("Todas, bootstrap por programa", princ["ganho_pp"], boot["ganho_ic95_inf_pp"], boot["ganho_ic95_sup_pp"], "conf", "s"),
        (f"CWE-664 (n = {cl['CWE-664']['n']})", cl["CWE-664"]["ganho_pp"], cl["CWE-664"]["ic95_inf_pp"], cl["CWE-664"]["ic95_sup_pp"], "conf", "o"),
        (f"Demais (n = {cl['Demais']['n']})", cl["Demais"]["ganho_pp"], cl["Demais"]["ic95_inf_pp"], cl["Demais"]["ic95_sup_pp"], "conf", "o"),
        (f"Sem ffmpeg (n = {int(ex.loc['sem ffmpeg', 'n'])})", ex.loc["sem ffmpeg", "ganho_pp"], ex.loc["sem ffmpeg", "ic95_inf_pp"], ex.loc["sem ffmpeg", "ic95_sup_pp"], "expl", "o"),
        ("Totais dos autores", au.loc["totais dos autores: Todas", "ganho_pp"], au.loc["totais dos autores: Todas", "ic95_inf_pp"], au.loc["totais dos autores: Todas", "ic95_sup_pp"], "expl", "o"),
    ]
    cores = {"conf": "#1f77b4", "expl": "#7f7f7f"}
    fig, ax = plt.subplots(figsize=(3.4, 2.25))
    y = np.arange(len(linhas))[::-1]
    for yi, (rot, g, L, U, grupo, marca) in zip(y, linhas):
        ax.hlines(yi, L, U, color=cores[grupo], lw=1.6)
        ax.plot(g, yi, marca, color=cores[grupo], ms=4.5, zorder=3)
        ax.text(U + 0.7, yi, f"{v(g)} [{v(L)}; {v(U)}]", va="center", fontsize=5.6)
    ax.axvline(0, color="black", lw=0.8)
    ax.axhline(len(linhas) - 4.5, color="#cccccc", lw=0.6, ls="--")
    ax.set_yticks(y, [l[0] for l in linhas], fontsize=6)
    ax.set_xlim(-1, 41)
    ax.set_ylim(-0.6, len(linhas) - 0.4)
    ax.tick_params(axis="x", labelsize=6)
    ax.set_xlabel("Ganho sobre o CommSCA (p.p.; IC 95%)", fontsize=6)
    ax.text(40.6, len(linhas) - 0.72, "confirmatório", color=cores["conf"], ha="right", fontsize=5.6)
    ax.text(40.6, len(linhas) - 4.72, "exploratório", color=cores["expl"], ha="right", fontsize=5.6)
    fig.tight_layout(pad=0.4)
    fig.savefig(FIGS / "fig3_artigo_ganho.png", dpi=300)


def conferencia(R):
    """Escreve tabelas/conferencia_numeros.txt: os numeros-chave do documento, com virgula decimal."""
    def v(x, n=1):
        return f"{x:.{n}f}".replace(".", ",")
    pr, cl, it, bt = R["principal"], R["por_classe"], R["interacao"], R["bootstrap"]
    c6, cd = cl["CWE-664"], cl["Demais"]
    poder = ", ".join(f"{r['delta_pp']:g} p.p. = " + v(r["poder_fisher"], 2) for r in R["poder"])
    linhas = [
        "NUMEROS-CHAVE (comparar com o documento Marco4_Hipotese_Metodo_Resultados.docx)",
        f"Principal: b = {pr['so_B']}, c = {pr['so_A']}; McNemar exato unilateral p = {pr['p_mcnemar_exato_unilateral']:.2e}; {pr['decisao']}",
        f"FN de A = {v(pr['fn_A_pct'])}%; FN de B = {v(pr['fn_B_pct'])}%; ganho = {v(pr['ganho_pp'])} p.p. "
        f"[{v(pr['ic95_inf_pp'])}; {v(pr['ic95_sup_pp'])}] (Newcombe pareado)",
        f"Complementos: FN de A recuperados = {v(pr['fracao_FN_de_A_recuperada_pct'])}% "
        f"[{v(pr['fracao_FN_recuperada_ic95_inf'])}; {v(pr['fracao_FN_recuperada_ic95_sup'])}]; h de Cohen = {v(pr['cohen_h'], 2)}",
        f"Por classe: CWE-664 ganho {v(c6['ganho_pp'])} [{v(c6['ic95_inf_pp'])}; {v(c6['ic95_sup_pp'])}] (n = {c6['n']}); "
        f"demais {v(cd['ganho_pp'])} [{v(cd['ic95_inf_pp'])}; {v(cd['ic95_sup_pp'])}] (n = {cd['n']})",
        f"Interacao: Fisher bilateral p = {v(it['p_fisher_bilateral'], 2)}; OR = {v(it['odds_ratio'], 2)} "
        f"[{v(it['or_ic95_inf'], 2)}; {v(it['or_ic95_sup'], 2)}]; dif. de proporcoes = {v(it['dif_prop_pp'])} p.p. "
        f"[{v(it['dif_ic95_inf_pp'])}; {v(it['dif_ic95_sup_pp'])}]",
        f"Bootstrap por programa ({bt['n_reamostras']} reamostras, semente {bt['semente']}): ganho [{v(bt['ganho_ic95_inf_pp'])}; "
        f"{v(bt['ganho_ic95_sup_pp'])}]; dif. de ganhos [{v(bt['dif_ganhos_ic95_inf_pp'])}; {v(bt['dif_ganhos_ic95_sup_pp'])}]",
        f"Poder do Fisher: {poder}; diferenca minima detectavel (80%) = {v(R['diferenca_minima_detectavel_pp'])} p.p.",
        f"Contagem: {R['contagem']['testes_confirmatorios']} testes confirmatorios; {R['contagem']['estimativas_exploratorias']} estimativas "
        f"exploratorias; {R['contagem']['pvalores_exploratorios']} p-valor exploratorio",
    ]
    (TABS / "conferencia_numeros.txt").write_text("\n".join(linhas) + "\n", encoding="utf-8")
    print("\n" + "\n".join(linhas))


def main():
    TABS.mkdir(exist_ok=True)
    FIGS.mkdir(exist_ok=True)
    cve = pd.read_csv(M3 / "cve_por_estrategia.csv")
    fun = pd.read_csv(M3 / "funcoes_marcadas.csv")
    melhor = (M3 / "melhor_individual.txt").read_text().strip()
    assert len(cve) == 192 and melhor == "commsca", "dados limpos inesperados: rode analise.py limpar (Marco-3)"
    assert not (cve["det_melhor_individual"] & ~cve["det_combinada"]).any(), "B deveria conter A"

    def fmt(d):
        """Para imprimir: floats numpy viram float; p-valores em notacao cientifica (round(...) zerava o p)."""
        saida = {}
        for k, v in d.items():
            if isinstance(v, (float, np.floating)):
                v = float(v)
                saida[k] = f"{v:.3e}" if k.startswith("p_") else round(v, 4)
            else:
                saida[k] = v
        return saida

    # --- 1) confirmatorio: efeito principal
    princ = principal(cve)
    pd.DataFrame({"valor": princ}).to_csv(TABS / "t6_teste_principal.csv")
    print("\n[PRINCIPAL] McNemar exato unilateral:", fmt(princ), "| p sem arredondar:", princ["p_mcnemar_exato_unilateral"])

    # --- 2) confirmatorio: interacao com a classe CWE
    cl = por_classe(cve)
    inter = interacao(cl)
    pd.DataFrame([{"classe": k, **{kk: (round(vv, 2) if isinstance(vv, float) else vv) for kk, vv in v.items()}}
                  for k, v in cl.items()]).to_csv(TABS / "t7_interacao_cwe.csv", index=False)
    pd.DataFrame([{"teste": "Fisher exato bilateral", **{k: v for k, v in inter.items() if k != "tabela"},
                   "tabela_664_demais": str(inter["tabela"])}]).to_csv(TABS / "t7b_interacao_fisher.csv", index=False)
    print("\n[INTERACAO] por classe:", {k: fmt(v) for k, v in cl.items()})
    print("[INTERACAO] Fisher:", fmt(inter))

    # --- 3) teste alternativo previsto: bootstrap por programa
    boot = bootstrap_por_programa(cve)
    pd.DataFrame({"valor": boot}).to_csv(TABS / "t8_bootstrap_por_programa.csv")
    print("\n[BOOTSTRAP por programa]", fmt(boot))

    # --- 4) pressupostos
    tp, info = pressupostos(cve, fun)
    tp.to_csv(TABS / "t9_pressupostos_por_programa.csv", index=False)
    print("\n[PRESSUPOSTOS]\n", tp.to_string(index=False), "\n", info)

    # --- 5) poder do teste de interacao (analise de sensibilidade)
    p2 = cl["Demais"]["so_B"] / cl["Demais"]["n"]
    tpow, dmd = poder_interacao(cl["CWE-664"]["n"], cl["Demais"]["n"], p2, [0.06, 0.10, 0.15, 0.20, 0.25])
    tpow.to_csv(TABS / "t10_poder_interacao.csv", index=False)
    print("\n[PODER Fisher]\n", tpow.to_string(index=False), "\n diferenca minima detectavel (poder >= 0,80):", dmd)

    # --- 6) exploratorias
    ex = exploratorias(cve)
    aut, inter_aut = sensibilidade_autores(melhor)
    expl_total = pd.concat([ex, aut], ignore_index=True)
    expl_total.to_csv(TABS / "t11_exploratorias.csv", index=False)
    print("\n[EXPLORATORIAS - sem decisao de significancia]\n", expl_total.to_string(index=False))
    print("[EXPLORATORIA] Fisher com totais dos autores:", fmt(inter_aut))

    figura(cl, boot, ex, aut, princ)
    resumo = {"principal": princ, "por_classe": cl, "interacao": inter, "bootstrap": boot, "pressupostos": info,
              "poder": tpow.to_dict("records"), "diferenca_minima_detectavel_pp": 100 * dmd,
              "exploratorias": expl_total.to_dict("records"), "interacao_autores": inter_aut,
              "contagem": {"testes_confirmatorios": 2, "estimativas_exploratorias": int(len(expl_total)),
                           "pvalores_exploratorios": 1}}
    (TABS / "resumo_inferencia.json").write_text(json.dumps(resumo, indent=2, ensure_ascii=False, default=float),
                                                 encoding="utf-8")
    figura_artigo(cl, boot, ex, aut, princ)
    conferencia(resumo)
    print("\nfigura:", FIGS / "fig2_ganho_deteccao.png")


if __name__ == "__main__":
    sys.exit(main())
