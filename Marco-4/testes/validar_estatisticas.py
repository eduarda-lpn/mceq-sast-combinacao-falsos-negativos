"""
Valida, com valores conhecidos e com simulacao, as funcoes estatisticas de src/inferencia.py.
Nao usa os dados do projeto (so numeros inventados para teste). Rodar de dentro de Marco-4/:
    python testes/validar_estatisticas.py
Termina com erro (AssertionError) se alguma checagem falhar.
"""
import sys
from math import comb
from pathlib import Path

import numpy as np
from scipy import stats

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import inferencia as inf  # noqa: E402


def ok(msg):
    print("OK  ", msg)


# 1) McNemar exato unilateral = cauda binomial P(X >= b), X ~ Bin(b + c, 1/2)
assert np.isclose(inf.mcnemar_exato_unilateral(30, 0), 0.5 ** 30)
manual = sum(comb(9, k) for k in range(7, 10)) / 2 ** 9
assert np.isclose(inf.mcnemar_exato_unilateral(7, 2), manual)
assert inf.mcnemar_exato_unilateral(0, 0) == 1.0
ok("McNemar exato: 0,5^30 e caso b=7, c=2 conferem com a soma binomial feita a mao")

# 2) Wilson = intervalo 'wilson' do scipy (sem correcao de continuidade)
for k, n in [(81, 192), (30, 81), (9, 75)]:
    ref = stats.binomtest(k, n).proportion_ci(0.95, method="wilson")
    lo, hi = inf.wilson(k, n)
    assert np.isclose(lo, ref.low) and np.isclose(hi, ref.high)
ok("Wilson: igual ao proportion_ci(method='wilson') do scipy")

# 3) Newcombe nao pareado: exemplo publicado (Newcombe, 1998, Stat Med 17:2635): 56/70 - 48/80
d, L, U = inf.newcombe_independente(56, 70, 48, 80)
print(f"     Newcombe 56/70 - 48/80 = {d:.4f} [{L:.4f}; {U:.4f}]  (publicado: 0,2000 [0,0524; 0,3339])")
assert abs(d - 0.2) < 1e-9 and abs(L - 0.0524) < 5e-4 and abs(U - 0.3339) < 5e-4
ok("Newcombe independente reproduz o exemplo publicado")

# 4) Newcombe pareado: cobertura por simulacao (n = 192, semente 2026)
rng = np.random.default_rng(2026)


def cobertura(probs, n=192, sims=4000):
    verdade = probs[1] - probs[2]                       # pB - pA = P(so B) - P(so A)
    acertos = 0
    for tab in rng.multinomial(n, probs, size=sims):
        a, b, c, dd = (int(x) for x in tab)
        _, lo, hi = inf.newcombe_pareado(a, b, c, dd)
        acertos += lo <= verdade <= hi
    return acertos / sims


for nome, pr in [("c = 0 (como no estudo)", [0.578, 0.156, 0.0, 0.266]),
                 ("c > 0", [0.50, 0.15, 0.05, 0.30])]:
    cov = cobertura(pr)
    print(f"     cobertura do IC 95% de Newcombe pareado, {nome}: {100 * cov:.1f}%")
    assert 0.93 <= cov <= 0.97
ok("Newcombe pareado: cobertura entre 93% e 97% nos dois cenarios")

# 5) Fisher bilateral: p = soma das probabilidades hipergeometricas <= a observada
b1, n1, b2, n2 = 21, 117, 9, 75
r = inf.fisher_interacao(b1, n1, b2, n2)
total_b, total = b1 + b2, n1 + n2
suporte = np.arange(max(0, total_b - n2), min(n1, total_b) + 1)
pm = stats.hypergeom.pmf(suporte, total, n1, total_b)
p_obs = stats.hypergeom.pmf(b1, total, n1, total_b)
p_manual = pm[pm <= p_obs * (1 + 1e-7)].sum()
assert np.isclose(r["p_fisher_bilateral"], p_manual)
assert r["or_ic95_inf"] < r["odds_ratio"] < r["or_ic95_sup"]
ok("Fisher bilateral: p igual ao calculado direto pela hipergeometrica")

# 6) Bootstrap reprodutivel (mesma semente, mesmo resultado)
import pandas as pd  # noqa: E402
fake = pd.DataFrame({"programa": list("AAABBBCCC") * 3, "classe": ["CWE-664", "Demais", "CWE-664"] * 9,
                     "det_melhor_individual": [True, False, True] * 9,
                     "det_combinada": [True, True, True] * 9})
b_a, b_b = inf.bootstrap_por_programa(fake), inf.bootstrap_por_programa(fake)
assert b_a == b_b
ok("Bootstrap por programa: duas execucoes dao exatamente o mesmo resultado")
print("\nTodas as validacoes passaram.")
