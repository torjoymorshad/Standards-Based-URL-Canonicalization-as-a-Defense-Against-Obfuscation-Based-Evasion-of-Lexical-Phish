"""round16b_pfull_a1A.py -- minor comment 8: does P with the full Unicode 17.0.0 confusables table revert the rule-aware
homoglyph attack alpha1A (same Kaggle test sets and random stream as round11_analysis.py, seed*11+3)? A variant is
reverted when Pfull(attacked) == Pfull(original), so every detector sees the original string. Also counts how many
Tranco/Majestic/Umbrella IDNs Pfull changes compared with P (benign folding)."""
import os, sys, json, random
import numpy as np, pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
src = open(os.path.join(HERE, 'round11_analysis.py')).read()
g = {'__file__': os.path.join(HERE, 'round11_analysis.py')}; exec(src[:src.index('AT_SETS =')], g)
df, SEEDS, ATK = g['df'], g['SEEDS'], g['ATK']
from sklearn.model_selection import GroupShuffleSplit
s16 = open(os.path.join(HERE, 'round16_or_lookalike.py')).read()
ns = {'os': os, 'HERE': HERE}; exec('import url_preprocessor as UP\n' + s16[s16.index('CONF_PATH ='):s16.index("DEF['Pfull']")], ns)
PF = ns['PF']; from common import DEF
OUT = {'per_seed': {}, 'total': [0, 0, 0]}
for seed in SEEDS:
    tr_i, te_i = next(GroupShuffleSplit(1, test_size=0.3, random_state=seed).split(df, df.y, df.dom))
    dte = df.iloc[te_i]; te = dte.URL.tolist(); y = dte.y.values; phu = [te[i] for i in np.where(y == 1)[0]]
    rng = random.Random(seed * 11 + 3); atk = {a: [fn(u, rng) for u in phu] for a, fn in ATK.items()}
    ch = [x != u for x, u in zip(atk['a1A_adaptive'], phu)]
    rev_full = [PF.canonicalize(x) == PF.canonicalize(u) for x, u, c in zip(atk['a1A_adaptive'], phu, ch) if c]
    rev_p = [DEF['P'](x) == DEF['P'](u) for x, u, c in zip(atk['a1A_adaptive'], phu, ch) if c]
    OUT['per_seed'][seed] = {'modified': sum(ch), 'reverted_Pfull': sum(rev_full), 'reverted_P': sum(rev_p)}
    OUT['total'][0] += sum(ch); OUT['total'][1] += sum(rev_full); OUT['total'][2] += sum(rev_p)
tr = pd.read_csv(os.environ.get('TRANCO', '/home/claude/tranco/top-1m.csv'), header=None, names=['rank', 'domain'])
L = {'tranco_idn': tr[tr.domain.str.contains('xn--', na=False)].domain.tolist(),
     'majestic_idn': pd.read_csv(os.path.join(HERE, 'predictions', 'round13b_majestic_idn_names.csv'), keep_default_na=False).n.tolist(),
     'umbrella_idn': pd.read_csv(os.path.join(HERE, 'predictions', 'round13_external_idn_names.csv'), keep_default_na=False).n.tolist()}
OUT['benign_idn_changed_vs_P'] = {k: {'n': len(v), 'changed': int(sum(PF.canonicalize(u) != DEF['P'](u) for u in v)),
                                      'examples': [[u, DEF['P'](u), PF.canonicalize(u)] for u in v if PF.canonicalize(u) != DEF['P'](u)][:8]} for k, v in L.items()}
OUT['table_size'] = len(ns['FULL'])
json.dump(OUT, open(os.path.join(HERE, 'results', 'results_round16b_pfull.json'), 'w'), indent=1, ensure_ascii=False)
print(json.dumps({k: v for k, v in OUT.items() if k != 'benign_idn_changed_vs_P'}), {k: (v['changed'], v['n']) for k, v in OUT['benign_idn_changed_vs_P'].items()})
for k, v in OUT['benign_idn_changed_vs_P'].items(): print(k, v['examples'][:4])
