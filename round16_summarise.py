"""round16_summarise.py -- metrics, matched-FPR operating points and domain-clustered bootstrap CIs from the scores
stored by round16_or_lookalike.py (results/round16_ckpt.pkl). Writes results/results_round16.json and a compact
score archive predictions/round16_scores.npz."""
import os, sys, json, pickle, random, hashlib
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
D = pickle.load(open(os.path.join(HERE, 'results', 'round16_ckpt.pkl'), 'rb'))
B = int(os.environ.get('BOOT', '1000')); RNG = np.random.default_rng(20270101)
SEEDS = [int(x) for x in os.environ.get('SEEDS', '42,123,456,789,2024').split(',')]
T4 = ['a1_idn', 'a2_ipv4', 'a3_noise', 'a4_overpct']; T5 = T4 + ['a5_brand']
MODELS = ['RF', 'HGB', 'CharCNN', 'RF-AT', 'HGB-AT', 'RF-ATb', 'HGB-ATb']
DEFS = ['none', 'P', 'OR', 'P+G3', 'OR+G3', 'Pfull']

def comb(sc, d):
    """sc: dict rep->scores; returns combined classifier score for defense d."""
    if d == 'none': return sc['raw']
    if d in ('P', 'P+G3'): return sc['P']
    if d == 'Pfull': return sc['Pfull']
    return np.maximum(sc['raw'], sc['P'])
def flag(sc, g, d, t, strict=False):
    s = comb(sc, d); f = (s > t) if strict else (s >= t)
    return f | g if d.endswith('G3') else f
def thr_for_fpr(sneg, gneg, target, guard):
    n = len(sneg); allowed = int(np.floor(target * n)) - (int(gneg.sum()) if guard else 0)
    pool = np.sort(sneg[~gneg] if guard else sneg)[::-1]
    if allowed < 0: return np.inf
    if allowed >= len(pool): return -np.inf
    return float(pool[allowed])

def unit_metrics(S, m, d, mode, t_ref=None):
    """Per-URL indicator vectors for one block/model/defense at threshold mode."""
    y = S['y']; ph = y == 1; bn = y == 0
    sc = {r: S['clean'][(m, r)] for r in ('raw', 'P', 'Pfull')}; g = S['g3_clean']
    strict = mode != '0.5'
    if mode == '0.5': t = 0.5
    elif mode == 'fpr5': t = thr_for_fpr(comb(sc, d)[bn], g[bn], 0.05, d.endswith('G3'))
    else: t = t_ref
    Fc = flag(sc, g, d, t, strict)
    out = {'thr': t, 'clean_recall': Fc[ph].astype(float), 'fpr': Fc[bn].astype(float)}
    det0 = Fc[ph]; ev = np.zeros(ph.sum(), bool)
    for a in T5:
        sa = {r: S['atk'][a].get((m, r), S['atk'][a][(m, 'P')]) for r in ('raw', 'P', 'Pfull')}
        Fa = flag(sa, S['g3_atk'][a], d, t, strict); app = S['app'][a]
        out[f'blind_{a}'] = np.where(app, Fa, det0).astype(float)
        if a in T4: ev |= app & det0 & ~Fa
    out['selective_recall'] = (det0 & ~ev).astype(float)
    if 'bl' in S:
        for k, v in S['bl'].items():
            sb = {r: v['p'][(m, r)] for r in ('raw', 'P', 'Pfull')}; Fb = flag(sb, v['g3'], d, t, strict); ok = v['app']
            out[f'lookalike_{k}'] = Fb[ok].astype(float); out[f'genuine_{k}'] = Fc[bn][ok].astype(float)
    return out

def doms_for(S, key):
    """positions (into the test set) of the units behind metric `key`"""
    y = S['y']; ph = np.where(y == 1)[0]; bn = np.where(y == 0)[0]
    if key == 'fpr': return bn
    if key.startswith('lookalike_') or key.startswith('genuine_'):
        k = key.split('_', 1)[1]; return bn[S['bl'][k]['app']]
    return ph

_W = {}
def weights(S):
    """one set of B domain resamples per block, shared by every metric (domain-clustered bootstrap within seed)"""
    k = id(S)
    if k not in _W:
        u, inv = np.unique(S['dom'].astype(str), return_inverse=True); nu = len(u)
        W = np.stack([np.bincount(RNG.integers(0, nu, nu), minlength=nu) for _ in range(B)]).astype(np.float32)
        _W[k] = (inv, nu, W)
    return _W[k]

def boot(items):
    """items: per seed (S, pos, x) or (S, pos, x1, x2). Pooled mean (or difference of means) with percentile CI."""
    num = None; den = None; v_num = 0.0; v_den = 0.0
    for it in items:
        S, pos, xs = it[0], it[1], it[2:]
        inv, nu, W = weights(S)
        d = inv[pos]; cnt = np.bincount(d, minlength=nu).astype(np.float32)
        x = xs[0] - xs[1] if len(xs) == 2 else xs[0]
        sm = np.bincount(d, weights=x, minlength=nu).astype(np.float32)
        a = W @ sm; b = W @ cnt
        num = a if num is None else num + a; den = b if den is None else den + b
        v_num += float(x.sum()); v_den += float(len(x))
    bs = num / np.maximum(den, 1e-9)
    return v_num / v_den, [float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))]

def blocks(setting):
    if setting in ('kaggle', 'phi_within'): return [D[f'{setting}|{s}'] for s in SEEDS]
    return [D[f'cross|{s}'][setting] for s in SEEDS]

OUT = {'meta': {'boot': B, 'seeds': SEEDS, 'thresholds': {'0.5': 'fixed 0.5', 'fpr5': 'threshold on clean test negatives giving FPR <= 5% (strict >)',
                'fprU': 'threshold giving the FPR of the undefended model (same model, 0.5)'},
                'train_info': {k: v['info'] for k, v in D.items() if 'info' in v}},
       'results': {}, 'diffs': {}, 'benign_lists': {}}
CI_KEYS = ['clean_recall', 'fpr', 'selective_recall', 'blind_a1_idn', 'blind_a2_ipv4', 'blind_a3_noise', 'blind_a4_overpct', 'blind_a5_brand',
           'lookalike_a1_idn', 'genuine_a1_idn', 'lookalike_a1A_adaptive', 'genuine_a1A_adaptive']
for setting in os.environ.get('SETTINGS', 'kaggle,phi_within,external,cross_phi,fresh').split(','):
    BL = blocks(setting); OUT['results'][setting] = {}; OUT['diffs'][setting] = {}
    modes = ['0.5'] if setting == 'fresh' else ['0.5', 'fpr5', 'fprU']
    for m in MODELS:
        OUT['results'][setting][m] = {}; OUT['diffs'][setting][m] = {}
        for mode in modes:
            U = {}
            for d in DEFS:
                per = []
                for S in BL:
                    tref = None
                    if mode == 'fprU':
                        base = 'RF' if m.startswith('RF') else ('HGB' if m.startswith('HGB') else 'CharCNN')
                        fu = unit_metrics(S, base, 'none', '0.5')['fpr'].mean()
                        y = S['y']; sc = {r: S['clean'][(m, r)] for r in ('raw', 'P', 'Pfull')}
                        tref = thr_for_fpr(comb(sc, d)[y == 0], S['g3_clean'][y == 0], fu, d.endswith('G3'))
                    per.append(unit_metrics(S, m, d, mode, tref))
                U[d] = per
                res = {'thr_per_seed': [p['thr'] for p in per]}
                for k in CI_KEYS:
                    if k not in per[0] or (setting == 'fresh' and k in ('fpr',)): continue
                    if sum(len(p[k]) for p in per) == 0: continue
                    v, ci = boot([(S, doms_for(S, k), p[k]) for p, S in zip(per, BL)])
                    res[k] = {'v': v, 'ci': ci, 'n': int(sum(len(p[k]) for p in per))}
                OUT['results'][setting][m].setdefault(mode, {})[d] = res
            for a_, b_ in [('OR', 'P'), ('OR', 'none'), ('P', 'none'), ('P+G3', 'P'), ('OR+G3', 'P+G3'), ('Pfull', 'P')]:
                dd = {}
                for k in CI_KEYS:
                    if k not in U[a_][0] or (setting == 'fresh' and k == 'fpr'): continue
                    if sum(len(p[k]) for p in U[a_]) == 0: continue
                    v, ci = boot([(S, doms_for(S, k), pa[k], pb[k]) for pa, pb, S in zip(U[a_], U[b_], BL)])
                    dd[k] = {'v': v, 'ci': ci}
                OUT['diffs'][setting][m].setdefault(mode, {})[f'{a_}-{b_}'] = dd
        print(setting, m, 'done', flush=True)
# benign popularity lists (Kaggle-trained models, 0.5)
if os.environ.get('TEST'):
    json.dump(OUT, open('/tmp/r16_test.json', 'w'), indent=1, default=float); sys.exit(0)
for k in D[f'cross|{SEEDS[0]}']['benign_lists']:
    OUT['benign_lists'][k] = {}
    for m in MODELS:
        OUT['benign_lists'][k][m] = {}
        for d in DEFS:
            rates = []
            for s in SEEDS:
                L = D[f'cross|{s}']['benign_lists'][k]; sc = {r: L['p'][(m, r)] for r in ('raw', 'P', 'Pfull')}
                rates.append(float(flag(sc, L['g3'], d, 0.5).mean()))
            OUT['benign_lists'][k][m][d] = {'mean': float(np.mean(rates)), 'per_seed': rates, 'n': int(len(L['g3']))}
    OUT['benign_lists'][k]['g3_flagged'] = int(D[f'cross|{SEEDS[0]}']['benign_lists'][k]['g3'].sum())
# clean-prediction changes of Pfull vs P (Kaggle, 0.5)
ch = {}
for m in ['RF', 'HGB', 'CharCNN']:
    n = c = 0
    for s in SEEDS:
        S = D[f'kaggle|{s}']; a = S['clean'][(m, 'P')] >= 0.5; b = S['clean'][(m, 'Pfull')] >= 0.5; n += len(a); c += int((a != b).sum())
    ch[m] = {'changed': c, 'n': n}
OUT['pfull_vs_p_clean_changes_kaggle'] = ch
json.dump(OUT, open(os.path.join(HERE, 'results', 'results_round16.json'), 'w'), indent=1, default=float)
# compact archive of scores
arr = {}
for k, v in D.items():
    blks = {'': v} if not k.startswith('cross') else {f'|{b}': v[b] for b in ('external', 'cross_phi', 'fresh')}
    for suf, S in blks.items():
        for (m, r), p in S['clean'].items(): arr[f'{k}{suf}|clean|{m}|{r}'] = p.astype(np.float32)
        for a in T5:
            for (m, r), p in S['atk'][a].items(): arr[f'{k}{suf}|atk|{a}|{m}|{r}'] = p.astype(np.float32)
            arr[f'{k}{suf}|app|{a}'] = S['app'][a]; arr[f'{k}{suf}|g3atk|{a}'] = S['g3_atk'][a]
        arr[f'{k}{suf}|y'] = S['y'].astype(np.int8); arr[f'{k}{suf}|g3'] = S['g3_clean']
        for kk, vv in S.get('bl', {}).items():
            arr[f'{k}{suf}|bl|{kk}|app'] = vv['app']; arr[f'{k}{suf}|bl|{kk}|g3'] = vv['g3']
            for (m, r), p in vv['p'].items(): arr[f'{k}{suf}|bl|{kk}|{m}|{r}'] = p.astype(np.float32)
np.savez_compressed(os.path.join(HERE, 'predictions', 'round16_scores.npz'), **arr)
print('written')
