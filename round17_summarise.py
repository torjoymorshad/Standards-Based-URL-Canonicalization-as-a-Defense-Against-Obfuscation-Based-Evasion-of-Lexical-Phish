"""round17_summarise.py -- metrics for round17_strong_realistic.py: validation-split thresholds, the mixed-source
detector (MIX), brand look-alikes (in-table, out-of-table, whole-script) and real Punycode phishing.
Writes results/results_round17.json."""
import os, sys, json, pickle
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
D = pickle.load(open(os.path.join(HERE, 'results', 'round17_ckpt.pkl'), 'rb'))
B = int(os.environ.get('BOOT', '1000')); RNG = np.random.default_rng(20270102)
T4 = ['a1_idn', 'a2_ipv4', 'a3_noise', 'a4_overpct']; T5 = T4 + ['a5_brand']
src = open(os.path.join(HERE, 'round16_summarise.py')).read()
exec(src[src.index('def comb(sc, d):'):src.index('def blocks(setting):')].replace("('raw', 'P', 'Pfull')", "('raw', 'P', 'Pfull', 'M2')"))   # comb, flag, thr_for_fpr, unit_metrics, doms_for, weights, boot
_comb16 = comb
def comb(sc, d):
    """ORm (post hoc): max(score(P(u)), score(M2(u))) keeps percent-encoding, zero-width and IPv4 cues but not the Punycode cue."""
    if d.startswith('ORm'): return np.maximum(sc['P'], sc['M2'])
    return _comb16(sc, d)
SEEDS = [int(x) for x in os.environ.get('SEEDS', '42,123,456,789,2024').split(',')]
DEFS = ['none', 'P', 'OR', 'P+G3', 'OR+G3', 'ORm', 'ORm+G3']
KEYS = ['fpr', 'clean_recall', 'selective_recall', 'blind_a1_idn', 'blind_a3_noise', 'blind_a4_overpct', 'lookalike_a1_idn', 'lookalike_a1A_adaptive']

def val_thr(V, m, d, target=0.05):
    sc = {r: V['p'][(m, r)] for r in ('raw', 'P', 'Pfull', 'M2')}; neg = V['y'] == 0
    return thr_for_fpr(comb(sc, d)[neg], V['g3'][neg], target, d.endswith('G3'))

def summarise_block_set(blocks, models, mode):
    """mode: '0.5' | 'fpr5' (oracle on test) | 'val5' (threshold from validation split)."""
    out = {}
    for m in models:
        out[m] = {}
        for d in DEFS:
            per = []
            for S in blocks:
                if mode == 'val5': per.append(unit_metrics(S, m, d, 'ref', val_thr(S['val'], m, d)))
                else: per.append(unit_metrics(S, m, d, mode))
            res = {'thr_per_seed': [p['thr'] for p in per]}
            for k in KEYS:
                if k not in per[0] or sum(len(p[k]) for p in per) == 0: continue
                v, ci = boot([(S, doms_for(S, k), p[k]) for p, S in zip(per, blocks)])
                res[k] = {'v': v, 'ci': ci}
            out[m][d] = res
    return out

def list_rates(lst_per_seed, m, d, thr_per_seed):
    r = []
    for L, t in zip(lst_per_seed, thr_per_seed):
        sc = {'raw': L['p'][(m, 'raw')], 'P': L['p'][(m, 'P')], 'M2': L['p'][(m, 'M2')]}; sc['Pfull'] = sc['P']
        r.append(float(flag(sc, L['g3'], d, t, strict=(t != 0.5)).mean()) if len(L['g3']) else float('nan'))
    return {'mean': float(np.mean(r)), 'min': float(np.min(r)), 'max': float(np.max(r)), 'per_seed': r}

OUT = {'meta': {k: v for k, v in D['meta'].items()}, 'boot': B}
for setting, models in [('kaggle_val', ['RF', 'HGB', 'CharCNN', 'RF-AT', 'HGB-AT', 'RF-ATb', 'HGB-ATb']), ('mix', ['RF', 'HGB', 'CharCNN'])]:
    BL = [D[f'{setting}|{s}'] for s in SEEDS]
    OUT[setting] = {'train_info': [b['info'] for b in BL]}
    for mode in ['0.5', 'fpr5', 'val5']:
        OUT[setting][mode] = summarise_block_set(BL, models, mode)
        print(setting, mode, 'done', flush=True)
    # extras: brand look-alikes, real punycode phishing, benign lists, at 0.5 and at the validation threshold
    ex = {}
    for mode in ['0.5', 'val5']:
        ex[mode] = {}
        for m in models[:3]:
            ex[mode][m] = {}
            for d in DEFS:
                thr = [0.5] * len(SEEDS) if mode == '0.5' else [val_thr(b['val'], m, d) for b in BL]
                e = {'brand': {k: list_rates([b['extras']['brand'][k] for b in BL], m, d, thr) for k in ('genuine', 'mixed_in_table', 'mixed_out_of_table', 'whole_script')},
                     'real_puny': list_rates([b['extras']['real_puny'] for b in BL], m, d, thr),
                     'benign_lists': {k: list_rates([b['extras']['benign_lists'][k] for b in BL], m, d, thr) for k in BL[0]['extras']['benign_lists']}}
                # genuine brands restricted to those that have a whole-script variant (paired comparison)
                ws_idx = BL[0]['extras']['brand_index']['whole_script']
                gen_ws = [{'p': {kk: v[ws_idx] for kk, v in b['extras']['brand']['genuine']['p'].items()}, 'g3': b['extras']['brand']['genuine']['g3'][ws_idx]} for b in BL]
                e['brand']['genuine_ws_subset'] = list_rates(gen_ws, m, d, thr)
                ex[mode][m][d] = e
    OUT[setting]['extras'] = ex
    OUT[setting]['g3_flags'] = {'brand': {k: int(BL[0]['extras']['brand'][k]['g3'].sum()) for k in ('genuine', 'mixed_in_table', 'mixed_out_of_table', 'whole_script')},
                                'brand_n': {k: int(len(BL[0]['extras']['brand'][k]['g3'])) for k in ('genuine', 'mixed_in_table', 'mixed_out_of_table', 'whole_script')},
                                'real_puny': int(BL[0]['extras']['real_puny']['g3'].sum())}
# MIX on the active phishing URLs
BLf = [D[f'mix|{s}']['fresh'] for s in SEEDS]
fr = {}
for m in ['RF', 'HGB', 'CharCNN']:
    fr[m] = {}
    for d in DEFS:
        per = [unit_metrics(S, m, d, '0.5') for S in BLf]
        fr[m][d] = {k: float(np.concatenate([p[k] for p in per]).mean()) for k in ('clean_recall', 'selective_recall', 'blind_a1_idn', 'blind_a4_overpct')}
OUT['mix']['fresh'] = fr
# MIX false-positive rate per source at 0.5
ps = {}
for m in ['RF', 'HGB', 'CharCNN']:
    ps[m] = {}
    for d in ('none', 'P', 'OR', 'ORm'):
        acc = {}
        for s in SEEDS:
            S = D[f'mix|{s}']; sc = {r: S['clean'][(m, r)] for r in ('raw', 'P', 'Pfull', 'M2')}; f = flag(sc, S['g3_clean'], d, 0.5)
            for src_ in ('kaggle', 'external', 'phiusiil'):
                msk = (S['src'] == src_) & (S['y'] == 0); acc.setdefault(src_, []).append(float(f[msk].mean()))
        ps[m][d] = {k: float(np.mean(v)) for k, v in acc.items()}
OUT['mix']['fpr_by_source'] = ps
json.dump(OUT, open(os.path.join(HERE, 'results', 'results_round17.json'), 'w'), indent=1, default=float)
print('written')
