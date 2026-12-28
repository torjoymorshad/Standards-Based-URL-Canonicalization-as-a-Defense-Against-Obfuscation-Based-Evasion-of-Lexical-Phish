"""round15_fresh.py -- temporal validation on currently active phishing URLs (Version 17).

Kaggle-trained detectors (same code, seeds, models, attacks and canonicalizers as the cross-corpus experiment of
round10_analysis.py: each model is trained on the full 50,000-URL Kaggle sample) are evaluated on phishing links that
the Phishing.Database project verified as ACTIVE in its snapshot of 26 December 2026 (commit 164a3ac, MIT licence).
Only phishing URLs are available, so recall (not false-positive rate) is reported.
Selection: http(s) URLs, exact duplicates removed, URLs whose registrable domain occurs in the Kaggle sample removed
(unseen domains), at most one URL per registrable domain (first occurrence), then a seeded random sample of N_FRESH.
Formats: as-is and scheme-stripped (Kaggle URLs mostly lack a scheme), as in the cross-corpus experiment.
Outputs per (format, model, defense): clean recall, conditional ASR per tactic, selective post-attack recall (attacker
uses any of a1-a4 where it evades), and the per-URL rows (predictions/round15_fresh_rows.csv.xz)."""
import os, re, sys, json, random, hashlib, time
import numpy as np, pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
FRESH = os.environ.get('FRESH', '/home/claude/fresh/phishing-links-ACTIVE1.txt')
N_FRESH = int(os.environ.get('N_FRESH', '10000'))
src = open(os.path.join(HERE, 'round10_analysis.py')).read()
g = {'__file__': os.path.join(HERE, 'round10_analysis.py'), '__name__': 'r10'}
exec(src[:src.index("CKPT = os.path.join(HERE, 'results', 'round10_ckpt.pkl')")], g)
df, SEEDS, ATTACKS, ALLC, CONDS = g['df'], g['SEEDS'], g['ATTACKS'], g['ALLC'], g['CONDS']
fit_models, score, canon, validity, log, cp = g['fit_models'], g['score'], g['canon'], g['validity'], g['log'], g['cp']
from common import domain_key

raw = [l.strip() for l in open(FRESH, encoding='utf-8', errors='replace')]
meta = {'source': 'Phishing.Database phishing-links-ACTIVE (snapshot commit 164a3ac7735b, 2026-12-26 23:30 CET), MIT licence',
        'sha256': hashlib.sha256(open(FRESH, 'rb').read()).hexdigest(), 'rows': len(raw)}
u = [x for x in raw if re.match(r'^https?://\S+$', x)]; meta['http_urls'] = len(u)
u = list(dict.fromkeys(u)); meta['unique_urls'] = len(u)
kd = set(df.dom.astype(str))
fr = pd.DataFrame({'URL': u}); fr['dom'] = fr.URL.map(domain_key)
fr = fr[fr.dom.astype(str).str.len() > 0]
meta['excluded_kaggle_domain'] = int(fr.dom.isin(kd).sum()); fr = fr[~fr.dom.isin(kd)]
fr = fr.drop_duplicates('dom'); meta['unseen_registrable_domains'] = len(fr)
fr = fr.sample(min(N_FRESH, len(fr)), random_state=0).reset_index(drop=True); meta['sample'] = len(fr)
meta['scheme_share'] = {'https': float(fr.URL.str.startswith('https://').mean())}

ROWS, CLEAN, T5 = [], {}, ['a1_idn', 'a2_ipv4', 'a3_noise', 'a4_overpct', 'a5_brand']
for seed in SEEDS:
    M, n_aug, t_cnn = fit_models(df, seed)
    for var, tf in [('as_is', lambda s: s), ('scheme_stripped', lambda s: re.sub(r'^https?://', '', s))]:
        te = [tf(x) for x in fr.URL]
        rng = random.Random(seed * 7 + 1)
        atk = {a: [fn(x, rng) for x in te] for a, fn in ATTACKS.items()}
        app = validity(te, atk)
        te_c = {c: canon(c, te) for c in ALLC}; atk_c = {(a, c): canon(c, atk[a]) for a in ATTACKS for c in ALLC}
        probs, preds = score(M, te_c, atk_c)
        for (m, c), p in probs.items():
            det = p >= 0.5
            for a in ATTACKS:
                pa = preds[(m, a, c)]
                ROWS.append(pd.DataFrame({'format': var, 'seed': seed, 'model': m, 'cond': c, 'attack': a, 'url_idx': np.arange(len(te)),
                                          'dom': fr.dom.values, 'applicable': app[a].astype(np.int8), 'detected': det.astype(np.int8),
                                          'post_detected': pa.astype(np.int8)}))
    log('fresh seed', seed, 'done')
R = pd.concat(ROWS, ignore_index=True)
for col in ('format', 'model', 'cond', 'attack', 'dom'): R[col] = R[col].astype('category')
R.to_csv(os.path.join(HERE, 'predictions', 'round15_fresh_rows.csv.xz'), index=False)
OUT = {'meta': meta, 'seeds': SEEDS, 'results': {}}
for (var, m, c), g_ in R.groupby(['format', 'model', 'cond'], observed=True):
    d = {'recall_clean': float(g_[g_.attack == 'a1_idn'].detected.mean()), 'per_seed_recall': {}}
    for sd, z in g_[g_.attack == 'a1_idn'].groupby('seed'): d['per_seed_recall'][int(sd)] = float(z.detected.mean())
    for a in T5:
        s = g_[(g_.attack == a) & (g_.applicable == 1) & (g_.detected == 1)]; k, n = int((s.post_detected == 0).sum()), len(s)
        d[f'asr_{a}'] = {'evaded': k, 'detected': n, 'asr': k / n if n else None, 'cp95': cp(k, n) if n else None}
    S = g_[g_.attack.isin(T5[:4])].copy(); S['ev'] = ((S.applicable == 1) & (S.detected == 1) & (S.post_detected == 0)).astype(int)
    W = S.groupby(['seed', 'url_idx'], observed=True).agg(det=('detected', 'max'), ev=('ev', 'max'))
    d['recall_selective_any_a1_a4'] = float(((W.det == 1) & (W.ev == 0)).mean())
    OUT['results'][f'{var}|{m}|{c}'] = d
json.dump(OUT, open(os.path.join(HERE, 'results', 'results_round15_fresh.json'), 'w'), indent=1)
log('done', json.dumps(meta))
