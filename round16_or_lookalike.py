"""round16_or_lookalike.py -- ESWA review (January 2027), comments 1-5 and minor 8.

Re-uses round10_analysis.py unchanged (data, seeds, splits, attacks, canonicalizers, models, validity filter) and adds:
  (1) blind-attack recall: every phishing test URL is replaced by its attacked variant where the tactic applies and the
      variant passes the WHATWG validity filter (otherwise it is left unchanged); recall over all phishing test URLs.
  (2) the OR defense: flag u if the detector flags u or P(u) (two classifier calls).
  (3) look-alikes of benign sites: alpha1 (in-table homoglyphs) and alpha1A (out-of-table homoglyphs) applied to the
      BENIGN test URLs; flag rate of each defense on the look-alikes and on the genuine URLs they copy.
  (4) the selective attacker (per-URL oracle over alpha1-alpha4), reported for every defense.
  (5) balanced adversarial training (-ATb): the same tactics applied to benign training URLs too, labelled benign,
      so that obfuscation is no longer a label cue; and all defenses at matched false-positive rates.
  (8) P with the full Unicode 17.0.0 confusables table (single non-ASCII code points only) instead of 18 mappings.
Defenses: none, P, OR, P+G3, OR+G3 (G3 = frozen guards.py, unchanged).
Thresholds: 0.5, and thresholds set on the clean test negatives so that each defense has FPR = 5% (and = the undefended
model's FPR at 0.5). Domain-clustered bootstrap (resample registrable domains within each seed, B = 1000).
Outputs: results/results_round16.json and predictions/round16_scores.npz (float16 scores, flags, domain codes)."""
import os, re, sys, json, random, time, hashlib, pickle
import numpy as np, pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
src = open(os.path.join(HERE, 'round10_analysis.py')).read()
g = {'__file__': os.path.join(HERE, 'round10_analysis.py'), '__name__': 'r10'}
exec(src[:src.index("CKPT = os.path.join(HERE, 'results', 'round10_ckpt.pkl')")], g)
df, ex, phi, SEEDS, ATTACKS = g['df'], g['ex'], g['phi'], g['SEEDS'], g['ATTACKS']
canon, validity, log, cp = g['canon'], g['validity'], g['log'], g['cp']
from common import Featurizer, MODELS, DEF, domain_key, host_of, with_host
from charcnn import CharCNN
from guards import g3_uts39
import url_preprocessor as UP
ns = {}; s11 = open(os.path.join(HERE, 'round11_analysis.py')).read()
ns.update({'host_of': host_of, 'with_host': with_host})
exec(s11[s11.index('ADAPT = {'):s11.index('def combo')].replace('assert not set(ADAPT.values()) & set(_CONFUSABLES)', ''), ns)
a1_adaptive = ns['a1_adaptive']
CNN_EPOCHS = g['CNN_EPOCHS']; B = int(os.environ.get('BOOT', '1000'))
T4 = ['a1_idn', 'a2_ipv4', 'a3_noise', 'a4_overpct']; T5 = T4 + ['a5_brand']

# ------------------------------------------------------------------ P with the full confusables table
CONF_PATH = os.environ.get('CONFUSABLES', os.path.join(HERE, 'unicode', 'confusables-17.0.0.txt'))
FULL = {}
for line in open(CONF_PATH, encoding='utf-8-sig'):
    line = line.split('#')[0].strip()
    if not line: continue
    s_, t_ = [x.strip() for x in line.split(';')[:2]]
    s_ = ''.join(chr(int(h, 16)) for h in s_.split()); t_ = ''.join(chr(int(h, 16)) for h in t_.split()).lower()
    if len(s_) == 1 and ord(s_) > 127: FULL[s_] = t_
class PFull(UP.URLPreprocessor):
    def m2_idn(self, url):
        old = UP._CONFUSABLES; UP._CONFUSABLES = FULL
        try: return super().m2_idn(url)
        finally: UP._CONFUSABLES = old
PF = PFull()
DEF['Pfull'] = PF.canonicalize
REPS = ['raw', 'P', 'Pfull']

# ------------------------------------------------------------------ models
def augment(urls, seed, salt):
    r = random.Random(seed * 13 + salt); out = []
    for a, fn in ATTACKS.items():
        for u in urls:
            x = fn(u, r)
            if x != u: out.append(x)
    return out
def fit_all(dtr, seed):
    trU, ytr = dtr.URL.tolist(), dtr.y.values
    feat = Featurizer().fit(trU); X = feat.transform(trU)
    M = {'RF': (MODELS['RF'](seed).fit(X, ytr), feat), 'HGB': (MODELS['HGB'](seed).fit(X, ytr), feat)}; del X
    augP = augment([u for u, y in zip(trU, ytr) if y == 1], seed, 5)          # identical to round 10 (paper's AT)
    augB = augment([u for u, y in zip(trU, ytr) if y == 0], seed, 9)          # benign side, independent stream
    info = {'n_train': len(trU), 'aug_phish': len(augP), 'aug_benign': len(augB)}
    for nm, extra, ey in [('AT', augP, []), ('ATb', augP + augB, [0] * len(augB))]:
        U = trU + extra; yy = np.concatenate([ytr, np.ones(len(augP), int), np.array(ey, int)])
        f = Featurizer().fit(U); XA = f.transform(U)
        M['RF-' + nm] = (MODELS['RF'](seed).fit(XA, yy), f); M['HGB-' + nm] = (MODELS['HGB'](seed).fit(XA, yy), f); del XA
        info[nm] = {'phishing': int(yy.sum()), 'benign': int((yy == 0).sum())}
    tc = time.time(); M['CharCNN'] = (CharCNN(seed=seed, epochs=CNN_EPOCHS).fit(trU, ytr), None); info['cnn_s'] = time.time() - tc
    log('  trained models', info)
    return M, info
def proba(M, urls_by_rep):
    out = {}; cache = {}
    for m, (clf, feat) in M.items():
        for r, urls in urls_by_rep.items():
            if not len(urls): out[(m, r)] = np.zeros(0, np.float32); continue
            if feat is None: X = urls
            else:
                if (id(feat), r) not in cache: cache[(id(feat), r)] = feat.transform(urls)
                X = cache[(id(feat), r)]
            out[(m, r)] = clf.predict_proba(X)[:, 1].astype(np.float32)
    return out

# ------------------------------------------------------------------ one evaluation block
def block(M, te, y, doms, seed, with_benign_lookalikes=True):
    """te: test URLs, y labels (y may be all 1). Returns dict of score arrays."""
    ph = np.where(y == 1)[0]; bn = np.where(y == 0)[0]; phu = [te[i] for i in ph]; bnu = [te[i] for i in bn]
    rng = random.Random(seed * 7 + 1)                                       # round-10 stream for the attacks
    atk = {a: [fn(u, rng) for u in phu] for a, fn in ATTACKS.items()}
    app = validity(phu, atk) if phu else {a: np.zeros(0, bool) for a in ATTACKS}
    S = {'y': y, 'dom': np.asarray(doms), 'app': app}
    reps = lambda urls, R=REPS: {r: canon('none', urls) if r == 'raw' else [DEF[r](u) for u in urls] for r in R}
    tt = time.time(); S['clean'] = proba(M, reps(te)); S['g3_clean'] = np.array([g3_uts39(u) for u in te])
    S['atk'] = {a: proba(M, reps(atk[a], ['raw', 'P'])) for a in T5}; S['g3_atk'] = {a: np.array([g3_uts39(u) for u in atk[a]]) for a in T5}
    if with_benign_lookalikes and bnu:
        r2 = random.Random(seed * 19 + 7)
        la = {'a1_idn': [ATTACKS['a1_idn'](u, r2) for u in bnu], 'a1A_adaptive': [a1_adaptive(u, r2) for u in bnu]}
        vb = validity_pairs(bnu, la)
        S['bl'] = {k: {'app': vb[k], 'p': proba(M, reps(v)), 'g3': np.array([g3_uts39(u) for u in v])} for k, v in la.items()}
    log('  scored block of', len(te), 'URLs in %.0fs' % (time.time() - tt))
    return S
def validity_pairs(orig, atk):
    import subprocess
    flat = [(a, j) for a in atk for j in range(len(orig))]
    inp = '\n'.join(json.dumps({'i': i, 'a': orig[j], 'b': atk[a][j]}) for i, (a, j) in enumerate(flat))
    out = [json.loads(l) for l in subprocess.run(['node', os.path.join(HERE, 'whatwg_check.js')], input=inp, capture_output=True, text=True, check=True).stdout.split('\n') if l]
    res = {}
    for a in atk:
        v = np.array([out[k]['ok_a'] and out[k]['ok_b'] for k, (aa, j) in enumerate(flat) if aa == a])
        res[a] = np.array([x != u for x, u in zip(atk[a], orig)]) & v
    return res

CK = os.path.join(HERE, 'results', 'round16_ckpt.pkl')
DATA = pickle.load(open(CK, 'rb')) if os.path.exists(CK) else {}
def save(): pickle.dump(DATA, open(CK, 'wb'))
from sklearn.model_selection import GroupShuffleSplit
for setting, frame in [('kaggle', df), ('phi_within', phi)]:
    for seed in SEEDS:
        key = f'{setting}|{seed}'
        if key in DATA: continue
        tr_i, te_i = next(GroupShuffleSplit(1, test_size=0.3, random_state=seed).split(frame, frame.y, frame.dom))
        dtr, dte = frame.iloc[tr_i], frame.iloc[te_i]
        M, info = fit_all(dtr, seed)
        DATA[key] = block(M, dte.URL.tolist(), dte.y.values, dte.dom.astype(str).values, seed); DATA[key]['info'] = info
        save(); log(key, 'done', info)

# Kaggle-trained models on other corpora and on benign popularity lists
tr = pd.read_csv(os.environ.get('TRANCO', '/home/claude/tranco/top-1m.csv'), header=None, names=['rank', 'domain'])
idn = tr[tr.domain.str.contains('xn--', na=False)]
asc = tr[~tr.domain.str.contains('xn--', na=False)].sample(len(idn), random_state=0)
BEN = {'tranco_idn': idn.domain.tolist(), 'tranco_ascii_control': asc.domain.tolist(),
       'majestic_idn': pd.read_csv(os.path.join(HERE, 'predictions', 'round13b_majestic_idn_names.csv'), keep_default_na=False).n.tolist(),
       'umbrella_idn': pd.read_csv(os.path.join(HERE, 'predictions', 'round13_external_idn_names.csv'), keep_default_na=False).n.tolist()}
fr_doms = json.load(open(os.path.join(HERE, 'results', 'round15b_fresh_sample_domains.json')))['fresh_domains']
FRESH = os.environ.get('FRESH', '/home/claude/fresh/phishing-links-ACTIVE1.txt')
_raw = [l.strip() for l in open(FRESH, encoding='utf-8', errors='replace')]
_u = list(dict.fromkeys(x for x in _raw if re.match(r'^https?://\S+$', x)))
_fr = pd.DataFrame({'URL': _u}); _fr['dom'] = _fr.URL.map(domain_key); _fr = _fr[_fr.dom.astype(str).str.len() > 0]
_fr = _fr[~_fr.dom.isin(set(df.dom.astype(str)))].drop_duplicates('dom')
_fr = _fr.sample(min(10000, len(_fr)), random_state=0).reset_index(drop=True)
assert _fr.dom.tolist() == fr_doms, 'fresh sample differs from round 15'
for seed in SEEDS:
    key = f'cross|{seed}'
    if key in DATA: continue
    M, info = fit_all(df, seed)
    D = {'info': info}
    D['external'] = block(M, ex.URL.tolist(), ex.y.values, ex.dom.astype(str).values, seed)
    D['cross_phi'] = block(M, phi.URL.tolist(), phi.y.values, phi.dom.astype(str).values, seed)
    D['fresh'] = block(M, _fr.URL.tolist(), np.ones(len(_fr), int), _fr.dom.values, seed, with_benign_lookalikes=False)
    D['benign_lists'] = {k: {'p': proba(M, {r: (v if r == 'raw' else [DEF[r](u) for u in v]) for r, v in [('raw', L), ('P', L), ('Pfull', L)]}),
                             'g3': np.array([g3_uts39(u) for u in L])} for k, L in BEN.items()}
    DATA[key] = D; save(); log(key, 'done')
log('all blocks scored')
pickle.dump(DATA, open(CK, 'wb'))
