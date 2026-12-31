"""round17_strong_realistic.py -- second ESWA self-review round (January 2027).

(1) A stronger, better-calibrated detector (MIX): RF, HGB and CharCNN trained on a mixed-source corpus (the Kaggle
    50,000-URL sample, the 2020 external corpus and the PhiUSIIL sample), with the same format normalization for every
    source (scheme, leading www. and trailing slash removed), domain-grouped 70/30 test split per seed.
(2) Realistic look-alikes: homographs of popular brand domains (Tranco ranks 1-20,000, ASCII, not in the evaluation
    lists), in three forms delivered as bare Punycode hosts (no path, the same format as the genuine domain): mixed-script with P-table letters (in-table),
    mixed-script with out-of-table letters, and WHOLE-SCRIPT Cyrillic spoofs (every letter of the label replaced; the
    case UTS #39 mixed-script checks and G3 cannot catch). Each is compared with the genuine brand URL.
    Plus every real Punycode-host phishing URL in the Phishing.Database ACTIVE snapshot of 26 December 2026.
(3) Thresholds set on a held-out validation split (domain-grouped 20% of the training data), not on the test data,
    for the Kaggle setting (all seven models) and for MIX.
Reuses round16_or_lookalike.py (models, attacks, defenses, look-alike generators, validity filter) unchanged."""
import os, re, sys, json, random, time, pickle, hashlib
import numpy as np, pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
s16 = open(os.path.join(HERE, 'round16_or_lookalike.py')).read()
g = {'__file__': os.path.join(HERE, 'round16_or_lookalike.py'), '__name__': 'r16'}
exec(s16[:s16.index("CK = os.path.join(HERE, 'results', 'round16_ckpt.pkl')")], g)
df, ex, phi, SEEDS, ATTACKS = g['df'], g['ex'], g['phi'], g['SEEDS'], g['ATTACKS']
fit_all, proba, log, a1_adaptive = g['fit_all'], g['proba'], g['log'], g['a1_adaptive']
from url_preprocessor import URLPreprocessor
from common import DEF as _DEF
_DEF['M2'] = URLPreprocessor(('M2',)).canonicalize        # post-hoc ORm rule: max(score(P(u)), score(M2(u)))
g['REPS'] = ['raw', 'P', 'Pfull', 'M2']
_bsrc = s16[s16.index('def block('):s16.index('def validity_pairs(')].replace("reps(atk[a], ['raw', 'P'])", "reps(atk[a], ['raw', 'P', 'M2'])")
exec(_bsrc, g); block = g['block']
from common import domain_key, DEF, Featurizer, MODELS
from charcnn import CharCNN
from guards import g3_uts39
from sklearn.model_selection import GroupShuffleSplit
CNN_EPOCHS = g['CNN_EPOCHS']

def fit_basic(dtr, seed):
    trU, ytr = dtr.URL.tolist(), dtr.y.values
    feat = Featurizer().fit(trU); X = feat.transform(trU)
    M = {'RF': (MODELS['RF'](seed).fit(X, ytr), feat), 'HGB': (MODELS['HGB'](seed).fit(X, ytr), feat)}; del X
    M['CharCNN'] = (CharCNN(seed=seed, epochs=CNN_EPOCHS).fit(trU, ytr), None)
    return M, {'n_train': len(trU), 'phishing': int(ytr.sum())}

def val_scores(M, dval):
    u = dval.URL.tolist()
    return {'y': dval.y.values, 'p': proba(M, {'raw': u, 'P': [DEF['P'](x) for x in u], 'Pfull': [DEF['Pfull'](x) for x in u], 'M2': [DEF['M2'](x) for x in u]}),
            'g3': np.array([g3_uts39(x) for x in u]), 'dom': dval.dom.astype(str).values}

# ------------------------------------------------------------------ mixed-source corpus (format-normalized)
norm = lambda u: re.sub(r'/$', '', re.sub(r'^(https?://)?(www\.)?', '', u))
mix = pd.concat([df[['URL', 'y']].assign(src='kaggle'), ex[['URL', 'y']].assign(src='external'), phi[['URL', 'y']].assign(src='phiusiil')], ignore_index=True)
mix['URL'] = mix.URL.map(norm); mix = mix[mix.URL.str.len() > 0]
amb = mix.groupby('URL').y.nunique(); mix = mix[~mix.URL.isin(amb[amb > 1].index)].drop_duplicates('URL').reset_index(drop=True)
mix['dom'] = mix.URL.map(domain_key)
MIX_META = {'n': len(mix), 'phishing': int(mix.y.sum()), 'by_source': mix.groupby('src').y.agg(['size', 'sum']).astype(int).to_dict('index')}
log('mix corpus', MIX_META)

# ------------------------------------------------------------------ realistic look-alikes of brand domains
tr = pd.read_csv(os.environ.get('TRANCO', '/home/claude/tranco/top-1m.csv'), header=None, names=['rank', 'domain'])
idn_set = set(tr[tr.domain.str.contains('xn--', na=False)].domain)
asc_ctrl = set(tr[~tr.domain.str.contains('xn--', na=False)].sample(len(idn_set), random_state=0).domain)
CYR_IN = {'a': 'а', 'e': 'е', 'o': 'о', 'p': 'р', 'c': 'с', 'x': 'х', 'y': 'у', 'i': 'і'}          # P's table (subset)
ADAPT = {'a': 'ɑ', 'g': 'ɡ', 'i': 'ı', 'l': 'ӏ', 'n': 'ո', 'o': 'օ', 'u': 'ս', 'k': 'κ'}          # out of P's table
WHOLE = {'a': 'а', 'c': 'с', 'd': 'ԁ', 'e': 'е', 'h': 'һ', 'i': 'і', 'j': 'ј', 'k': 'к', 'l': 'ӏ', 'm': 'м', 'n': 'п',
         'o': 'о', 'p': 'р', 'q': 'ԛ', 's': 'ѕ', 'w': 'ԝ', 'x': 'х', 'y': 'у'}                     # all-Cyrillic look-alikes
def puny(label):
    try: return label.encode('idna').decode('ascii')
    except Exception: return None
BR = []
for d in tr[(tr['rank'] <= 20000) & ~tr.domain.str.contains('xn--', na=False)].domain:
    if d in asc_ctrl: continue
    parts = d.split('.')
    if len(parts) < 2: continue
    lab = parts[-3] if len(parts) >= 3 and parts[-2] in ('co', 'com', 'net', 'org', 'ac') and len(parts[-1]) == 2 else parts[-2]
    if not re.fullmatch(r'[a-z]{4,}', lab): continue
    rest = d[d.rindex(lab) + len(lab):]; head = d[:d.rindex(lab)]
    r = random.Random(int(hashlib.md5(d.encode()).hexdigest()[:8], 16))
    out = {'genuine': d}
    pos = [i for i, c in enumerate(lab) if c in CYR_IN]
    if pos:
        k = r.choice(pos); v = puny(lab[:k] + CYR_IN[lab[k]] + lab[k + 1:]); out['mixed_in_table'] = head + v + rest if v else None
    pos = [i for i, c in enumerate(lab) if c in ADAPT]
    if pos:
        k = r.choice(pos); v = puny(lab[:k] + ADAPT[lab[k]] + lab[k + 1:]); out['mixed_out_of_table'] = head + v + rest if v else None
    if all(c in WHOLE for c in lab):
        v = puny(''.join(WHOLE[c] for c in lab)); out['whole_script'] = head + v + rest if v else None
    BR.append(out)
BRAND = pd.DataFrame(BR); BRAND['dom'] = BRAND.genuine.map(domain_key)
BRAND_META = {'brands': len(BRAND), **{k: int(BRAND[k].notna().sum()) for k in ('mixed_in_table', 'mixed_out_of_table', 'whole_script')}}
log('brand look-alikes', BRAND_META)

# ------------------------------------------------------------------ real Punycode phishing (active 26 Dec 2026)
FRESH = os.environ.get('FRESH', '/home/claude/fresh/phishing-links-ACTIVE1.txt')
raw = list(dict.fromkeys(l.strip() for l in open(FRESH, encoding='utf-8', errors='replace') if re.match(r'^https?://\S+$', l.strip())))
from common import host_of
REAL = [u for u in raw if 'xn--' in host_of(u).lower()]
log('real punycode phishing URLs', len(REAL))
_fr = pd.DataFrame({'URL': raw}); _fr['dom'] = _fr.URL.map(domain_key); _fr = _fr[_fr.dom.astype(str).str.len() > 0]
_fr = _fr[~_fr.dom.isin(set(df.dom.astype(str)))].drop_duplicates('dom').sample(10000, random_state=0).reset_index(drop=True)
BEN = {'tranco_idn': sorted(idn_set), 'tranco_ascii_control': sorted(asc_ctrl),
       'majestic_idn': pd.read_csv(os.path.join(HERE, 'predictions', 'round13b_majestic_idn_names.csv'), keep_default_na=False).n.tolist(),
       'umbrella_idn': pd.read_csv(os.path.join(HERE, 'predictions', 'round13_external_idn_names.csv'), keep_default_na=False).n.tolist()}

def score_list(M, urls):
    return {'p': proba(M, {'raw': urls, 'P': [DEF['P'](u) for u in urls], 'M2': [DEF['M2'](u) for u in urls]}), 'g3': np.array([g3_uts39(u) for u in urls])}
def extras(M, normalize):
    f = norm if normalize else (lambda u: u)
    E = {'brand': {k: score_list(M, BRAND[k].dropna().tolist()) for k in ('genuine', 'mixed_in_table', 'mixed_out_of_table', 'whole_script')},
         'brand_index': {k: BRAND[k].notna().values for k in ('mixed_in_table', 'mixed_out_of_table', 'whole_script')},
         'real_puny': score_list(M, [f(u) for u in REAL]), 'benign_lists': {k: score_list(M, v) for k, v in BEN.items()}}
    return E

if os.environ.get('PREP_ONLY'):
    print(BRAND.head(8).to_string()); print([u for u in REAL][:5]); sys.exit(0)
CK = os.path.join(HERE, 'results', 'round17_ckpt.pkl')
DATA = pickle.load(open(CK, 'rb')) if os.path.exists(CK) else {}
def save(): pickle.dump(DATA, open(CK, 'wb'))
for seed in SEEDS:
    # Kaggle with a validation split (same test sets as rounds 10-16)
    key = f'kaggle_val|{seed}'
    if key not in DATA:
        tr_i, te_i = next(GroupShuffleSplit(1, test_size=0.3, random_state=seed).split(df, df.y, df.dom))
        dtr, dte = df.iloc[tr_i], df.iloc[te_i]
        a_i, v_i = next(GroupShuffleSplit(1, test_size=0.2, random_state=seed + 1).split(dtr, dtr.y, dtr.dom))
        M, info = fit_all(dtr.iloc[a_i], seed)
        D = block(M, dte.URL.tolist(), dte.y.values, dte.dom.astype(str).values, seed); D['info'] = info
        D['val'] = val_scores(M, dtr.iloc[v_i]); D['extras'] = extras(M, False)
        DATA[key] = D; save(); log(key, 'done')
    key = f'mix|{seed}'
    if key not in DATA:
        tr_i, te_i = next(GroupShuffleSplit(1, test_size=0.3, random_state=seed).split(mix, mix.y, mix.dom))
        dtr, dte = mix.iloc[tr_i], mix.iloc[te_i]
        a_i, v_i = next(GroupShuffleSplit(1, test_size=0.2, random_state=seed + 1).split(dtr, dtr.y, dtr.dom))
        M, info = fit_basic(dtr.iloc[a_i], seed)
        D = block(M, dte.URL.tolist(), dte.y.values, dte.dom.astype(str).values, seed); D['info'] = info
        D['src'] = dte.src.values; D['val'] = val_scores(M, dtr.iloc[v_i]); D['extras'] = extras(M, True)
        fu = [norm(u) for u in _fr.URL]
        D['fresh'] = block(M, fu, np.ones(len(fu), int), _fr.dom.values, seed, with_benign_lookalikes=False)
        DATA[key] = D; save(); log(key, 'done')
DATA['meta'] = {'mix': MIX_META, 'brand': BRAND_META, 'real_puny_n': len(REAL), 'real_puny_urls': REAL}
save(); log('all done')
