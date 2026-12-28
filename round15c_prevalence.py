"""round15c_prevalence.py -- how often do the syntactic families that P inverts occur in real phishing URLs?

For every unique http(s) URL of the currently active phishing snapshot (Phishing.Database, 26 Dec 2026), and for the
Kaggle phishing and legitimate URLs for comparison, records whether each module of P, applied alone (M1 unreserved
percent-decoding, M2 IDN decoding + confusable folding, M3 zero-width/slash removal, M4 IPv4 canonicalization), and the
full P change the URL, and whether the host is a dotted-quad IPv4 literal (which P leaves unchanged).
A changed URL means the family's encoding is present; it does not by itself mean the URL was crafted to evade."""
import os, re, sys, json
import pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from url_preprocessor import URLPreprocessor
from scipy.stats import beta
FRESH = os.environ.get('FRESH', '/home/claude/fresh/phishing-links-ACTIVE1.txt')
KAGGLE = os.environ.get('KAGGLE', '/mnt/user-data/uploads/phishing_site_urls.csv')
def cp(k, n): return (0.0 if k == 0 else float(beta.ppf(0.025, k, n - k + 1)), 1.0 if k == n else float(beta.ppf(0.975, k + 1, n - k)))
MOD = {m: URLPreprocessor((m,)) for m in ('M1', 'M2', 'M3', 'M4')}; FULL = URLPreprocessor(('M1', 'M2', 'M3', 'M4'))
def host(u): return re.sub(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', '', u).split('/')[0].split('?')[0].split('#')[0].split('@')[-1].split(':')[0]
def profile(urls):
    out = {'n': len(urls)}; ch = {}
    for name, P in list(MOD.items()) + [('P', FULL)]:
        k = 0
        for u in urls:
            try: k += P.canonicalize(u) != u
            except Exception: pass
        ch[name] = k
    ip = sum(bool(re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', host(u))) for u in urls)
    puny = sum('xn--' in host(u).lower() for u in urls)
    for k_, v in list(ch.items()) + [('dotted_quad_ipv4_host', ip), ('punycode_host', puny)]:
        out[k_] = {'k': int(v), 'rate': v / len(urls), 'cp95': cp(int(v), len(urls))}
    return out
raw = [l.strip() for l in open(FRESH, encoding='utf-8', errors='replace')]
fresh = list(dict.fromkeys(x for x in raw if re.match(r'^https?://\S+$', x)))
kag = pd.read_csv(KAGGLE); kag.columns = ['URL', 'Label']
OUT = {'fresh_active_phishing_2026_12_26': profile(fresh),
       'kaggle_phishing': profile(kag[kag.Label == 'bad'].URL.astype(str).drop_duplicates().tolist()),
       'kaggle_legitimate': profile(kag[kag.Label == 'good'].URL.astype(str).drop_duplicates().tolist())}
json.dump(OUT, open(os.path.join(HERE, 'results', 'results_round15c_prevalence.json'), 'w'), indent=1)
for k, v in OUT.items(): print(k, v['n'], {m: f"{v[m]['k']} ({v[m]['rate']*100:.2f}%)" for m in v if m != 'n'})
