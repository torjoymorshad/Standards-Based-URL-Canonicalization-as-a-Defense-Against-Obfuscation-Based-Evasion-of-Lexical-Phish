"""round15b_uts39_full.py -- extends the controlled guard comparison (round14c_guard_compare.py, executed unchanged
apart from the additions below) with
  * UTS39: the UTS #39 restriction level (Highly Restrictive, resolved script set from Script_Extensions), mixed-number
    detection AND the General Security Profile for identifiers: every character must have Identifier_Status=Allowed
    (IdentifierStatus.txt, Unicode 17.0.0, from the Unicode Consortium's unicodetools repository).
  * a set of currently active phishing URLs (the same unseen-domain sample as round15_fresh.py).
guards.py is not modified; its frozen hash is checked by round14c."""
import os, sys, json, hashlib, re
HERE = os.path.dirname(os.path.abspath(__file__))
IDS = os.environ.get('IDSTATUS', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'unicode', 'IdentifierStatus-17.0.0.txt'))
FRESH = os.environ.get('FRESH', '/home/claude/fresh/phishing-links-ACTIVE1.txt')
N_FRESH = int(os.environ.get('N_FRESH', '10000'))
ALLOWED = []
for line in open(IDS, encoding='utf-8'):
    line = line.split('#')[0].strip()
    if not line or 'Allowed' not in line: continue
    rng = line.split(';')[0].strip(); a, b = (rng.split('..') + [rng])[:2]
    ALLOWED.append((int(a, 16), int(b, 16)))
ALLOWED.sort()
import bisect
_starts = [a for a, _ in ALLOWED]
def allowed(c):
    i = bisect.bisect_right(_starts, ord(c)) - 1
    return i >= 0 and ALLOWED[i][0] <= ord(c) <= ALLOWED[i][1]

src = open(os.path.join(HERE, 'round14c_guard_compare.py')).read()
A = "RULES = {'G1': r_g1, 'G2': r_g2, 'G3': r_g3, 'HR': r_hr, 'HR+L': r_hrl}"
assert src.count(A) == 1
src = src.replace(A, "def r_uts(L): return r_hr(L) or any(not ALLOWED_FN(c) for l in L for c in l)\n" + A[:-1] + ", 'UTS39': r_uts}")
B = "SETS['kaggle_legitimate'] = df[df.y == 0].URL.tolist()"
assert src.count(B) == 1
src = src.replace(B, B + """
_raw = [l.strip() for l in open(FRESH_PATH, encoding='utf-8', errors='replace')]
_u = list(dict.fromkeys(x for x in _raw if re.match(r'^https?://\\S+$', x)))
_fr = pd.DataFrame({'URL': _u}); _fr['dom'] = _fr.URL.map(domain_key); _fr = _fr[_fr.dom.astype(str).str.len() > 0]
_fr = _fr[~_fr.dom.isin(set(df.dom.astype(str)))].drop_duplicates('dom').sample(min(N_FRESH_, len(_fr.drop_duplicates('dom'))), random_state=0).reset_index(drop=True)
SETS['fresh_phishing'] = _fr.URL.tolist(); FRESH_DOMS = _fr.dom.tolist()""")
src = src.replace("import os, sys, json, hashlib, subprocess, random, unicodedata", "import os, sys, json, hashlib, subprocess, random, unicodedata, re")
src = src.replace("'results_round14c_guard_compare.json'", "'results_round15b_uts39_full.json'")
src = src.replace("'not_implemented': 'UTS #39 identifier profiles (Identifier_Status / Identifier_Type) and confusable skeletons',",
                  "'not_implemented': 'confusable skeletons (whole-script confusables)', 'identifier_status_file': {'version': '17.0.0', 'sha256': IDS_SHA},")
g = {'__file__': os.path.join(HERE, 'round14c_guard_compare.py'), '__name__': 'r15b', 'ALLOWED_FN': allowed,
     'FRESH_PATH': FRESH, 'N_FRESH_': N_FRESH, 'IDS_SHA': hashlib.sha256(open(IDS, 'rb').read()).hexdigest()}
exec(compile(src, 'round14c_guard_compare.py(+round15b)', 'exec'), g)
json.dump({'fresh_domains': g['FRESH_DOMS']}, open(os.path.join(HERE, 'results', 'round15b_fresh_sample_domains.json'), 'w'))
