"""Version 19: new title and abstract (from the author's edited v18), supporting tables moved to Appendix B."""
s = open('/home/claude/v9/build_v19.py').read()
def rep(a, b):
    global s
    assert s.count(a) == 1, a[:60]; s = s.replace(a, b)
rep("DST = '/home/claude/v9/unpacked_v18'", "DST = '/home/claude/v9/unpacked_v19'")
rep("title('Benefits and Limitations of Deterministic URL Normalization for Adversarial Robustness in Machine Learning-Based Phishing URL Detection')",
    "title('Standards-Based URL Canonicalization as a Defense Against Obfuscation-Based Evasion of Lexical Phishing Detectors: An Empirical Evaluation')")
rep("**결정론적 URL 정규화가 기계학습 기반 피싱 URL 탐지의 적대적 강건성에 미치는 효과와 한계**",
    "**표준 기반 URL 정규화를 통한 어휘 기반 피싱 탐지기의 난독화 회피 방어: 실증적 평가**")
# abstract: author's wording, numbers still generated from results
i = s.index("p(f'Phishing URL detectors that rely on lexical features"); j = s.index('\n', i)
s = s[:i] + r'''p(f'Machine-learning phishing detectors that rely on lexical Uniform Resource Locator (URL) features can be evaded by changing how a URL is written without changing where it leads, using look-alike Unicode letters, alternative Internet Protocol version 4 (IPv4) notation, zero-width characters or redundant percent-encoding. This study measures how well a deterministic canonicalization layer, *P*, defends against such evasion. P applies existing standards, namely Request for Comments (RFC) 3986, Internationalizing Domain Names in Applications (IDNA) and Unicode Technical Standard (UTS) #39, before feature extraction; the contribution is therefore the evaluation, not the layer. After removing format artifacts that made two public benchmarks trivially separable, we evaluated Random Forest, gradient boosting and a character-level convolutional neural network on three corpora and on {FRM["sample"]:,} phishing URLs active in December 2026. Without retraining, P blocked every observed evasion from its four target tactics and four pairwise combinations, so post-attack recall equalled clean recall, while changing at most {max_changed*100:.2f}% of clean predictions. Without P, an attacker reduced recall on the Kaggle corpus by {min(DROP_K.values()):.1f}–{max(DROP_K.values()):.1f} percentage points. Browser canonicalization missed homoglyphs, and adversarial training increased false positives and transferred poorly. Homoglyphs absent from P\'s confusables table remained effective; a UTS #39-inspired guard reduced these evasions to {g3rng("a1A_adaptive")}% and flagged {gfl("G3_uts39_aligned","tranco_multilingual")} of {N_IDN:,} Tranco internationalized domain names (IDNs), {XM["ALL_IDN"]["G3_uts39_aligned"]["flagged"]} of {XM["ALL_IDN"]["n"]:,} unseen Majestic domains and {X13["ALL_IDN"]["G3_uts39_aligned"]["flagged"]} of {X13["ALL_IDN"]["n"]} Umbrella names. Because the targeted tactics occur in only {PV["fresh_active_phishing_2026_12_26"]["P"]["rate"]*100:.2f}% of active phishing URLs and the classifiers flag most popular sites, P is low-cost insurance, not a standalone detector.')''' + s[j:]
rep("the per-seed counts behind Tables «T6»–«T7» (Kaggle)", "the per-seed counts behind Tables «T6» and «T7» (Kaggle)")
# move supporting tables to Appendix B
MOVE = ['T3', 'T4', 'T7', 'T9', 'T11c', 'TOP', 'THOLM', 'THELD', 'TLAT', 'TCHK']
rep("# ------------------------------------------------------------------ Korean abstract", f'''# ------------------------------------------------------------------ Appendix B: supporting tables moved out of the main text
MOVE = {MOVE!r}
_moved = []
for _k in MOVE:
    _ci = [n for n, e in enumerate(B) if f'Table «{{_k}}»:' in e]
    assert len(_ci) == 1 and B[_ci[0] - 1].startswith('<w:tbl>'), _k
    _moved += B[_ci[0] - 1:_ci[0] + 1]; del B[_ci[0] - 1:_ci[0] + 1]
h1('Appendix B.  Supporting Tables')
p('These tables give detail behind the main results: data statistics, raw counts, the validity check, operating points, the full hypothesis family, held-out-tactic training, latency and the reproducibility checklist. They are numbered B1–B{len(MOVE)} and cited where they are used in the main text.')
B.extend(_moved)

# ------------------------------------------------------------------ Korean abstract''')
rep("_map = {k: str(i + 1) for i, k in enumerate(_order)}",
    "_main = [k for k in _order if k not in MOVE]; _app = [k for k in _order if k in MOVE]\n_map = {k: str(i + 1) for i, k in enumerate(_main)}; _map.update({k: f'B{i + 1}' for i, k in enumerate(_app)})")
rep("_i = body_xml.index('>References<')\nbody_xml = re.sub(r'\\[(\\d+(?:,\\s*\\d+)*)\\]', _remap, body_xml[:_i]) + body_xml[_i:]",
    "_i = body_xml.index('>References<'); _j = body_xml.index('>Appendix A.')\nbody_xml = re.sub(r'\\[(\\d+(?:,\\s*\\d+)*)\\]', _remap, body_xml[:_i]) + body_xml[_i:_j] + re.sub(r'\\[(\\d+(?:,\\s*\\d+)*)\\]', _remap, body_xml[_j:])")
open('/home/claude/v9/build_v19.py', 'w').write(s)
print('v19 patched')
