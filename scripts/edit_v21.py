"""Version 21: answers the second (self-)review. Stronger mixed-source detector, realistic brand look-alikes including
whole-script spoofs, real Punycode phishing, validation-split thresholds (round17); research questions consolidated
from eight to five; oracle attacker renamed AO; positioning table removed; cross-corpus table moved to Appendix B;
Section 6.4 inserted (later 6.x renumbered)."""
import re
s = open('/home/claude/v9/build_v21.py').read()
def rep(a, b, cnt=1):
    global s
    assert s.count(a) == cnt, (s.count(a), a[:90]); s = s.replace(a, b)

rep("DST = '/home/claude/v9/unpacked_v20'", "DST = '/home/claude/v9/unpacked_v21'")

# ---------------------------------------------------------------- renumber 6.4 ... 6.14 -> 6.5 ... 6.15 (new 6.4)
def bump(m):
    n = int(m.group(2)); return m.group(1) + str(n + 1 if n >= 4 else n)
s = re.sub(r"(h2\('6\.)(\d+)", bump, s)
s = re.sub(r"((?:Section|Sections) 6\.)(\d+)", bump, s)

# ---------------------------------------------------------------- research questions: eight -> five
i = s.index("bullet('**RQ1 (Vulnerability):**"); j = s.index("h2('1.4  Contributions')")
s = s[:i] + """bullet('**RQ1 (Vulnerability and recovery):** How much evasion do the obfuscations cause, and how much of it does *P* remove compared with no defense, naive unquote(), browser (WHATWG) canonicalization and adversarial training?')
bullet('**RQ2 (Cost):** How much does *P* change clean predictions, and what latency do *P* and the complete pipeline add?')
bullet('**RQ3 (Generalization):** Do the findings hold on independently collected corpora, on unseen domains, on phishing URLs active in December 2026, for a character-level neural detector and for a better-calibrated detector trained on mixed sources?')
bullet('**RQ4 (Beyond P\\'s rules and multilingual safety):** How do *P*, adversarial training and host-script guards handle a rule-aware attacker, combined tactics and held-out tactics, and how many legitimate internationalized domains do the guards flag?')
bullet('**RQ5 (Trade-off):** Does canonicalization discard evidence that the detector uses, against blind attackers and against look-alikes of real sites (including whole-script spoofs), and can a combination of raw and canonical inputs keep both its protection and that evidence?')
""" + s[j:]
MAP = {'1': '1', '2': '1', '3': '2', '4': '3', '5': '2', '6': '4', '7': '4', '8': '5'}
def rq_paren(m):
    nums = []
    for n in re.findall(r'RQ(\d)', m.group(0)):
        k = MAP[n]
        if k not in nums: nums.append(k)
    return '(' + ', '.join('RQ' + k for k in nums) + ')'
s = re.sub(r"\(RQ\d(?:, RQ\d)*\)", rq_paren, s)
rep("h2('6.3  What Canonicalization Takes Away: Blind Attacks, Look-Alikes and the OR Rule (RQ5)')", "h2('6.3  What Canonicalization Takes Away (RQ5)')")

# ---------------------------------------------------------------- attacker naming
s = s.replace("**A1s (selective)**", "**AO (oracle)**").replace("A1s", "AO")

# ---------------------------------------------------------------- positioning table removed (minor 10)
rep("p('Table «T1» shows where *P* is meant to fit. It wraps", "p('*P* is meant to sit inline in front of an existing detector, at millisecond cost, unlike dynamic page analysis [6], and without the model access that adversarial retraining [4,5] needs. It wraps")
i = s.index("table(['', 'No retraining / model access needed'"); j = s.index("size=19, first_left=True)", i) + len("size=19, first_left=True)")
s = s[:i] + s[j:].lstrip('\n') if False else s[:i].rstrip(' ') + s[j:]

# ---------------------------------------------------------------- minor: hard-coded number, descriptive note, abstract wording
rep("bullet('**Attacker strength:** The 2.1–3.2-point recall loss without a defense assumes the selective attacker AO,",
    "bullet(f'**Attacker strength:** The {min(DROP_K.values()):.1f}–{max(DROP_K.values()):.1f}-point recall loss without a defense assumes the oracle attacker AO,")
s = s.replace("bullet(f'**Attacker strength:**", "bullet(f'**Attacker strength:**")
rep("the flag rate on look-alikes of benign sites (A3), for no defense, P, the OR rule and their combinations with G3.')",
    "the flag rate on look-alikes of benign sites (A3), for no defense, P, the OR rule and their combinations with G3. The comparisons in this section are descriptive: we give domain-clustered intervals but apply no multiplicity correction.')")
rep("this attacker lowered recall by {min(DROP_K.values()):.1f}–{max(DROP_K.values()):.1f} points on Kaggle.", "this attacker lowered recall by {min(DROP_K.values()):.1f}–{max(DROP_K.values()):.1f} points on the Kaggle corpus.")

# ---------------------------------------------------------------- cross-corpus composite table to Appendix B (minor 4)
rep("MOVE = ['T3', 'T4', 'T7', 'T7r', 'T8', 'T9', 'T11c', 'T11u', 'TPHI', 'TOP', 'THOLM', 'THELD', 'TEXT', 'TLAT', 'TCHK']",
    "MOVE = ['T3', 'T4', 'T7', 'T7r', 'T8', 'T9', 'T11c', 'T11u', 'TPHI', 'TOP', 'THOLM', 'THELD', 'TEXT', 'TLAT', 'TCHK', 'TORX']")
rep("p('Tables numbered A1 and B1–B15 are in the appendices'", "p('Tables numbered A1 and B1–B16 are in the appendices'")

# ---------------------------------------------------------------- round17 numbers
rep("R16 = json.load(open('/home/claude/v9/results/results_round16.json'))", """R16 = json.load(open('/home/claude/v9/results/results_round16.json'))
R17 = json.load(open('/home/claude/v9/results/results_round17.json'))
def q7(st, mode, m, d, k): return R17[st][mode][m][d][k]['v'] * 100
def x7(st, mode, m, d, *path):
    e = R17[st]['extras'][mode][m][d]
    for p_ in path: e = e[p_]
    return e['mean'] * 100
M7 = ['RF', 'HGB', 'CharCNN']
MIXM = R17['meta']['mix']; BRM = R17['meta']['brand']""")

# ---------------------------------------------------------------- new Section 6.4
NEW64 = r"""h2('6.4  A Calibrated Detector, Realistic Look-Alikes and Validated Thresholds (RQ3, RQ5)')
p(f'Three weaknesses of the analysis so far are that the Kaggle-trained classifiers flag nearly every popular domain, that the look-alikes were random homoglyph edits of Kaggle URLs, and that the 5% operating point was set on the test data. We therefore repeated the main comparisons (round17_strong_realistic.py) with (i) a **mixed-source detector** (MIX): RF, HGB and CharCNN trained on the Kaggle sample, the 2020 external corpus and the PhiUSIIL sample together ({MIXM["n"]:,} URLs after de-duplication, {MIXM["phishing"]:,} phishing), with scheme, leading www. and trailing slash removed from every URL so that no source format can act as a label cue, and domain-grouped 70/30 splits; (ii) **brand look-alikes**: for {BRM["brands"]:,} popular brand domains (Tranco ranks 1–20,000, ASCII labels of at least four letters, none in the evaluation lists) a one-letter mixed-script homograph with a P-table letter ({BRM["mixed_in_table"]:,}), one with an out-of-table letter ({BRM["mixed_out_of_table"]:,}) and, where every letter has a Cyrillic look-alike, a **whole-script** Cyrillic spoof ({BRM["whole_script"]:,}), all delivered as bare Punycode hosts in the same format as the genuine domain; (iii) all {R17["meta"]["real_puny_n"]} real phishing URLs with a Punycode host in the December 2026 snapshot; and (iv) thresholds chosen on a **validation split** (a domain-grouped 20% of the training data) to give 5% FPR there, then applied unchanged to the test set.')
p(f'**Validated thresholds.** For the Kaggle models the validation threshold gave test FPRs of {rg([q7("kaggle_val","val5",m,"P","fpr") for m in M7])}% instead of exactly 5%, but the ranking of the defenses did not change: P and OR again had the same recall against the oracle attacker AO (to within 0.02 points), both stayed above phishing-only and balanced AT ({q7("kaggle_val","val5","RF","P","selective_recall"):.1f}% vs {q7("kaggle_val","val5","RF-AT","none","selective_recall"):.1f}% and {q7("kaggle_val","val5","RF-ATb","none","selective_recall"):.1f}% for RF), OR kept the blind-attack signal and OR+G3 flagged {rg([q7("kaggle_val","val5",m,"OR+G3","lookalike_a1_idn") for m in M7])}% of look-alikes (results_round17.json).')
p(f'**A calibrated detector.** MIX flags only {rg([x7("mix","val5",m,"none","benign_lists","tranco_ascii_control") for m in M7], 0)}% of the popular ASCII control domains at the validation threshold, against {rg([x7("kaggle_val","val5",m,"none","benign_lists","tranco_ascii_control") for m in M7], 0)}% for the Kaggle-trained models, and its test FPR is {rg([q7("mix","val5",m,"none","fpr") for m in M7])}% (Table «TMIX»). The trade-off of Section 6.3 replicates: blind α4 raises undefended recall to {rg([q7("mix","val5",m,"none","blind_a4_overpct") for m in M7])}% while P stays at clean recall ({rg([q7("mix","val5",m,"P","blind_a4_overpct") for m in M7])}%), and look-alikes of benign test URLs fall from {rg([q7("mix","val5",m,"none","lookalike_a1_idn") for m in M7])}% to {rg([q7("mix","val5",m,"P","lookalike_a1_idn") for m in M7])}% under P. The calibrated detector also exposes a cost of OR that the saturated Kaggle models hid: undefended MIX flags {rg([x7("mix","val5",m,"none","benign_lists","tranco_idn") for m in M7], 0)}% of popular internationalized domains, mainly because a Punycode label is rare among its benign training URLs; P lowers this to {rg([x7("mix","val5",m,"P","benign_lists","tranco_idn") for m in M7], 0)}%, but OR restores it ({rg([x7("mix","val5",m,"OR","benign_lists","tranco_idn") for m in M7], 0)}%).')
p(f'**A refined rule (post hoc).** After seeing this, we evaluated a variant that we did not plan in advance. **ORm** flags u if the detector flags P(u) or M2(u), where M2(u) only decodes Punycode (and folds the 18 confusables): it keeps the percent-encoding, zero-width and IPv4 cues and drops only the Punycode cue, which G3 replaces with a script check. With MIX at the validation threshold, ORm+G3 has the FPR and oracle-attacker recall of P, blind α4 recall of {rg([q7("mix","val5",m,"ORm+G3","blind_a4_overpct") for m in M7])}%, blind α1 recall of {rg([q7("mix","val5",m,"ORm+G3","blind_a1_idn") for m in M7])}%, look-alike flag rates of {rg([q7("mix","val5",m,"ORm+G3","lookalike_a1_idn") for m in M7])}%, and flags {rg([x7("mix","val5",m,"ORm+G3","benign_lists","tranco_idn") for m in M7], 0)}% of popular IDNs, as P does. Because ORm was designed after these results, it needs confirmation on new data.')
rows = []
LB7 = {'none': 'none', 'P': 'P', 'OR': 'OR', 'OR+G3': 'OR + G3', 'ORm': 'ORm (post hoc)', 'ORm+G3': 'ORm + G3 (post hoc)'}
for m in M7:
    for j, d in enumerate(['none', 'P', 'OR', 'OR+G3', 'ORm', 'ORm+G3']):
        rows.append([m if j == 0 else '', LB7[d]] + [f'{q7("mix", "val5", m, d, k):.1f}' for k in ('fpr', 'clean_recall', 'selective_recall', 'blind_a1_idn', 'blind_a4_overpct', 'lookalike_a1_idn')] + [f'{x7("mix", "val5", m, d, "benign_lists", "tranco_idn"):.0f}'])
table(['Model', 'Defense', 'FPR', 'Recall (clean)', 'Recall, AO', 'Recall, blind α1', 'Recall, blind α4', 'Look-alikes flagged, α1', 'Tranco IDNs flagged'], rows,
      [560, 900, 420, 500, 500, 520, 520, 560, 520], f'Table «TMIX»: Mixed-source detector (MIX), threshold set on a validation split for 5% FPR, test sets of 5 seeds pooled (%); Tranco IDNs: mean over seeds. ORm was specified after seeing these results.', size=13, first_left=True)
p(f'**Brand look-alikes and real Punycode phishing (Table «TBRAND»).** MIX flags only {rg([x7("mix","val5",m,"none","brand","genuine") for m in M7])}% of the genuine brand domains, so the brand test is informative for it (the Kaggle models flag {rg([x7("kaggle_val","val5",m,"none","brand","genuine") for m in ("RF","HGB")])}% of them with RF and HGB). Mixed-script brand look-alikes behave like the earlier look-alikes: P lowers their flag rate to that of the genuine brands, and ORm+G3 flags {rg([x7("mix","val5",m,"ORm+G3","brand","mixed_in_table") for m in M7])}% of those with a P-table letter and {rg([x7("mix","val5",m,"ORm+G3","brand","mixed_out_of_table") for m in M7])}% of those with an out-of-table letter (G3 allows a few such letters, such as the dotless ı). **Whole-script spoofs are the limit of this approach.** The undefended detectors flag {rg([x7("mix","val5",m,"none","brand","whole_script") for m in M7])}% of them, but only because of the Punycode label, which also makes them flag most legitimate IDNs. After canonicalization every whole-script spoof is a valid single-script Cyrillic name that neither G3 nor UTS #39 restriction levels reject, and P, ORm and ORm+G3 flag {rg([x7("mix","val5",m,"ORm+G3","brand","whole_script") for m in M7])}%, about the rate of the genuine brands. Telling a whole-script spoof from a legitimate Cyrillic name requires comparing its confusable skeleton with a list of protected brands, which none of the defenses here does. Of the {R17["meta"]["real_puny_n"]} real Punycode phishing URLs, MIX flags {rg([x7("mix","val5",m,"none","real_puny") for m in M7], 0)}% without a defense and {rg([x7("mix","val5",m,"ORm+G3","real_puny") for m in M7], 0)}% with ORm+G3; G3 itself flags {R17["mix"]["g3_flags"]["real_puny"]} of them, because most of these hosts are ordinary Chinese, Japanese or Cyrillic names on attacker-controlled domains rather than homographs.')
rows = []
for m in M7:
    for j, d in enumerate(['none', 'P', 'OR', 'ORm+G3']):
        rows.append([m if j == 0 else '', LB7.get(d, d)] + [f'{x7("mix", "val5", m, d, "brand", k):.1f}' for k in ('genuine', 'mixed_in_table', 'mixed_out_of_table', 'whole_script')] + [f'{x7("mix", "val5", m, d, "real_puny"):.0f}'])
table(['Model', 'Defense', 'Genuine brand', 'Look-alike, mixed script (P-table letter)', 'Look-alike, mixed script (out-of-table letter)', 'Whole-script spoof', 'Real Punycode phishing'], rows,
      [560, 950, 650, 750, 750, 650, 690], f'Table «TBRAND»: Flag rates (%) of the mixed-source detector at the validation threshold, mean over 5 seeds: {BRM["brands"]:,} genuine brand domains and their look-alikes (whole-script spoofs exist for {BRM["whole_script"]:,} brands), and the {R17["meta"]["real_puny_n"]} real Punycode-host phishing URLs active in December 2026.', size=13, first_left=True)
"""
i = s.index("h2('6.5  Per-Module Ablation')")
s = s[:i] + NEW64 + s[i:]

# ---------------------------------------------------------------- summary of findings (five RQs)
i = s.index("p(f'**RQ1:** Simple syntactic obfuscations"); j = s.index('\n', i)
s = s[:i] + r"""p(f'**RQ1 (vulnerability and recovery):** Simple obfuscations cause modest evasion, concentrated in IDN homoglyphs and zero-width/slash injection; P removes it for α1–α4 without retraining, whereas naive unquote() helps only for α4, browser canonicalization misses α1, and adversarial training covers its trained tactics at a higher false-positive rate, much of it from class imbalance. **RQ2 (cost):** P changes at most {max_changed*100:.2f}% of clean predictions on the research corpora and adds about {LT["P"]["mean"]+LT["guard_G3_on_P_output"]["mean"]:.2f} ms per URL with the guard. **RQ3 (generalization):** The pattern holds on two further corpora, unseen domains, phishing URLs active in December 2026, a character-level CNN and a better-calibrated mixed-source detector, and with thresholds set on a validation split. **RQ4 (beyond P\\'s rules, multilingual safety):** A rule-aware attacker defeats P alone, and G3 closes most of that gap; script guards that check hosts after confusable folding flag most legitimate non-Latin and accented domains, whereas G3 flags {gfl("G3_uts39_aligned","tranco_multilingual")} of {N_IDN:,} popular IDNs and {XM["ALL_IDN"]["G3_uts39_aligned"]["flagged"]} of {XM["ALL_IDN"]["n"]:,} unseen Majestic domains, most of which on inspection are brand look-alikes. **RQ5 (trade-off):** Canonicalization removes the oracle attacker\\'s gain but discards cues that detectors use, so blind attacks are caught less often and look-alikes are flagged only as often as the sites they copy. OR keeps the cues but, with a calibrated detector, also keeps the Punycode cue that flags most legitimate IDNs; the post-hoc ORm rule with G3 keeps the encoding cues, catches mixed-script look-alikes and leaves IDN flag rates at the level of P. Whole-script spoofs are caught only by defenses that also flag most legitimate IDNs.')""" + s[j:]

# ---------------------------------------------------------------- limitations
rep("bullet(f'**Confusable table:** P uses 18 mappings.", "bullet('**Whole-script spoofs and the post-hoc rule:** No defense evaluated separates a whole-script Cyrillic spoof of a brand from a legitimate Cyrillic name once Punycode is decoded (Section 6.4); this needs a brand list and skeleton comparison. ORm was specified after seeing the mixed-source results and should be confirmed on new data.')\nbullet(f'**Confusable table:** P uses 18 mappings.")
rep("Look-alikes of benign sites were generated by our α1 and α1A generators from benign test URLs, not collected from real impersonation campaigns.')",
    "Look-alikes were generated by our generators (random edits of benign test URLs, and brand homographs in Section 6.4); only 34 real Punycode phishing URLs were available.')")
rep("bullet(f'**Model scope and accuracy:** Two tree ensembles and one small character-level CNN were evaluated; transformer detectors [10] were not.",
    "bullet(f'**Model scope and accuracy:** Two tree ensembles and one small character-level CNN were evaluated, trained either on Kaggle or on three sources together; transformer detectors [10] were not.")

# ---------------------------------------------------------------- contributions
rep("Flagging a URL when either its raw or its canonical form is flagged (OR) keeps both the protection and the cue.')",
    "Flagging a URL when either its raw or its canonical form is flagged (OR) keeps both the protection and the cue, and a refined, post-hoc variant (ORm) does so without raising flag rates on legitimate internationalized domains when the detector is well calibrated.')\nbullet('A test with a better-calibrated mixed-source detector, validation-split thresholds, homographs of 15,000 popular brands, including whole-script spoofs that every defense here misses, and real Punycode phishing URLs.')")

# ---------------------------------------------------------------- conclusion
rep("p(f'The fix is simple. Flagging a URL when the detector flags either its raw or its canonical form kept the layer\\'s protection and the obfuscation signal, with the same clean false-positive rate on the three research corpora, at the cost of a second classifier call; it does flag more internationalized domains.",
    "p(f'The fix is simple, with one caveat. Flagging a URL when the detector flags either its raw or its canonical form kept the layer\\'s protection and the obfuscation signal at the same clean false-positive rate, at the cost of a second classifier call. With a better-calibrated detector trained on three sources, however, the raw form also carries a Punycode cue that flags most legitimate internationalized domains; a post-hoc variant that keeps the encoding cues but drops the Punycode cue (ORm), together with the guard, kept the IDN flag rate at that of the layer alone and flagged {rg([x7(\"mix\",\"val5\",m,\"ORm+G3\",\"brand\",\"mixed_in_table\") for m in M7])}% of mixed-script brand look-alikes.")
rep("For evaluations of input canonicalization in security classifiers more generally,",
    "Whole-script spoofs of brands, written entirely in look-alike Cyrillic letters, evaded every defense once Punycode was decoded; catching them needs a brand list. For evaluations of input canonicalization in security classifiers more generally,")

# ---------------------------------------------------------------- abstract and highlights
i = s.index("p(f'Lexical phishing detectors that classify Uniform Resource Locator (URL) strings"); j = s.index('\n', i)
s = s[:i] + r"""p(f'Lexical phishing detectors that classify Uniform Resource Locator (URL) strings can be evaded by rewriting a URL without changing where it leads, using look-alike Unicode letters, alternative Internet Protocol version 4 (IPv4) notation, zero-width characters or redundant percent-encoding. A common remedy is to canonicalize URLs before feature extraction. We evaluated such a layer, built from Request for Comments (RFC) 3986, Internationalizing Domain Names in Applications (IDNA) and Unicode Technical Standard (UTS) #39, with three model families, four corpora, a detector trained on mixed sources and {FRM["sample"]:,} phishing URLs active in December 2026. Canonicalization both protects and weakens the detectors. Against an attacker who knows which obfuscation turns each detection into a miss, it removed all evasion from its four target tactics; without it, this attacker lowered recall by {min(DROP_K.values()):.1f}–{max(DROP_K.values()):.1f} points on the Kaggle corpus. Yet obfuscation is itself evidence of phishing: after blind over-percent encoding, undefended detectors caught {rg([q("blind_a4_overpct",m,"none") for m in MB])}% of phishing URLs, canonicalized ones only their clean recall, and look-alikes of benign sites were flagged no more often than the sites they copy. Also scoring a copy of the URL that keeps encoding cues, plus a UTS #39-inspired script guard, kept the protection and the cues, flagged {rg([x7("mix","val5",m,"ORm+G3","brand","mixed_in_table") for m in M7], 0)}% of mixed-script brand look-alikes and kept flag rates on popular internationalized domains at the level of canonicalization alone. Whole-script brand spoofs were caught only by defenses that also flag most legitimate internationalized domains. Conditional attack-success rates hide these trade-offs.')""" + s[j:]
rep("'Flagging raw or canonical URLs keeps the protection and the cues.',", "'Also scoring a copy that keeps encoding cues restores what canonicalization removes.',")
rep("'A script guard flags most look-alikes and very few popular multilingual domains.']:", "'A script guard catches mixed-script look-alikes; whole-script spoofs still evade.']:")
s = s.replace(chr(92) * 2 + chr(39), chr(92) + chr(39))
rep("and the URL-only classifiers flag most popular domains, so the layer is cheap insurance, not a detector.", "and the Kaggle-trained classifiers flag most popular domains (the mixed-source detector far fewer), so the layer is cheap insurance, not a detector.")
rep("The detectors are research baselines, not deployable filters.')", "The mixed-source detector of Section 6.4 flags far fewer popular domains, but all detectors here are research baselines, not deployable filters.')")
rep("We therefore recommend OR + G3, not P alone, as the default way to deploy a canonicalization layer in front of an existing lexical detector.')",
    "We therefore recommend combining P with cues from the raw URL and with G3, not P alone; Section 6.4 shows that with a better-calibrated detector the Punycode cue should be left out of the raw form (ORm).')")
open('/home/claude/v9/build_v21.py', 'w').write(s)
print('v21 patched')
