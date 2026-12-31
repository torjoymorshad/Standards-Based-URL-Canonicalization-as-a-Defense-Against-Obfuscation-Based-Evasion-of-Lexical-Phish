"""Version 20 (ESWA revision): reframed around the protect-and-weaken trade-off of canonicalization; blind-attack recall,
the OR rule, look-alikes of benign sites, balanced adversarial training and matched-FPR comparisons (round16);
threat model with named attackers; ten minor fixes; Korean abstract removed; highlights and declarations added;
five tables moved to Appendix B; Section 6.3 inserted (later 6.x renumbered)."""
import re
s = open('/home/claude/v9/build_v20.py').read()
def rep(a, b, cnt=1):
    global s
    assert s.count(a) == cnt, (s.count(a), a[:90]); s = s.replace(a, b)
def block(start, end, new):
    global s
    i = s.index('\n' + start) + 1; j = s.index('\n' + end, i) + 1
    s = s[:i] + new.rstrip('\n') + '\n' + s[j:]

rep("DST = '/home/claude/v9/unpacked_v19'", "DST = '/home/claude/v9/unpacked_v20'")

# ---------------------------------------------------------------- renumber 6.3 ... 6.13 -> 6.4 ... 6.14 (new 6.3 inserted)
def bump(m):
    n = int(m.group(2)); return m.group(1) + str(n + 1 if n >= 3 else n)
s = re.sub(r"(h2\('6\.)(\d+)", bump, s)
s = re.sub(r"((?:Section|Sections|Sections 6\.\d+ and|Sections 6\.\d+–|§) ?6\.)(\d+)", bump, s)
s = re.sub(r"(6\.\d+ and 6\.)(\d+)", bump, s)
s = re.sub(r"(6\.9 to 6\.)(\d+)", bump, s)

# ---------------------------------------------------------------- round16 numbers
rep("title('Standards-Based URL Canonicalization", r'''R16 = json.load(open('/home/claude/v9/results/results_round16.json'))
R16b = json.load(open('/home/claude/v9/results/results_round16b_pfull.json'))
def q(k, m, d, st='kaggle', mode='0.5'): return R16['results'][st][m][mode][d][k]['v'] * 100
def qci(k, m, d, st='kaggle', mode='0.5'):
    lo, hi = R16['results'][st][m][mode][d][k]['ci']; return f'{lo*100:.1f}–{hi*100:.1f}'
def dq(k, m, pair, st='kaggle', mode='0.5'): return R16['diffs'][st][m][mode][pair][k]['v'] * 100
def dci(k, m, pair, st='kaggle', mode='0.5'):
    lo, hi = R16['diffs'][st][m][mode][pair][k]['ci']; return f'{lo*100:.1f} to {hi*100:.1f}'
def blr(lst, m, d): return R16['benign_lists'][lst][m][d]['mean'] * 100
MB = ['RF', 'HGB', 'CharCNN']
def rg(vals, nd=1):
    lo, hi = f'{min(vals):.{nd}f}', f'{max(vals):.{nd}f}'
    return lo if lo == hi else f'{lo}–{hi}'
ST16 = ['kaggle', 'external', 'phi_within', 'cross_phi']
FPR_OR_MAX = max(abs(q('fpr', m, 'OR', st) - q('fpr', m, 'P', st)) for m in MB for st in ST16)
IDN_OR_P = {m: blr('tranco_idn', m, 'OR') - blr('tranco_idn', m, 'P') for m in MB}
PF_REV = R16b['total'][1] / R16b['total'][0] * 100
TI16 = R16['meta']['train_info']
AT_RATIO = {k: (TI16[f'kaggle|{sd}'][k]['phishing'], TI16[f'kaggle|{sd}'][k]['benign']) for sd in [42] for k in ('AT', 'ATb')}
title('Standards-Based URL Canonicalization''')

# ---------------------------------------------------------------- minor 1/9: wording
rep("p(f'To test whether the results hold on present-day phishing,", "p(f'To test whether the results hold on phishing URLs that were live recently,")
rep("currently active phishing URLs with domains unseen in Kaggle", "phishing URLs active on 26 December 2026 (first-seen dates unknown) with domains unseen in Kaggle")
rep("of currently active phishing URLs (Section 6.13), so P\\'s present-day benefit is small;", "of phishing URLs that were active on 26 December 2026 (Section 6.13); the list gives no first-seen dates, so these URLs are recently live, not necessarily new. P\\'s benefit against such traffic is small;")

# ---------------------------------------------------------------- minor 6: 'pre-declared' -> planned
rep("analysed as a pre-declared family of 22 hypotheses with Holm correction.", "analysed as a planned family of 22 hypotheses with Holm correction.")
rep("'Table «THOLM»: Pre-declared family of 22 hypotheses", "'Table «THOLM»: Planned family of 22 hypotheses, fixed in the same commit as the experiments (0d9c09a, 6 December 2026) and not pre-registered")

# ---------------------------------------------------------------- minor 3/4: captions
rep("'Table «THELD»: Held-out-tactic adversarial training (Kaggle, 5 seeds).'",
    "'Table «THELD»: Held-out-tactic adversarial training (Kaggle, 5 seeds). Undefended α1 ASR differs slightly from Table «T6» (for example 3.15% vs 3.10% for RF) because this experiment draws its attack variants from a separate random stream (seed × 11 + 3 instead of seed × 7 + 1); the test URLs and models are the same.'")
rep("f'Table «TOP»: Operating points without defense, mean over {NS} seeds.", "f'Table «TOP»: Operating points without defense, mean of the {NS} per-seed values (Table «TUC» instead pools URLs over seeds, so recall can differ in the first decimal, e.g. 71.1% vs 71.6% for RF within PhiUSIIL).")

# ---------------------------------------------------------------- minor 5: features
rep("p(f'Each URL is represented by 20 lexical features concatenated with 600 character 3–4-gram TF-IDF features fitted on the training portion only.",
    "p(f'Each URL is represented by 20 lexical features concatenated with 600 character 3–4-gram TF-IDF features fitted on the training portion only. The lexical features are: suspicious TLD (.xyz, .cf, .tk, .gq, .ml, .top, .pw, .cc); host is an IPv4 literal; presence of @; counts of dots, hyphens, slashes, question marks, equals signs, ampersands and percent signs; URL length, host length and non-host length; digit share of the host; HTTPS scheme; number of dots in the host; Punycode label (xn--) in the host; zero-width character; double slash in the path; and share of upper-case letters. Several of these (xn--, %, zero-width, //) respond directly to the obfuscations, which is why obfuscation itself can raise the phishing score (Section 6.3).")

# ---------------------------------------------------------------- minor 10: split Section 5.7
i = s.index("p(f'**Clean metrics:** 95% stratified bootstrap"); j = s.index('\n', i)
para = s[i:j]
for head in ["**ASR:**", "**Paired comparison:**", "**Dependence:**", "**Multiplicity:**", "**Two estimands:**", "**Labelling.**"]:
    para = para.replace(' ' + head, "')\np(f'" + head, 1)
para = para.replace("**Labelling.**", "**Labelling:**")
para = para.replace("For the external multilingual samples we report both, together with the registrable-domain-level rate (a domain counts as flagged if any of its names is flagged).')",
    "For the external multilingual samples we report both, together with the registrable-domain-level rate (a domain counts as flagged if any of its names is flagged). The new comparisons in Section 6.3 use domain-clustered bootstrap intervals (B = 1,000, one set of domain resamples per seed shared by all metrics) for pooled rates and for paired differences between defenses.')")
s = s[:i] + para + s[j:]

# ---------------------------------------------------------------- minor 2: latency incl. CharCNN
rep("together about {(LT[\"P\"][\"mean\"]+LT[\"guard_G3_on_P_output\"][\"mean\"])/LT[\"full_hgb\"][\"mean\"]*100:.0f}% of the complete HGB pipeline and {(LT[\"P\"][\"mean\"]+LT[\"guard_G3_on_P_output\"][\"mean\"])/LT[\"full_rf\"][\"mean\"]*100:.0f}% of the RF pipeline.",
    "together about {(LT[\"P\"][\"mean\"]+LT[\"guard_G3_on_P_output\"][\"mean\"])/LT[\"full_hgb\"][\"mean\"]*100:.0f}% of the complete HGB pipeline and {(LT[\"P\"][\"mean\"]+LT[\"guard_G3_on_P_output\"][\"mean\"])/LT[\"full_rf\"][\"mean\"]*100:.0f}% of the RF pipeline. For the much faster CharCNN the relative cost is large: the complete pipeline takes {LT[\"full_cnn\"][\"mean\"]:.3f} ms against {LT[\"cnn_infer\"][\"mean\"]:.3f} ms for CharCNN inference alone, almost twice as long, although the absolute overhead is still below 0.2 ms. The OR rule of Section 6.3 calls the classifier twice and therefore roughly doubles feature extraction and inference time.")

# ---------------------------------------------------------------- minor 7: G3 flags examined by hand
rep("whether they are legitimate is unknown.", "we examined them by hand: they imitate the brand name (krȧken, krȧb1, krȧ37, …) and look like brand look-alikes rather than ordinary multilingual names, so these flags may well be correct; we could not verify their ownership or status.")
rep("(for example corp\\u0585rate).", "(for example corp\\u0585rate with an Armenian o); these are also look-alikes of ASCII words rather than names written in another script, so here too the flags are plausibly correct. On Tranco, G3 flags ʍ.com (a single IPA letter) and krȧb3.com, another variant of the same brand look-alike.")
rep("All rates in this section are flag rates on presumed-benign names, not verified false-positive rates.')",
    "All rates in this section are flag rates on presumed-benign names, not verified false-positive rates; on inspection, every G3 flag on Majestic and Umbrella is a look-alike of an ASCII brand or word.')")

# ---------------------------------------------------------------- PhiUSIIL artifact: credit prior report
rep("the same kind of artifact as in Section 5.1.", "the same kind of artifact as in Section 5.1, which Butt et al. [12] also report for PhiUSIIL.")

# ---------------------------------------------------------------- Verizon 2026
rep("The Verizon 2021 Data Breach Investigations Report found phishing in 36% of the breaches it analysed [1].",
    "In the Verizon 2026 Data Breach Investigations Report, phishing was the initial access vector in 16% of breaches [1].")
rep("'Verizon. (2021). 2021 Data Breach Investigations Report. Verizon Business. https://www.verizon.com/business/resources/reports/dbir/'",
    "'Verizon. (2026). 2026 Data Breach Investigations Report. Verizon Business. https://www.verizon.com/business/resources/reports/dbir/'")

# ---------------------------------------------------------------- new references (rendered 38-41, cited in source as 39-42)
rep("'Krog, M., Chababy, N., & Phishing.Database contributors. (2026).", "'Krog, M., Chababy, N., & Phishing.Database contributors. (2026).")
i = s.index("'Krog, M., Chababy, N., & Phishing.Database contributors."); j = s.index('\n', i)
s = s[:j] + """
 'Ahamed, T., Kakon, S. C., Farid, F. A., Uddin, J., & Abdul Karim, H. B. (2026). An integrated evaluation protocol for adversarial robustness, generalization, and explanation stability in URL-based phishing detection. Frontiers in Computer Science, 8, 1834407. https://doi.org/10.3389/fcomp.2026.1834407',
 'Suzuki, H., Chiba, D., Yoneya, Y., Mori, T., & Goto, S. (2019). ShamFinder: An automated framework for detecting IDN homographs. Proc. ACM Internet Measurement Conference (IMC 2019), 449–462.',
 'Quinkert, F., Lauinger, T., Robertson, W., Kirda, E., & Holz, T. (2019). It\\'s not what it looks like: Measuring attacks and defensive registrations of homograph domains. Proc. IEEE Conference on Communications and Network Security (CNS 2019), 259–267. https://doi.org/10.1109/CNS.2019.8802671',
 'The Chromium Authors. (n.d.). Internationalized Domain Names (IDN) in Google Chrome. Retrieved 1 January 2027, from https://chromium.googlesource.com/chromium/src/+/main/docs/idn.md',""" + s[j:]

# ---------------------------------------------------------------- related work
rep("Apruzzese et al. [19,21] formalize the evasion space of phishing website detectors and argue that realistic, cheap problem-space attacks deserve more attention than feature-space perturbations.')",
    "Apruzzese et al. [19,21] formalize the evasion space of phishing website detectors and argue that realistic, cheap problem-space attacks deserve more attention than feature-space perturbations. Ahamed et al. [39] propose an evaluation protocol that tests typo, homoglyph, subdomain, padding, TLD and path mutations against four model families, together with adversarial training, curriculum training and input randomization; they apply NFKC normalization and IDNA conversion to every URL before any experiment, so normalization is part of their pipeline rather than a defense under test.')\nh2('2.3  Homograph Domains and Browser Display Policies')\np('IDN homographs have been measured at scale. ShamFinder [40] builds a homoglyph database beyond the Unicode confusables list and finds homographs of popular domains in the wild; Quinkert et al. [41] observed almost 3,000 homograph domains targeting technology and financial brands over eight months and found defensive registrations by brand owners to be limited. Browsers address the same threat at display time: Chrome shows a label in Punycode when, among other rules, Latin, Cyrillic or Greek letters are mixed, when a label is a mixed-script confusable under UTS #39, or when it matches a whole-script confusable of a top domain [42]. These display rules protect the user who reads the address bar; they do not change what a URL-based classifier receives, which is the gap our guard experiments address.')")
rep("h2('2.3  Defensive Approaches')", "h2('2.4  Defensive Approaches')")

# ---------------------------------------------------------------- threat model: named attackers (comment 4)
rep("p('Post-attack recall is bounded by the clean recall R_clean(D) of the same defended detector; the difference R_clean − R_post is the recall lost to the attack.')",
    "p('Post-attack recall is bounded by the clean recall R_clean(D) of the same defended detector only for the selective attacker defined below; for a blind attacker it can exceed clean recall, because obfuscation can make a URL look more suspicious. We therefore report it for both attackers. For look-alikes of benign sites (attacker A3 below) we report the **look-alike flag rate**, the share of homoglyph copies of benign test URLs that the defended detector flags, next to the flag rate of the genuine URLs they copy.')")
rep("p('We consider two black-box, problem-space adversaries that do not query the classifier. **A1 (non-adaptive)** applies one obfuscation α1–α5 to a phishing URL with random parameters, without knowledge of θ, Φ or P. **A2 (rule-aware)** knows P\\'s rules, including its 18-entry confusable table, and substitutes only look-alike characters outside that table (α1A), possibly combined with a second tactic. In both cases the obfuscated URL must parse under the WHATWG URL Standard. Attackers that optimize against the classifier itself (for example, by querying it) are out of scope (Section 8.3).')",
    "p('We consider four black-box, problem-space adversaries. In every case the obfuscated URL must parse under the WHATWG URL Standard. **A1 (blind)** applies one obfuscation α1–α5 to every phishing URL with random parameters, without knowledge of θ, Φ or P; conditional ASR and blind post-attack recall describe this attacker. **A1s (selective)** uses the same tactics but knows, for every URL, whether a tactic turns a detection into a miss, and applies one of α1–α4 only where it does. This is a per-URL oracle: it implies knowledge of the classifier\\'s decisions that the other attackers lack, and we use it as an upper bound on the damage of α1–α4, not as a realistic attacker. **A2 (rule-aware)** knows P\\'s rules, including its 18-entry confusable table, and substitutes only look-alike characters outside that table (α1A), possibly combined with a second tactic. **A3 (impersonation)** copies a benign site: it applies α1 or α1A to a benign URL so that the result looks like the genuine site. A3 is the common real-world homograph attack [40,41], and unlike A1 it starts from a host that the detector has good reason to trust. Attackers that optimize against the classifier by querying it are out of scope (Section 8.3).')")

# ---------------------------------------------------------------- method: OR rule, balanced AT, look-alikes (5.6)
rep("AT is evaluated on variants from the same generators, which is the most favourable case for it.",
    "AT is evaluated on variants from the same generators, which is the most favourable case for it. Because only phishing URLs are augmented, AT changes the class balance (in seed 42, {AT_RATIO[\"AT\"][0]:,} phishing vs {AT_RATIO[\"AT\"][1]:,} benign training URLs) and can teach the model that obfuscation itself means phishing. We therefore add **balanced AT** (ATb), which applies the same tactics to the benign training URLs as well and labels those variants benign ({AT_RATIO[\"ATb\"][0]:,} vs {AT_RATIO[\"ATb\"][1]:,}). We also evaluate the **OR rule**, which flags a URL if the detector flags either the raw URL or P(u) (two classifier calls), and its combination with the guard G3 (Section 5.9). Look-alikes of benign sites (attacker A3) are generated by applying the α1 and α1A generators to the benign test URLs from a separate random stream; variants that the tactic does not change or that fail the WHATWG check are dropped. Besides the 0.5 threshold, Section 6.3 compares defenses at a matched false-positive rate: the threshold is set on the clean test negatives so that each defense has an FPR of at most 5% (an oracle choice that favours every defense equally).")
rep("h2('5.8  Extended Pipeline, Guards and Multilingual Evaluation')", "h2('5.9  Extended Pipeline, Guards and Multilingual Evaluation')")
rep("h2('5.7  Statistics')", "h2('5.8  Statistics')")
s = s.replace("(Section 5.8)", "(Section 5.9)").replace("Section 5.7", "Section 5.8")
rep("h2('5.6  Defense Conditions, Attacks and Validity Filter')", "h2('5.6  Defense Conditions, Attacks and Validity Filter')\np('In brief, every experiment trains a detector on raw URLs, applies a defense at inference, and compares predictions on the original and the obfuscated URL. The paragraphs below give the details; Section 5.7 lists what is measured.')")
rep("h2('5.8  Statistics')", "h2('5.7  Measures')\np('We report five measures: conditional ASR (Section 3.1); post-attack recall for the blind attacker A1 and the selective attacker A1s (Section 3.2); the look-alike flag rate for A3; clean recall and false-positive rate; and, for multilingual safety, guard and classifier flag rates on presumed-benign internationalized domains. Each is reported at the 0.5 threshold and, in Section 6.3, at a matched 5% false-positive rate.')\nh2('5.8  Statistics')")

# ---------------------------------------------------------------- research questions and contributions (comment 6)
rep("bullet('**RQ7 (Multilingual safety):** How many legitimate internationalized domains does the extended pipeline flag, per Unicode script?')",
    "bullet('**RQ7 (Multilingual safety):** How many legitimate internationalized domains does the extended pipeline flag, per Unicode script?')\nbullet('**RQ8 (Trade-off):** Does canonicalization discard evidence that the detector uses, against blind attackers and against look-alikes of benign sites, and can a simple combination of raw and canonical inputs keep both its protection and that evidence?')")
rep("bullet(f'Format-artifact audits of two public URL benchmarks,",
    "bullet(f'Evidence that canonicalization both protects and weakens a lexical detector. It removes evasion by a selective attacker, but it also erases obfuscation that the detector treats as a phishing cue, so blind attacks are caught less often (for example after over-percent encoding, RF recall {q(\"blind_a4_overpct\", \"RF\", \"none\"):.1f}% without P vs {q(\"blind_a4_overpct\", \"RF\", \"P\"):.1f}% with P) and look-alikes of benign sites are flagged only as often as the genuine sites. Conditional ASR hides both effects. Flagging a URL when either its raw or its canonical form is flagged (OR) keeps both the protection and the cue.')\nbullet(f'Format-artifact audits of two public URL benchmarks,")
rep("We therefore do not propose a new normalization algorithm. We measure what such a layer achieves and where it falls short.",
    "We therefore do not propose a new normalization algorithm. We measure what such a layer achieves and where it falls short, and the central finding is a trade-off: canonicalization protects a detector against the obfuscations it reverses, but it also removes signs of obfuscation that the detector uses as evidence, a cost that the usual conditional attack-success metric does not show.")

# ---------------------------------------------------------------- declarations (journal checks)
rep("h1('Use of Generative AI')", "h1('Declaration of Generative AI and AI-Assisted Technologies in the Manuscript Preparation Process')")
i = s.index("p(\"Generative AI was used substantially in this work."); j = s.index('\n', i)
s = s[:i] + "p(\"During the preparation of this work the author used Anthropic\\'s Claude (Claude Opus 5.5, accessed through claude.ai, 2026) to write and debug the experiment, analysis and verification code, to draft and revise the text, and to check references. The tables and the data figures were produced by that code from the released results files; no generative tool was used to create or alter images. AI use in the research process is also described in Section 7. The author directed the work, reviewed and edited all output, and takes full responsibility for the content of the publication. The verification in Section 7 was run by the author with scripts written with the same tool; it is not an independent replication, and no other researcher has yet re-run the experiments.\")" + s[j:]
rep("h1('Acknowledgements')", """h1('Declaration of Competing Interest')
p('The author declares no known competing financial interests or personal relationships that could have appeared to influence the work reported in this paper.')
h1('Funding')
p('This research did not receive any specific grant from funding agencies in the public, commercial or not-for-profit sectors.')
h1('Data Availability')
p('All code, per-URL predictions, result files and logs are publicly available' + (' (repository withheld for double-blind review; provided as anonymized supplementary material).' if ANON else f' at {REPO}.') + ' The Kaggle, external (Hannousse and Yahiouche), PhiUSIIL, Tranco, Majestic, Umbrella and Phishing.Database data are third-party public datasets cited in the text; their checksums are recorded in the results files.')
h1('CRediT Authorship Contribution Statement')
p(('The author' if ANON else 'Torjoy Golam Morshad') + ': Conceptualization, Methodology, Software, Validation, Formal analysis, Investigation, Data curation, Writing – original draft, Writing – review & editing, Visualization.')
h1('Acknowledgements')""")

# ---------------------------------------------------------------- remove Korean abstract
i = s.index("# ------------------------------------------------------------------ Korean abstract"); j = s.index("# ------------------------------------------------------------------ write")
s = s[:i] + s[j:]

# ---------------------------------------------------------------- length: five more tables to Appendix B
rep("MOVE = ['T3', 'T4', 'T7', 'T9', 'T11c', 'TOP', 'THOLM', 'THELD', 'TLAT', 'TCHK']",
    "MOVE = ['T3', 'T4', 'T7', 'T7r', 'T8', 'T9', 'T11c', 'T11u', 'TPHI', 'TOP', 'THOLM', 'THELD', 'TEXT', 'TLAT', 'TCHK']")

# ---------------------------------------------------------------- new Section 6.3 (comments 1, 2, 3, 5)
NEW63 = r'''h2('6.3  What Canonicalization Takes Away: Blind Attacks, Look-Alikes and the OR Rule (RQ8)')
p(f'Conditional ASR and selective post-attack recall show what P protects. They do not show what P removes. Several lexical features respond directly to obfuscation (Punycode labels, percent signs, zero-width characters, double slashes; Section 5.5), so an obfuscated URL often looks *more* suspicious to an undefended detector. Table «TOR» reports, for Kaggle, clean recall and false-positive rate, recall after the selective attacker A1s, recall after blind attacks by A1, and the flag rate on look-alikes of benign sites (A3), for no defense, P, the OR rule and their combinations with G3.')
p(f'**Blind attacks.** Without a defense, blind α1, α3 and α4 raised recall above clean recall for all three models on Kaggle (α2 applies to too few URLs to matter). The effect is largest for over-percent encoding: RF recall rose from {q("clean_recall","RF","none"):.1f}% to {q("blind_a4_overpct","RF","none"):.1f}%, HGB from {q("clean_recall","HGB","none"):.1f}% to {q("blind_a4_overpct","HGB","none"):.1f}% and CharCNN from {q("clean_recall","CharCNN","none"):.1f}% to {q("blind_a4_overpct","CharCNN","none"):.1f}%. P maps every such URL back to its clean form, so recall under P stays at clean recall: P gives up {-dq("blind_a4_overpct","RF","P-none"):.1f} points for RF (domain-clustered 95% CI {dci("blind_a4_overpct","RF","P-none")}), {-dq("blind_a4_overpct","HGB","P-none"):.1f} for HGB and {-dq("blind_a4_overpct","CharCNN","P-none"):.1f} for CharCNN after blind α4, and {rg([-dq("blind_a1_idn",m,"P-none") for m in MB])} points after blind α1. Only the selective attacker, who knows which URLs would be missed, gains from obfuscation; against that attacker P is the better choice ({q("selective_recall","RF","P"):.1f}% vs {q("selective_recall","RF","none"):.1f}% for RF).')
p(f'**Look-alikes of benign sites.** When the α1 generator is applied to benign test URLs, the undefended detectors flag {rg([q("lookalike_a1_idn",m,"none") for m in MB])}% of the look-alikes, against {rg([q("genuine_a1_idn",m,"none") for m in MB])}% of the genuine URLs they copy. Under P the look-alike becomes the genuine URL again and is flagged exactly as often as the genuine site ({rg([q("lookalike_a1_idn",m,"P") for m in MB])}%). For this attacker P alone is therefore worse than no defense, by {rg([-dq("lookalike_a1_idn",m,"P-none") for m in MB])} points. Out-of-table look-alikes (α1A), which P decodes but does not fold, also lose flags under P, from {rg([q("lookalike_a1A_adaptive",m,"none") for m in MB])}% to {rg([q("lookalike_a1A_adaptive",m,"P") for m in MB])}%, because decoding removes the Punycode label that the detectors treat as suspicious. G3 changes the picture: P+G3 flags {rg([q("lookalike_a1_idn",m,"P+G3") for m in MB])}% of the α1 look-alikes and {rg([q("lookalike_a1A_adaptive",m,"P+G3") for m in MB])}% of the α1A look-alikes, because every such host mixes Latin with Cyrillic or contains a disallowed Latin letter.')
p(f'**The OR rule.** Flagging a URL when the detector flags either u or P(u) keeps P\\'s protection: selective post-attack recall under OR equals that under P for every model on Kaggle (largest difference {max(abs(dq("selective_recall",m,"OR-P")) for m in MB):.2f} points). It also keeps the obfuscation signal: blind α4 recall under OR is {rg([q("blind_a4_overpct",m,"OR") for m in MB])}% and look-alikes are flagged at {rg([q("lookalike_a1_idn",m,"OR") for m in MB])}%, at least as often as without a defense. Its clean false-positive rate equals that of P on Kaggle, the external corpus and PhiUSIIL (largest difference {FPR_OR_MAX:.2f} points over all four settings and three models), because P changes almost no clean URL in these corpora. On internationalized domains the situation differs, because P changes every Punycode host (Table «TBEN»). OR+G3 combines the strengths: on Kaggle it has the clean FPR of P, the selective-attacker recall of P, blind recall at least as high as no defense and look-alike flag rates of {rg([q("lookalike_a1_idn",m,"OR+G3") for m in MB])}% (α1). Its cost is a second classifier call.')
rows = []
LAB = {'none': 'none', 'P': 'P', 'OR': 'OR', 'P+G3': 'P + G3', 'OR+G3': 'OR + G3'}
for m in MB:
    for j, d in enumerate(['none', 'P', 'OR', 'P+G3', 'OR+G3']):
        rows.append([m if j == 0 else '', LAB[d]] + [f'{q(k, m, d):.1f}' for k in ('fpr', 'clean_recall', 'selective_recall', 'blind_a1_idn', 'blind_a3_noise', 'blind_a4_overpct', 'lookalike_a1_idn', 'lookalike_a1A_adaptive')])
table(['Model', 'Defense', 'FPR', 'Recall (clean)', 'Recall, A1s selective', 'Recall, blind α1', 'Recall, blind α3', 'Recall, blind α4', 'Look-alikes flagged, α1', 'Look-alikes flagged, α1A'], rows,
      [500, 520, 400, 500, 560, 520, 520, 520, 480, 480],
      f'Table «TOR»: Kaggle, threshold 0.5, 5 seeds pooled (%). Blind: every phishing test URL is obfuscated where the tactic applies. Look-alikes: α1 or α1A applied to benign test URLs; the genuine URLs they copy are flagged at {rg([q("genuine_a1_idn",m,"none") for m in MB])}%. Domain-clustered 95% CIs and all other tactics, thresholds and models: results_round16.json.', size=13, first_left=True)
SL = {'external': 'Kaggle → external', 'phi_within': 'Within PhiUSIIL', 'cross_phi': 'Kaggle → PhiUSIIL', 'fresh': 'Active phishing 2026'}
rows = []
for st in ['external', 'phi_within', 'cross_phi', 'fresh']:
    for j, m in enumerate(MB):
        fp = '—' if st == 'fresh' else f'{q("fpr", m, "P", st):.1f} → {q("fpr", m, "OR", st):.1f}'
        la = '—' if st == 'fresh' else ' / '.join(f'{q("lookalike_a1_idn", m, d, st):.1f}' for d in ('none', 'P', 'OR+G3'))
        rows.append([SL[st] if j == 0 else '', m, fp, ' / '.join(f'{q("selective_recall", m, d, st):.1f}' for d in ('none', 'P', 'OR')),
                     ' / '.join(f'{q("blind_a4_overpct", m, d, st):.1f}' for d in ('none', 'P', 'OR')), la])
table(['Setting', 'Model', 'FPR, P → OR', 'Recall, A1s: none / P / OR', 'Recall, blind α4: none / P / OR', 'Look-alikes α1: none / P / OR+G3'], rows,
      [950, 520, 700, 950, 950, 930], 'Table «TORX»: The trade-off on the other corpora and on phishing URLs active in December 2026 (threshold 0.5, 5 seeds pooled, %). The active-phishing list has no benign URLs, so FPR and look-alikes cannot be measured there.', size=13, first_left=True)
p(f'Table «TORX» shows the same pattern on the other corpora: P and OR remove the selective attacker\\'s gain, P discards the blind-attack signal, OR keeps it, and P+G3 or OR+G3 flags nearly all look-alikes. On the phishing URLs active in December 2026, blind α4 recall without a defense is {rg([q("blind_a4_overpct",m,"none","fresh") for m in MB])}% against {rg([q("blind_a4_overpct",m,"P","fresh") for m in MB])}% under P.')
BL_ = [('tranco_idn', 'Tranco IDNs'), ('tranco_ascii_control', 'Tranco ASCII control'), ('majestic_idn', 'Majestic IDNs (unseen)'), ('umbrella_idn', 'Umbrella IDNs (unseen)')]
rows = [[lab, f'{R16["benign_lists"][k]["RF"]["none"]["n"]:,}'] + [' / '.join(f'{blr(k, m, d):.0f}' for m in MB) for d in ('none', 'P', 'OR', 'P+G3', 'OR+G3')] for k, lab in BL_]
table(['Popular-domain list', 'n', 'none', 'P', 'OR', 'P + G3', 'OR + G3'], rows, [1150, 400, 690, 690, 690, 690, 690],
      'Table «TBEN»: Flag rates (%) on presumed-benign popular domains, Kaggle-trained RF / HGB / CharCNN, threshold 0.5, mean over 5 seeds. These are flag rates, not verified false-positive rates (Section 6.11).', size=13, first_left=True)
p(f'Table «TBEN» shows the cost of OR on internationalized domains. The Kaggle-trained classifiers already flag most popular domains, and OR flags {rg([IDN_OR_P[m] for m in MB])} points more Tranco IDNs than P, because a Punycode host and its decoded form are scored separately and either can trigger. Adding G3 changes these rates by at most a few names, since G3 flags only {R16["benign_lists"]["tranco_idn"]["g3_flagged"]} of the {R16["benign_lists"]["tranco_idn"]["RF"]["none"]["n"]:,} Tranco IDNs. With a classifier that is better calibrated on internationalized names, the extra flags of OR would matter more than they do here.')
p(f'**Matched false-positive rates and balanced adversarial training.** At a fixed 0.5 threshold the defenses differ in false-positive rate, so Table «TATB» compares them at a matched FPR of 5% on Kaggle. Adversarial training as in Section 6.7 raises the false-positive rate at 0.5 ({q("fpr","RF-AT","none"):.1f}% for RF-AT vs {q("fpr","RF","none"):.1f}% for RF), and much of this comes from the class imbalance it creates: balanced AT has {q("fpr","RF-ATb","none"):.1f}% (RF) and {q("fpr","HGB-ATb","none"):.1f}% (HGB). The phishing-only AT also learns that obfuscation means phishing: it flags {rg([q("lookalike_a1_idn",m,"none") for m in ("RF-AT","HGB-AT")])}% of benign look-alikes, including out-of-table α1A look-alikes it never saw in training ({rg([q("lookalike_a1A_adaptive",m,"none") for m in ("RF-AT","HGB-AT")])}%). Balanced AT loses this: its selective-attacker recall drops to {q("selective_recall","RF-ATb","none"):.1f}% (RF) and {q("selective_recall","HGB-ATb","none"):.1f}% (HGB), below P. At 5% FPR, P and OR reach a selective-attacker recall of {q("selective_recall","RF","OR","kaggle","fpr5"):.1f}% (RF) and {q("selective_recall","HGB","OR","kaggle","fpr5"):.1f}% (HGB), against {q("selective_recall","RF-AT","none","kaggle","fpr5"):.1f}% and {q("selective_recall","HGB-AT","none","kaggle","fpr5"):.1f}% for phishing-only AT and {q("selective_recall","RF-ATb","none","kaggle","fpr5"):.1f}% and {q("selective_recall","HGB-ATb","none","kaggle","fpr5"):.1f}% for balanced AT.')
rows = []
for base in ('RF', 'HGB'):
    for j, (m, d, lab) in enumerate([(base, 'none', 'none'), (base, 'P', 'P'), (base, 'OR', 'OR'), (base, 'OR+G3', 'OR + G3'), (base + '-AT', 'none', 'AT (phishing only)'), (base + '-ATb', 'none', 'AT (balanced)'), (base + '-ATb', 'OR', 'AT (balanced) + OR')]):
        rows.append([base if j == 0 else '', lab, f'{q("fpr", m, d):.1f}'] + [f'{q(k, m, d, "kaggle", "fpr5"):.1f}' for k in ('clean_recall', 'selective_recall', 'blind_a1_idn', 'blind_a4_overpct', 'lookalike_a1_idn')])
table(['Model', 'Defense / training', 'FPR at 0.5', 'Recall (clean)', 'Recall, A1s', 'Recall, blind α1', 'Recall, blind α4', 'Look-alikes flagged, α1'], rows,
      [450, 1050, 520, 560, 560, 620, 620, 620], 'Table «TATB»: Defenses at a matched false-positive rate of 5% (threshold set on clean test negatives), Kaggle, 5 seeds pooled (%). The first numeric column gives the FPR at the default 0.5 threshold.', size=13, first_left=True)
p('Two conclusions follow. First, an evaluation of canonicalization that reports only conditional ASR, or only recall against a selective attacker, overstates its value: it omits the blind-attack signal and the impersonation case, where P is worse than doing nothing. Second, the problem is easy to avoid. OR keeps the protection and the signal at the cost of a second classifier call, and G3 supplies what neither P nor the classifier provides against look-alikes of real sites. We therefore recommend OR + G3, not P alone, as the default way to deploy a canonicalization layer in front of an existing lexical detector.')
'''
i = s.index("h2('6.4  Per-Module Ablation')")
s = s[:i] + NEW63 + s[i:]

# ---------------------------------------------------------------- AT paragraph pointer, TUC pointer
rep("**Adversarial training** removed all observed α1, α3, α4 and α5 evasions,", "**Adversarial training** (phishing-only augmentation; balanced AT and matched-FPR comparisons are in Section 6.3) removed all observed α1, α3, α4 and α5 evasions,")
rep("p(f'**Unconditional detection (Table «TUC»).** Conditional ASR counts only URLs detected before the attack.",
    "p(f'**Unconditional detection (Table «TUC»).** Conditional ASR counts only URLs detected before the attack, and it ignores URLs that are missed before the attack and caught after it; Section 6.3 shows that the second effect is large for blind attackers.")

# ---------------------------------------------------------------- summary, limitations
rep("The deployment limitation remains: the Kaggle-trained classifiers flag",
    "**RQ8:** Canonicalization protects and weakens at once: it removes the selective attacker\\'s gain but discards the obfuscation signal that undefended detectors use, so blind attacks are caught less often and look-alikes of benign sites are flagged only as often as the genuine site; the OR rule keeps both the protection and the signal, and G3 catches the look-alikes. The deployment limitation remains: the Kaggle-trained classifiers flag")
rep("bullet('**Detection versus ASR:** Zero ASR means that no detected phishing URL was turned into a miss; it does not mean that phishing is detected. Post-attack recall is bounded by clean recall, which is low for some settings (Section 6.2).')",
    "bullet('**Detection versus ASR:** Zero ASR means that no detected phishing URL was turned into a miss; it does not mean that phishing is detected, and it ignores URLs that obfuscation would have made easier to catch (Section 6.3).')\nbullet('**Attacker strength:** The 2.1–3.2-point recall loss without a defense assumes the selective attacker A1s, a per-URL oracle that knows which tactic causes a miss; a blind attacker mostly raises recall instead. Look-alikes of benign sites were generated by our α1 and α1A generators from benign test URLs, not collected from real impersonation campaigns.')\nbullet(f'**Confusable table:** P uses 18 mappings. With the full Unicode 17.0.0 table (single non-ASCII code points, {R16b[\"table_size\"]:,} mappings), P reverts {PF_REV:.1f}% of the α1A variants (the rest use κ, which the table maps to ĸ rather than k), but it also changes {R16b[\"benign_idn_changed_vs_P\"][\"tranco_idn\"][\"changed\"]:,} of the {R16b[\"benign_idn_changed_vs_P\"][\"tranco_idn\"][\"n\"]:,} Tranco IDNs compared with the 18-entry table, rewriting ordinary Thai, Arabic and Cyrillic names into mixed-script strings; under OR this matters less, but a full-table P would make look-alikes and their targets identical for many more scripts. We therefore keep the small table and rely on G3 for out-of-table look-alikes.')")
rep("bullet('**Adaptive attackers:** The rule-aware attacker A2 knows P\\'s table but does not query the classifier;",
    "bullet('**Adaptive attackers:** The rule-aware attacker A2 knows P\\'s table but does not query the classifier;")

# ---------------------------------------------------------------- conclusion (comment 6, minor 1)
i = s.index("h1('9.  Conclusion')"); j = s.index("p('Future work:", i)
s = s[:i] + r'''h1('9.  Conclusion')
p(f'Canonicalizing URLs before a lexical phishing detector both protects and weakens it. A layer built from existing standards removed every observed evasion that its four target obfuscations caused, needed no retraining, changed very few clean predictions (at most {max_changed*100:.2f}%, a small loss whose interval excludes zero for some metrics) and, unlike browser canonicalization, handled IDN homoglyphs. But obfuscation is itself evidence of phishing for these detectors, and canonicalization erases it. After blind over-percent encoding, undefended detectors caught {rg([q("blind_a4_overpct",m,"none") for m in MB])}% of phishing URLs on Kaggle; with the layer they caught only their clean recall of {rg([q("blind_a4_overpct",m,"P") for m in MB])}%. Look-alikes of benign sites were flagged only as often as the genuine sites, less often than without any defense. Conditional attack-success rates, the usual metric, show none of this.')
p(f'The fix is simple. Flagging a URL when the detector flags either its raw or its canonical form kept the layer\\'s protection and the obfuscation signal, with the same clean false-positive rate on the three research corpora, at the cost of a second classifier call; it does flag more internationalized domains. A UTS #39-inspired guard flagged {rg([q("lookalike_a1_idn",m,"P+G3") for m in MB])}% of in-table and {rg([q("lookalike_a1A_adaptive",m,"P+G3") for m in MB])}% of out-of-table look-alikes, cut rule-aware evasions to {g3rng("a1A_adaptive")}%, and flagged {gfl("G3_uts39_aligned","tranco_multilingual")} of {N_IDN:,} popular IDNs and {XM["ALL_IDN"]["G3_uts39_aligned"]["flagged"]} of {XM["ALL_IDN"]["n"]:,} unseen Majestic domains, most of which on inspection are brand look-alikes. Adversarial training with phishing-only augmentation learned that obfuscation means phishing at the price of a high false-positive rate; balanced augmentation lowered that rate but also lost much of the robustness.')
p(f'These obfuscations occur in only {PV["fresh_active_phishing_2026_12_26"]["P"]["rate"]*100:.2f}% of phishing URLs that were active in December 2026, and the URL-only classifiers flag most popular domains, so the layer is cheap insurance, not a detector. For evaluations of input canonicalization in security classifiers more generally, the lesson is to report what the canonicalizer removes as well as what it protects: blind-attack recall and impersonation look-alikes, next to conditional attack success.')
''' + s[j:]
rep("p('Future work: (1) the full Unicode confusables table and skeleton comparison against a brand list;", "p('Future work: (1) skeleton comparison of look-alike hosts against a brand list, which neither P nor G3 performs;")

# ---------------------------------------------------------------- title, abstract, highlights (comment 6)
rep("title('Standards-Based URL Canonicalization as a Defense Against Obfuscation-Based Evasion of Lexical Phishing Detectors: An Empirical Evaluation')",
    "title('URL Canonicalization Both Protects and Weakens Lexical Phishing Detectors: An Empirical Evaluation of Obfuscation Defenses')")
i = s.index("p(f'Machine-learning phishing detectors that rely on lexical Uniform Resource Locator (URL) features"); j = s.index('\n', i)
s = s[:i] + r'''p(f'Lexical phishing detectors that classify Uniform Resource Locator (URL) strings can be evaded by rewriting a URL without changing where it leads, using look-alike Unicode letters, alternative Internet Protocol version 4 (IPv4) notation, zero-width characters or redundant percent-encoding. A common remedy is to canonicalize URLs before feature extraction. We evaluated such a layer, built from Request for Comments (RFC) 3986, Internationalizing Domain Names in Applications (IDNA) and Unicode Technical Standard (UTS) #39, with Random Forest, gradient boosting and a character-level convolutional neural network on three corpora and {FRM["sample"]:,} phishing URLs active in December 2026. Canonicalization both protects and weakens the detectors. Against an attacker who knows which obfuscation turns each detection into a miss, it removed all evasion from its four target tactics; without it, this attacker lowered recall by {min(DROP_K.values()):.1f}–{max(DROP_K.values()):.1f} points on Kaggle. Yet obfuscation is itself evidence of phishing: after blind over-percent encoding, undefended detectors caught {rg([q("blind_a4_overpct",m,"none") for m in MB])}% of phishing URLs, and canonicalization reduced this to clean recall ({rg([q("blind_a4_overpct",m,"P") for m in MB])}%). Look-alikes of benign sites were flagged only as often as the genuine sites, less often than without a defense. Flagging a URL when either its raw or canonical form is flagged kept the protection and the evidence, with unchanged false-positive rates on the research corpora but more flags on internationalized domains. A UTS #39-inspired script guard flagged over {min(q("lookalike_a1A_adaptive",m,"P+G3") for m in MB):.0f}% of look-alikes and {gfl("G3_uts39_aligned","tranco_multilingual")} of {N_IDN:,} popular internationalized domains. Conditional attack-success rates hide this trade-off.')''' + s[j:]
rep("adversarial machine learning; phishing URL detection; URL normalization;", "adversarial machine learning; phishing URL detection; URL canonicalization; homograph attacks;")
i = s.index("B.append(para('**Keywords"); j = s.index('\n', i)
s = s[:j + 1] + r'''h1('Highlights')
for _h in ['Canonicalizing URLs removes evasion by obfuscations that lexical detectors miss.',
           'It also erases obfuscation cues, so blind attacks are caught less often.',
           'With canonicalization, look-alikes of real sites are flagged like the real sites.',
           'Flagging raw or canonical URLs keeps the protection and the cues.',
           'A script guard flags most look-alikes and very few popular multilingual domains.']:
    assert len(_h) <= 85, _h
    bullet(_h)
''' + s[j + 1:]
rep("h1('7.  Reproducibility')", "h1('7.  Reproducibility')\np('The experiment, analysis and verification code was written with the help of a generative AI tool (see the declaration at the end of the paper). Every script is released, and the author ran all experiments and checked the outputs.')")
s = s.replace(chr(92) * 2 + chr(39), chr(92) + chr(39))
rep(" This includes checking the benchmarks for format artifacts", " The study also checks the benchmarks for format artifacts")
rep("form a second pre-declared family of 22 tests", "form a second planned family of 22 tests")
rep("on unseen domains, on currently active phishing URLs and for a character-level CNN", "on unseen domains, on phishing URLs active in December 2026 and for a character-level CNN")
rep("P removes the observed evasion for α1–α4 without retraining, so post-attack recall under P equals clean recall and the remaining misses are baseline misses;", "P removes the observed evasion for α1–α4 without retraining, so recall after the selective attacker equals clean recall and the remaining misses are baseline misses;")
rep("adversarial training covers the trained tactics at roughly double the RF false-positive rate.", "adversarial training covers the trained tactics at roughly double the RF false-positive rate, much of it caused by the class imbalance of phishing-only augmentation (Section 6.3).")
rep("bullet('**Adversarial-training comparison:** one augmentation ratio was tested,", "bullet('**Adversarial-training comparison:** two augmentation schemes (phishing-only and balanced) with one variant per tactic were tested,")
open('/home/claude/v9/build_v20.py', 'w').write(s)
print('v20 patched')
