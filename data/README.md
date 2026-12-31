# Data used in the experiments

Every dataset used in the paper is listed below. Files with an open licence that allows redistribution are bundled here (xz-compressed). The SHA-256 checksums are of the uncompressed originals, exactly as used; `bash data/unpack.sh` decompresses the files, checks the checksums and writes `data/env.sh` with the paths the scripts read (`source data/env.sh`).

| Dataset | Used for | Bundled file | Licence | Source | Retrieved |
|---|---|---|---|---|---|
| Kaggle "Phishing Site URLs" (Tiwari, 2020), 549,346 rows | Main corpus (50,000-URL sample) | `kaggle/phishing_site_urls.csv.xz` | Database Contents License (DbCL) 1.0 | https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls | Dec 2026 |
| Web Page Phishing Detection (Hannousse & Yahiouche, 2020), 11,430 URLs | External corpus | `external_2020/dataset_phishing.csv.xz` | CC BY 4.0 | https://doi.org/10.17632/c2gw7fy2j4.2 | Dec 2026 |
| PhiUSIIL Phishing URL Dataset (Prasad & Chandra, 2024), 235,795 URLs | Recent corpus | `phiusiil/PhiUSIIL_Phishing_URL_Dataset.csv.xz` | CC BY 4.0 | https://archive.ics.uci.edu/dataset/967 | Dec 2026 |
| The Majestic Million | Unseen multilingual domains (guard validation) | `majestic/majestic_million.csv.xz` | CC BY 3.0 | https://majestic.com/reports/majestic-million | 6 Dec 2026 |
| Phishing.Database phishing-links-ACTIVE, snapshot commit 164a3ac (26 Dec 2026), 60,661 URLs | Phishing URLs active in December 2026 | `phishing_database/phishing-links-ACTIVE_2026-12-26.txt.xz` | MIT | https://github.com/Phishing-Database/Phishing.Database | 28 Dec 2026 |
| Tranco list, ID Y82ZG | Multilingual benign domains (development) | `tranco/tranco_Y82ZG_idn_and_ascii_control.csv` (the 1,483 IDNs and the 1,483-domain ASCII control sample used) | Not bundled in full (no explicit redistribution licence found) | https://tranco-list.eu/list/Y82ZG | 6 Dec 2026 |
| Cisco Umbrella Popularity List (top 1M) | Unseen multilingual domains (guard validation) | `../predictions/round13_external_idn_names.csv` (the 95 IDN names used) | Not bundled in full (no explicit redistribution licence found) | https://s3-us-west-1.amazonaws.com/umbrella-static/index.html | 6 Dec 2026 |
| Unicode IdentifierStatus.txt and confusables.txt 17.0.0 | Guards, full confusables test | `../unicode/` | Unicode License v3 | https://github.com/unicode-org/unicodetools | Dec 2026 |

The derived subsets used by the guard experiments are also in `../predictions/` (`round13b_majestic_idn_names.csv`, `round13_external_idn_names.csv`).

**Tranco and Umbrella:** the scripts that draw random samples from the full lists (for example the ASCII control sample) need the full files to reproduce the exact samples. Tranco lists are permanent and can be downloaded by ID (Y82ZG); the checksum of the file we used is in `SHA256SUMS`. The Umbrella list changes daily and old snapshots are not guaranteed to stay online; the 95 names we used are bundled.

**Warning:** the Phishing.Database file contains live phishing URLs. Do not open them in a browser. The experiments only parse the strings; no URL is ever fetched.

Please cite the original dataset authors (references in the paper) when you use these files.
