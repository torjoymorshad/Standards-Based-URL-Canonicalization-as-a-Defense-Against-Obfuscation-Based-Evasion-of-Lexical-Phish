#!/usr/bin/env bash
# Decompress the bundled datasets into data/raw/ and write data/env.sh with the paths the scripts expect.
# Usage:  bash data/unpack.sh && source data/env.sh
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"; mkdir -p "$D/raw"
xz -dkc "$D/kaggle/phishing_site_urls.csv.xz"                       > "$D/raw/phishing_site_urls.csv"
xz -dkc "$D/external_2020/dataset_phishing.csv.xz"                   > "$D/raw/dataset_phishing.csv"
xz -dkc "$D/phiusiil/PhiUSIIL_Phishing_URL_Dataset.csv.xz"           > "$D/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
xz -dkc "$D/majestic/majestic_million.csv.xz"                        > "$D/raw/majestic_million.csv"
xz -dkc "$D/phishing_database/phishing-links-ACTIVE_2026-12-26.txt.xz" > "$D/raw/phishing-links-ACTIVE1.txt"
( cd "$D/raw" && sha256sum -c "$D/SHA256SUMS" --ignore-missing )
cat > "$D/env.sh" <<ENV
export KAGGLE="$D/raw/phishing_site_urls.csv"
export EXTERNAL="$D/raw/dataset_phishing.csv"
export PHIUSIIL="$D/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
export MAJESTIC="$D/raw/majestic_million.csv"
export FRESH="$D/raw/phishing-links-ACTIVE1.txt"
# Full Tranco and Umbrella lists are not bundled (see data/README.md); download them and set:
# export TRANCO=/path/to/tranco_Y82ZG-1m.csv   UMBRELLA=/path/to/umbrella-top-1m.csv
ENV
echo "Datasets unpacked and verified. Now run:  source $D/env.sh"
