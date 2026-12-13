# PhishGuard – Phishing Detection CLI

Defensive MCA project for Kali Linux. Features URL lexical analysis, Random Forest,
DNS/TLS metadata checks, URLhaus lookup, `.eml` analysis, and JSON reports.

## Safety and limitations
- Analyze only URLs and emails you are authorized to inspect.
- The tool does not load web pages or execute attachments.
- DNS/TLS checks contact the URL hostname. URLhaus receives the submitted URL
  during a threat-intelligence query. Use `--no-intel` to skip that external query.
- Do not submit private email links, reset tokens, session URLs, or personal data
  to external services without authorization.
- A LOW SIGNAL result is not a guarantee of safety.
- Included `data/demo_urls.csv` is tiny synthetic teaching data, not a benchmark.
  Never present its scores as real-world accuracy.

## 1. Install on Kali
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git
cd ~/PhishGuard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```
Use a virtual environment; do not use `sudo pip`.

## 2. Train
```bash
python -m phishguard.cli train --dataset data/demo_urls.csv
```
Model is saved to `models/phishing_model.joblib`.

## 3. Scan URL
```bash
python -m phishguard.cli scan-url https://example.com
python -m phishguard.cli scan-url https://example.com --no-intel
```
The scanner does not browse to the URL. DNS/TLS checks can still contact its hostname.

## 4. Scan email
```bash
python -m phishguard.cli scan-email tests/sample_phishing.eml --no-intel
```
Export an email as `.eml` first. Keep private emails local; use `--no-intel` unless
you have permission to submit embedded URLs to URLhaus.

## 5. Dataset format
```csv
url,label
https://known-legitimate.example,0
http://known-phishing.example/login,1
```
Use 0=legitimate and 1=phishing. Obtain a reputable, legally usable, dated dataset.
Record source, license, collection date, and labeling method. Deduplicate and split
by domain or time to reduce leakage. Keep a separate untouched test set. Report
precision, recall, F1, confusion matrix, and class balance.

## 6. Reports and tests
Reports are saved in `reports/` as timestamped JSON files.
```bash
python -m unittest discover -s tests
```

## 7. Suggested MCA documentation
1. Introduction and problem statement
2. Literature review and existing systems
3. Requirements and architecture
4. Dataset collection, labeling, preprocessing
5. Feature extraction and Random Forest
6. URL, DNS, SSL, threat intelligence and email modules
7. Implementation and test cases
8. Evaluation: precision, recall, F1 and confusion matrix
9. Privacy, ethics, limitations and future work
10. Conclusion and references

## Future work
Use a larger representative dataset, threshold tuning, domain-age enrichment with
caching, DNS-based SPF/DMARC checks, HTML email parsing, and more unit tests.
