# 🛡️ PhishGuard – Intelligent Phishing Detection CLI

### Machine Learning-Assisted Phishing Detection System for Defensive Cybersecurity

PhishGuard is a Python-based defensive cybersecurity application developed as an MCA-level project. It helps identify potentially malicious URLs and phishing emails through URL lexical feature extraction, a Random Forest machine learning classifier, DNS and SSL/TLS metadata analysis, and URLhaus threat intelligence integration.

Designed for Kali Linux, PhishGuard provides a command-line interface (CLI) for URL scanning, email analysis, machine learning model training, risk assessment, and automated JSON security reporting.

---

## 🚀 Key Features

### 🔍 1. Phishing URL Detection
- Analyzes URL structure and lexical characteristics.
- Identifies suspicious keywords and URL patterns.
- Detects IP-based hostnames.
- Examines URL length, subdomains, ports, fragments, and encoded characters.
- Identifies potentially suspicious URL characteristics.

### 🧠 2. Machine Learning Detection
- Implements a Random Forest classification algorithm.
- Extracts numerical and categorical URL features.
- Predicts legitimate or phishing classifications.
- Calculates phishing probability.
- Supports training with labelled CSV datasets.

### 🌐 3. DNS and SSL/TLS Analysis
- Performs hostname DNS resolution.
- Retrieves resolved IP addresses.
- Checks HTTPS connections.
- Verifies SSL certificates.
- Retrieves TLS version and certificate expiry metadata.

### 🛡️ 4. Threat Intelligence Integration
- Integrates with URLhaus as an optional provider.
- External URL queries are disabled unless `--intel` is explicitly supplied.
- Retrieves URL status, threat information, and associated tags.
- Skips URLhaus submissions containing sensitive-looking query parameters.
- Distinguishes confirmed matches from unavailable or skipped checks.

### 📧 5. Email Phishing Analysis
- Supports `.eml` email files.
- Extracts sender and Reply-To addresses.
- Identifies suspicious differences between sender domains.
- Detects urgency and credential-pressure language.
- Extracts embedded URLs from plain-text email content.
- Examines available SPF and DMARC results in Authentication-Results headers.
- Scans up to 20 extracted URLs.

### 📊 6. Risk Assessment and Reporting
- Combines available detection signals into a risk score.
- Generates INFORMATIONAL, LOW, MEDIUM, HIGH, or CRITICAL severity assessments.
- Displays analysis findings in the terminal.
- Generates timestamped JSON security reports.

---

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application development |
| Scikit-learn | Random Forest machine learning |
| Pandas | Dataset processing |
| Joblib | Machine learning model storage |
| Requests | URLhaus API integration |
| Socket | DNS resolution |
| SSL | Certificate and TLS inspection |
| Rich | Interactive terminal output |
| JSON | Security report generation |
| Kali Linux | Development and execution environment |

---

## 📂 Project Structure

```text
PhishGuard/
│
├── phishguard/
│   ├── __init__.py
│   ├── analyzer.py
│   ├── cli.py
│   ├── email_scan.py
│   ├── features.py
│   ├── ioc.py
│   ├── model.py
│   └── report.py
│
├── scripts/                 # Eight Bash security operations scripts
├── docs/                    # Analyst, architecture, privacy, and subsystem guides
├── data/
│   └── demo_urls.csv
│
├── tests/
│   ├── sample_phishing.eml
│   └── test_features.py
│
├── phishguard.py
├── requirements.txt
├── README.md
└── .gitignore
```

**Runtime-generated directories:**

- `models/` – Stores the trained machine learning model.
- `reports/` – Stores generated JSON scan reports.

These directories are generated automatically when the application runs.

---

## ⚙️ Installation and Setup – Kali Linux

### Step 1: Update system packages

```bash
sudo apt update

sudo apt install -y python3 python3-venv python3-pip git
```

### Step 2: Clone the GitHub repository

```bash
git clone https://github.com/KRSaiVarun/PhishGuard.git

cd PhishGuard
```

### Step 3: Create a virtual environment

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

### Step 4: Install dependencies

```bash
python -m pip install --upgrade pip

pip install -r requirements.txt
```

**Security recommendation:** Use a Python virtual environment instead of installing packages with `sudo pip`.

---

## 🧠 Train the Machine Learning Model

Train the Random Forest classifier using the included demonstration dataset.

```bash
python -m phishguard.cli train --dataset data/demo_urls.csv
```

The training process:

1. Loads the labelled CSV dataset.
2. Extracts URL features.
3. Splits the data into training and validation subsets.
4. Trains a Random Forest classifier with 250 estimators.
5. Displays a classification report.
6. Displays a confusion matrix.
7. Saves the trained model.

**Generated model location:**

```text
models/phishing_model.joblib
```

The training implementation requires at least 10 labelled rows and both classes.
The bundled model was serialized with scikit-learn 1.10.0; this version is pinned in `requirements.txt` to avoid incompatible pickle formats.

---

## 🔍 Scan a Suspicious URL

Analyze a URL for potential phishing indicators. External threat intelligence is off by default; DNS/TLS checks are still performed unless `--offline` is used.

```bash
python -m phishguard.cli scan-url https://example.com
```

### Explicitly submit an eligible URL to URLhaus

```bash
python -m phishguard.cli scan-url https://example.com --intel
```

The scanner does not browse to or execute the submitted website. Use `--offline` to skip DNS/TLS connections.

Indicators with sensitive-looking query parameters are not submitted to URLhaus, even with `--intel`.

---

## 📧 Scan a Suspicious Email

Export an email message as an `.eml` file.

Run:

```bash
python -m phishguard.cli scan-email tests/sample_phishing.eml --offline
```

The email analyzer examines:

- Sender address.
- Reply-To address.
- Subject and plain-text email content.
- Suspicious urgency-related language.
- Available authentication results.
- Embedded URLs.

Extracted URLs are passed to the URL analysis module.

**Privacy recommendation:** External intelligence is opt-in. Keep private emails local and do not use `--intel` unless you have authorization to submit eligible embedded URLs to URLhaus.

### IOC and batch investigation

```bash
python -m phishguard.cli scan-ioc example.com --offline
python -m phishguard.cli scan-batch data/test_urls.txt --offline
python -m phishguard.cli scan-batch indicators.csv --offline
```

Batch CSV files need a header named `ioc`, `url`, `domain`, `ip`, or `email`.

---

## 📊 Dataset Format

PhishGuard uses a labelled CSV dataset containing URLs and classification labels.

Example:

```csv
url,label
https://known-legitimate.example,0
http://known-phishing.example/login,1
```

### Classification labels

| Label | Meaning |
|---|---|
| 0 | Legitimate |
| 1 | Phishing |

### Dataset recommendations

For meaningful machine learning evaluation:

1. Obtain a reputable and legally usable dataset.
2. Record the dataset source, license, and collection date.
3. Document the labelling methodology.
4. Remove duplicate records.
5. Split datasets by domain or time to reduce data leakage.
6. Maintain an untouched test dataset.
7. Evaluate precision, recall, F1-score, confusion matrix, and class balance.

**Important:** The included `data/demo_urls.csv` is a small synthetic teaching dataset, not a real-world benchmark. Its evaluation scores must not be presented as production detection accuracy.

---

## ⚖️ Risk Assessment System

PhishGuard combines available machine learning predictions, URL characteristics, and threat intelligence findings into a risk score.

| Risk Score | Classification |
|---|---|
| 0–19 | INFORMATIONAL |
| 20–39 | LOW |
| 40–59 | MEDIUM |
| 60–79 | HIGH |
| 80–100 | CRITICAL |

The risk score is capped at 100.

The assessment combines local model and URL-structure evidence with confirmed URLhaus matches. DNS/TLS availability and successful API requests do not increase the score. The result is a heuristic prioritization score, distinct from model probability.

**Note:** INFORMATIONAL and LOW do not mean a website is safe. Unavailable checks are reported separately and are not treated as clean results.

---

## 📄 Automated Security Reports

PhishGuard automatically generates timestamped JSON reports after URL and email scans.

Reports are stored in:

```text
reports/
```

Example illustrative report structure:

```json
{
  "scanned_at": "generated-at-runtime",
  "url": "https://example.com",
  "verdict": "INFORMATIONAL",
  "risk_score": 0,
  "reasons": [],
  "features": {},
  "machine_learning": null,
  "domain_ssl": {},
  "threat_intelligence": {},
  "disclaimer": "A low score is not proof that a URL is safe."
}
```

Actual report fields and values depend on the scan results.

---

## 🧪 Testing

Run the available unit tests:

```bash
python -m unittest discover -s tests
```

The test suite includes URL feature, IOC normalization, risk correlation, safe DNS/TLS handling, email parsing, and report-redaction cases. Provider calls are mocked.

---

## 🔐 Safety, Privacy and Limitations

PhishGuard is developed exclusively for educational and authorized defensive cybersecurity analysis.

- Analyze only URLs and emails you are authorized to inspect.
- The application does not load web pages or execute email attachments.
- DNS/TLS checks contact the submitted URL hostname.
- URLhaus receives eligible submitted URLs only when `--intel` is explicitly supplied.
- DNS/TLS checks contact public hostnames unless `--offline` is used; TLS checks are skipped for non-public DNS results.
- Never submit private email links, password-reset tokens, session URLs, or personal information to external services without authorization.
- JSON reports redact email local parts and sensitive-looking URL query values.
- Email authentication checks inspect available headers; they do not independently authenticate the sender.
- INFORMATIONAL and LOW do not mean that a URL is safe.
- Detection performance depends on the quality and representativeness of the training dataset.

---

## 🛠️ Bash Security Operations

Run `bash scripts/menu.sh` for the terminal menu. The eight scripts provide setup, system checks, passive DNS/network diagnostics, URL/IOC and batch investigation, report navigation, and cache cleanup. They call the Python CLI for analysis; they do not implement a separate detection engine.

Use `bash scripts/setup.sh` to create `.venv` and install the dependencies from `requirements.txt`. Cleanup is limited to Python cache files and requires confirmation.

## 📚 Technical Documentation

See the [installation](docs/INSTALLATION.md), [analyst guide](docs/ANALYST_USER_GUIDE.md), [IOC analysis](docs/IOC_ANALYSIS.md), [threat intelligence](docs/THREAT_INTELLIGENCE.md), [phishing infrastructure](docs/PHISHING_INFRASTRUCTURE_ANALYSIS.md), [email investigation](docs/EMAIL_THREAT_INVESTIGATION.md), [network intelligence](docs/NETWORK_INTELLIGENCE.md), [architecture](docs/SECURITY_ARCHITECTURE.md), [privacy](docs/SECURITY_AND_PRIVACY.md), [testing](docs/TESTING_AND_VALIDATION.md), and [project report](docs/PROJECT_REPORT.md) documents for implemented behavior and limitations.

---

## 🎓 Suggested MCA Project Documentation

The following structure can be used for the academic project report:

1. Introduction and Problem Statement
2. Literature Review and Existing Systems
3. System Requirements and Architecture
4. Dataset Collection, Labelling and Preprocessing
5. Feature Extraction and Random Forest Algorithm
6. URL Analysis and DNS/SSL/TLS Inspection
7. Threat Intelligence Integration
8. Email Phishing Detection
9. Implementation and Testing
10. Performance Evaluation
11. Privacy, Ethics and Limitations
12. Future Enhancements
13. Conclusion and References

---

## 🔮 Future Enhancements

Potential improvements for future development:

- Larger and more representative phishing datasets.
- Improved model evaluation and threshold tuning.
- Domain-age enrichment with caching.
- Independent DNS-based SPF and DMARC verification.
- Advanced HTML email parsing.
- More comprehensive unit and integration testing.
- Web-based cybersecurity dashboard.
- Browser extension for suspicious URL detection.
- Historical scan analytics.
- Downloadable PDF security reports.
- User authentication and scan-history management.

---

## 👨‍💻 Developer

**K.R. Sai Varun**

MCA Student | Cybersecurity Learner | Python Developer

- GitHub: https://github.com/KRSaiVarun
- LinkedIn: https://www.linkedin.com/in/k-r-sai-varun-b10b5b449/

---

## 📜 Disclaimer

PhishGuard is an educational and defensive cybersecurity project. It is not a replacement for professional security solutions, antivirus software, or dedicated threat intelligence platforms.

The developer is not responsible for unauthorized use or decisions made solely on the basis of its scan results.

**Built for learning, research and defensive cybersecurity.** 🛡️
