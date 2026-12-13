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
- Integrates with the URLhaus API.
- Checks submitted URLs against available threat intelligence.
- Retrieves URL status, threat information, and associated tags.
- Supports disabling external intelligence queries using `--no-intel`.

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
- Generates LOW SIGNAL, SUSPICIOUS, or HIGH RISK verdicts.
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
│   ├── model.py
│   └── report.py
│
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

---

## 🔍 Scan a Suspicious URL

Analyze a URL for potential phishing indicators.

```bash
python -m phishguard.cli scan-url https://example.com
```

### Scan without external threat intelligence

```bash
python -m phishguard.cli scan-url https://example.com --no-intel
```

The scanner does not browse to or execute the submitted website.

However, DNS and HTTPS/TLS checks may contact the submitted hostname.

---

## 📧 Scan a Suspicious Email

Export an email message as an `.eml` file.

Run:

```bash
python -m phishguard.cli scan-email tests/sample_phishing.eml --no-intel
```

The email analyzer examines:

- Sender address.
- Reply-To address.
- Subject and plain-text email content.
- Suspicious urgency-related language.
- Available authentication results.
- Embedded URLs.

Extracted URLs are passed to the URL analysis module.

**Privacy recommendation:** Keep private emails local. Use `--no-intel` unless you have authorization to submit embedded URLs to URLhaus.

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
| 0–29 | LOW SIGNAL |
| 30–59 | SUSPICIOUS |
| 60–100 | HIGH RISK |

The risk score is capped at 100.

The assessment considers:
- Machine learning phishing predictions.
- IP-based hostnames.
- Suspicious URL characters.
- HTTPS availability.
- Credential-related keywords.
- URLhaus threat intelligence results.

**Note:** LOW SIGNAL does not mean a website is guaranteed safe. The score is a heuristic assessment, not a calibrated probability of malicious activity.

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
  "verdict": "LOW SIGNAL",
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

The project includes tests for URL feature extraction.

Additional integration and security tests are recommended as the project develops.

---

## 🔐 Safety, Privacy and Limitations

PhishGuard is developed exclusively for educational and authorized defensive cybersecurity analysis.

- Analyze only URLs and emails you are authorized to inspect.
- The application does not load web pages or execute email attachments.
- DNS/TLS checks contact the submitted URL hostname.
- URLhaus receives submitted URLs during external threat intelligence queries.
- Use `--no-intel` to skip external URLhaus queries.
- Never submit private email links, password-reset tokens, session URLs, or personal information to external services without authorization.
- Email authentication checks inspect available headers; they do not independently authenticate the sender.
- A LOW SIGNAL verdict does not guarantee that a URL is safe.
- Detection performance depends on the quality and representativeness of the training dataset.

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
