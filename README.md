# 🛡️ PhishShield: Email Security Gateway & ML Phishing Detection Engine

PhishShield is an automated Email Security Gateway engine built with **Python**, **scikit-learn**, and **Natural Language Processing (NLP)**. It inspects incoming emails across three defense layers to detect spoofing, malicious URLs, and social engineering content.

---

## 🎯 Defense Layers

1. **Header Authentication & Alignment:** Verifies **SPF** and **DKIM** statuses and flags mismatched `From` vs. `Reply-To` headers.
2. **URL Threat & Domain Inspector:** Detects raw IP hosts, high-risk TLDs (`.xyz`, `.top`), and typosquatting credential-harvesting patterns.
3. **ML Content Classifier:** Uses a **TF-IDF + Naive Bayes** model trained on phishing keyword indicators to calculate social engineering threat probabilities.

---

## 🚀 Quick Start

```bash
# Clone repository
git clone [https://github.com/pranav5471/PhishShield.git](https://github.com/pranav5471/PhishShield.git)
cd PhishShield

# Install dependencies
pip install -r requirements.txt

# Run simulation test suite
python run_test.py


#Outcome
<img width="1888" height="968" alt="Screenshot 2026-08-13 192349" src="https://github.com/user-attachments/assets/fa44d684-47f8-4e31-89c4-dbcadbab1f0f" />
