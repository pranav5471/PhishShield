import re
import urllib.parse
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline

class PhishShieldEngine:
    def __init__(self):
        # Sample training dataset for ML content classification
        training_data = [
            ("URGENT: Your account has been suspended! Click here to verify credentials immediately.", 1),
            ("Security Alert: Unusual login attempt detected. Reset your password now.", 1),
            ("Dear customer, update your billing information or your service will be terminated.", 1),
            ("Your parcel is waiting for delivery. Confirm your payment details here.", 1),
            ("Action Required: Unauthorized access from unrecognized device. Click to secure account.", 1),
            ("Hey, let's catch up tomorrow for the quarterly project review meeting.", 0),
            ("Attached is the weekly status report for your review.", 0),
            ("Here are the updated project specs for our upcoming release next month.", 0),
            ("Thanks for attending today's workshop. The slide deck is available online.", 0),
            ("Can you send me the latest update on the budget spreadsheet?", 0)
        ]
        
        texts, labels = zip(*training_data)
        self.model = make_pipeline(TfidfVectorizer(ngram_range=(1, 2)), MultinomialNB())
        self.model.fit(texts, labels)

    def analyze_urls(self, text):
        # Extract URLs using regex
        urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', text)
        url_findings = []
        suspicious_score = 0

        for url in urls:
            domain = urllib.parse.urlparse(url).netloc or url
            issues = []

            # Check 1: IP address used as hostname
            if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
                issues.append("Raw IP address used as host")
                suspicious_score += 35

            # Check 2: Typosquatting / phishing keywords in domain
            if any(kw in domain.lower() for kw in ['verify', 'login', 'secure', 'update-account', 'banking', 'paypal-secure']):
                issues.append("Suspicious credential-harvesting keyword in domain")
                suspicious_score += 30

            # Check 3: Suspicious high-risk TLDs
            if domain.endswith(('.xyz', '.top', '.work', '.click', '.zip')):
                issues.append("High-risk TLD detected")
                suspicious_score += 20

            url_findings.append({
                "url": url,
                "domain": domain,
                "issues": issues
            })

        return url_findings, suspicious_score

    def analyze_headers(self, headers):
        spf = headers.get("SPF", "PASS").upper()
        dkim = headers.get("DKIM", "PASS").upper()
        from_addr = headers.get("From", "")
        reply_to = headers.get("Reply-To", from_addr)

        header_score = 0
        warnings = []

        if spf != "PASS":
            warnings.append(f"SPF Check Failed: {spf}")
            header_score += 25

        if dkim != "PASS":
            warnings.append(f"DKIM Signature Check Failed: {dkim}")
            header_score += 25

        if from_addr and reply_to and from_addr != reply_to:
            warnings.append(f"Header Mismatch: From ({from_addr}) does not match Reply-To ({reply_to})")
            header_score += 20

        return warnings, header_score

    def inspect_email(self, email_data):
        subject = email_data.get("subject", "")
        body = email_data.get("body", "")
        headers = email_data.get("headers", {})

        full_text = f"{subject} {body}"

        # 1. ML Content Probability
        ml_prob = self.model.predict_proba([full_text])[0][1] * 100

        # 2. URL Threat Analysis
        url_findings, url_score = self.analyze_urls(full_text)

        # 3. Header Security Inspection
        header_warnings, header_score = self.analyze_headers(headers)

        # Calculate Total Composite Phishing Risk Score (0 - 100)
        composite_score = min(100, int((ml_prob * 0.4) + (url_score * 0.35) + (header_score * 0.25)))

        if composite_score >= 65:
            verdict = "MALICIOUS (PHISHING)"
            risk_level = "CRITICAL"
        elif composite_score >= 35:
            verdict = "SUSPICIOUS"
            risk_level = "MODERATE"
        else:
            verdict = "CLEAN (LEGITIMATE)"
            risk_level = "LOW"

        return {
            "verdict": verdict,
            "risk_level": risk_level,
            "composite_phishing_score": composite_score,
            "ml_threat_probability": round(ml_prob, 2),
            "header_warnings": header_warnings,
            "url_analysis": url_findings
        }