import json
from phish_shield import PhishShieldEngine

def print_banner():
    print("=" * 65)
    print(" 🛡️  PHISHSHIELD: EMAIL SECURITY GATEWAY & ML DETECTION ENGINE ")
    print("=" * 65)

def run_simulation():
    engine = PhishShieldEngine()
    print_banner()

    # Test Case 1: Phishing Attack Email
    phishing_email = {
        "subject": "URGENT: Your Account Has Been Suspended!",
        "body": "Dear User, We detected unauthorized activity on your account. "
                "You must verify your billing credentials immediately or your account will be deleted in 24 hours. "
                "Click here to restore access: http://192.168.1.50/paypal-secure/login-update.php",
        "headers": {
            "From": "support@paypal-security-alert.xyz",
            "Reply-To": "hacker-collector@evil-domain.com",
            "SPF": "FAIL",
            "DKIM": "FAIL"
        }
    }

    # Test Case 2: Legitimate Email
    clean_email = {
        "subject": "Updated Project Specs & Weekly Review",
        "body": "Hi Pranav, Here are the updated project specs for our upcoming release next month. "
                "Let me know if you have any feedback before tomorrow's meeting.",
        "headers": {
            "From": "colleague@company.com",
            "Reply-To": "colleague@company.com",
            "SPF": "PASS",
            "DKIM": "PASS"
        }
    }

    print("\n>>> [TEST 1] ANALYZING SUSPECTED PHISHING EMAIL...")
    res1 = engine.inspect_email(phishing_email)
    print(json.dumps(res1, indent=2))

    print("\n" + "-" * 65 + "\n")

    print(">>> [TEST 2] ANALYZING LEGITIMATE BUSINESS EMAIL...")
    res2 = engine.inspect_email(clean_email)
    print(json.dumps(res2, indent=2))

if __name__ == "__main__":
    run_simulation()